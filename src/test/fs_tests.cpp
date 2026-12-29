// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparamsbase.h"
#include "dbwrapper.h"
#include "fs.h"
#include "test/test_bitcoin.h"
#include "util.h"

#include <cerrno>
#include <cstdio>
#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <cstddef>
#include <cstdint>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <thread>
#include <vector>
#endif
#include <ostream>
#include <string>
#include <type_traits>
#include <utility>

#include <boost/test/unit_test.hpp>

namespace
{
// "fs dir é中" as UTF-8: a space, a character of Latin-1 and one outside it
const std::string NAME_UTF8 = "fs dir \xc3\xa9\xe4\xb8\xad";

std::string ReadAll(FILE* file)
{
    std::string out;
    char buf[64];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), file)) > 0)
        out.append(buf, n);
    return out;
}

/** A temporary directory whose last component is NAME_UTF8; removed at the end. */
struct NonAsciiDir {
    fs::path base;
    fs::path dir;
    NonAsciiDir()
    {
        base = TestTempPath("fs_tests");
        dir = base / fs::PathFromString(NAME_UTF8);
        BOOST_REQUIRE(fs::create_directories(dir));
    }
    ~NonAsciiDir() { fs::remove_all(base); }
};

// Detects whether an expression compiles (a deleted function does not).
template <typename, template <typename> class, typename = void>
struct Compiles : std::false_type {
};
template <typename T, template <typename> class Expr>
struct Compiles<T, Expr, std::void_t<Expr<T>>> : std::true_type {
};

template <typename S>
using AppendTo = decltype(std::declval<fs::path&>() /= std::declval<S>());
template <typename S>
using Join = decltype(std::declval<const fs::path&>() / std::declval<S>());
template <typename S>
using Concat = decltype(std::declval<const fs::path&>() + std::declval<S>());
template <typename S>
using AppendCall = decltype(std::declval<fs::path&>().append(std::declval<S>()));
template <typename P>
using StringMethod = decltype(std::declval<const P&>().string());
template <typename P>
using Format = decltype(tinyformat::formatValue(std::declval<std::ostream&>(), "", "", 0, std::declval<const P&>()));

// An fs::path is not built from, assigned, appended or joined with a std::string, and has no string().
static_assert(!std::is_constructible<fs::path, std::string>::value, "fs::path(std::string)");
static_assert(!std::is_assignable<fs::path&, std::string>::value, "fs::path = std::string");
static_assert(!Compiles<std::string, AppendTo>::value, "fs::path /= std::string");
static_assert(!Compiles<std::string, Join>::value, "fs::path / std::string");
static_assert(!Compiles<std::string, Concat>::value, "fs::path + std::string");
static_assert(!Compiles<std::string, AppendCall>::value, "fs::path::append(std::string)");
static_assert(!Compiles<fs::path, StringMethod>::value, "fs::path::string()");
static_assert(!Compiles<fs::path, Format>::value, "strprintf of a path");
// Literals and paths still work.
static_assert(std::is_constructible<fs::path, const char*>::value, "fs::path(const char*)");
static_assert(Compiles<const char*, AppendTo>::value && Compiles<const char*, Join>::value, "literal append");
static_assert(Compiles<fs::path, AppendTo>::value && Compiles<fs::path, Join>::value, "path append");
static_assert(Compiles<const char*, Concat>::value, "literal concatenation");
static_assert(Compiles<std::string, Format>::value, "strprintf of a string");

void WriteFile(const fs::path& file, const std::string& content)
{
    fs::ofstream(file, std::ios::binary) << content;
}

/** The content of a file, or "(no file)". */
std::string ReadFile(const fs::path& file)
{
    FILE* f = fsbridge::fopen(file, "rb");
    if (!f) return "(no file)";
    const std::string content = ReadAll(f);
    fclose(f);
    return content;
}

/** The error of fs::CopyFileOver, 0 for none. */
int CopyError(const fs::path& from, const fs::path& to)
{
    try {
        fs::CopyFileOver(from, to);
    } catch (const fs::filesystem_error& e) {
        return e.code().value();
    }
    return 0;
}

#ifndef WIN32
// Longer than the wallet file's content, which is "wallet"
const std::string OLDER = "an older backup";

/** A wallet file of mode 0644 and a folder with an older backup of mode 0644, which has a second hard link.
 *  A replaced backup leaves the link's content, one written in place changes it. The umask is 022. */
struct BackupFiles {
    NonAsciiDir tmp;
    const fs::path source = tmp.dir / "wallet.dat";
    const fs::path folder = tmp.dir / "backups";
    const fs::path older = folder / "older.bak";
    const fs::path link = folder / "link.bak";
    const fs::path missing = folder / fs::PathFromString(NAME_UTF8 + ".bak");
    const mode_t saved_umask = umask(022);

    BackupFiles()
    {
        WriteFile(source, "wallet");
        fs::create_directory(folder);
        WriteFile(older, OLDER);
        fs::create_hard_link(older, link);
    }
    ~BackupFiles() { umask(saved_umask); }

    static unsigned int Mode(const fs::path& file)
    {
        struct stat st;
        return stat(file.c_str(), &st) == 0 ? st.st_mode & 07777 : 0;
    }
    /** The folder has this many files: no temporary file is left. */
    void CheckFiles(int expected) const
    {
        int files = 0;
        for (const auto& entry : fs::directory_iterator(folder)) {
            (void)entry;
            ++files;
        }
        BOOST_CHECK_EQUAL(files, expected);
    }
    void CheckOlder(const std::string& content, unsigned int mode, const std::string& link_content) const
    {
        BOOST_CHECK_EQUAL(ReadFile(older), content);
        BOOST_CHECK_EQUAL(Mode(older), mode);
        BOOST_CHECK_EQUAL(ReadFile(link), link_content);
        CheckFiles(2);
    }
    void CheckUntouched() const { CheckOlder(OLDER, 0644, OLDER); }
    void CheckReplaced() const { CheckOlder("wallet", 0600, OLDER); }
    void CheckWrittenInPlace(unsigned int mode = 0600) const { CheckOlder("wallet", mode, "wallet"); }
    void CheckNew() const
    {
        BOOST_CHECK_EQUAL(ReadFile(missing), "wallet");
        BOOST_CHECK_EQUAL(Mode(missing), 0600U);
        BOOST_CHECK_EQUAL(ReadFile(older), OLDER);
        CheckFiles(3);
    }
};

/** Writes past this size fail with EFBIG while it lives. */
struct FileSizeLimit {
    rlimit saved;
    void (*const saved_handler)(int) = std::signal(SIGXFSZ, SIG_IGN);
    explicit FileSizeLimit(rlim_t size)
    {
        BOOST_REQUIRE_EQUAL(getrlimit(RLIMIT_FSIZE, &saved), 0);
        rlimit limit = saved;
        limit.rlim_cur = size;
        BOOST_REQUIRE_EQUAL(setrlimit(RLIMIT_FSIZE, &limit), 0);
    }
    ~FileSizeLimit()
    {
        setrlimit(RLIMIT_FSIZE, &saved);
        std::signal(SIGXFSZ, saved_handler);
    }
};
// More than one block of the copy; the limit is inside the last one.
const std::string LARGE_WALLET(100000, 'w');
const rlim_t LARGE_WALLET_LIMIT = 90000;
#endif

#ifdef __linux__
/** A system call that fails with an error where its third argument has this value under the mask. */
struct Refusal {
    long call;
    int error;
    uint32_t mask;
    uint32_t value;
};
using Refusals = std::vector<Refusal>;

Refusals operator+(Refusals a, const Refusals& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

/** Refuses the calls in the calling thread for the rest of its life. */
bool Refuse(const Refusals& refusals)
{
    std::vector<sock_filter> filter;
    for (const Refusal& r : refusals) {
        filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, uint32_t(offsetof(seccomp_data, nr))));
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uint32_t(r.call), 0, 4));
        filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, uint32_t(offsetof(seccomp_data, args[2]))));
        filter.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, r.mask));
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, r.value, 0, 1));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | uint32_t(r.error)));
    }
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    const sock_fprog program{static_cast<unsigned short>(filter.size()), filter.data()};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

/** CopyError in a thread of its own in which the calls are refused, -1 if they cannot be. */
int CopyError(const fs::path& from, const fs::path& to, const Refusals& refusals)
{
    int error = -1;
    std::thread([&] {
        if (Refuse(refusals)) error = CopyError(from, to);
    }).join();
    return error;
}

/** Whether system calls can be refused here (not under every emulator or container). */
bool CanRefuse()
{
    bool works = false;
    std::thread([&] { works = Refuse({}); }).join();
    if (!works) BOOST_TEST_MESSAGE("no seccomp filter here; the refused system calls are not tested");
    return works;
}

Refusals RefuseChmod()
{
    Refusals refusals{{SYS_fchmod, EPERM, 0, 0}, {SYS_fchmodat, EPERM, 0, 0}, {452 /* fchmodat2 */, EPERM, 0, 0}};
#ifdef SYS_chmod
    refusals.push_back({SYS_chmod, EPERM, 0, 0});
#endif
    return refusals;
}

Refusals RefuseRename(int error)
{
    Refusals refusals{{SYS_renameat2, error, 0, 0}};
#ifdef SYS_renameat
    refusals.push_back({SYS_renameat, error, 0, 0});
#endif
#ifdef SYS_rename
    refusals.push_back({SYS_rename, error, 0, 0});
#endif
    return refusals;
}

Refusals RefuseUnlink()
{
    Refusals refusals{{SYS_unlinkat, EPERM, 0, 0}};
#ifdef SYS_unlink
    refusals.push_back({SYS_unlink, EPERM, 0, 0});
#endif
    return refusals;
}

/** Refuses the creation of the temporary file, which mkstemp opens for reading and writing. */
Refusals RefuseTemporaryFile(int error)
{
    return {{SYS_openat, error, O_ACCMODE | O_EXCL, O_RDWR | O_EXCL}};
}

/** Refuses to open an existing file for writing without truncating it. */
Refusals RefuseOpenForWriting(int error)
{
    return {{SYS_openat, error, O_ACCMODE | O_EXCL | O_TRUNC, O_WRONLY}};
}
#endif
} // namespace

BOOST_FIXTURE_TEST_SUITE(fs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(path_string_round_trip)
{
    BOOST_CHECK_EQUAL(fs::PathToString(fs::PathFromString(NAME_UTF8)), NAME_UTF8);
    BOOST_CHECK(fs::PathFromString(NAME_UTF8) == fs::u8path(NAME_UTF8));
    BOOST_CHECK_EQUAL(fs::PathFromString(NAME_UTF8).u8string(), NAME_UTF8);
#ifdef WIN32
    BOOST_CHECK(fs::PathFromString(NAME_UTF8).wstring() == L"fs dir \u00e9\u4e2d");
#else
    // Paths are byte strings: bytes that are not UTF-8 survive the round trip.
    const std::string invalid_utf8 = "\xf0";
    BOOST_CHECK_EQUAL(fs::PathToString(fs::PathFromString(invalid_utf8)), invalid_utf8);
#endif
}

#ifdef WIN32
BOOST_AUTO_TEST_CASE(path_from_ansi_string)
{
    // A string that is not UTF-8 is read in the system code page: "\u00e9" in that code page
    // gives the path of its UTF-8 form.
    char ansi[8] = {};
    BOOL lossy = FALSE;
    const int n = WideCharToMultiByte(CP_ACP, 0, L"\u00e9", 1, ansi, sizeof(ansi), nullptr, &lossy);
    if (n != 1 || lossy) {
        BOOST_TEST_MESSAGE("the system code page has no single byte for \u00e9; not tested");
        return;
    }
    BOOST_CHECK(fs::PathFromString(std::string("dir ") + ansi) == fs::u8path("dir \xc3\xa9"));
    BOOST_CHECK(fs::PathFromString(std::string("dir ") + ansi).wstring() == L"dir \u00e9");
    // A valid UTF-8 string is read as UTF-8.
    BOOST_CHECK(fs::PathFromString("dir \xc3\xa9").wstring() == L"dir \u00e9");
    BOOST_CHECK(fs::PathFromString(NAME_UTF8).wstring() == L"fs dir \u00e9\u4e2d");
    BOOST_CHECK(fs::PathFromString("").empty());
}
#endif

BOOST_AUTO_TEST_CASE(file_names_on_disk)
{
    NonAsciiDir tmp;
    // The directory entry has the name the UTF-8 string means.
    int entries = 0;
    for (const auto& entry : fs::directory_iterator(tmp.base)) {
        ++entries;
        BOOST_CHECK_EQUAL(fs::PathToString(entry.path().filename()), NAME_UTF8);
        BOOST_CHECK(entry.path().filename() == fs::u8path(NAME_UTF8));
    }
    BOOST_CHECK_EQUAL(entries, 1);
}

BOOST_AUTO_TEST_CASE(fopen_and_streams)
{
    NonAsciiDir tmp;
    const fs::path file1 = tmp.dir / fs::PathFromString(NAME_UTF8 + ".dat");
    FILE* f = fsbridge::fopen(file1, "wb");
    BOOST_REQUIRE(f);
    BOOST_CHECK_EQUAL(fwrite("yacoin", 1, 6, f), 6U);
    fclose(f);
    f = fsbridge::fopen(file1, "rb");
    BOOST_REQUIRE(f);
    BOOST_CHECK_EQUAL(ReadAll(f), "yacoin");
    fclose(f);

    f = fsbridge::fopen(tmp.dir / "other.dat", "wb");
    BOOST_REQUIRE(f);
    f = fsbridge::freopen(file1, "ab", f);
    BOOST_REQUIRE(f);
    BOOST_CHECK_EQUAL(fwrite("2", 1, 1, f), 1U);
    fclose(f);

    const fs::path file2 = tmp.dir / "stream.txt";
    {
        fs::ofstream out(file2);
        BOOST_CHECK(out.good());
        out << "stream";
    }
    {
        fs::ifstream in(file2);
        std::string s;
        in >> s;
        BOOST_CHECK_EQUAL(s, "stream");
    }
    {
        fs::ifstream in(file1);
        std::string s;
        in >> s;
        BOOST_CHECK_EQUAL(s, "yacoin2");
    }
}

BOOST_AUTO_TEST_CASE(directories_and_rename)
{
    NonAsciiDir tmp;
    const fs::path nested = tmp.dir / "a" / fs::PathFromString(NAME_UTF8);
    BOOST_CHECK(fs::create_directories(nested));
    BOOST_CHECK(!fs::create_directories(nested));
    BOOST_CHECK(fs::is_directory(nested));

    const fs::path other = tmp.dir / "b";
    BOOST_CHECK(TryCreateDirectories(other));
    BOOST_CHECK(!TryCreateDirectories(other));

    const fs::path src = tmp.dir / "src.txt";
    const fs::path dest = tmp.dir / fs::PathFromString(NAME_UTF8 + ".txt");
    {
        fs::ofstream(src) << "new";
    }
    {
        fs::ofstream(dest) << "old";
    }
    BOOST_CHECK(RenameOver(src, dest));
    BOOST_CHECK(!fs::exists(src));
    std::string s;
    fs::ifstream(dest) >> s;
    BOOST_CHECK_EQUAL(s, "new");

    // A directory below a regular file cannot be created.
    BOOST_CHECK_THROW(TryCreateDirectories(dest / "below"), fs::filesystem_error);
}

BOOST_AUTO_TEST_CASE(copy_over_existing_file)
{
    NonAsciiDir tmp;
    const fs::path src = tmp.dir / "src.dat";
    const fs::path dest = tmp.dir / fs::PathFromString(NAME_UTF8 + ".bak");
    WriteFile(src, "new");
    BOOST_CHECK_EQUAL(CopyError(src, dest), 0);
    BOOST_CHECK_EQUAL(ReadFile(dest), "new");

    WriteFile(dest, "older");
    BOOST_CHECK_THROW(fs::CopyFileOver(tmp.dir / "missing.dat", dest), fs::filesystem_error);
    BOOST_CHECK_EQUAL(ReadFile(dest), "older");
    BOOST_CHECK_EQUAL(CopyError(src, dest), 0);
    BOOST_CHECK_EQUAL(ReadFile(dest), "new");
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(copy_is_a_new_file_of_the_user)
{
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.missing), 0);
        files.CheckNew();
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older), 0);
        files.CheckReplaced();

        // The longest name a file can have
        const fs::path longest = files.folder / fs::PathFromString(std::string(255, 'n'));
        BOOST_CHECK_EQUAL(CopyError(files.source, longest), 0);
        BOOST_CHECK_EQUAL(ReadFile(longest), "wallet");

        BOOST_CHECK_EQUAL(CopyError(files.folder / "none", files.older), ENOENT);
        files.CheckFiles(3);
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.folder / "none", files.older), ENOENT);
        files.CheckUntouched();
        // A folder can be opened, but not read as a file.
        BOOST_CHECK_EQUAL(CopyError(files.folder, files.older), EISDIR);
        files.CheckUntouched();
        BOOST_CHECK_EQUAL(CopyError(files.source, files.folder / "none" / "wallet.bak"), ENOENT);
    }
}

BOOST_AUTO_TEST_CASE(copy_to_a_name_in_the_current_directory)
{
    struct CurrentDirectory {
        const fs::path saved = fs::current_path();
        explicit CurrentDirectory(const fs::path& dir) { fs::current_path(dir); }
        ~CurrentDirectory() { fs::current_path(saved); }
    };
    {
        BackupFiles files;
        CurrentDirectory current(files.folder);
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older.filename()), 0);
        files.CheckReplaced();
    }
    {
        BackupFiles files;
        CurrentDirectory current(files.folder);
        BOOST_CHECK_EQUAL(CopyError(files.source, files.missing.filename()), 0);
        files.CheckNew();
    }
#ifdef __linux__
    if (CanRefuse()) {
        // The temporary file is in the same folder: it stays there where it can be neither renamed nor removed.
        BackupFiles files;
        CurrentDirectory current(files.folder);
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older.filename(), RefuseRename(ESTALE) + RefuseUnlink()), ESTALE);
        BOOST_CHECK_EQUAL(ReadFile(files.older), OLDER);
        files.CheckFiles(3);
    }
#endif
}

BOOST_AUTO_TEST_CASE(copy_write_error)
{
    BackupFiles files;
    WriteFile(files.source, LARGE_WALLET);
    int over_older;
    int to_missing;
    {
        FileSizeLimit limit(LARGE_WALLET_LIMIT);
        over_older = CopyError(files.source, files.older);
        to_missing = CopyError(files.source, files.missing);
    }
    BOOST_CHECK_EQUAL(over_older, EFBIG);
    BOOST_CHECK_EQUAL(to_missing, EFBIG);
    files.CheckUntouched();

    BOOST_CHECK_EQUAL(CopyError(files.source, files.older), 0);
    BOOST_CHECK(ReadFile(files.older) == LARGE_WALLET);
}

BOOST_AUTO_TEST_CASE(copy_follows_symbolic_links)
{
    BackupFiles files;
    const fs::path target = files.tmp.dir / "elsewhere" / "wallet.bak";
    fs::create_directory(files.tmp.dir / "elsewhere");
    const fs::path relative = files.folder / "relative";
    const fs::path chain = files.folder / "chain";
    const fs::path loop = files.folder / "loop";
    fs::create_symlink("../elsewhere/wallet.bak", relative);
    fs::create_symlink(relative, chain);
    fs::create_symlink("loop", loop);

    // The first link dangles.
    for (const fs::path& link : {relative, relative, chain}) {
        BOOST_CHECK_EQUAL(CopyError(files.source, link), 0);
        BOOST_CHECK(fs::is_symlink(fs::symlink_status(link)));
        BOOST_CHECK(!fs::is_symlink(fs::symlink_status(target)));
        BOOST_CHECK_EQUAL(ReadFile(target), "wallet");
        BOOST_CHECK_EQUAL(files.Mode(target), 0600U);
        WriteFile(target, OLDER);
    }
    BOOST_CHECK_EQUAL(CopyError(files.source, loop), ELOOP);
    files.CheckFiles(5);
}

BOOST_AUTO_TEST_CASE(copy_refuses_what_is_no_regular_file)
{
    BackupFiles files;
    const fs::path pipe = files.folder / "pipe";
    BOOST_REQUIRE_EQUAL(mkfifo(pipe.c_str(), 0600), 0);
    // With a reader an open for writing does not wait.
    const int reader = open(pipe.c_str(), O_RDONLY | O_NONBLOCK);
    BOOST_REQUIRE(reader >= 0);
    BOOST_CHECK(CopyError(files.source, pipe) != 0);
    char c;
    BOOST_CHECK_EQUAL(read(reader, &c, 1), 0);
    close(reader);
    BOOST_CHECK(fs::is_fifo(fs::status(pipe)));
    files.CheckFiles(3);
}
#endif

#ifdef __linux__
BOOST_AUTO_TEST_CASE(copy_onto_a_file_in_proc)
{
    // This file takes data. It refuses a change of its mode, a new file beside it and fsync.
    const fs::path comm = "/proc/self/comm";
    std::string saved = ReadFile(comm);
    BOOST_REQUIRE(!saved.empty());
    saved.pop_back(); // the newline, which is not part of the name
    BackupFiles files;
    BOOST_CHECK_EQUAL(CopyError(files.source, comm), 0);
    BOOST_CHECK_EQUAL(ReadFile(comm), "wallet\n");
    WriteFile(comm, saved);
    BOOST_CHECK_EQUAL(ReadFile(comm), saved + "\n");
}

BOOST_AUTO_TEST_CASE(copy_with_mode_changes_refused)
{
    if (!CanRefuse()) return;
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseChmod()), 0);
        files.CheckReplaced();
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.missing, RefuseChmod()), 0);
        files.CheckNew();
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseChmod() + RefuseRename(EPERM)), 0);
        files.CheckWrittenInPlace(0644);
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.missing, RefuseChmod() + RefuseRename(EPERM)), 0);
        files.CheckNew();
    }
}

BOOST_AUTO_TEST_CASE(copy_with_temporary_file_or_rename_refused)
{
    if (!CanRefuse()) return;
    for (const auto& refuse : {RefuseTemporaryFile, RefuseRename}) {
        for (int error : {EACCES, EPERM, EROFS, EBUSY, ENOENT, ENAMETOOLONG, EINVAL, ENOSYS, EOPNOTSUPP}) {
            BOOST_TEST_CONTEXT("error " << error << (refuse == RefuseRename ? ", rename" : ", temporary file"))
            {
                BackupFiles files;
                BOOST_CHECK_EQUAL(CopyError(files.source, files.older, refuse(error)), 0);
                files.CheckWrittenInPlace();
            }
        }
        // A full disk, an I/O error or an error that says nothing about the folder
        for (int error : {ENOSPC, EDQUOT, EIO, ESTALE}) {
            BOOST_TEST_CONTEXT("error " << error << (refuse == RefuseRename ? ", rename" : ", temporary file"))
            {
                BackupFiles files;
                BOOST_CHECK_EQUAL(CopyError(files.source, files.older, refuse(error)), error);
                files.CheckUntouched();
                // A missing target has no older content to lose: ESTALE does not stop the copy.
                BOOST_CHECK_EQUAL(CopyError(files.source, files.missing, refuse(error)), error == ESTALE ? 0 : error);
                if (error == ESTALE) {
                    files.CheckNew();
                } else {
                    files.CheckUntouched();
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(copy_in_place_errors)
{
    if (!CanRefuse()) return;
    {
        // The target is not truncated before the source is open.
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.folder / "none", files.older, RefuseTemporaryFile(EACCES)), ENOENT);
        files.CheckUntouched();
    }
    BackupFiles files;
    // A missing target that is created meanwhile is not written to.
    const Refusals existing{{SYS_openat, EEXIST, O_CREAT | O_EXCL, O_CREAT}};
    BOOST_CHECK_EQUAL(CopyError(files.source, files.missing, RefuseTemporaryFile(EACCES) + existing), 0);
    files.CheckNew();
    fs::remove(files.missing);

    // After a write error a new file is removed, an existing one stays incomplete.
    WriteFile(files.source, LARGE_WALLET);
    int to_missing;
    int over_older;
    {
        FileSizeLimit limit(LARGE_WALLET_LIMIT);
        to_missing = CopyError(files.source, files.missing, RefuseTemporaryFile(EACCES));
        over_older = CopyError(files.source, files.older, RefuseTemporaryFile(EACCES));
    }
    BOOST_CHECK_EQUAL(to_missing, EFBIG);
    BOOST_CHECK_EQUAL(over_older, EFBIG);
    files.CheckFiles(2);
    BOOST_CHECK_EQUAL(fs::file_size(files.older), LARGE_WALLET_LIMIT);
}

BOOST_AUTO_TEST_CASE(copy_onto_a_file_that_cannot_be_opened)
{
    if (!CanRefuse()) return;
    BackupFiles files;
    BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseOpenForWriting(EACCES)), EACCES);
    files.CheckUntouched();
    // As on a file system that opens an existing file for writing only when it is truncated
    BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseOpenForWriting(EOPNOTSUPP)), 0);
    files.CheckReplaced();
}

BOOST_AUTO_TEST_CASE(copy_fsync_and_close_errors)
{
    if (!CanRefuse()) return;
    // An error of writing the temporary file is final, also one that a folder can refuse a file with.
    for (int error : {EIO, ENOSPC, EACCES}) {
        // The refused close leaves the copy's descriptors open until the test program ends.
        for (long call : {SYS_fsync, SYS_close}) {
            BackupFiles files;
            BOOST_CHECK_EQUAL(CopyError(files.source, files.older, {{call, error, 0, 0}}), error);
            files.CheckUntouched();
        }
    }
    for (int error : {EINVAL, EOPNOTSUPP}) {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, {{SYS_fsync, error, 0, 0}}), 0);
        files.CheckReplaced();
    }
}

BOOST_AUTO_TEST_CASE(copy_in_place_in_a_sticky_folder)
{
    if (!CanRefuse()) return;
    // geteuid then returns a user that owns none of the files.
    const Refusals other_user{{SYS_geteuid, 1, 0, 0}};
    {
        BackupFiles files;
        BOOST_REQUIRE_EQUAL(chmod(files.folder.c_str(), 01777), 0);
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseRename(EPERM) + other_user), EPERM);
        files.CheckUntouched();
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseRename(EPERM)), 0);
        files.CheckWrittenInPlace();
    }
    {
        BackupFiles files;
        BOOST_CHECK_EQUAL(CopyError(files.source, files.older, RefuseRename(EPERM) + other_user), 0);
        files.CheckWrittenInPlace();
    }
}
#endif

BOOST_AUTO_TEST_CASE(dbwrapper_reopen)
{
    NonAsciiDir tmp;
    const fs::path dbpath = tmp.dir / fs::PathFromString(NAME_UTF8);
    const uint256 in = InsecureRand256();
    {
        CDBWrapper dbw(dbpath, 1 << 20, false, false, true);
        BOOST_CHECK(dbw.Write('k', in));
    }
    uint256 res;
    {
        CDBWrapper dbw(dbpath, 1 << 20, false, false, true);
        BOOST_CHECK(dbw.Read('k', res));
    }
    BOOST_CHECK_EQUAL(res.ToString(), in.ToString());
}

/** Selects the main network and empties the data directory cache on destruction. */
struct DatadirCacheReset {
    ~DatadirCacheReset()
    {
        SelectBaseParams(CBaseChainParams::MAIN);
        ClearDatadirCache();
    }
};

BOOST_AUTO_TEST_CASE(datadir_argument)
{
    NonAsciiDir tmp;
    DatadirCacheReset reset; // destroyed after the guard below has restored -datadir
    ArgGuard datadir("-datadir", fs::PathToString(tmp.dir));
    ClearDatadirCache();
    // The main network has no subdirectory.
    BOOST_CHECK(GetDataDir(true) == tmp.dir);
    BOOST_CHECK_EQUAL(fs::PathToString(GetDataDir(true)), fs::PathToString(tmp.dir));
    SelectBaseParams(CBaseChainParams::REGTEST);
    ClearDatadirCache();
    BOOST_CHECK(GetDataDir(false) == tmp.dir);
    BOOST_CHECK(GetDataDir(true) == tmp.dir / "regtest");
    BOOST_CHECK(fs::is_directory(tmp.dir / "regtest"));
}

BOOST_AUTO_TEST_SUITE_END()
