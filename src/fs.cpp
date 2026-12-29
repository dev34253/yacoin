#include "fs.h"

#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <string>
#include <windows.h>
#else
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs
{

#ifdef WIN32
path PathFromString(const std::string& string)
{
    return std::filesystem::path(fsbridge::Utf8OrAnsiToWide(string));
}
#else
static bool IsUnsupported(int err) { return err == ENOTSUP || err == EOPNOTSUPP; }

/** Writes the whole of in to out and to the disk, and closes out. Returns 0 or the errno. */
static int WriteCopy(int in, int out)
{
    int err = lseek(in, 0, SEEK_SET) == 0 ? 0 : errno;
    char buf[65536];
    ssize_t size;
    while (!err && (size = read(in, buf, sizeof(buf))) != 0) {
        if (size < 0 && errno != EINTR) err = errno;
        for (ssize_t done = 0; !err && done < size;) {
            const ssize_t n = write(out, buf + done, size - done);
            if (n >= 0) {
                done += n;
            } else if (errno != EINTR) {
                err = errno;
            }
        }
    }
    // Some file systems have no fsync.
    if (!err && fsync(out) != 0 && errno != EINVAL && !IsUnsupported(errno)) err = errno;
    if (close(out) != 0 && !err) err = errno;
    return err;
}

/** Whether to write in place after this error of creating or renaming the temporary file. */
static bool IsRefusal(int err, bool existed)
{
    // A new target is removed again on failure, so only a full disk or an I/O error stops here.
    if (!existed) return err != ENOSPC && err != EDQUOT && err != EIO;
    return err == EACCES || err == EPERM || err == EROFS || err == EBUSY || err == ENOENT || err == ENAMETOOLONG ||
           err == EINVAL || err == ENOSYS || IsUnsupported(err);
}

/** Copies in over to. Returns 0 or the errno. */
static int CopyOver(int in, path to)
{
    struct stat old, folder;
    const bool existed = stat(to.c_str(), &old) == 0;
    if (!existed && errno != ENOENT) return errno;
    if (existed) {
        if (!S_ISREG(old.st_mode)) return EINVAL;
        // The rename would replace a write-protected file too. Some file systems open a file for writing only with O_TRUNC.
        const int fd = open(to.c_str(), O_WRONLY);
        if (fd < 0 && !IsUnsupported(errno)) return errno;
        if (fd >= 0) close(fd);
    }
    // stat() has followed the links: they do not form a loop.
    std::error_code no_link;
    for (auto link = read_symlink(to, no_link); !no_link; link = read_symlink(to, no_link))
        to = to.parent_path() / link;

    std::string temp = (path(to.parent_path()) / "backup-XXXXXX").native();
    if (stat((path(to.parent_path()) / ".").c_str(), &folder) != 0) return errno;
    // A file mounted on its own cannot be replaced, and its folder's file system may be full or not meant for the copy.
    if (!existed || old.st_dev == folder.st_dev) {
        const int out = mkstemp(&temp[0]); // mode 0600
        int err = out < 0 ? errno : 0;
        if (out >= 0) {
            err = WriteCopy(in, out);
            const bool copied = !err;
            if (copied && rename(temp.c_str(), to.c_str()) != 0) err = errno;
            if (err) unlink(temp.c_str());
            if (!err || !copied) return err;
        }
        if (!IsRefusal(err, existed)) return err;
    }

    // In a sticky folder such as /tmp another user may have put the file there to read the copy.
    if (existed && (folder.st_mode & S_ISVTX) && old.st_uid != geteuid()) return EPERM;
    const int out = open(to.c_str(), O_WRONLY | (existed ? O_TRUNC : O_CREAT | O_EXCL), 0600);
    if (out < 0) return errno;
    fchmod(out, 0600); // some file systems refuse this
    const int err = WriteCopy(in, out);
    if (err && !existed) unlink(to.c_str());
    return err;
}
#endif

void CopyFileOver(const path& from, const path& to)
{
#ifdef WIN32
    const std::error_code err(CopyFileW(from.c_str(), to.c_str(), FALSE) ? 0 : GetLastError(), std::system_category());
#else
    const int in = open(from.c_str(), O_RDONLY);
    const std::error_code err(in < 0 ? errno : CopyOver(in, to), std::generic_category());
    if (in >= 0) close(in);
#endif
    if (err) throw filesystem_error("cannot copy file", from, to, err);
}

} // namespace fs

namespace fsbridge {

FILE *fopen(const fs::path& p, const char *mode)
{
#ifndef WIN32
    return ::fopen(p.c_str(), mode);
#else
    return ::_wfopen(p.wstring().c_str(), Utf8OrAnsiToWide(mode).c_str());
#endif
}

FILE *freopen(const fs::path& p, const char *mode, FILE *stream)
{
#ifndef WIN32
    return ::freopen(p.c_str(), mode, stream);
#else
    return ::_wfreopen(p.wstring().c_str(), Utf8OrAnsiToWide(mode).c_str(), stream);
#endif
}

#ifdef WIN32
std::wstring Utf8OrAnsiToWide(const std::string& str)
{
    if (str.empty()) return std::wstring();
    const int size = static_cast<int>(str.size());
    UINT code_page = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int len = MultiByteToWideChar(code_page, flags, str.data(), size, nullptr, 0);
    if (len == 0) {
        code_page = CP_ACP;
        flags = 0;
        len = MultiByteToWideChar(code_page, flags, str.data(), size, nullptr, 0);
    }
    std::wstring out(len, L'\0');
    MultiByteToWideChar(code_page, flags, str.data(), size, out.data(), len);
    return out;
}
#endif

} // fsbridge
