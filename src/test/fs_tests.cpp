// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparamsbase.h"
#include "dbwrapper.h"
#include "fs.h"
#include "test/test_bitcoin.h"
#include "util.h"

#include <cstdio>
#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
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
    {
        fs::ofstream(src) << "new";
    }
    {
        fs::ofstream(dest) << "old";
    }
    BOOST_CHECK(fs::copy_file(src, dest, fs::copy_options::overwrite_existing));
    std::string s;
    fs::ifstream(dest) >> s;
    BOOST_CHECK_EQUAL(s, "new");
    BOOST_CHECK_THROW(fs::copy_file(src, dest, fs::copy_options::none), fs::filesystem_error);
}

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
