// Copyright (c) 2017-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_FS_H
#define BITCOIN_FS_H

#include <tinyformat.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <string>
#include <system_error>
#include <utility>

/** Filesystem operations and types */
namespace fs
{

using namespace std::filesystem;

/**
 * Path class wrapper to block calls to the fs::path(std::string) implicit
 * constructor and the fs::path::string() method, which have unsafe and
 * unpredictable behavior on Windows (see implementation note in
 * \ref PathToString for details)
 */
class path : public std::filesystem::path
{
public:
    using std::filesystem::path::path;

    // Allow path objects arguments for compatibility.
    path(std::filesystem::path path) : std::filesystem::path::path(std::move(path)) {}
    path& operator=(std::filesystem::path path)
    {
        std::filesystem::path::operator=(std::move(path));
        return *this;
    }
    path& operator/=(std::filesystem::path path)
    {
        std::filesystem::path::operator/=(std::move(path));
        return *this;
    }

    // Allow literal string arguments, which are safe as long as the literals are ASCII.
    path(const char* c) : std::filesystem::path(c) {}
    path& operator=(const char* c)
    {
        std::filesystem::path::operator=(c);
        return *this;
    }
    path& operator/=(const char* c)
    {
        std::filesystem::path::operator/=(c);
        return *this;
    }
    path& append(const char* c)
    {
        std::filesystem::path::append(c);
        return *this;
    }

    // Disallow std::string arguments to avoid locale-dependent decoding on windows.
    path(std::string) = delete;
    path& operator=(std::string) = delete;
    path& operator/=(std::string) = delete;
    path& append(std::string) = delete;

    // Disallow std::string conversion method to avoid locale-dependent encoding on windows.
    std::string string() const = delete;

    // Required for path overloads in <fstream>.
    // See https://gcc.gnu.org/git/?p=gcc.git;a=commit;h=96e0367ead5d8dcac3bec2865582e76e2fbab190
    path& make_preferred()
    {
        std::filesystem::path::make_preferred();
        return *this;
    }
    path filename() const { return std::filesystem::path::filename(); }
};

// Disallow implicit std::string conversion for absolute to avoid
// locale-dependent encoding on windows.
static inline path absolute(const path& p)
{
    return std::filesystem::absolute(p);
}

// Disallow implicit std::string conversion for exists to avoid
// locale-dependent encoding on windows.
static inline bool exists(const path& p)
{
    return std::filesystem::exists(p);
}

// Allow explicit quoted stream I/O.
static inline auto quoted(const std::string& s)
{
    return std::quoted(s, '"', '&');
}

// Allow safe path append operations.
static inline path operator/(path p1, path p2)
{
    p1 /= std::move(p2);
    return p1;
}
static inline path operator/(path p1, const char* p2)
{
    p1 /= p2;
    return p1;
}
static inline path operator+(path p1, const char* p2)
{
    p1 += p2;
    return p1;
}
static inline path operator+(path p1, path::value_type p2)
{
    p1 += p2;
    return p1;
}

// Disallow unsafe path append operations.
template <typename T>
static inline path operator/(path p1, T p2) = delete;
template <typename T>
static inline path operator+(path p1, T p2) = delete;

// Disallow copy_file: it changes the target's permissions, which some mounts refuse, and on Windows it
// does not replace a file.
bool copy_file(const path& from, const path& to, copy_options options) = delete;

/**
 * Copies a file; an existing target is replaced, a symbolic link to it stays. Throws filesystem_error.
 * On POSIX the copy is a new file that only the user can read, written beside the target and renamed, so a
 * failure leaves an existing target as it was. Where the folder refuses that, the target is written in
 * place, and a failure can leave it incomplete.
 */
void CopyFileOver(const path& from, const path& to);

/**
 * Convert path object to a byte string. On POSIX, paths natively are byte
 * strings, so this is trivial. On Windows, paths natively are Unicode, so an
 * encoding step is necessary: the string is UTF-8. The inverse of
 * \ref PathToString is \ref PathFromString.
 */
static inline std::string PathToString(const path& path)
{
    // Implementation note: On Windows, the std::filesystem::path(string)
    // constructor and std::filesystem::path::string() method are not safe to
    // use here, because they do not convert between the narrow string and the
    // wide path in one well-defined encoding. So std::filesystem::path::u8string()
    // is used here, and PathFromString decodes UTF-8. On POSIX, paths are not
    // always valid UTF-8, so plain string methods which do not transform the
    // path there are used.
#ifdef WIN32
    return path.u8string();
#else
    static_assert(std::is_same<path::string_type, std::string>::value, "PathToString not implemented on this platform");
    return path.std::filesystem::path::string();
#endif
}

/**
 * Convert byte string to path object. Inverse of \ref PathToString. On Windows
 * the string is read as UTF-8, and a string that is not valid UTF-8 in the
 * system code page.
 */
#ifdef WIN32
path PathFromString(const std::string& string);
#else
static inline path PathFromString(const std::string& string)
{
    return std::filesystem::path(string);
}
#endif

/** File streams opened from a path (wide file names on Windows). */
using std::ifstream;
using std::ofstream;

} // namespace fs

/** Bridge operations to C stdio */
namespace fsbridge {
    FILE *fopen(const fs::path& p, const char *mode);
    FILE *freopen(const fs::path& p, const char *mode, FILE *stream);
#ifdef WIN32
    /** UTF-16 of a UTF-8 string; a string that is not valid UTF-8 is read in the system code page. */
    std::wstring Utf8OrAnsiToWide(const std::string& str);
#endif
};

// Disallow path operator<< formatting in tinyformat to avoid locale-dependent
// encoding on windows.
namespace tinyformat
{
template <>
inline void formatValue(std::ostream&, const char*, const char*, int, const std::filesystem::path&) = delete;
template <>
inline void formatValue(std::ostream&, const char*, const char*, int, const fs::path&) = delete;
} // namespace tinyformat

#endif // BITCOIN_FS_H
