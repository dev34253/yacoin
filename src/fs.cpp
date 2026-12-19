#include "fs.h"

#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <string>
#include <windows.h>
#endif

namespace fs
{

#ifdef WIN32
path PathFromString(const std::string& string)
{
    return std::filesystem::path(fsbridge::Utf8OrAnsiToWide(string));
}
#endif

bool copy_file(const path& from, const path& to, copy_options options)
{
#ifdef WIN32
    // libstdc++ on Windows does not replace an existing target.
    if ((options & copy_options::overwrite_existing) != copy_options::none) {
        if (!CopyFileW(from.wstring().c_str(), to.wstring().c_str(), FALSE)) {
            throw filesystem_error("cannot copy file", from, to, std::error_code(GetLastError(), std::system_category()));
        }
        return true;
    }
#endif
    return std::filesystem::copy_file(from, to, options);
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
