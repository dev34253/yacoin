// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2024 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/yacoin-config.h"
#endif

#include "utiltime.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <locale>
#include <sstream>
#include <thread>

#include <boost/thread.hpp>

static std::atomic<int64_t> nMockTime(0); //!< For unit testing

int64_t GetTime()
{
    int64_t mocktime = nMockTime.load(std::memory_order_relaxed);
    if (mocktime) return mocktime;

    time_t now = time(nullptr);
    assert(now > 0);
    return now;
}

void SetMockTime(int64_t nMockTimeIn)
{
    nMockTime.store(nMockTimeIn, std::memory_order_relaxed);
}

int64_t GetMockTime()
{
    return nMockTime.load(std::memory_order_relaxed);
}

int64_t GetTimeMillis()
{
    int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count();
    assert(now > 0);
    return now;
}

int64_t GetTimeMicros()
{
    int64_t now = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count();
    assert(now > 0);
    return now;
}

int64_t GetSystemTimeInSeconds()
{
    return GetTimeMicros()/1000000;
}

void MilliSleep(int64_t n)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(n));
}

int64_t DaysFromCivil(int64_t year, int month, int day)
{
    // days_from_civil of Howard Hinnant's "chrono-Compatible Low-Level Date Algorithms"
    year -= month <= 2;
    const int64_t era = (year >= 0 ? year : year - 399) / 400;
    const int64_t yoe = year - era * 400;                                              // [0, 399]
    const int64_t doy = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1; // [0, 365]
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;                         // [0, 146096]
    return era * 146097 + doe - 719468;
}

namespace {

//! 1400-01-01 00:00:00 and 9999-12-31 23:59:59
const int64_t FORMAT_TIME_MIN = -17987443200LL;
const int64_t FORMAT_TIME_MAX = 253402300799LL;

//! The calendar fields of nTime, which lies in [FORMAT_TIME_MIN, FORMAT_TIME_MAX].
std::tm TimeToTm(int64_t nTime)
{
    int64_t days = nTime / 86400;
    int64_t secs = nTime % 86400;
    if (secs < 0) {
        secs += 86400;
        --days;
    }
    // civil_from_days of the same article
    const int64_t z = days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const int64_t doe = z - era * 146097;                                      // [0, 146096]
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);               // [0, 365]
    const int64_t mp = (5 * doy + 2) / 153;                                    // [0, 11]
    const int month = static_cast<int>(mp < 10 ? mp + 3 : mp - 9);            // [1, 12]
    const int64_t year = yoe + era * 400 + (month <= 2);

    std::tm tm = std::tm();
    tm.tm_year = static_cast<int>(year - 1900);
    tm.tm_mon = month - 1;
    tm.tm_mday = static_cast<int>(doy - (153 * mp + 2) / 5 + 1);
    tm.tm_hour = static_cast<int>(secs / 3600);
    tm.tm_min = static_cast<int>(secs / 60 % 60);
    tm.tm_sec = static_cast<int>(secs % 60);
    tm.tm_wday = static_cast<int>((days % 7 + 11) % 7); // 1970-01-01 was a Thursday
    tm.tm_yday = static_cast<int>(days - DaysFromCivil(year, 1, 1));
    tm.tm_isdst = -1;
    return tm;
}

} // namespace

std::string DateTimeStrFormat(const char* pszFormat, int64_t nTime)
{
    if (nTime < FORMAT_TIME_MIN || nTime > FORMAT_TIME_MAX) return std::string();
    const std::tm tm = TimeToTm(nTime);
    std::ostringstream ss;
    ss.imbue(std::locale::classic());
    ss << std::put_time(&tm, pszFormat);
    return ss.str();
}

static const std::string strTimestampFormat = "%Y-%m-%d %H:%M:%S UTC";
std::string DateTimeStrFormat(::int64_t nTime)
{
    return DateTimeStrFormat(strTimestampFormat.c_str(), nTime);
}

