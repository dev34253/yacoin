// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2024 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_UTILTIME_H
#define YACOIN_UTILTIME_H

#include <stdint.h>
#include <string>

/**
 * GetTimeMicros() and GetTimeMillis() both return the system time, but in
 * different units. GetTime() returns the system time in seconds, but also
 * supports mocktime, where the time can be specified by the user, eg for
 * testing (eg with the setmocktime rpc, or -mocktime argument).
 *
 * TODO: Rework these functions to be type-safe (so that we don't inadvertently
 * compare numbers with different units, or compare a mocktime to system time).
 */

int64_t GetTime();
int64_t GetTimeMillis();
int64_t GetTimeMicros();
int64_t GetTimeMicrosWithMockTime();
int64_t GetSystemTimeInSeconds(); // Like GetTime(), but not mockable
void SetMockTime(int64_t nMockTimeIn);
int64_t GetMockTime();
void MilliSleep(int64_t n);

/**
 * Days from 1970-01-01 to a date of the proleptic Gregorian calendar, for years
 * 1400 to 10000, month 1-12 and day 1-31.
 */
int64_t DaysFromCivil(int64_t year, int month, int day);

/**
 * Formats nTime (seconds since 1970-01-01 00:00:00 UTC) with the std::time_put
 * conversions of the classic locale. Times from 1400-01-01 00:00:00 to
 * 9999-12-31 23:59:59 are formatted; any other time gives an empty string.
 */
std::string DateTimeStrFormat(const char* pszFormat, int64_t nTime);
std::string DateTimeStrFormat(::int64_t nTime);

#endif // YACOIN_UTILTIME_H
