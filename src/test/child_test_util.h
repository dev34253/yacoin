// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_TEST_CHILD_TEST_UTIL_H
#define YACOIN_TEST_CHILD_TEST_UTIL_H

// Running a part of a test in a child process, for code that ends the process or changes
// process-wide state. Not on Windows.

#ifndef WIN32

#include "fs.h"

#include <functional>
#include <string>

/** How a child process of RunInChild ended */
struct ChildResult {
    std::string status; // "exit <status>", "abort", "signal <n>", "timed out" or "<call> failed"
    std::string err;    // what the child wrote to stderr
};

/** Runs body in a child process (fork). The child's stderr goes to stderrFile; status is body's
 *  return value as "exit <status>", or how the child ended otherwise. The child never returns
 *  into the test framework: its signal handlers are reset to the defaults, so that a crash
 *  ends it, it writes no core file, and it leaves with _exit. body must not use Boost.Test
 *  checks, whose results would stay in the child.
 *
 *  Only the calling thread is copied into the child: the script check workers and LevelDB's
 *  background thread don't exist there, so body must not need a lock that another thread may
 *  hold when fork is called. The script check queue is still usable, as the calling thread
 *  works through it itself. The parent must not rely on files the child writes (a processed
 *  block is appended to the block file). A child that doesn't end within nTimeoutSeconds is
 *  killed. */
ChildResult RunInChild(const std::function<int()>& body, const fs::path& stderrFile, int nTimeoutSeconds = 30);

#endif // WIN32

#endif // YACOIN_TEST_CHILD_TEST_UTIL_H
