// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef WIN32

#include "test/child_test_util.h"

#include "tinyformat.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <cerrno>
#include <cstdio>
#include <fstream>
#include <sstream>

static std::string ReadFile(const fs::path& path)
{
    std::ifstream in(fs::PathToString(path));
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

ChildResult RunInChild(const std::function<int()>& body, const fs::path& stderrFile, int nTimeoutSeconds)
{
    fflush(nullptr);
    pid_t pid = fork();
    if (pid < 0) return {"fork failed", ""};
    if (pid == 0) {
        for (int sig : {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGALRM}) signal(sig, SIG_DFL);
        struct rlimit noCore = {0, 0};
        setrlimit(RLIMIT_CORE, &noCore);
#ifdef __linux__
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
        int fd = open(fs::PathToString(stderrFile).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
        int status = 100;
        try {
            status = body();
        } catch (...) {
            status = 101;
        }
        _exit(status);
    }
    int status = 0;
    std::string result = "timed out";
    for (int i = 0; i < nTimeoutSeconds * 100; i++) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done < 0 && errno == EINTR) continue;
        if (done < 0) {
            result = "waitpid failed";
            break;
        }
        if (done == pid) {
            if (WIFEXITED(status)) return {strprintf("exit %d", WEXITSTATUS(status)), ReadFile(stderrFile)};
            if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) return {"abort", ReadFile(stderrFile)};
            return {strprintf("signal %d", WTERMSIG(status)), ReadFile(stderrFile)};
        }
        usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return {result, ReadFile(stderrFile)};
}

#endif // WIN32
