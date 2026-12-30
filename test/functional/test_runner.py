#!/usr/bin/env python3
# Copyright (c) 2014-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run regression test suite.

This module calls down into individual test cases via subprocess. It will
forward all unrecognized arguments onto the individual test scripts.

For a description of arguments recognized by test scripts, see
`test/functional/test_framework/test_framework.py:BitcoinTestFramework.main`.

"""

import argparse
from collections import deque
import configparser
import datetime
import glob
import os
import time
import shutil
import signal
import sys
import subprocess
import tempfile
import re
import logging

# Formatting. Default colors to empty strings.
BOLD, GREEN, RED, GREY = ("", ""), ("", ""), ("", ""), ("", "")
try:
    # Make sure python thinks it can write unicode to its stdout
    "\u2713".encode("utf_8").decode(sys.stdout.encoding)
    TICK = "✓ "
    CROSS = "✖ "
    CIRCLE = "○ "
except UnicodeDecodeError:
    TICK = "P "
    CROSS = "x "
    CIRCLE = "o "

if os.name != 'nt' or sys.getwindowsversion() >= (10, 0, 14393):
    if os.name == 'nt':
        import ctypes
        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 4
        STD_OUTPUT_HANDLE = -11
        STD_ERROR_HANDLE = -12
        # Enable ascii color control to stdout
        stdout = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        stdout_mode = ctypes.c_int32()
        kernel32.GetConsoleMode(stdout, ctypes.byref(stdout_mode))
        kernel32.SetConsoleMode(stdout, stdout_mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        # Enable ascii color control to stderr
        stderr = kernel32.GetStdHandle(STD_ERROR_HANDLE)
        stderr_mode = ctypes.c_int32()
        kernel32.GetConsoleMode(stderr, ctypes.byref(stderr_mode))
        kernel32.SetConsoleMode(stderr, stderr_mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    # primitive formatting on supported
    # terminal via ANSI escape sequences:
    BOLD = ('\033[0m', '\033[1m')
    GREEN = ('\033[0m', '\033[0;32m')
    RED = ('\033[0m', '\033[0;31m')
    GREY = ('\033[0m', '\033[1;30m')

TEST_EXIT_PASSED = 0
TEST_EXIT_SKIPPED = 77

BASE_SCRIPTS = [
    # Longest first, so that parallel runs (-j) end soon after the longest
    # script. Durations in seconds from one functional-tests CI run (the
    # scripts of regtest-excluded-scripts from the same CI run's
    # low-difficulty build job); a new script goes in at its duration.
    'feature_help.py', # at the beginning to quickly check that it can be started
    'p2p_timeouts.py',  # 61: the node's fixed 60 s inactivity check
    'wallet_backup.py',  # 57
    'p2p_addr_relay.py',  # 35: the node's random addr timer, up to 300
    'wallet_fee.py',  # 24
    'feature_framework.py',  # 23
    'wallet_basic.py',  # 22
    'rpc_rawtransaction.py',  # 21
    'tool_replay_pr_replay.py',  # 20
    'tool_replay_pr.py',  # 19
    'wallet_tokens.py',  # 18
    'feature_shutdown.py',  # 16
    'feature_activated_chain.py',  # 15
    'mempool_reorg.py',  # 14
    'mempool_persist.py',  # 14
    'mining_setgenerate.py',  # 13
    'tool_replay.py',  # 12
    'feature_config_args.py',  # 11
    'feature_defaultport.py',  # 10
    'wallet_encryption.py',  # 9
    'feature_signals.py',  # 9
    'feature_timelock.py',  # 8
    'feature_addressindex.py',  # 8
    'feature_reindex.py',  # 8
    'mining_getwork.py',  # 7
    'wallet_startup_options.py',  # 7
    'p2p_sendheaders.py',  # 7
    'wallet_multiwallet.py',  # 7
    'wallet_dump.py',  # 7
    'p2p_connections.py',  # 7
    'feature_net_args.py',  # 7
    'feature_abortnode.py',  # 6
    'feature_verifydb.py',  # 6
    'p2p_invalid_messages.py',  # 6
    'p2p_invalid_tx.py',  # 6
    'p2p_leak.py',  # 6
    'wallet_keypool.py',  # 6
    'mempool_packages.py',  # 5
    'feature_token_reorg.py',  # 5
    'feature_loadblock.py',  # 5
    'feature_crash_recovery.py',  # 5
    'feature_framework_cache.py',  # 5
    'p2p_eviction.py',  # 5
    'feature_tokens.py',  # 4
    'p2p_headers.py',  # 4: mines 2010 blocks
    'feature_hardfork_v1_mempool.py',  # 4
    'p2p_block_sync.py',  # 4
    'p2p_feefilter.py',  # 4
    'p2p_blocksonly.py',  # 4: two restarts
    'mempool_accept.py',  # 4
    'feature_replay_validation.py',  # 4
    'wallet_hd.py',  # 4
    'feature_maxuploadtarget.py',  # 4
    'wallet_zapwallettxes.py',  # 4
    'p2p_version.py',  # 4
    'p2p_misbehavior_ban.py',  # 4
    # vv 3 s or less vv
    'wallet_coinbase_maturity.py',  # 3 (600 blocks)
    'feature_block.py',  # 3
    'p2p_getblocks_inv.py',  # 3
    'wallet_timelock_rpc.py',  # 3
    'feature_torcontrol.py',  # 3
    'wallet_watchonly.py',  # 3
    'p2p_timedata.py',  # 3
    'wallet_reorgsrestore.py',  # 3
    'wallet_resendwallettransactions.py',  # 3
    'p2p_disconnect_ban.py',  # 3
    'feature_uacomment.py',  # 3
    'interface_yacoin_cli.py',  # 3
    'rpc_users.py',  # 3
    'interface_rpc.py',  # 3
    'rpc_blockchain.py',  # 3
    'feature_hardfork_1_0.py',  # 3
    'rpc_invalidateblock.py',  # 3
    'mining_getblocktemplate_longpoll.py',  # 3
    'feature_notifications.py',  # 2
    'p2p_unrequested_blocks.py',  # 2
    'feature_framework_blocks.py',  # 2
    'feature_activation_heights.py',  # 2
    'wallet_listsinceblock.py',  # 2
    'wallet_listtransactions.py',  # 2
    'wallet_abandonconflict.py',  # 2
    'feature_stake_modifier.py',  # 2
    'feature_block_limits.py',  # 2
    'p2p_invalid_block.py',  # 2
    'wallet_import_rescan.py',  # 2
    'wallet_txn_doublespend.py --mineblock',  # 2
    'wallet_txn_clone.py --mineblock',  # 2
    'wallet_accounts.py',  # 2
    'wallet_listreceivedby.py',  # 2
    'feature_epoch.py',  # 2
    'feature_cltv_csv_enforcement.py',  # 2
    'feature_tx_malleability.py',  # 2
    'rpc_getchaintips.py',  # 2
    'feature_basic_transfer.py',  # 2
    'feature_token_overflow.py',  # 2
    'mining_basic.py',  # 2
    'mining_subsidy_before_fork.py',  # 2
    'rpc_setban.py',  # 2
    'feature_proxy.py',  # 2
    'feature_getrpcinfo.py',  # 2
    'feature_uptime.py',  # 2
    'interface_http.py',  # 2
    'feature_safemode.py',  # 2
    'feature_filelock.py',  # 2
    'rpc_misc.py',  # 2
    'rpc_named_arguments.py',  # 2
    'rpc_named_arguments.py --usecli',  # 2
    'rpc_help.py',  # 2
    'rpc_decodescript.py',  # 2
    'rpc_signmessage.py',  # 2
    'rpc_signrawtransaction.py',  # 2
    'rpc_uptime.py',  # 2
    'wallet_disable.py',  # 2
    'p2p_getdata.py',  # 2
    'p2p_disabled_features.py',  # 2
    'p2p_mempool.py',  # 2
    'mempool_resurrect.py',  # 2
    'mempool_spend_coinbase.py',  # 2
    'feature_pre101_blockindex.py',  # 2
    'feature_op_cltv.py',  # 1
    'feature_op_csv.py',  # 1
    'mining_submitblock.py',  # 1
    'mining_getblocktemplate.py',  # 1
    'rpc_net.py',  # 1
    'feature_describe_redeemscript.py',  # 1
    'p2p_leak_tx.py',  # 1
]

EXTENDED_SCRIPTS = [
    # Longest first; durations as in BASE_SCRIPTS.
    'mining_getblocktemplate_longpoll_slow.py',  # 133: a longpoll wait past the one-minute check and one that ends at it
    'p2p_block_download_timeout.py',  # 121: waits for a 120 s block download timeout
    'feature_dbcrash.py',  # 47
]

# Place EXTENDED_SCRIPTS first since it has the two longest running tests
ALL_SCRIPTS = EXTENDED_SCRIPTS + BASE_SCRIPTS

# The entries of ALL_SCRIPTS that may be skipped (exit status 77). Any other
# script that is skipped fails the run, unless --allow-skips is given.
EXPECTED_SKIPS = [
]

# The options of the sanitizer runtimes (AddressSanitizer with LeakSanitizer,
# UBSan). With log_path=<prefix> a process writes its reports to
# <prefix>.<exe>.<pid> (log_exe_name=1) instead of its stderr.
SANITIZER_OPTIONS_VARS = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS")

# The options of the test framework with which it keeps a script's test
# directory. Without them the runner starts every script with --nocleanup and
# removes the test directory itself when the script passed or was skipped.
KEEP_TESTDIR_FLAGS = ("--nocleanup", "--noshutdown", "--perf")

# The chains of test_framework.CHAINS, for --chain
RUNNER_CHAINS = ('main', 'regtest')

NON_SCRIPTS = [
    # These are python files that live in the functional tests directory, but are not test scripts.
    "combine_logs.py",
    "create_cache.py",
    "replay_pr_driver.py",
    "test_runner.py",
]

def main():
    # Parse arguments and pass through unrecognised args
    parser = argparse.ArgumentParser(add_help=False,
                                     usage='%(prog)s [test_runner.py options] [script options] [scripts]',
                                     description=__doc__,
                                     epilog='''
    Help text and arguments for individual test script:''',
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument('--allow-skips', action='store_true', help='let every script skip itself, for a build without an optional part; without it a skipped script fails the run unless it is in EXPECTED_SKIPS of this file')
    parser.add_argument('--ansi', action='store_true', default=sys.stdout.isatty(), help="Use ANSI colors and dots in output (enabled by default when standard output is a TTY)")
    parser.add_argument('--combinedlogslen', '-c', type=int, default=0, metavar='n', help='On failure, print a log (of length n lines) to the console, combined from the test framework and all test nodes.')
    parser.add_argument('--coverage', action='store_true', help='generate a basic coverage report for the RPC interface')
    parser.add_argument('--ci', action='store_true', help='interrupt a script that runs longer than 40 minutes')
    parser.add_argument('--exclude', '-x', help='specify a comma-separated-list of scripts to exclude.')
    parser.add_argument('--extended', action='store_true', help='run the extended test suite in addition to the basic tests')
    parser.add_argument('--help', '-h', '-?', action='store_true', help='print help text and exit')
    parser.add_argument('--jobs', '-j', type=int, default=4, help='how many test scripts to run in parallel. Default=4.')
    parser.add_argument('--keepcache', '-k', action='store_true', help='the default behavior is to flush the cache directory on startup. --keepcache retains the cache from the previous testrun.')
    parser.add_argument('--quiet', '-q', action='store_true', help='only print dots, results summary and failure logs')
    parser.add_argument('--tmpdirprefix', '-t', default=tempfile.gettempdir(), help="Root directory for datadirs")
    parser.add_argument('--failfast', action='store_true', help='stop execution after the first test failure')
    parser.add_argument('--filter', help='filter scripts to run by regular expression')
    parser.add_argument('--exclude-file', metavar='FILE', action='append', help='leave out the scripts listed in FILE: one script name (with .py) per line, "#" starts a comment, blank lines are ignored. A listed name that is not a test script of this runner fails the run. May be given more than once; the scripts of every FILE are left out')
    parser.add_argument('--include-file', metavar='FILE', help='run only the scripts listed in FILE (the format of --exclude-file), every run of each, in place of the base or extended scripts; the other selections apply after it. A listed name that is not a test script of this runner, a FILE without a script, and script names on the command line fail the run')
    parser.add_argument('--shard', metavar='K/N', help='run shard K of N (1 <= K <= N): the selected scripts whose position in the list of all scripts of this runner, counted from 0, modulo N is K-1. Applied after every other selection, so the N shards together run what the run without --shard runs, each script once. A shard without scripts is no error. A named script that is not in the list fails the run')
    parser.add_argument('--chain', choices=RUNNER_CHAINS, help='run only the selected scripts whose nodes run on CHAIN: those that set self.chain = \'CHAIN\' (a script without that line runs on regtest). Applied before --shard; a selection without such a script fails the run, and so does a script whose line names another chain than main or regtest. The block cache is built for CHAIN only')
    parser.add_argument('--sanitizer-logs', metavar='DIR', help='for a sanitizer build: every process a script starts writes its sanitizer reports to DIR/<test directory name>.<executable>.<pid> instead of its stderr; a script with a report fails and the report is printed with it, and a report of no script fails the run. DIR must be empty; a relative DIR is taken from the current directory')

    args, unknown_args = parser.parse_known_args()
    if not args.ansi:
        global BOLD, GREEN, RED, GREY
        BOLD = ("", "")
        GREEN = ("", "")
        RED = ("", "")
        GREY = ("", "")
    shard = parse_shard(args.shard) if args.shard is not None else None

    # args to be passed on always start with two dashes; tests are the remaining unknown args
    tests = [arg for arg in unknown_args if arg[:2] != "--"]
    passon_args = [arg for arg in unknown_args if arg[:2] == "--"]

    # Read config generated by configure.
    config = configparser.ConfigParser()
    configfile = os.path.abspath(os.path.dirname(__file__)) + "/../config.ini"
    with open(configfile, encoding="utf8") as f:
        config.read_file(f)

    passon_args.append("--configfile=%s" % configfile)

    # Set up logging
    logging_level = logging.INFO if args.quiet else logging.DEBUG
    logging.basicConfig(format='%(message)s', level=logging_level)

    enable_bitcoind = config["components"].getboolean("ENABLE_BITCOIND")

    if not enable_bitcoind:
        print("No functional tests to run.")
        print("Rerun ./configure with --with-daemon and then make")
        sys.exit(1)

    # Build list of tests
    test_list = []
    if args.include_file:
        if tests:
            print("%sERROR!%s --include-file is not taken with script names on the command line." % (BOLD[1], BOLD[0]))
            sys.exit(1)
        included = read_exclude_file(args.include_file, purpose="run")
        if not included:
            print("%sERROR!%s %s lists no script to run." % (BOLD[1], BOLD[0], args.include_file))
            sys.exit(1)
        test_list = [test for test in ALL_SCRIPTS if test.split()[0] in included]
    elif tests:
        # Individual tests have been specified. Run specified tests that exist
        # in the ALL_SCRIPTS list. Accept names with or without a .py extension.
        # Specified tests can contain wildcards, but in that case the supplied
        # paths should be coherent, e.g. the same path as that provided to call
        # test_runner.py. Examples:
        #   `test/functional/test_runner.py test/functional/wallet*`
        #   `test/functional/test_runner.py ./test/functional/wallet*`
        #   `test_runner.py wallet*`
        #   but not:
        #   `test/functional/test_runner.py wallet*`
        # Multiple wildcards can be passed:
        #   `test_runner.py tool* mempool*`
        for test in tests:
            script = test.split("/")[-1]
            script = script + ".py" if ".py" not in script else script
            if script in ALL_SCRIPTS:
                test_list.append(script)
            elif shard:
                # Its shard would be unknown.
                print("{}ERROR!{} Test '{}' is not in the runner's list; --shard needs every named script there.".format(BOLD[1], BOLD[0], script))
                sys.exit(1)
            else:
                print("{}WARNING!{} Test '{}' not found in full test list.".format(BOLD[1], BOLD[0], test))
    elif args.extended:
        # Include extended tests
        test_list += ALL_SCRIPTS
    else:
        # Run base tests only
        test_list += BASE_SCRIPTS

    # Remove the test cases that the user has explicitly asked to exclude.
    if args.exclude:
        exclude_tests = [test.split('.py')[0] for test in args.exclude.split(',')]
        for exclude_test in exclude_tests:
            # Remove <test_name>.py and <test_name>.py --arg from the test list
            exclude_list = [test for test in test_list if test.split('.py')[0] == exclude_test]
            for exclude_item in exclude_list:
                test_list.remove(exclude_item)
            if not exclude_list:
                print("{}WARNING!{} Test '{}' not found in current test list.".format(BOLD[1], BOLD[0], exclude_test))

    # Remove the scripts listed in the exclude files.
    for exclude_file in args.exclude_file or []:
        excluded = read_exclude_file(exclude_file)
        left_out = [test for test in test_list if test.split()[0] in excluded]
        test_list = [test for test in test_list if test not in left_out]
        if left_out:
            logging.info("Left out (listed in %s): %s" % (exclude_file, ", ".join(left_out)))

    if args.filter:
        test_list = list(filter(re.compile(args.filter).search, test_list))

    if not test_list:
        print("No valid test scripts specified. Check that your test is in one "
              "of the test lists in test_runner.py, or run test_runner.py with no arguments to run all tests")
        sys.exit(1)

    if args.chain:
        tests_dir = os.path.join(config["environment"]["SRCDIR"], "test", "functional")
        test_list = [test for test in test_list if script_chain(tests_dir, test.split()[0]) == args.chain]
        if not test_list:
            print("%sERROR!%s No selected script runs on %s." % (BOLD[1], BOLD[0], args.chain))
            sys.exit(1)

    if shard:
        selected = len(test_list)
        test_list = select_shard(test_list, *shard)
        logging.info("Shard %d/%d: %d of the %d selected script(s)" % (shard + (len(test_list), selected)))
        if not test_list:
            print("Shard %d/%d holds none of the %d selected script(s); nothing to run." % (shard + (selected,)))
            sys.exit(0)

    if args.help:
        # Print help for test_runner.py, then print help of the first script (with args removed) and exit.
        parser.print_help()
        subprocess.check_call([sys.executable, os.path.join(config["environment"]["SRCDIR"], 'test', 'functional', test_list[0].split()[0]), '-h'])
        sys.exit(0)

    check_script_list(src_dir=config["environment"]["SRCDIR"])
    check_script_prefixes()
    check_expected_skips()

    if not args.keepcache:
        shutil.rmtree("%s/test/cache" % config["environment"]["BUILDDIR"], ignore_errors=True)

    # Create the run's directory, after the script selection and its checks.
    tmpdir = "{}/test_runner_{}".format(args.tmpdirprefix, datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(tmpdir)
    logging.debug("Temporary test directory at %s" % tmpdir)

    run_tests(
        test_list=test_list,
        src_dir=config["environment"]["SRCDIR"],
        build_dir=config["environment"]["BUILDDIR"],
        tmpdir=tmpdir,
        jobs=args.jobs,
        enable_coverage=args.coverage,
        args=passon_args,
        combined_logs_len=args.combinedlogslen,
        failfast=args.failfast,
        runs_ci=args.ci,
        use_term_control=args.ansi,
        sanitizer_logs=args.sanitizer_logs,
        chain=args.chain,
        allow_skips=args.allow_skips,
    )

def parse_shard(value):
    """Return (K, N) for a --shard value "K/N" with 1 <= K <= N (decimal,
    no leading zeros); otherwise the run stops with an error."""
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", value)
    if not match or not 1 <= int(match.group(1)) <= int(match.group(2)):
        print("%sERROR!%s --shard needs K/N with 1 <= K <= N, not '%s'" % (BOLD[1], BOLD[0], value))
        sys.exit(1)
    return int(match.group(1)), int(match.group(2))

def select_shard(test_list, k, n):
    """Return the scripts of test_list in shard k of n: those whose index in
    ALL_SCRIPTS modulo n is k - 1, in the order of test_list."""
    position = {script: i for i, script in enumerate(ALL_SCRIPTS)}
    return [test for test in test_list if position[test] % n == k - 1]

def script_chain(tests_dir, script):
    """Return the chain the nodes of the test script run on: the value of its
    self.chain = '<chain>' line, or regtest if it has none. A script that cannot
    be read, or whose line names a chain not in RUNNER_CHAINS, stops the run
    with an error."""
    try:
        with open(os.path.join(tests_dir, script), encoding="utf8") as f:
            source = f.read()
    except OSError as e:
        print("%sERROR!%s Cannot read the test script %s: %s" % (BOLD[1], BOLD[0], script, e))
        sys.exit(1)
    match = re.search(r"""^\s*self\.chain\s*=\s*['"](\w+)['"]""", source, re.MULTILINE)
    chain = match.group(1) if match else 'regtest'
    if chain not in RUNNER_CHAINS:
        print("%sERROR!%s The test script %s runs on chain '%s', which is not one of %s." %
              (BOLD[1], BOLD[0], script, chain, ", ".join(RUNNER_CHAINS)))
        sys.exit(1)
    return chain

def read_exclude_file(path, purpose="leave out"):
    """Return the script names listed in the file at path: one per line, "#"
    starts a comment, blank lines are ignored. Each must be the file name of a
    test script of ALL_SCRIPTS; otherwise, or if the file cannot be read, the
    run stops with an error, so an entry cannot outlive its script unnoticed.
    purpose names what the list is for in the error messages."""
    def error(message):
        print("%sERROR!%s %s" % (BOLD[1], BOLD[0], message))
        sys.exit(1)
    try:
        with open(path, encoding="utf8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        error("Cannot read the list of scripts to %s: %s" % (purpose, e))
    known = {test.split()[0] for test in ALL_SCRIPTS}
    names = []
    for number, line in enumerate(lines, 1):
        name = line.split("#", 1)[0].strip()
        if not name:
            continue
        if name not in known:
            error("%s:%d: '%s' is not a test script of test_runner.py" % (path, number, name))
        names.append(name)
    return names

def sanitizer_env(environ, log_prefix):
    """Return a copy of environ in which the sanitizer runtimes write their
    reports to <log_prefix>.<exe>.<pid>. The options are added after those
    already set, so they win over a log_path there."""
    env = dict(environ)
    for var in SANITIZER_OPTIONS_VARS:
        options = [env[var]] if env.get(var) else []
        env[var] = ":".join(options + ["log_path=" + log_prefix, "log_exe_name=1"])
    return env

def keeps_testdirs(flags):
    """Return whether flags hold one of KEEP_TESTDIR_FLAGS, or an abbreviation
    of one, which the framework's argument parser takes as well."""
    return any(arg[:2] == "--" and len(arg) > 2 and flag.startswith(arg.split("=", 1)[0])
               for arg in flags for flag in KEEP_TESTDIR_FLAGS)

def describe_exit_code(exit_code):
    """Return the exit code of a script as text; for a negative code (the
    script was ended by a signal) with the name of the signal."""
    if exit_code < 0:
        try:
            return "%d, signal %s" % (exit_code, signal.Signals(-exit_code).name)
        except ValueError:
            pass
    return str(exit_code)

def read_sanitizer_reports(paths):
    """Return the text of the sanitizer report files, each with its name."""
    text = ""
    for path in paths:
        with open(path, encoding="utf8", errors="replace") as f:
            text += "Sanitizer report {}:\n{}\n".format(path, f.read())
    return text

def run_tests(*, test_list, src_dir, build_dir, tmpdir, jobs=1, enable_coverage=False, args=None, combined_logs_len=0, failfast=False, runs_ci, use_term_control, sanitizer_logs=None, chain=None, allow_skips=False):
    args = args or []

    if sanitizer_logs:
        # A process takes a relative log_path from its working directory; the
        # nodes run in their script's test directory.
        sanitizer_logs = os.path.abspath(sanitizer_logs)
        # Test directory names repeat from run to run, so an old report would
        # be taken for one of this run.
        os.makedirs(sanitizer_logs, exist_ok=True)
        if os.listdir(sanitizer_logs):
            print("%sERROR!%s The sanitizer log directory %s is not empty." % (BOLD[1], BOLD[0], sanitizer_logs))
            sys.exit(1)

    # Warn if bitcoind is already running
    # pidof might fail or return an empty string if bitcoind is not running
    try:
        if subprocess.check_output(["pidof", "yacoind"]) not in [b'']:
            print("%sWARNING!%s There is already a yacoind process running on this system. Tests may fail unexpectedly due to resource contention!" % (BOLD[1], BOLD[0]))
    except (OSError, subprocess.SubprocessError):
        pass

    # Warn if there is a cache directory
    cache_dir = "%s/test/cache" % build_dir
    if os.path.isdir(cache_dir):
        print("%sWARNING!%s There is a cache directory here: %s. If tests fail unexpectedly, try deleting the cache directory." % (BOLD[1], BOLD[0], cache_dir))

    tests_dir = src_dir + '/test/functional/'

    flags = ['--cachedir={}'.format(cache_dir)] + args

    if enable_coverage:
        coverage = RPCCoverage()
        flags.append(coverage.flag)
        logging.debug("Initializing coverage directory at %s" % coverage.dir)
    else:
        coverage = None

    if len(test_list) > 1 and jobs > 1:
        # Populate cache
        cache_env = sanitizer_env(os.environ, os.path.join(sanitizer_logs, "create_cache")) if sanitizer_logs else None
        try:
            cache_chain = ["--cachechain=%s" % chain] if chain else []
            subprocess.check_output([sys.executable, tests_dir + 'create_cache.py'] + flags + cache_chain + ["--tmpdir=%s/cache" % tmpdir], env=cache_env)
        except subprocess.CalledProcessError as e:
            sys.stdout.buffer.write(e.output)
            if sanitizer_logs:
                print(read_sanitizer_reports(sorted(glob.glob(os.path.join(glob.escape(sanitizer_logs), "*")))))
            raise

    #Run Tests
    job_queue = TestHandler(
        num_tests_parallel=jobs,
        tests_dir=tests_dir,
        tmpdir=tmpdir,
        test_list=test_list,
        flags=flags,
        timeout_duration=40 * 60 if runs_ci else float('inf'),  # in seconds
        use_term_control=use_term_control,
        sanitizer_logs=sanitizer_logs,
        allow_skips=allow_skips,
    )
    start_time = time.time()
    test_results = []

    max_len_name = len(max(test_list, key=len))
    test_count = len(test_list)
    for i in range(test_count):
        test_result, testdir, stdout, stderr = job_queue.get_next()
        test_results.append(test_result)
        done_str = "{}/{} - {}{}{}".format(i + 1, test_count, BOLD[1], test_result.name, BOLD[0])
        if test_result.status == "Passed":
            logging.debug("%s passed, Duration: %s s" % (done_str, test_result.time))
            if test_result.name in EXPECTED_SKIPS:
                print("NOTE: %s is in EXPECTED_SKIPS but was not skipped" % test_result.name)
        elif test_result.status == "Skipped":
            logging.debug("%s skipped" % (done_str))
        else:
            print("%s failed (exit code %s), Duration: %s s\n" % (done_str, describe_exit_code(test_result.exit_code), test_result.time))
            if os.path.isdir(testdir):
                print("test directory: %s\n" % testdir)
            print(BOLD[1] + 'stdout:\n' + BOLD[0] + stdout + '\n')
            print(BOLD[1] + 'stderr:\n' + BOLD[0] + stderr + '\n')
            if combined_logs_len and os.path.isdir(testdir):
                # Print the final `combinedlogslen` lines of the combined logs
                print('{}Combine the logs and print the last {} lines ...{}'.format(BOLD[1], combined_logs_len, BOLD[0]))
                print('\n============')
                print('{}Combined log for {}:{}'.format(BOLD[1], testdir, BOLD[0]))
                print('============\n')
                combined_logs_args = [sys.executable, os.path.join(tests_dir, 'combine_logs.py'), testdir]
                if BOLD[0]:
                    combined_logs_args += ['--color']
                combined_logs, _ = subprocess.Popen(combined_logs_args, universal_newlines=True, stdout=subprocess.PIPE).communicate()
                print("\n".join(deque(combined_logs.splitlines(), combined_logs_len)))

            if failfast:
                logging.debug("Early exiting after test failure")
                break

    print_results(test_results, max_len_name, (int(time.time() - start_time)))

    # Reports no script was failed for: from the cache script, or from a
    # process that reported after its script had ended.
    stray_reports = []
    if sanitizer_logs:
        stray_reports = sorted(set(glob.glob(os.path.join(glob.escape(sanitizer_logs), "*"))) - job_queue.reported)
        if stray_reports:
            print("%sSanitizer reports of no test script:%s\n" % (BOLD[1], BOLD[0]))
            print(read_sanitizer_reports(stray_reports))

    if coverage:
        coverage_passed = coverage.report_rpc_coverage()

        logging.debug("Cleaning up coverage data")
        coverage.cleanup()
    else:
        coverage_passed = True

    # Clear up the temp directory if all subdirectories are gone
    if not os.listdir(tmpdir):
        os.rmdir(tmpdir)

    all_passed = all(map(lambda test_result: test_result.was_successful, test_results)) and coverage_passed and not stray_reports

    # This will be a no-op unless failfast is True in which case there may be dangling
    # processes which need to be killed.
    job_queue.kill_and_join()

    sys.exit(not all_passed)

def print_results(test_results, max_len_name, runtime):
    results = "\n" + BOLD[1] + "%s | %s | %s\n\n" % ("TEST".ljust(max_len_name), "STATUS   ", "DURATION") + BOLD[0]

    test_results.sort(key=TestResult.sort_key)
    all_passed = True
    time_sum = 0

    for test_result in test_results:
        all_passed = all_passed and test_result.was_successful
        time_sum += test_result.time
        test_result.padding = max_len_name
        results += str(test_result)

    status = TICK + "Passed" if all_passed else CROSS + "Failed"
    if not all_passed:
        results += RED[1]
    results += BOLD[1] + "\n%s | %s | %s s (accumulated) \n" % ("ALL".ljust(max_len_name), status.ljust(9), time_sum) + BOLD[0]
    if not all_passed:
        results += RED[0]
    results += "Runtime: %s s\n" % (runtime)
    print(results)

class TestHandler:
    """
    Trigger the test scripts passed in via the list.
    """

    def __init__(self, *, num_tests_parallel, tests_dir, tmpdir, test_list, flags, timeout_duration, use_term_control, sanitizer_logs=None, allow_skips=False):
        assert num_tests_parallel >= 1
        self.num_jobs = num_tests_parallel
        self.tests_dir = tests_dir
        self.tmpdir = tmpdir
        self.timeout_duration = timeout_duration
        self.test_list = test_list
        self.flags = flags
        self.num_running = 0
        self.jobs = []
        self.use_term_control = use_term_control
        self.sanitizer_logs = sanitizer_logs
        self.allow_skips = allow_skips
        # The sanitizer report files already shown with their scripts.
        self.reported = set()
        # Whether the scripts get --nocleanup and the handler removes the test
        # directories of those that passed or were skipped.
        self.removes_testdirs = not keeps_testdirs(flags)

    def get_next(self):
        while self.num_running < self.num_jobs and self.test_list:
            # Add tests
            self.num_running += 1
            test = self.test_list.pop(0)
            portseed = len(self.test_list)
            portseed_arg = ["--portseed={}".format(portseed)]
            log_stdout = tempfile.SpooledTemporaryFile(max_size=2**16)
            log_stderr = tempfile.SpooledTemporaryFile(max_size=2**16)
            test_argv = test.split()
            testdir = "{}/{}_{}".format(self.tmpdir, re.sub(".py$", "", test_argv[0]), portseed)
            tmpdir_arg = ["--tmpdir={}".format(testdir)]
            nocleanup_arg = ["--nocleanup"] if self.removes_testdirs else []
            env = None
            if self.sanitizer_logs:
                # Named like the test directory, which is unique in a run.
                env = sanitizer_env(os.environ, os.path.join(self.sanitizer_logs, os.path.basename(testdir)))
            self.jobs.append((test,
                              time.time(),
                              subprocess.Popen([sys.executable, self.tests_dir + test_argv[0]] + test_argv[1:] + self.flags + portseed_arg + tmpdir_arg + nocleanup_arg,
                                               universal_newlines=True,
                                               stdout=log_stdout,
                                               stderr=log_stderr,
                                               env=env),
                              testdir,
                              log_stdout,
                              log_stderr))
        if not self.jobs:
            raise IndexError('pop from empty list')

        # Print remaining running jobs when all jobs have been started.
        if not self.test_list:
            print("Remaining jobs: [{}]".format(", ".join(j[0] for j in self.jobs)))

        dot_count = 0
        while True:
            # Return first proc that finishes
            time.sleep(.5)
            for job in self.jobs:
                (name, start_time, proc, testdir, log_out, log_err) = job
                if int(time.time() - start_time) > self.timeout_duration:
                    # Timeout individual tests if timeout is specified (to stop
                    # tests hanging and not providing useful output).
                    proc.send_signal(signal.SIGINT)
                if proc.poll() is not None:
                    log_out.seek(0), log_err.seek(0)
                    [stdout, stderr] = [log_file.read().decode('utf-8') for log_file in (log_out, log_err)]
                    log_out.close(), log_err.close()
                    if proc.returncode == TEST_EXIT_PASSED and stderr == "":
                        status = "Passed"
                    elif proc.returncode == TEST_EXIT_SKIPPED and (self.allow_skips or name in EXPECTED_SKIPS):
                        status = "Skipped"
                    else:
                        status = "Failed"
                        if proc.returncode == TEST_EXIT_SKIPPED:
                            stderr += "%s was skipped and is not in EXPECTED_SKIPS of test_runner.py (--allow-skips accepts every skip)\n" % name
                    if self.sanitizer_logs:
                        reports = sorted(glob.glob(os.path.join(glob.escape(self.sanitizer_logs), glob.escape(os.path.basename(testdir)) + ".*")))
                        if reports:
                            # Whatever the script's own outcome.
                            status = "Failed"
                            stderr += read_sanitizer_reports(reports)
                            self.reported.update(reports)
                    if self.removes_testdirs and status != "Failed" and os.path.isdir(testdir):
                        try:
                            shutil.rmtree(testdir)
                        except OSError as e:
                            status = "Failed"
                            stderr += "Cannot remove the test directory {}: {}\n".format(testdir, e)
                    self.num_running -= 1
                    self.jobs.remove(job)
                    if self.use_term_control:
                        clearline = '\r' + (' ' * dot_count) + '\r'
                        print(clearline, end='', flush=True)
                    dot_count = 0
                    return TestResult(name, status, int(time.time() - start_time), exit_code=proc.returncode), testdir, stdout, stderr
            if self.use_term_control:
                print('.', end='', flush=True)
            dot_count += 1

    def kill_and_join(self):
        """Send SIGKILL to all jobs and block until all have ended."""
        procs = [i[2] for i in self.jobs]

        for proc in procs:
            proc.kill()

        for proc in procs:
            proc.wait()


class TestResult():
    def __init__(self, name, status, time, exit_code=None):
        self.name = name
        self.status = status
        self.time = time
        self.exit_code = exit_code
        self.padding = 0

    def sort_key(self):
        if self.status == "Passed":
            return 0, self.name.lower()
        elif self.status == "Failed":
            return 2, self.name.lower()
        elif self.status == "Skipped":
            return 1, self.name.lower()

    def __repr__(self):
        if self.status == "Passed":
            color = GREEN
            glyph = TICK
        elif self.status == "Failed":
            color = RED
            glyph = CROSS
        elif self.status == "Skipped":
            color = GREY
            glyph = CIRCLE

        return color[1] + "%s | %s%s | %s s\n" % (self.name.ljust(self.padding), glyph, self.status.ljust(7), self.time) + color[0]

    @property
    def was_successful(self):
        return self.status != "Failed"


def check_script_prefixes():
    """Check that test scripts start with one of the allowed name prefixes."""

    good_prefixes_re = re.compile("^(example|feature|interface|mempool|mining|p2p|rpc|wallet|tool|framework_test)_")
    bad_script_names = [script for script in ALL_SCRIPTS if good_prefixes_re.match(script) is None]

    if bad_script_names:
        print("%sERROR:%s %d tests not meeting naming conventions:" % (BOLD[1], BOLD[0], len(bad_script_names)))
        print("  %s" % ("\n  ".join(sorted(bad_script_names))))
        raise AssertionError("Some tests are not following naming convention!")


def check_expected_skips():
    """Stop the run with an error on an entry of EXPECTED_SKIPS that is not in
    ALL_SCRIPTS."""
    unknown = sorted(set(EXPECTED_SKIPS) - set(ALL_SCRIPTS))
    if unknown:
        print("%sERROR!%s In EXPECTED_SKIPS but not in the script lists of test_runner.py: %s" % (BOLD[1], BOLD[0], ", ".join(unknown)))
        sys.exit(1)


def check_script_list(*, src_dir):
    """Check scripts directory.

    A Python file in the functional tests directory that is in neither
    ALL_SCRIPTS nor NON_SCRIPTS stops the run with an error."""
    script_dir = src_dir + '/test/functional/'
    python_files = set([test_file for test_file in os.listdir(script_dir) if test_file.endswith(".py")])
    missed_tests = sorted(python_files - set(map(lambda x: x.split()[0], ALL_SCRIPTS + NON_SCRIPTS)))
    if len(missed_tests) != 0:
        print("%sERROR!%s In none of the script lists of test_runner.py: %s" % (BOLD[1], BOLD[0], ", ".join(missed_tests)))
        sys.exit(1)


class RPCCoverage():
    """
    Coverage reporting utilities for test_runner.

    Coverage calculation works by having each test script subprocess write
    coverage files into a particular directory. These files contain the RPC
    commands invoked during testing, as well as a complete listing of RPC
    commands per `bitcoin-cli help` (`rpc_interface.txt`).

    After all tests complete, the commands run are combined and diff'd against
    the complete list to calculate uncovered RPC commands.

    See also: test/functional/test_framework/coverage.py

    """
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="coverage")
        self.flag = '--coveragedir=%s' % self.dir

    def report_rpc_coverage(self):
        """
        Print out RPC commands that were unexercised by tests.

        """
        uncovered = self._get_uncovered_rpc_commands()

        if uncovered:
            print("Uncovered RPC commands:")
            print("".join(("  - %s\n" % command) for command in sorted(uncovered)))
            return False
        else:
            print("All RPC commands covered.")
            return True

    def cleanup(self):
        return shutil.rmtree(self.dir)

    def _get_uncovered_rpc_commands(self):
        """
        Return a set of currently untested RPC commands.

        """
        # This is shared from `test/functional/test-framework/coverage.py`
        reference_filename = 'rpc_interface.txt'
        coverage_file_prefix = 'coverage.'

        coverage_ref_filename = os.path.join(self.dir, reference_filename)
        coverage_filenames = set()
        all_cmds = set()
        covered_cmds = set()

        if not os.path.isfile(coverage_ref_filename):
            raise RuntimeError("No coverage reference found")

        with open(coverage_ref_filename, 'r', encoding="utf8") as coverage_ref_file:
            all_cmds.update([line.strip() for line in coverage_ref_file.readlines()])

        for root, _, files in os.walk(self.dir):
            for filename in files:
                if filename.startswith(coverage_file_prefix):
                    coverage_filenames.add(os.path.join(root, filename))

        for filename in coverage_filenames:
            with open(filename, 'r', encoding="utf8") as coverage_file:
                covered_cmds.update([line.strip() for line in coverage_file.readlines()])

        return all_cmds - covered_cmds


if __name__ == '__main__':
    main()
