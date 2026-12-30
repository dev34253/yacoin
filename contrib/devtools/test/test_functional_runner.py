"""Tests of test/functional/test_runner.py: its options, and how it reports
the scripts it runs.

With --sanitizer-logs DIR, the runner starts every test script with the
sanitizers' log_path set to DIR/<test directory name>, so every process the
script starts writes its reports to DIR/<test directory name>.<exe>.<pid>
instead of its stderr. A script with such a file fails, whatever its exit
status, and the report is printed with its output; a file that belongs to no
script fails the run. The scripts here are fakes that record their
environment and write report files as a sanitizer runtime would. A relative
DIR is taken from the runner's working directory.

With --exclude-file FILE, the runner leaves out the scripts listed in FILE,
and with the option more than once, those of every FILE; a listed name that
is not one of its scripts fails the run. With --include-file FILE, it runs
only the scripts listed in FILE. The runner creates the run's directory under
--tmpdirprefix after it has selected its scripts, so a run that fails on a
list leaves none.

With --chain CHAIN, the runner selects the scripts that set
self.chain = 'CHAIN' (regtest: also those without such a line), and builds
the block cache of CHAIN only.

A selection that ends without a script fails the run; an empty shard does
not.

A Python file in the scripts' directory that is in none of the runner's lists
fails a run before it starts a script, with or without --ci. --ci sets a time
limit of 40 minutes for each script.

A script that skips itself (exit status 77) fails the run unless it is in
EXPECTED_SKIPS or --allow-skips is given. A name in EXPECTED_SKIPS that is no
script of the runner, and a build without yacoind, fail the run before a
script starts.

The block the runner prints for a failed script states its exit code
(and the name of the signal that ended it) and names its test directory. The
runner starts every script with --nocleanup and removes the test directory of
a script that passed or was skipped; a failed script, also one that failed
only by writing to stderr, keeps it. With --nocleanup, --noshutdown or --perf
among the caller's options, the runner adds nothing and removes nothing.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import unittest.mock
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
RUNNER = os.path.join(HERE, "..", "..", "..", "test", "functional", "test_runner.py")

spec = importlib.util.spec_from_file_location("test_runner", RUNNER)
test_runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test_runner)

SANITIZER_VARS = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS")

# A fake test script: records the sanitizer options it was started with in
# <tmpdir>.env, writes a report file for every name in its REPORTS (as the
# runtime does with log_path: <log_path>.<exe>.<pid>), then exits with its
# EXIT status.
FAKE_SCRIPT = r'''
import json, os, sys
tmpdir = [a for a in sys.argv if a.startswith("--tmpdir=")][0].split("=", 1)[1]
names = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS", "TSAN_OPTIONS")
with open(tmpdir + ".env", "w") as f:
    json.dump({n: os.environ.get(n) for n in names}, f)
log_path = [o for o in os.environ.get("ASAN_OPTIONS", "").split(":") if o.startswith("log_path=")]
for i, exe in enumerate(REPORTS):
    with open("%s.%s.%d" % (log_path[-1].split("=", 1)[1], exe, 100 + i), "w") as f:
        f.write("==%d==ERROR: a report from %s\n" % (100 + i, exe))
sys.exit(EXIT)
'''


class FunctionalRunnerSanitizerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        self.tests_dir = os.path.join(self.dir, "src", "test", "functional") + "/"
        os.makedirs(self.tests_dir)
        self.tmpdir = os.path.join(self.dir, "tmp")
        os.makedirs(self.tmpdir)
        self.logs = os.path.join(self.dir, "sanitizer-logs")
        # The options a caller set before the runner.
        env = {"ASAN_OPTIONS": "detect_leaks=1", "LSAN_OPTIONS": "suppressions=/x/lsan",
               "TSAN_OPTIONS": "halt_on_error=0"}
        saved = {n: os.environ.get(n) for n in SANITIZER_VARS + ("TSAN_OPTIONS",)}
        for n in saved:
            os.environ.pop(n, None)
        os.environ.update(env)
        self.addCleanup(self.restore_environ, saved)

    @staticmethod
    def restore_environ(saved):
        for n, v in saved.items():
            if v is None:
                os.environ.pop(n, None)
            else:
                os.environ[n] = v

    def fake(self, name, reports=(), exit_status=0):
        with open(self.tests_dir + name, "w") as f:
            f.write(FAKE_SCRIPT.replace("REPORTS", repr(list(reports))).replace("EXIT", str(exit_status)))

    def handle(self, test_list, sanitizer_logs):
        """Run test_list through the TestHandler; return {name: (status, stdout, stderr, env)}."""
        if sanitizer_logs:
            os.makedirs(sanitizer_logs, exist_ok=True)
        handler = test_runner.TestHandler(
            num_tests_parallel=2, tests_dir=self.tests_dir, tmpdir=self.tmpdir, test_list=list(test_list),
            flags=[], timeout_duration=float("inf"), use_term_control=False, sanitizer_logs=sanitizer_logs)
        results = {}
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in test_list:
                result, testdir, stdout, stderr = handler.get_next()
                with open(testdir + ".env") as f:
                    env = json.load(f)
                results[result.name] = (result.status, stdout, stderr, env, testdir)
        return results

    def run_all(self, test_list, sanitizer_logs):
        """Run test_list through run_tests (one at a time, so without the cache
        script); return (exit status, output)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            test_runner.run_tests(test_list=list(test_list), src_dir=os.path.join(self.dir, "src"),
                                  build_dir=self.dir, tmpdir=self.tmpdir, jobs=1, runs_ci=False,
                                  use_term_control=False, sanitizer_logs=sanitizer_logs)
        # Without the ANSI colour codes the runner prints by default.
        return e.exception.code, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())

    def test_scripts_get_a_log_path_of_their_own_after_the_callers_options(self):
        self.fake("a_one.py")
        self.fake("a_two.py")
        results = self.handle(["a_one.py", "a_two.py"], self.logs)
        for name in ("a_one.py", "a_two.py"):
            status, _, _, env, testdir = results[name]
            self.assertEqual(status, "Passed")
            own = "log_path=%s:log_exe_name=1" % os.path.join(self.logs, os.path.basename(testdir))
            self.assertEqual(env["ASAN_OPTIONS"], "detect_leaks=1:" + own)
            self.assertEqual(env["LSAN_OPTIONS"], "suppressions=/x/lsan:" + own)
            self.assertEqual(env["UBSAN_OPTIONS"], own)
            # ThreadSanitizer's options are not touched.
            self.assertEqual(env["TSAN_OPTIONS"], "halt_on_error=0")
        self.assertNotEqual(results["a_one.py"][3]["ASAN_OPTIONS"], results["a_two.py"][3]["ASAN_OPTIONS"])

    def test_without_the_option_the_environment_is_unchanged(self):
        self.fake("a_one.py")
        status, _, _, env, _ = self.handle(["a_one.py"], None)["a_one.py"]
        self.assertEqual(status, "Passed")
        self.assertEqual(env, {"ASAN_OPTIONS": "detect_leaks=1", "LSAN_OPTIONS": "suppressions=/x/lsan",
                               "UBSAN_OPTIONS": None, "TSAN_OPTIONS": "halt_on_error=0"})

    def test_a_report_fails_a_script_that_passed_and_is_printed_with_it(self):
        self.fake("a_clean.py")
        self.fake("a_report.py", reports=["yacoind", "yacoin-cli"])
        results = self.handle(["a_clean.py", "a_report.py"], self.logs)
        self.assertEqual(results["a_clean.py"][0], "Passed")
        status, _, stderr, _, testdir = results["a_report.py"]
        self.assertEqual(status, "Failed")
        base = os.path.join(self.logs, os.path.basename(testdir))
        self.assertIn("Sanitizer report %s.yacoind.100:\n==100==ERROR: a report from yacoind\n" % base, stderr)
        self.assertIn("Sanitizer report %s.yacoin-cli.101:\n==101==ERROR: a report from yacoin-cli\n" % base, stderr)

    def test_a_report_fails_a_skipped_script(self):
        self.fake("a_skipped.py", exit_status=77)
        self.fake("a_skipped_report.py", reports=["yacoind"], exit_status=77)
        expected = ["a_skipped.py", "a_skipped_report.py"]
        with unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", expected):
            results = self.handle(expected, self.logs)
        self.assertEqual(results["a_skipped.py"][0], "Skipped")
        self.assertEqual(results["a_skipped_report.py"][0], "Failed")

    def test_a_failed_script_shows_its_report_too(self):
        self.fake("a_failed.py", reports=["yacoind"], exit_status=1)
        status, _, stderr, _, _ = self.handle(["a_failed.py"], self.logs)["a_failed.py"]
        self.assertEqual(status, "Failed")
        self.assertIn("==100==ERROR: a report from yacoind", stderr)

    def test_without_the_option_a_report_file_does_not_count(self):
        # The fake writes no file without a log_path; the script's own
        # status decides.
        self.fake("a_one.py", reports=[])
        self.assertEqual(self.handle(["a_one.py"], None)["a_one.py"][0], "Passed")

    def test_the_run_fails_on_a_script_with_a_report(self):
        self.fake("a_clean.py")
        self.fake("a_report.py", reports=["yacoind"])
        status, out = self.run_all(["a_clean.py", "a_report.py"], self.logs)
        self.assertEqual(status, True)
        self.assertIn("a_report.py failed", out)
        self.assertIn("==100==ERROR: a report from yacoind", out)

    def test_a_script_failed_by_its_report_alone_shows_exit_code_0(self):
        self.fake("a_report.py", reports=["yacoind"])
        status, out = self.run_all(["a_report.py"], self.logs)
        self.assertEqual(status, True)
        self.assertIn("a_report.py failed (exit code 0), Duration:", out)

    def test_the_run_passes_without_reports(self):
        self.fake("a_clean.py")
        status, _ = self.run_all(["a_clean.py"], self.logs)
        self.assertEqual(status, False)
        self.assertEqual(os.listdir(self.logs), [])

    def test_a_report_of_no_script_fails_the_run(self):
        # A process the runner itself started, or one that outlived its
        # script and reported after it was checked.
        self.fake("a_clean.py")

        def stray_report(*args, **kwargs):
            with open(os.path.join(self.logs, "create_cache.yacoind.7"), "w") as f:
                f.write("==7==ERROR: a stray report\n")
            return original(*args, **kwargs)
        original = test_runner.print_results
        test_runner.print_results = stray_report
        self.addCleanup(setattr, test_runner, "print_results", original)
        status, out = self.run_all(["a_clean.py"], self.logs)
        self.assertEqual(status, True)
        self.assertIn("Sanitizer report %s:\n==7==ERROR: a stray report\n"
                      % os.path.join(self.logs, "create_cache.yacoind.7"), out)

    def test_a_directory_with_files_is_refused(self):
        # Test directory names repeat between runs, so an old report would be
        # taken for the new run's.
        self.fake("a_clean.py")
        os.makedirs(self.logs)
        with open(os.path.join(self.logs, "a_clean_0.yacoind.5"), "w") as f:
            f.write("old\n")
        status, out = self.run_all(["a_clean.py"], self.logs)
        self.assertEqual(status, 1)
        self.assertIn("is not empty", out)
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, "a_clean_0.env")))

    def test_the_directory_is_created(self):
        self.fake("a_clean.py")
        status, _ = self.run_all(["a_clean.py"], self.logs)
        self.assertEqual(status, False)
        self.assertTrue(os.path.isdir(self.logs))


class FunctionalRunnerExcludeFileTests(unittest.TestCase):
    """--exclude-file FILE leaves out the scripts listed in FILE; a listed
    name that is not a script of the runner fails the run.

    main() runs on a tree of its own: a config.ini next to a copy of the
    runner's path, test lists of fake names, and run_tests replaced by a
    recorder of the scripts it would run and of the run's directory it gets.
    A run that stops on a list error leaves no directory under
    --tmpdirprefix."""

    SCRIPTS = ["wallet_a.py", "wallet_b.py", "wallet_b.py --opt", "mining_c.py"]

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "test", "functional"))
        with open(os.path.join(src, "test", "config.ini"), "w") as f:
            f.write("[environment]\nSRCDIR=%s\nBUILDDIR=%s\n[components]\nENABLE_BITCOIND=true\n" % (src, self.dir))
        self.list = os.path.join(self.dir, "excluded-scripts")
        self.ran = []
        # (tmpdir, whether it existed) for every call of run_tests.
        self.run_dirs = []

        def run_tests(**kwargs):
            self.ran.append(kwargs["test_list"])
            self.run_dirs.append((kwargs["tmpdir"], os.path.isdir(kwargs["tmpdir"])))
        patches = {"__file__": os.path.join(src, "test", "functional", "test_runner.py"),
                   "BASE_SCRIPTS": self.SCRIPTS[:2], "EXTENDED_SCRIPTS": self.SCRIPTS[2:],
                   "ALL_SCRIPTS": self.SCRIPTS[2:] + self.SCRIPTS[:2],
                   "run_tests": run_tests}
        for name, value in patches.items():
            self.addCleanup(setattr, test_runner, name, getattr(test_runner, name))
            setattr(test_runner, name, value)

    def write_list(self, text):
        with open(self.list, "w") as f:
            f.write(text)

    def main(self, *args):
        """Run main() with args; return (exit status or None, output). The
        --tmpdirprefix it gives is a new directory, kept in self.prefix."""
        # The runner's temporary directory is named after the second it creates it.
        self.prefix = tempfile.mkdtemp(dir=self.dir)
        argv = ["test_runner.py", "--tmpdirprefix=%s" % self.prefix] + list(args)
        out = io.StringIO()
        status = None
        with unittest.mock.patch("sys.argv", argv), contextlib.redirect_stdout(out):
            try:
                test_runner.main()
            except SystemExit as e:
                status = e.code
        return status, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())

    def test_the_listed_scripts_are_left_out(self):
        self.write_list("wallet_b.py\n")
        status, _ = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertIsNone(status)
        # Also the run of the script with an argument.
        self.assertEqual(self.ran, [["mining_c.py", "wallet_a.py"]])

    def test_the_run_gets_its_directory_under_the_prefix(self):
        self.write_list("wallet_b.py\n")
        status, _ = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertIsNone(status)
        self.assertEqual(len(self.run_dirs), 1)
        tmpdir, existed = self.run_dirs[0]
        self.assertTrue(existed, tmpdir)
        self.assertEqual(os.path.dirname(tmpdir), self.prefix)
        self.assertRegex(os.path.basename(tmpdir), r"^test_runner_[0-9]{8}_[0-9]{6}$")
        self.assertEqual([d for d in os.listdir(self.prefix) if d.startswith("test_runner_")], [os.path.basename(tmpdir)])

    def test_main_leaves_no_file_open(self):
        self.write_list("wallet_b.py\n")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            status, _ = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertIsNone(status)
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])

    def test_without_the_option_nothing_is_left_out(self):
        status, _ = self.main("--extended")
        self.assertIsNone(status)
        self.assertEqual(self.ran, [self.SCRIPTS[2:] + self.SCRIPTS[:2]])

    def test_comments_and_blank_lines_are_ignored(self):
        self.write_list("# The scripts left out.\n\n  # indented\nwallet_a.py\n\n  mining_c.py   # a reason\n\t\n")
        status, _ = self.main("--extended", "--exclude-file", self.list)
        self.assertIsNone(status)
        self.assertEqual(self.ran, [["wallet_b.py --opt", "wallet_b.py"]])

    def test_an_empty_list_leaves_out_nothing(self):
        for text in ("", "# Only a comment.\n\n"):
            self.ran.clear()
            self.write_list(text)
            status, _ = self.main("--extended", "--exclude-file=%s" % self.list)
            self.assertIsNone(status)
            self.assertEqual(self.ran, [self.SCRIPTS[2:] + self.SCRIPTS[:2]])

    def test_a_name_the_runner_does_not_know_fails_the_run(self):
        self.write_list("wallet_a.py\nwallet_gone.py\n")
        status, out = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertEqual(status, 1)
        self.assertIn("ERROR! %s:2: 'wallet_gone.py' is not a test script of test_runner.py" % self.list, out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])

    def test_a_name_needs_its_py_suffix(self):
        # As in the test lists of the runner: the file name of the script.
        self.write_list("wallet_a\n")
        status, out = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertEqual(status, 1)
        self.assertIn("'wallet_a' is not a test script", out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])

    def test_a_name_with_arguments_fails_the_run(self):
        # One script name per line; the runs of a script are left out together.
        self.write_list("wallet_b.py --opt\n")
        status, out = self.main("--extended", "--exclude-file=%s" % self.list)
        self.assertEqual(status, 1)
        self.assertIn("'wallet_b.py --opt' is not a test script", out)
        self.assertEqual(os.listdir(self.prefix), [])

    def test_a_listed_script_that_was_not_selected_is_no_error(self):
        self.write_list("wallet_b.py\n")
        status, _ = self.main("--exclude-file=%s" % self.list, "wallet_a.py")
        self.assertIsNone(status)
        self.assertEqual(self.ran, [["wallet_a.py"]])

    def test_a_file_that_cannot_be_read_fails_the_run(self):
        missing = os.path.join(self.dir, "no-such-list")
        status, out = self.main("--extended", "--exclude-file=%s" % missing)
        self.assertEqual(status, 1)
        self.assertIn("ERROR! Cannot read the list of scripts to leave out", out)
        self.assertIn(missing, out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])

    def write_second_list(self, text):
        second = os.path.join(self.dir, "more-excluded-scripts")
        with open(second, "w") as f:
            f.write(text)
        return second

    def test_the_scripts_of_every_list_are_left_out(self):
        self.write_list("wallet_b.py\n")
        second = self.write_second_list("# Another list.\nmining_c.py\n")
        status, _ = self.main("--extended", "--exclude-file=%s" % self.list, "--exclude-file", second)
        self.assertIsNone(status)
        self.assertEqual(self.ran, [["wallet_a.py"]])

    def test_a_script_in_two_lists_is_no_error(self):
        self.write_list("wallet_b.py\n")
        second = self.write_second_list("wallet_b.py\n")
        status, _ = self.main("--extended", "--exclude-file=%s" % self.list, "--exclude-file=%s" % second)
        self.assertIsNone(status)
        self.assertEqual(self.ran, [["mining_c.py", "wallet_a.py"]])

    def test_a_name_the_runner_does_not_know_in_any_list_fails_the_run(self):
        good = self.write_second_list("wallet_a.py\n")
        self.write_list("wallet_gone.py\n")
        for lists in ((good, self.list), (self.list, good)):
            self.ran.clear()
            status, out = self.main("--extended", *["--exclude-file=%s" % path for path in lists])
            self.assertEqual(status, 1)
            self.assertIn("ERROR! %s:1: 'wallet_gone.py' is not a test script of test_runner.py" % self.list, out)
            self.assertEqual(self.ran, [])
            self.assertEqual(os.listdir(self.prefix), [])


class FunctionalRunnerIncludeFileTests(unittest.TestCase):
    """--include-file FILE runs only the scripts listed in FILE (the format
    of --exclude-file), every run of each, in the order of the runner's
    list; a listed name that is not a script of the runner, a list without
    a script and script names on the command line fail the run.

    main() runs on a tree of its own, as in FunctionalRunnerExcludeFileTests."""

    SCRIPTS = FunctionalRunnerExcludeFileTests.SCRIPTS
    setUp = FunctionalRunnerExcludeFileTests.setUp
    write_list = FunctionalRunnerExcludeFileTests.write_list
    main = FunctionalRunnerExcludeFileTests.main

    def test_only_the_listed_scripts_run(self):
        self.write_list("# The scripts to run.\n\nwallet_b.py  # a reason\n  wallet_a.py\n")
        for args in ([], ["--extended"]):
            self.ran.clear()
            status, out = self.main("--include-file=%s" % self.list, *args)
            self.assertIsNone(status, out)
            # Every run of a listed script, in the order of the runner's list.
            self.assertEqual(self.ran, [["wallet_b.py --opt", "wallet_a.py", "wallet_b.py"]])

    def test_the_other_selections_apply_after_it(self):
        self.write_list("wallet_b.py\nmining_c.py\n")
        excluded = os.path.join(self.dir, "excluded-scripts-2")
        with open(excluded, "w") as f:
            f.write("mining_c.py\n")
        status, _ = self.main("--include-file", self.list, "--exclude-file=%s" % excluded)
        self.assertIsNone(status)
        self.assertEqual(self.ran, [["wallet_b.py --opt", "wallet_b.py"]])

    def test_a_name_the_runner_does_not_know_fails_the_run(self):
        self.write_list("wallet_a.py\nwallet_gone.py\n")
        status, out = self.main("--include-file=%s" % self.list)
        self.assertEqual(status, 1)
        self.assertIn("ERROR! %s:2: 'wallet_gone.py' is not a test script of test_runner.py" % self.list, out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])

    def test_a_list_without_a_script_fails_the_run(self):
        for text in ("", "# Only a comment.\n\n"):
            self.ran.clear()
            self.write_list(text)
            status, out = self.main("--include-file=%s" % self.list)
            self.assertEqual(status, 1)
            self.assertIn("ERROR! %s lists no script to run" % self.list, out)
            self.assertEqual(self.ran, [])
            self.assertEqual(os.listdir(self.prefix), [])

    def test_script_names_on_the_command_line_fail_the_run(self):
        self.write_list("wallet_a.py\n")
        status, out = self.main("--include-file=%s" % self.list, "wallet_b.py")
        self.assertEqual(status, 1)
        self.assertIn("ERROR! --include-file is not taken with script names", out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])

    def test_a_file_that_cannot_be_read_fails_the_run(self):
        missing = os.path.join(self.dir, "no-such-list")
        status, out = self.main("--include-file=%s" % missing)
        self.assertEqual(status, 1)
        self.assertIn("ERROR! Cannot read the list of scripts to run", out)
        self.assertIn(missing, out)
        self.assertEqual(self.ran, [])
        self.assertEqual(os.listdir(self.prefix), [])


class FunctionalRunnerShardTests(unittest.TestCase):
    """--shard K/N runs the selected scripts whose position in the runner's
    list (ALL_SCRIPTS) modulo N is K-1, after every other selection.

    main() runs on a tree of its own, as in FunctionalRunnerExcludeFileTests."""

    EXTENDED = ["feature_x.py", "feature_y.py"]
    BASE = ["wallet_a.py", "wallet_b.py", "wallet_b.py --opt", "mining_c.py", "mining_d.py", "p2p_e.py",
            "p2p_f.py"]

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "test", "functional"))
        with open(os.path.join(src, "test", "config.ini"), "w") as f:
            f.write("[environment]\nSRCDIR=%s\nBUILDDIR=%s\n[components]\nENABLE_BITCOIND=true\n" % (src, self.dir))
        self.ran = []
        self.patch_lists(self.EXTENDED, self.BASE)
        for name, value in {"__file__": os.path.join(src, "test", "functional", "test_runner.py"),
                            "run_tests": lambda **kwargs: self.ran.append(kwargs["test_list"])}.items():
            self.addCleanup(setattr, test_runner, name, getattr(test_runner, name))
            setattr(test_runner, name, value)

    def patch_lists(self, extended, base):
        for name, value in {"EXTENDED_SCRIPTS": extended, "BASE_SCRIPTS": base,
                            "ALL_SCRIPTS": extended + base}.items():
            self.addCleanup(setattr, test_runner, name, getattr(test_runner, name))
            setattr(test_runner, name, value)

    def main(self, *args):
        """Run main() with args; return (exit status or None, output, the
        list of scripts run_tests got or None)."""
        argv = ["test_runner.py", "--tmpdirprefix=%s" % tempfile.mkdtemp(dir=self.dir)] + list(args)
        out = io.StringIO()
        status = None
        self.ran.clear()
        with unittest.mock.patch("sys.argv", argv), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            try:
                test_runner.main()
            except SystemExit as e:
                status = e.code
        ran = self.ran[0] if self.ran else None
        return status, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue()), ran

    def shards(self, n, *args):
        """The scripts of each of the n shards of a run with args."""
        result = []
        for k in range(1, n + 1):
            status, out, ran = self.main("--shard=%d/%d" % (k, n), *args)
            self.assertIn(status, (None, 0), out)
            result.append(ran or [])
        return result

    def assert_partition(self, shards, whole):
        joined = [script for shard in shards for script in shard]
        self.assertEqual(sorted(joined), sorted(whole))
        self.assertEqual(len(joined), len(set(joined)))

    def test_the_shards_partition_the_run(self):
        _, _, whole = self.main("--extended")
        self.assertEqual(whole, self.EXTENDED + self.BASE)
        for n in (1, 2, 3, len(whole), len(whole) + 3):
            self.assert_partition(self.shards(n, "--extended"), whole)

    def test_one_of_one_is_the_whole_run(self):
        for args in ([], ["--extended"], ["wallet_a.py", "p2p_f.py"]):
            self.assertEqual(self.main("--shard=1/1", *args)[2], self.main(*args)[2])

    def test_a_scripts_shard_is_its_position_in_the_runners_list_modulo_n(self):
        everything = self.EXTENDED + self.BASE
        for n in (2, 3):
            for k, shard in enumerate(self.shards(n, "--extended"), 1):
                self.assertEqual(shard, [s for i, s in enumerate(everything) if i % n == k - 1])

    def test_a_script_keeps_its_shard_when_named_alone_or_without_extended(self):
        full = self.shards(3, "--extended")
        for k, shard in enumerate(full, 1):
            for script in shard:
                self.assertEqual(self.main("--shard=%d/3" % k, script)[2], [script])
        # The base run: the same shard as in the extended run.
        for k, shard in enumerate(self.shards(3), 1):
            self.assertEqual(shard, [s for s in full[k - 1] if s in self.BASE])

    def test_the_shard_applies_after_the_other_selections(self):
        excluded = os.path.join(self.dir, "excluded-scripts")
        with open(excluded, "w") as f:
            f.write("mining_c.py\n")
        for args in (["--extended", "--exclude=wallet_a,p2p_e"],
                     ["--extended", "--exclude-file=%s" % excluded],
                     ["--extended", "--filter=wallet|p2p"],
                     ["--exclude=wallet_b", "--exclude-file=%s" % excluded, "--filter=_[a-e]"]):
            _, _, whole = self.main(*args)
            self.assertTrue(whole)
            for n in (2, 3):
                shards = self.shards(n, *args)
                self.assert_partition(shards, whole)
                for k, shard in enumerate(shards, 1):
                    self.assertTrue(all((self.EXTENDED + self.BASE).index(s) % n == k - 1 for s in shard))

    def test_a_new_script_lands_in_exactly_one_shard(self):
        self.patch_lists(self.EXTENDED, self.BASE[:3] + ["rpc_new.py"] + self.BASE[3:])
        shards = self.shards(2, "--extended")
        self.assertEqual(sum(shard.count("rpc_new.py") for shard in shards), 1)
        self.assert_partition(shards, self.EXTENDED + self.BASE + ["rpc_new.py"])

    def test_an_invalid_value_fails_before_any_script_runs(self):
        for value in ("0/2", "3/2", "1/0", "2", "a/b", "-1/2", "1/2/3", "", " 1/2", "1.0/2", "01/2", "1/02"):
            status, out, ran = self.main("--shard=%s" % value, "--extended")
            self.assertEqual(status, 1, value)
            self.assertIn("ERROR! --shard", out)
            self.assertIsNone(ran, value)

    def test_an_empty_shard_is_no_error(self):
        status, out, ran = self.main("--shard=2/2", "wallet_a.py")
        self.assertEqual(status, 0)
        self.assertIn("Shard 2/2 holds none of the 1 selected script(s); nothing to run.", out)
        self.assertIsNone(ran)
        # wallet_a.py is at position 2 of the runner's list.
        self.assertEqual(self.main("--shard=1/2", "wallet_a.py")[2], ["wallet_a.py"])

    def test_without_the_option_an_empty_selection_fails(self):
        status, out, ran = self.main("--filter=no_such_script")
        self.assertEqual(status, 1)
        self.assertIn("No valid test scripts specified", out)
        self.assertIsNone(ran)

    def test_a_named_script_outside_the_runners_list_fails_with_the_option(self):
        status, out, ran = self.main("--shard=1/2", "wallet_a.py", "wallet_gone.py")
        self.assertEqual(status, 1)
        self.assertIn("ERROR! Test 'wallet_gone.py' is not in the runner's list", out)
        self.assertIsNone(ran)
        # Without the option only a warning, and the other scripts run.
        status, out, ran = self.main("wallet_a.py", "wallet_gone.py")
        self.assertIsNone(status)
        self.assertIn("WARNING! Test 'wallet_gone.py' not found in full test list.", out)
        self.assertEqual(ran, ["wallet_a.py"])


class FunctionalRunnerChainTests(unittest.TestCase):
    """--chain CHAIN selects the scripts whose self.chain line names CHAIN
    (regtest: also the scripts without one), before --shard, and run_tests
    builds the block cache of CHAIN only.

    main() runs on a tree of its own, as in FunctionalRunnerExcludeFileTests,
    with script files whose text the runner reads."""

    SOURCES = {
        "feature_m.py": "class T(BitcoinTestFramework):\n    def set_test_params(self):\n        self.chain = 'main'\n",
        "wallet_r.py": "class T(BitcoinTestFramework):\n    def set_test_params(self):\n        self.num_nodes = 1\n",
        "mining_m.py": 'class T:\n    def set_test_params(self):\n        self.chain = "main"\n',
        "mempool_v.py": "class T:\n    def run_test(self):\n        chain = []\n        self.chain = chain\n",
        "p2p_s.py": "class T:\n    def run_test(self):\n        # self.chain = 'main' would select it\n        pass\n",
        "rpc_x.py": "class T(BitcoinTestFramework):\n    def set_test_params(self):\n        self.chain = 'regtest'\n",
    }
    EXTENDED = ["feature_m.py"]
    BASE = ["wallet_r.py", "mining_m.py", "mining_m.py --opt", "mempool_v.py", "p2p_s.py", "rpc_x.py"]

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        src = os.path.join(self.dir, "src")
        self.tests_dir = os.path.join(src, "test", "functional")
        os.makedirs(self.tests_dir)
        for name, text in self.SOURCES.items():
            with open(os.path.join(self.tests_dir, name), "w") as f:
                f.write(text)
        with open(os.path.join(src, "test", "config.ini"), "w") as f:
            f.write("[environment]\nSRCDIR=%s\nBUILDDIR=%s\n[components]\nENABLE_BITCOIND=true\n" % (src, self.dir))
        self.ran = []
        patches = {"__file__": os.path.join(self.tests_dir, "test_runner.py"),
                   "EXTENDED_SCRIPTS": self.EXTENDED, "BASE_SCRIPTS": self.BASE,
                   "ALL_SCRIPTS": self.EXTENDED + self.BASE,
                   "run_tests": lambda **kwargs: self.ran.append(kwargs)}
        for name, value in patches.items():
            self.addCleanup(setattr, test_runner, name, getattr(test_runner, name))
            setattr(test_runner, name, value)

    def main(self, *args):
        """Run main() with args; return (exit status or None, output, the
        arguments run_tests got or None)."""
        argv = ["test_runner.py", "--tmpdirprefix=%s" % tempfile.mkdtemp(dir=self.dir)] + list(args)
        out = io.StringIO()
        status = None
        self.ran.clear()
        with unittest.mock.patch("sys.argv", argv), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            try:
                test_runner.main()
            except SystemExit as e:
                status = e.code
        return status, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue()), self.ran[0] if self.ran else None

    def test_the_chain_comes_from_the_scripts_line(self):
        chains = {name: test_runner.script_chain(self.tests_dir, name) for name in self.SOURCES}
        self.assertEqual(chains, {"feature_m.py": "main", "wallet_r.py": "regtest", "mining_m.py": "main",
                                  "mempool_v.py": "regtest", "p2p_s.py": "regtest", "rpc_x.py": "regtest"})

    def test_main_selects_the_scripts_that_set_it(self):
        status, out, ran = self.main("--extended", "--chain=main")
        self.assertIsNone(status, out)
        # Also the run of the script with an argument.
        self.assertEqual(ran["test_list"], ["feature_m.py", "mining_m.py", "mining_m.py --opt"])
        self.assertEqual(ran["chain"], "main")

    def test_regtest_selects_the_other_scripts(self):
        status, out, ran = self.main("--chain", "regtest")
        self.assertIsNone(status, out)
        # Those without a line and the one that names regtest.
        self.assertEqual(ran["test_list"], ["wallet_r.py", "mempool_v.py", "p2p_s.py", "rpc_x.py"])
        self.assertEqual(ran["chain"], "regtest")

    def test_without_the_option_every_script_is_selected(self):
        status, out, ran = self.main("--extended")
        self.assertIsNone(status, out)
        self.assertEqual(ran["test_list"], self.EXTENDED + self.BASE)
        self.assertIsNone(ran["chain"])

    def test_the_chain_applies_with_the_other_selections_and_before_the_shard(self):
        excluded = os.path.join(self.dir, "excluded-scripts")
        with open(excluded, "w") as f:
            f.write("feature_m.py\n")
        status, out, ran = self.main("--extended", "--chain=main", "--exclude-file=%s" % excluded)
        self.assertIsNone(status, out)
        self.assertEqual(ran["test_list"], ["mining_m.py", "mining_m.py --opt"])
        # Positions in the runner's list: feature_m.py 0, mining_m.py 2, mining_m.py --opt 3.
        self.assertEqual(self.main("--extended", "--chain=main", "--shard=1/2")[2]["test_list"],
                         ["feature_m.py", "mining_m.py"])
        self.assertEqual(self.main("--extended", "--chain=main", "--shard=2/2")[2]["test_list"],
                         ["mining_m.py --opt"])
        self.assertEqual(self.main("--chain=main", "wallet_r.py", "mining_m.py")[2]["test_list"], ["mining_m.py"])

    def test_an_unknown_chain_fails_before_any_script_runs(self):
        status, out, ran = self.main("--extended", "--chain=nosuchchain")
        self.assertEqual(status, 2)
        self.assertIn("--chain", out)
        self.assertIsNone(ran)

    def test_a_selection_without_a_script_on_the_chain_fails_the_run(self):
        for args in (["--chain=main", "wallet_r.py", "p2p_s.py"], ["--chain=regtest", "feature_m.py"],
                     ["--chain=main", "--filter=wallet"]):
            status, out, ran = self.main(*args)
            self.assertEqual(status, 1, args)
            self.assertIn("ERROR! No selected script runs on", out)
            self.assertIsNone(ran)

    def test_a_script_on_an_unknown_chain_fails_the_run(self):
        with open(os.path.join(self.tests_dir, "p2p_s.py"), "w") as f:
            f.write("class T:\n    def set_test_params(self):\n        self.chain = 'testnet3'\n")
        for chain in ("regtest", "main"):
            status, out, ran = self.main("--chain=%s" % chain)
            self.assertEqual(status, 1)
            self.assertIn("ERROR! The test script p2p_s.py runs on chain 'testnet3', which is not one of main, regtest.",
                          out)
            self.assertIsNone(ran)
        # Without the option the runner does not read the scripts.
        self.assertIsNone(self.main()[0])

    def test_the_runners_chains_are_the_frameworks(self):
        functional = os.path.join(HERE, "..", "..", "..", "test", "functional")
        with unittest.mock.patch("sys.path", [functional] + sys.path):
            from test_framework.test_framework import CHAINS
        self.assertEqual(tuple(test_runner.RUNNER_CHAINS), tuple(CHAINS))

    def test_a_script_that_cannot_be_read_fails_the_run(self):
        os.remove(os.path.join(self.tests_dir, "p2p_s.py"))
        status, out, ran = self.main("--chain=regtest")
        self.assertEqual(status, 1)
        self.assertIn("ERROR! Cannot read the test script p2p_s.py", out)
        self.assertIsNone(ran)
        # Without the option the runner does not read the scripts.
        self.assertIsNone(self.main()[0])


class FunctionalRunnerCacheChainTests(unittest.TestCase):
    """run_tests builds the block cache with create_cache.py before running
    several scripts in parallel; with a chain, the cache of that chain only.
    create_cache.py and the scripts here are fakes that record their
    arguments."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        self.tests_dir = os.path.join(self.dir, "src", "test", "functional")
        os.makedirs(self.tests_dir)
        self.tmpdir = os.path.join(self.dir, "tmp")
        os.makedirs(self.tmpdir)
        self.cache_args = os.path.join(self.dir, "cache-args")
        with open(os.path.join(self.tests_dir, "create_cache.py"), "w") as f:
            f.write("import json, sys\nwith open(%r, 'w') as f:\n    json.dump(sys.argv[1:], f)\n" % self.cache_args)
        for name in ("a_script.py", "b_script.py"):
            with open(os.path.join(self.tests_dir, name), "w") as f:
                f.write("import sys\nsys.exit(0)\n")

    def run_tests(self, chain):
        """Return the arguments create_cache.py got, or None if it did not run."""
        if os.path.exists(self.cache_args):
            os.remove(self.cache_args)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
            test_runner.run_tests(test_list=["a_script.py", "b_script.py"], src_dir=os.path.join(self.dir, "src"),
                                  build_dir=self.dir, tmpdir=self.tmpdir, jobs=2, runs_ci=False,
                                  use_term_control=False, chain=chain)
        self.assertEqual(e.exception.code, 0)
        if not os.path.exists(self.cache_args):
            return None
        with open(self.cache_args) as f:
            return json.load(f)

    def test_the_cache_of_the_chain_only(self):
        args = self.run_tests("regtest")
        self.assertIn("--cachechain=regtest", args)
        self.assertEqual(sum(a.startswith("--cachechain") for a in args), 1)

    def test_without_a_chain_the_cache_of_every_chain(self):
        args = self.run_tests(None)
        self.assertIsNotNone(args)
        self.assertFalse(any(a.startswith("--cachechain") for a in args))


# A fake test script that keeps its test directory as the framework does:
# it records its arguments in RECORDS/<test directory name>.argv, creates its
# test directory (--tmpdir) with a log file in it if MAKE_DIR, writes STDOUT
# and STDERR, ends itself with SIGTERM if SIGTERM_SELF, and otherwise exits
# with EXIT, removing its test directory first on exit 0 or 77 unless one of
# --nocleanup, --noshutdown, --perf (or an abbreviation) is among its
# arguments.
FAKE_CLEANUP_SCRIPT = r'''
import json, os, shutil, signal, sys
tmpdir = [a for a in sys.argv if a.startswith("--tmpdir=")][0].split("=", 1)[1]
with open(os.path.join(RECORDS, os.path.basename(tmpdir) + ".argv"), "w") as f:
    json.dump(sys.argv[1:], f)
if MAKE_DIR:
    os.makedirs(tmpdir)
    with open(os.path.join(tmpdir, "test_framework.log"), "w") as f:
        f.write("a log line\n")
sys.stdout.write(STDOUT)
sys.stdout.flush()
sys.stderr.write(STDERR)
sys.stderr.flush()
if SIGTERM_SELF:
    os.kill(os.getpid(), signal.SIGTERM)
keep = any(a.startswith("--") and len(a) > 2 and n.startswith(a)
           for a in sys.argv[1:] for n in ("--nocleanup", "--noshutdown", "--perf"))
if MAKE_DIR and EXIT in (0, 77) and not keep:
    shutil.rmtree(tmpdir)
sys.exit(EXIT)
'''

# A test script of the framework without nodes: it runs without any binary.
# It writes STDERR to its stderr in run_test.
NODELESS_SCRIPT = r'''
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, FUNCTIONAL)
from test_framework.test_framework import BitcoinTestFramework

class NodelessTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0

    def setup_chain(self):
        pass

    def setup_network(self):
        pass

    def run_test(self):
        sys.stderr.write(STDERR)

if __name__ == '__main__':
    NodelessTest().main()
'''


class FunctionalRunnerFailureTests(unittest.TestCase):
    """The block the runner prints for a failed script states its exit code
    (and the signal that ended it), and names its test directory. The runner
    starts every script with --nocleanup and removes the test directory of a
    script that passed or was skipped; a failed script keeps it. With
    --nocleanup, --noshutdown or --perf among the caller's flags, the runner
    adds nothing and removes nothing."""

    def setUp(self):
        self.make_tree()

    def make_tree(self):
        """A tree of its own: scripts, the runner's directory, records."""
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        self.tests_dir = os.path.join(self.dir, "src", "test", "functional") + "/"
        os.makedirs(self.tests_dir)
        self.tmpdir = os.path.join(self.dir, "tmp")
        os.makedirs(self.tmpdir)
        self.records = os.path.join(self.dir, "records")
        os.makedirs(self.records)

    def fake(self, name, exit_status=0, stderr="", make_dir=True, sigterm_self=False, stdout=""):
        params = {"RECORDS": self.records, "MAKE_DIR": make_dir, "STDERR": stderr, "STDOUT": stdout,
                  "SIGTERM_SELF": sigterm_self, "EXIT": exit_status}
        with open(self.tests_dir + name, "w") as f:
            f.write("".join("%s = %r\n" % item for item in sorted(params.items())) + FAKE_CLEANUP_SCRIPT)

    def nodeless(self, name, stderr=""):
        functional = os.path.abspath(os.path.join(HERE, "..", "..", "..", "test", "functional"))
        with open(self.tests_dir + name, "w") as f:
            f.write("FUNCTIONAL = %r\nSTDERR = %r\n" % (functional, stderr) + NODELESS_SCRIPT)
        config = os.path.join(self.dir, "config.ini")
        with open(config, "w") as f:
            f.write("[environment]\nSRCDIR=%s\nBUILDDIR=%s\nEXEEXT=\n[components]\nENABLE_BITCOIND=true\n"
                    % (os.path.join(self.dir, "src"), self.dir))
        return "--configfile=%s" % config

    def argv(self, testdir):
        with open(os.path.join(self.records, os.path.basename(testdir) + ".argv")) as f:
            return json.load(f)

    def script_dir(self, name, out):
        """The test directory of name (the runner numbers them by the
        number of scripts left to start)."""
        dirs = [d for d in os.listdir(self.records) if d.startswith(name[:-3] + "_")]
        self.assertEqual(len(dirs), 1, out)
        return os.path.join(self.tmpdir, dirs[0][:-len(".argv")])

    def run_all(self, test_list, args=None, **kwargs):
        """Run test_list through run_tests; return (exit status, output)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            test_runner.run_tests(test_list=list(test_list), src_dir=os.path.join(self.dir, "src"),
                                  build_dir=self.dir, tmpdir=self.tmpdir, jobs=1, runs_ci=False,
                                  use_term_control=False, args=args, **kwargs)
        return e.exception.code, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())

    def test_the_exit_code_is_in_the_header(self):
        self.fake("a_three.py", exit_status=3)
        status, out = self.run_all(["a_three.py"])
        self.assertEqual(status, True)
        self.assertIn("a_three.py failed (exit code 3), Duration:", out)

    def test_a_signal_is_named(self):
        self.fake("a_signal.py", sigterm_self=True)
        status, out = self.run_all(["a_signal.py"])
        self.assertEqual(status, True)
        self.assertIn("a_signal.py failed (exit code -15, signal SIGTERM), Duration:", out)

    def test_exit_0_with_stderr_fails_with_exit_code_0_and_shows_the_stderr(self):
        self.fake("a_stderr.py", stderr="a line on stderr\n")
        status, out = self.run_all(["a_stderr.py"])
        self.assertEqual(status, True)
        self.assertIn("a_stderr.py failed (exit code 0), Duration:", out)
        self.assertIn("stderr:\na line on stderr\n", out)

    def test_the_exit_code_as_text(self):
        self.assertEqual(test_runner.describe_exit_code(3), "3")
        self.assertEqual(test_runner.describe_exit_code(0), "0")
        self.assertEqual(test_runner.describe_exit_code(-15), "-15, signal SIGTERM")
        # A number that names no signal.
        self.assertEqual(test_runner.describe_exit_code(-1000), "-1000")

    def test_passed_and_skipped_scripts_print_no_block(self):
        self.fake("a_pass.py")
        self.fake("a_skip.py", exit_status=77)
        with unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", ["a_skip.py"]):
            status, out = self.run_all(["a_pass.py", "a_skip.py"])
        self.assertEqual(status, False)
        self.assertNotIn(" failed", out)
        self.assertNotIn("stdout:", out)

    def test_exit_0_with_stderr_keeps_the_test_directory_and_its_logs(self):
        self.fake("a_stderr.py", stderr="a line on stderr\n")
        status, out = self.run_all(["a_stderr.py"])
        self.assertEqual(status, True)
        testdir = self.script_dir("a_stderr.py", out)
        self.assertTrue(os.path.isfile(os.path.join(testdir, "test_framework.log")), out)
        self.assertIn("test directory: %s\n" % testdir, out)

    def test_passed_and_skipped_scripts_leave_no_directory(self):
        self.fake("a_pass.py")
        self.fake("a_skip.py", exit_status=77)
        with unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", ["a_skip.py"]):
            status, out = self.run_all(["a_pass.py", "a_skip.py"])
        self.assertEqual(status, False)
        # The top directory too, as it is empty.
        self.assertFalse(os.path.exists(self.tmpdir), out)

    def test_a_failed_script_keeps_its_directory_and_the_top_directory(self):
        self.fake("a_pass.py")
        self.fake("a_failed.py", exit_status=1)
        status, out = self.run_all(["a_pass.py", "a_failed.py"])
        self.assertEqual(status, True)
        self.assertEqual(os.listdir(self.tmpdir), [os.path.basename(self.script_dir("a_failed.py", out))])
        self.assertIn("test directory: %s\n" % self.script_dir("a_failed.py", out), out)

    def test_the_runner_passes_nocleanup(self):
        self.fake("a_pass.py")
        status, out = self.run_all(["a_pass.py"], args=["--timeout-factor=2"])
        self.assertEqual(status, False)
        argv = self.argv(self.script_dir("a_pass.py", out))
        self.assertEqual(argv.count("--nocleanup"), 1, argv)
        self.assertIn("--timeout-factor=2", argv)

    def test_with_a_callers_keep_flag_the_runner_adds_and_removes_nothing(self):
        for flag in ("--nocleanup", "--noshutdown", "--perf", "--noc", "--nos"):
            with self.subTest(flag=flag):
                self.make_tree()
                self.fake("a_pass.py")
                status, out = self.run_all(["a_pass.py"], args=[flag])
                self.assertEqual(status, False, out)
                testdir = self.script_dir("a_pass.py", out)
                argv = self.argv(testdir)
                self.assertEqual(argv.count("--nocleanup"), 1 if flag == "--nocleanup" else 0, argv)
                self.assertTrue(os.path.isfile(os.path.join(testdir, "test_framework.log")), out)

    def test_a_script_without_a_directory_passes(self):
        self.fake("a_nodir.py", make_dir=False)
        status, out = self.run_all(["a_nodir.py"])
        self.assertEqual(status, False, out)
        self.assertNotIn(" failed", out)

    def test_a_directory_that_cannot_be_removed_fails_the_script(self):
        self.fake("a_pass.py")
        with unittest.mock.patch.object(test_runner.shutil, "rmtree", side_effect=OSError("a removal error")):
            status, out = self.run_all(["a_pass.py"])
        self.assertEqual(status, True)
        self.assertIn("a_pass.py failed (exit code 0), Duration:", out)
        self.assertIn("a removal error", out)

    def test_a_framework_script_that_passes_leaves_no_directory(self):
        configfile = self.nodeless("a_nodeless.py")
        status, out = self.run_all(["a_nodeless.py"], args=[configfile])
        self.assertEqual(status, False, out)
        self.assertFalse(os.path.exists(self.tmpdir), out)

    def test_a_framework_script_with_stderr_keeps_its_directory(self):
        configfile = self.nodeless("a_nodeless.py", stderr="a line on stderr\n")
        status, out = self.run_all(["a_nodeless.py"], args=[configfile])
        self.assertEqual(status, True)
        self.assertIn("a_nodeless.py failed (exit code 0), Duration:", out)
        dirs = os.listdir(self.tmpdir)
        self.assertEqual(len(dirs), 1, out)
        self.assertTrue(os.path.isfile(os.path.join(self.tmpdir, dirs[0], "test_framework.log")), out)
        self.assertIn("test directory: %s\n" % os.path.join(self.tmpdir, dirs[0]), out)


class FunctionalRunnerSkipTests(unittest.TestCase):
    """A script that exits with 77 fails the run, with its output, unless it
    is in EXPECTED_SKIPS or the run allows every skip."""

    setUp = FunctionalRunnerFailureTests.setUp
    make_tree = FunctionalRunnerFailureTests.make_tree
    fake = FunctionalRunnerFailureTests.fake
    run_all = FunctionalRunnerFailureTests.run_all
    script_dir = FunctionalRunnerFailureTests.script_dir
    UNEXPECTED = "a_skip.py was skipped and is not in EXPECTED_SKIPS of test_runner.py (--allow-skips accepts every skip)"

    def expect(self, *names):
        patch = unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", list(names))
        patch.start()
        self.addCleanup(patch.stop)

    def test_an_unexpected_skip_fails_the_run_with_the_scripts_output(self):
        self.fake("a_pass.py")
        self.fake("a_skip.py", exit_status=77, stdout="a reason to skip\n", stderr="a line on stderr\n")
        status, out = self.run_all(["a_pass.py", "a_skip.py"])
        self.assertEqual(status, True)
        self.assertIn("a_skip.py failed (exit code 77), Duration:", out)
        self.assertIn("stdout:\na reason to skip\n", out)
        self.assertIn("stderr:\na line on stderr\n%s\n" % self.UNEXPECTED, out)
        # Its test directory stays, as for any failed script.
        self.assertIn("test directory: %s\n" % self.script_dir("a_skip.py", out), out)
        self.assertTrue(os.path.isdir(self.script_dir("a_skip.py", out)))
        self.assertRegex(out, r"(?m)^a_skip.py +\| \S+ Failed")

    def test_a_skip_that_is_expected_passes(self):
        self.expect("a_skip.py", "a_skip.py --opt")
        self.fake("a_skip.py", exit_status=77)
        status, out = self.run_all(["a_skip.py", "a_skip.py --opt"])
        self.assertEqual(status, False, out)
        self.assertNotIn(" failed", out)
        self.assertEqual(len(re.findall(r"(?m)^a_skip.py.*\| \S+ Skipped", out)), 2, out)

    def test_an_entry_covers_the_run_with_its_arguments_only(self):
        self.expect("a_skip.py --opt")
        self.fake("a_skip.py", exit_status=77)
        status, out = self.run_all(["a_skip.py --opt", "a_skip.py"])
        self.assertEqual(status, True)
        self.assertEqual(out.count("was skipped and is not in EXPECTED_SKIPS"), 1)
        self.assertIn(self.UNEXPECTED, out)

    def test_allow_skips_lets_every_skip_pass(self):
        self.fake("a_skip.py", exit_status=77)
        self.fake("b_skip.py", exit_status=77)
        status, out = self.run_all(["a_skip.py", "b_skip.py"], allow_skips=True)
        self.assertEqual(status, False, out)
        self.assertNotIn(" failed", out)
        self.fake("a_failed.py", exit_status=1)
        os.makedirs(self.tmpdir, exist_ok=True)
        self.assertEqual(self.run_all(["a_skip.py", "a_failed.py"], allow_skips=True)[0], True)

    def test_an_expected_skip_that_passes_is_noted(self):
        self.expect("a_pass.py")
        self.fake("a_pass.py")
        self.fake("b_pass.py")
        status, out = self.run_all(["a_pass.py", "b_pass.py"])
        self.assertEqual(status, False, out)
        self.assertEqual(re.findall("(?m)^NOTE.*$", out), ["NOTE: a_pass.py is in EXPECTED_SKIPS but was not skipped"])

    def test_an_expected_skip_that_fails_fails_the_run(self):
        self.expect("a_failed.py")
        self.fake("a_failed.py", exit_status=1)
        status, out = self.run_all(["a_failed.py"])
        self.assertEqual(status, True)
        self.assertNotIn("NOTE", out)

    def test_failfast_stops_at_an_unexpected_skip(self):
        for expected, ran in (([], ["a_skip_1.argv"]), (["a_skip.py"], ["a_skip_1.argv", "b_pass_0.argv"])):
            with self.subTest(expected=expected):
                self.make_tree()
                self.expect(*expected)
                self.fake("a_skip.py", exit_status=77)
                self.fake("b_pass.py")
                status, out = self.run_all(["a_skip.py", "b_pass.py"], failfast=True)
                self.assertEqual(status, not expected, out)
                self.assertEqual(sorted(os.listdir(self.records)), ran)


class FunctionalRunnerEmptySelectionTests(unittest.TestCase):
    """A selection that ends without a script fails the run; an empty shard
    does not (FunctionalRunnerShardTests).

    main() runs on a tree of its own, as in FunctionalRunnerExcludeFileTests."""

    SCRIPTS = FunctionalRunnerExcludeFileTests.SCRIPTS
    setUp = FunctionalRunnerExcludeFileTests.setUp
    write_list = FunctionalRunnerExcludeFileTests.write_list
    main = FunctionalRunnerExcludeFileTests.main
    MESSAGE = "No valid test scripts specified."

    def test_including_and_excluding_the_same_list_fails(self):
        self.write_list("wallet_a.py\nwallet_b.py\nmining_c.py\n")
        status, out = self.main("--include-file=%s" % self.list, "--exclude-file=%s" % self.list)
        self.assertEqual(status, 1)
        self.assertIn(self.MESSAGE, out)
        self.assertEqual(self.ran, [])

    def test_only_unknown_script_names_fail(self):
        status, out = self.main("wallet_gone.py", "mining_gone")
        self.assertEqual(status, 1)
        self.assertIn("WARNING! Test 'wallet_gone.py' not found in full test list.", out)
        self.assertIn("WARNING! Test 'mining_gone' not found in full test list.", out)
        self.assertIn(self.MESSAGE, out)
        self.assertEqual(self.ran, [])

    def test_a_filter_or_exclude_that_removes_every_script_fails(self):
        for args in (["--filter=no_such_script"], ["--exclude=wallet_a,wallet_b"],
                     ["--extended", "--exclude=wallet_a,wallet_b,mining_c"]):
            self.ran.clear()
            status, out = self.main(*args)
            self.assertEqual(status, 1, args)
            self.assertIn(self.MESSAGE, out)
            self.assertEqual(self.ran, [])

    def test_an_empty_selection_with_chain_fails_with_the_message(self):
        status, out = self.main("--chain=regtest", "wallet_gone.py")
        self.assertEqual(status, 1)
        self.assertIn(self.MESSAGE, out)
        self.assertEqual(self.ran, [])

    def test_known_and_unknown_names_run_the_known_ones(self):
        status, out = self.main("wallet_a.py", "wallet_gone.py")
        self.assertIsNone(status, out)
        self.assertIn("WARNING! Test 'wallet_gone.py' not found in full test list.", out)
        self.assertEqual(self.ran, [["wallet_a.py"]])


# A fake test script or create_cache.py: changes into its --tmpdir (created if
# needed), then writes a report file for every name in REPORTS to the
# log_path of its ASAN_OPTIONS, as the runtime does with log_path:
# <log_path>.<exe>.<pid>, taken from the working directory if relative.
FAKE_ELSEWHERE_SCRIPT = r'''
import os, sys
tmpdir = [a for a in sys.argv if a.startswith("--tmpdir=")][0].split("=", 1)[1]
os.makedirs(tmpdir, exist_ok=True)
os.chdir(tmpdir)
log_path = [o for o in os.environ.get("ASAN_OPTIONS", "").split(":") if o.startswith("log_path=")]
for i, exe in enumerate(REPORTS):
    with open("%s.%s.%d" % (log_path[-1].split("=", 1)[1], exe, 100 + i), "w") as f:
        f.write("==%d==ERROR: a report from %s\n" % (100 + i, exe))
'''


class FunctionalRunnerRelativeSanitizerLogsTests(unittest.TestCase):
    """A relative --sanitizer-logs DIR is taken from the runner's working
    directory, also for processes that run in another directory (as the
    nodes run in their script's test directory). The fake create_cache.py
    and scripts change into their --tmpdir before they write their reports
    to the relative log_path."""

    def setUp(self):
        FunctionalRunnerSanitizerTests.setUp(self)
        self.cwd = os.path.join(self.dir, "cwd")
        os.makedirs(self.cwd)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.cwd)

    restore_environ = staticmethod(FunctionalRunnerSanitizerTests.restore_environ)

    def fake(self, name, reports=()):
        with open(os.path.join(self.tests_dir, name), "w") as f:
            f.write("REPORTS = %r\n" % list(reports) + FAKE_ELSEWHERE_SCRIPT)

    def run_all(self, test_list, sanitizer_logs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            test_runner.run_tests(test_list=list(test_list), src_dir=os.path.join(self.dir, "src"),
                                  build_dir=self.dir, tmpdir=self.tmpdir, jobs=2, runs_ci=False,
                                  use_term_control=False, sanitizer_logs=sanitizer_logs)
        return e.exception.code, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())

    def test_the_reports_land_in_the_directory_under_the_runners_working_directory(self):
        self.fake("create_cache.py", reports=["yacoind"])
        self.fake("a_clean.py")
        self.fake("a_report.py", reports=["yacoind"])
        status, out = self.run_all(["a_clean.py", "a_report.py"], "logs")
        logs = os.path.join(self.cwd, "logs")
        files = sorted(os.listdir(logs)) if os.path.isdir(logs) else []
        self.assertEqual(len(files), 2, out)
        self.assertEqual(files[0], "a_report_0.yacoind.100")
        self.assertEqual(files[1], "create_cache.yacoind.100")
        self.assertEqual(status, True)
        # The script with the report fails and its report is printed with it.
        self.assertIn("a_report.py failed (exit code 0), Duration:", out)
        self.assertIn("Sanitizer report %s:\n==100==ERROR: a report from yacoind\n"
                      % os.path.join(logs, "a_report_0.yacoind.100"), out)
        self.assertNotIn("a_clean.py failed", out)
        # The cache script's report belongs to no script.
        self.assertIn("Sanitizer reports of no test script:", out)
        self.assertIn("Sanitizer report %s:\n" % os.path.join(logs, "create_cache.yacoind.100"), out)

    def test_a_relative_directory_with_files_is_refused(self):
        self.fake("a_clean.py")
        os.makedirs(os.path.join(self.cwd, "logs"))
        with open(os.path.join(self.cwd, "logs", "a_clean_0.yacoind.5"), "w") as f:
            f.write("old\n")
        status, out = self.run_all(["a_clean.py"], "logs")
        self.assertEqual(status, 1)
        self.assertIn("The sanitizer log directory %s is not empty." % os.path.join(self.cwd, "logs"), out)


class FunctionalRunnerScriptListTests(unittest.TestCase):
    """A Python file next to the runner that is in none of its lists ends a run
    that would start a script, before the run's directory is created; --ci
    makes no difference to that and gives every script a time limit.

    main() runs on a tree of its own, as in FunctionalRunnerExcludeFileTests,
    with a file for every script and for every name of NON_SCRIPTS."""

    EXTENDED = ["feature_x.py"]
    BASE = ["wallet_a.py", "wallet_b.py", "wallet_b.py --opt", "mining_c.py"]

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="test_functional_runner.")
        self.addCleanup(shutil.rmtree, self.dir)
        self.src = os.path.join(self.dir, "src")
        self.tests_dir = os.path.join(self.src, "test", "functional")
        os.makedirs(self.tests_dir)
        for name in self.EXTENDED + self.BASE + test_runner.NON_SCRIPTS:
            self.write(name.split()[0])
        self.write_config("true")
        self.list = os.path.join(self.dir, "list")
        with open(self.list, "w") as f:
            f.write("wallet_a.py\n")
        # The selections: those of the CI modes, then scripts by name and none.
        self.selections = [
            ["--extended", "--chain=regtest", "--exclude-file=%s" % self.list],
            ["--extended", "--chain=regtest", "--exclude-file=%s" % self.list, "--shard=1/2"],
            ["--include-file=%s" % self.list],
            ["wallet_a.py", "mining_c.py"],
            [],
        ]
        self.ran = []
        patches = {"__file__": os.path.join(self.tests_dir, "test_runner.py"),
                   "EXTENDED_SCRIPTS": self.EXTENDED, "BASE_SCRIPTS": self.BASE,
                   "ALL_SCRIPTS": self.EXTENDED + self.BASE,
                   "run_tests": lambda **kwargs: self.ran.append(kwargs)}
        self.run_tests = test_runner.run_tests
        for name, value in patches.items():
            self.addCleanup(setattr, test_runner, name, getattr(test_runner, name))
            setattr(test_runner, name, value)

    def write(self, name):
        with open(os.path.join(self.tests_dir, name), "w") as f:
            f.write("# a file\n")

    def write_config(self, enable_bitcoind):
        with open(os.path.join(self.src, "test", "config.ini"), "w") as f:
            f.write("[environment]\nSRCDIR=%s\nBUILDDIR=%s\n[components]\nENABLE_BITCOIND=%s\n"
                    % (self.src, self.dir, enable_bitcoind))

    def main(self, *args):
        """Run main() with args; return (exit status or None, output). The
        --tmpdirprefix it gives is a new directory, kept in self.prefix."""
        self.prefix = tempfile.mkdtemp(dir=self.dir)
        self.ran.clear()
        argv = ["test_runner.py", "--tmpdirprefix=%s" % self.prefix] + list(args)
        out = io.StringIO()
        status = None
        with unittest.mock.patch("sys.argv", argv), contextlib.redirect_stdout(out):
            try:
                test_runner.main()
            except SystemExit as e:
                status = e.code
        return status, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())

    def assert_stops(self, names):
        for ci in ([], ["--ci"]):
            for selection in self.selections:
                with self.subTest(args=ci + selection):
                    status, out = self.main(*ci, *selection)
                    self.assertEqual(status, 1, out)
                    errors = [line for line in out.splitlines() if "ERROR!" in line]
                    self.assertEqual(errors, ["ERROR! In none of the script lists of test_runner.py: %s" % names])
                    self.assertEqual(self.ran, [])
                    self.assertEqual(os.listdir(self.prefix), [])

    def test_an_unlisted_script_ends_the_run_before_any_script(self):
        self.write("wallet_new.py")
        self.assert_stops("wallet_new.py")

    def test_every_unlisted_script_is_named_in_sorted_order(self):
        for name in ("wallet_new.py", "feature_new.py", "mining_new.py"):
            self.write(name)
        self.assert_stops("feature_new.py, mining_new.py, wallet_new.py")

    def test_listed_scripts_and_files_that_are_no_scripts_start_the_run(self):
        os.makedirs(os.path.join(self.tests_dir, "test_framework"))
        self.write("excluded-scripts")
        self.write("wallet_new.py.orig")
        for ci in ([], ["--ci"]):
            for selection in self.selections:
                with self.subTest(args=ci + selection):
                    status, out = self.main(*ci, *selection)
                    self.assertIsNone(status, out)
                    self.assertNotIn("ERROR!", out)
                    self.assertEqual(len(self.ran), 1)

    def test_a_call_that_starts_no_script_does_not_look_at_the_files(self):
        self.write("wallet_new.py")
        with unittest.mock.patch.object(test_runner.subprocess, "check_call"):
            self.assertEqual(self.main("--help")[0], 0)
        self.assertEqual(self.main("wallet_a.py", "--shard=1/2")[0], 0)

    def test_a_build_without_yacoind_fails_the_run(self):
        self.write_config("false")
        for selection in self.selections:
            with self.subTest(args=selection):
                self.assertEqual(self.main(*selection), (1, "No functional tests to run.\n"
                                                            "Rerun ./configure with --with-daemon and then make\n"))
                self.assertEqual(self.ran, [])

    def test_an_expected_skip_that_is_no_script_ends_the_run_before_any_script(self):
        names = ["wallet_b.py --opt", "wallet_gone.py", "wallet_a", "mining_c.py --opt"]
        for selection in self.selections:
            with self.subTest(args=selection), unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", names):
                status, out = self.main(*selection)
                self.assertEqual(status, 1, out)
                self.assertIn("ERROR! In EXPECTED_SKIPS but not in the script lists of test_runner.py: "
                              "mining_c.py --opt, wallet_a, wallet_gone.py\n", out)
                self.assertEqual(self.ran, [])
                self.assertEqual(os.listdir(self.prefix), [])
        with unittest.mock.patch.object(test_runner, "EXPECTED_SKIPS", names[:1]):
            self.assertIsNone(self.main()[0])

    def test_allow_skips_reaches_the_run_and_no_script(self):
        for args, allowed in ((["--allow-skips"], True), ([], False)):
            self.assertIsNone(self.main(*args)[0])
            self.assertIs(self.ran[0]["allow_skips"], allowed)
            self.assertNotIn("--allow-skips", self.ran[0]["args"])

    def test_ci_sets_the_time_limit_of_a_script(self):
        class Stop(Exception):
            pass

        for args, limit in (([], float("inf")), (["--ci"], 40 * 60)):
            with self.subTest(args=args):
                self.assertIsNone(self.main("wallet_a.py", *args)[0])
                with unittest.mock.patch.object(test_runner, "TestHandler", side_effect=Stop) as handler, \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaises(Stop):
                    self.run_tests(**self.ran[0])
                self.assertEqual(handler.call_args[1]["timeout_duration"], limit)

    def test_the_help_of_ci_names_the_time_limit_only(self):
        with unittest.mock.patch.object(test_runner.subprocess, "check_call"):
            _, out = self.main("--help")
        self.assertRegex(out, r"(?m)^  --ci +interrupt a script that runs longer than 40 minutes$")


class TreeExcludedScriptsTests(unittest.TestCase):
    def check_list(self, *path):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                names = test_runner.read_exclude_file(os.path.join(HERE, "..", "..", "..", *path))
            except SystemExit:
                self.fail(out.getvalue())
        known = {test.split()[0] for test in test_runner.ALL_SCRIPTS}
        self.assertTrue(set(names) <= known)
        return names

    def test_the_trees_list_names_scripts_of_the_runner(self):
        # The list the functional-tests-asan mode of the CI images passes;
        # checked here as well, so a stale entry fails before a build.
        self.check_list("test", "sanitizer_suppressions", "asan-excluded-scripts")

    def test_the_trees_regtest_list_names_scripts_of_either_chain(self):
        # The list the functional modes on the mainnet build leave out
        # (with --chain=regtest) and build-low-difficulty runs
        # (--include-file, without --chain): each entry is a script on main
        # or regtest, and the list names at least one.
        tests_dir = os.path.join(HERE, "..", "..", "..", "test", "functional")
        names = self.check_list("test", "functional", "regtest-excluded-scripts")
        self.assertTrue(names)
        for name in names:
            self.assertIn(test_runner.script_chain(tests_dir, name), ("main", "regtest"), name)

    def test_every_script_outside_the_regtest_list_runs_on_regtest(self):
        # The runs on the mainnet build select --chain=regtest; a script on
        # main that is not listed would run in no job.
        tests_dir = os.path.join(HERE, "..", "..", "..", "test", "functional")
        listed = set(self.check_list("test", "functional", "regtest-excluded-scripts"))
        on_main = sorted({test.split()[0] for test in test_runner.ALL_SCRIPTS
                          if test_runner.script_chain(tests_dir, test.split()[0]) != "regtest"} - listed)
        self.assertEqual(on_main, [])


if __name__ == "__main__":
    unittest.main()
