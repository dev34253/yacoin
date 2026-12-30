"""Tests of the debug.log scan and the report files of contrib/replay
(replaylib/logscan.py, replaylib/report.py).

The log lines are synthetic: made-up hashes, heights below 200 and the
neutral error text "test-error".

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import gzip
import os
import shutil
import tempfile
import unittest

import replay_testutil  # noqa: F401  (puts contrib/replay on the path)
from replaylib import logscan, report
from replaylib.digest import Row

BLOCK_A = "a1" * 32
BLOCK_B = "b2" * 32
BLOCK_SIDE = "c3" * 32
TX = "d4" * 32

LOG = """\
2026-11-08 10:00:00 Yacoin version v1.11.0.0
2026-11-08 10:00:01 replayvalidation: mode report
2026-11-08 10:00:02 Reindexing block file blk00000.dat...
2026-11-08 10:00:03 replayvalidation: failure height=17 block={a} check=script tx={tx} input=0 error=test-error
2026-11-08 10:00:03 replayvalidation: failure height=17 block={a} check=script tx={tx} input=1 error=test-error two
2026-11-08 10:00:04 UpdateTip: new best={a} height=17
2026-11-08 10:00:05 replayvalidation: failure height=18 block={side} check=script tx={tx} input=0 error=test-error
2026-11-08 10:00:06 replayvalidation: failure height=18 block={b} check=script tx={tx} input=2 error=test-error
2026-11-08 10:00:07 Reindexing finished
2026-11-08 10:00:08 Done loading
""".format(a=BLOCK_A, b=BLOCK_B, side=BLOCK_SIDE, tx=TX)


def invalid_pair(block, height, best, best_height, time="2026-11-08 10:00:09"):
    """The two InvalidChainFound lines of the node, with generic trust, money
    supply and date."""
    return ("{t} InvalidChainFound: invalid block={b}  height={h}  trust=4  moneysupply=0.00  date={t}"
            "  moneysupply=0.00\n"
            "{t} InvalidChainFound:  current best={c}  height={n}  trust=3  moneysupply=0.00  date={t}"
            "  moneysupply=0.00\n").format(t=time, b=block, h=height, c=best, n=best_height)


class LogScanTest(unittest.TestCase):
    def test_failures_and_counts(self):
        s = logscan.LogScanner()
        s.feed(LOG)
        s.finish()
        self.assertEqual(len(s.failures), 4)
        self.assertEqual(s.failures[0], logscan.Failure(17, BLOCK_A, "script", TX, "0", "test-error"))
        self.assertEqual(s.failures[1].error, "test-error two")
        self.assertEqual(s.failures[2], logscan.Failure(18, BLOCK_SIDE, "script", TX, "0", "test-error"))
        rows = [Row(h, "00" * 32, 0, 0, "11" * 32, "-") for h in range(17)]
        rows += [Row(17, BLOCK_A, 0, 0, "11" * 32, "-"), Row(18, BLOCK_B, 0, 0, "11" * 32, "-")]
        marked = logscan.mark_main_chain(s.failures, rows)
        self.assertEqual([m for _, m in marked], [True, True, False, True])
        self.assertEqual(logscan.counts(s.failures), (4, 3))
        # A failure above the main chain's tip is not on it.
        self.assertEqual([m for _, m in logscan.mark_main_chain(s.failures, rows[:18])], [True, True, False, False])

    def test_two_blocks_three_failures(self):
        lines = [l for l in LOG.splitlines(True) if BLOCK_SIDE not in l]
        s = logscan.LogScanner()
        s.feed("".join(lines))
        s.finish()
        self.assertEqual(logscan.counts(s.failures), (3, 2))
        self.assertEqual({f.block for f in s.failures}, {BLOCK_A, BLOCK_B})

    def test_lines_of_another_kind_are_ignored(self):
        s = logscan.LogScanner()
        s.feed("2026-11-08 10:00:00 UpdateTip: new best=%s height=17\n"
               "2026-11-08 10:00:00 replayvalidation: mode report\n"
               "replayvalidation: failure height=x block=zz\n" % BLOCK_A)
        s.finish()
        self.assertEqual(s.failures, [])
        self.assertFalse(s.reindex_finished)
        self.assertFalse(s.done_loading)

    def test_markers(self):
        s = logscan.LogScanner()
        s.feed(LOG.split("Reindexing finished")[0])
        self.assertFalse(s.reindex_finished)
        s.feed("Reindexing finished\n2026-11-08 10:00:08 Done load")
        self.assertTrue(s.reindex_finished)
        self.assertFalse(s.done_loading)
        s.feed("ing\n")
        self.assertTrue(s.done_loading)

    def test_import_lines(self):
        s = logscan.LogScanner()
        s.feed("2026-11-08 10:00:00 Importing blocks file /out/import/blk00000.dat...\n"
               "2026-11-08 10:00:01 Warning: Could not open blocks file /out/import/blk 1.dat\n"
               "2026-11-08 10:00:02 Importing blocks file /out/import/blk00000.dat...\n"
               "2026-11-08 10:00:03 Importing blocks file /out/import/blk00002.dat\n")
        s.finish()
        self.assertEqual(s.imported, ["/out/import/blk00000.dat", "/out/import/blk00000.dat"])
        self.assertEqual(s.not_opened, ["/out/import/blk 1.dat"])

    def test_line_split_across_chunks(self):
        s = logscan.LogScanner()
        for i in range(0, len(LOG), 7):
            s.feed(LOG[i:i + 7])
        s.finish()
        self.assertEqual(len(s.failures), 4)
        self.assertTrue(s.reindex_finished and s.done_loading)

    def test_last_line_without_newline(self):
        s = logscan.LogScanner()
        s.feed(LOG + "2026-11-08 10:00:09 replayvalidation: failure height=19 block=%s check=x tx=- "
               "input=- error=test-error" % BLOCK_B)
        self.assertEqual(len(s.failures), 4)
        s.finish()
        self.assertEqual(len(s.failures), 5)

    def test_first_invalid_block(self):
        s = logscan.LogScanner()
        s.feed(LOG.split("2026-11-08 10:00:07")[0])
        self.assertIsNone(s.invalid_block)
        s.feed(invalid_pair(BLOCK_B, 18, BLOCK_A, 17) + invalid_pair(BLOCK_SIDE, 19, BLOCK_A, 17))
        self.assertEqual(s.invalid_block, logscan.InvalidBlock(18, BLOCK_B))
        s.feed("2026-11-08 10:00:10 Reindexing finished\n2026-11-08 10:00:11 Done loading\n")
        self.assertEqual(s.invalid_block, (18, BLOCK_B))

    def test_current_best_line_is_never_taken(self):
        s = logscan.LogScanner()
        s.feed(invalid_pair(BLOCK_B, 18, BLOCK_A, 17).splitlines(True)[1])
        s.finish()
        self.assertIsNone(s.invalid_block)

    def test_malformed_invalid_block_lines_are_ignored(self):
        bad = [BLOCK_B[:-1], BLOCK_B.upper(), BLOCK_B + "0"]
        lines = "".join(invalid_pair(b, 18, BLOCK_A, 17) for b in bad)
        for height in ("x18", "-18", "18x", ""):
            lines += "2026-11-08 10:00:09 InvalidChainFound: invalid block=%s  height=%s  trust=4\n" % (BLOCK_B, height)
        s = logscan.LogScanner()
        s.feed(lines)
        self.assertIsNone(s.invalid_block)
        # The line at the end of the log, with a carriage return, split
        # across chunks.
        last = invalid_pair(BLOCK_SIDE, 19, BLOCK_A, 17).splitlines()[0] + "\r"
        s.feed(last[:40])
        s.feed(last[40:])
        self.assertIsNone(s.invalid_block)
        s.finish()
        self.assertEqual(s.invalid_block, (19, BLOCK_SIDE))

    def test_invalid_block_after_done_loading_is_ignored(self):
        s = logscan.LogScanner()
        s.feed(LOG + invalid_pair(BLOCK_B, 18, BLOCK_A, 17))
        s.finish()
        self.assertTrue(s.done_loading)
        self.assertIsNone(s.invalid_block)

    def test_mode_line(self):
        line = "2026-11-08 10:00:01 replayvalidation: mode report"
        for text, seen in ((line + "\n", True), (line, True), (line + "\r\n", True),
                           (line.replace("report", "reject") + "\n", False), (line + " x\n", False),
                           (line + "ing\n", False), (LOG.replace("mode report", "mode reject"), False)):
            for size in (len(text), 7):
                with self.subTest(text=text[:70], size=size):
                    s = logscan.LogScanner()
                    self.assertIs(s.mode_report, False)
                    for i in range(0, len(text), size):
                        s.feed(text[i:i + size])
                    s.finish()
                    self.assertIs(s.mode_report, seen)

    def test_hash_threads_line(self):
        line = "2026-11-08 10:00:01 Using 5 threads for hash calculation"
        for text, number in ((line + "\n", 5), (line, 5), (line + "\r\n", 5), (line[20:] + "\n", 5),
                             (line.replace("5 ", "12 ") + "\n", 12), (LOG, None),
                             (line.replace("5 ", "0 ") + "\n", None), (line.replace("5 ", "-1 ") + "\n", None),
                             (line.replace("5 ", "05 ") + "\n", None), (line.replace("5 ", "x ") + "\n", None),
                             (line.replace("5 ", "1234567 ") + "\n", None),
                             (line.replace("5 ", "\u0665 ") + "\n", None), (line + " x\n", None),
                             (line.replace("Using", "xUsing") + "\n", None),
                             (line.replace("5 ", "0 ") + "\n" + line + "\n", 5),
                             (line + "\n" + line.replace("5 ", "6 ") + "\n", 5)):
            for size in (len(text), 7):
                with self.subTest(text=text[:80], size=size):
                    s = logscan.LogScanner()
                    self.assertIsNone(s.hash_threads)
                    for i in range(0, len(text), size):
                        s.feed(text[i:i + size])
                    s.finish()
                    self.assertEqual(s.hash_threads, number)

    def test_failure_lines_of_another_form_are_counted(self):
        good = ("2026-11-08 10:00:03 replayvalidation: failure height=17 block=%s check=script tx=%s input=0 "
                "error=test-error" % (BLOCK_A, TX))
        bad = [good.replace(" check=script", ""), good.replace("height=", "depth="),
               good.replace(BLOCK_A, BLOCK_A[:-1])]
        s = logscan.LogScanner()
        self.assertEqual(s.unread_failures, 0)
        for n, line in enumerate(bad, 1):
            s.feed("%s\n%s\n" % (good, line))
            self.assertEqual((len(s.failures), s.unread_failures), (n, n), line)
        s.feed(bad[0][:50])
        s.feed(bad[0][50:])
        self.assertEqual(s.unread_failures, 3)
        s.finish()
        self.assertEqual((len(s.failures), s.unread_failures), (3, 4))
        s = logscan.LogScanner()
        s.feed(LOG)
        s.finish()
        self.assertEqual(s.unread_failures, 0)

    def test_follower_reads_a_growing_file(self):
        tmp = tempfile.mkdtemp(prefix="replay-log-test.")
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "debug.log")
        follower = logscan.LogFollower(path)
        follower.poll()  # no file yet
        self.assertFalse(follower.scanner.reindex_finished)
        half = len(LOG) // 2
        with open(path, "w") as f:
            f.write(LOG[:half])
        follower.poll()
        with open(path, "a") as f:
            f.write(LOG[half:])
        follower.poll()
        follower.finish()
        self.assertEqual(len(follower.scanner.failures), 4)
        self.assertTrue(follower.scanner.done_loading)

    def test_scan_file(self):
        tmp = tempfile.mkdtemp(prefix="replay-log-test.")
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "debug.log")
        with open(path, "wb") as f:
            f.write(LOG.encode() + b"\xff\xfe invalid utf-8\n")
        s = logscan.scan_file(path)
        self.assertEqual(len(s.failures), 4)
        self.assertTrue(s.reindex_finished)


class ReportFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="replay-report-test.")
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_round_trip(self):
        rows = [Row(0, "00" * 32, 0, 0, "11" * 32, "-"), Row(1, "01" * 32, 5, 5, "22" * 32, "33" * 32)]
        failures = [logscan.Failure(1, "01" * 32, "script", TX, "0", "test-error")]
        out = os.path.join(self.tmp, "out")
        os.makedirs(out)
        report.write(out, {"kind": "run", "failures": 1, "tip": {"height": 1, "hash": "01" * 32}}, rows,
                     logscan.mark_main_chain(failures, rows))
        self.assertEqual(sorted(os.listdir(out)), ["failures.tsv", "heights.tsv.gz", "report.json"])
        with gzip.open(os.path.join(out, "heights.tsv.gz"), "rt") as f:
            self.assertEqual(f.readline(), "height\thash\tmint\tmoneysupply\tchain\tundo\n")
        loaded = report.load(out)
        self.assertEqual(loaded.report["kind"], "run")
        self.assertEqual(loaded.rows, {0: rows[0], 1: rows[1]})
        self.assertEqual(loaded.failures, failures)
        self.assertEqual(report.load(os.path.join(out, "report.json")).rows, loaded.rows)

    def test_heights_file_does_not_depend_on_the_time(self):
        rows = [Row(0, "00" * 32, 0, 0, "11" * 32, "-")]
        for name in ("a", "b"):
            os.makedirs(os.path.join(self.tmp, name))
            report.write(os.path.join(self.tmp, name), {}, rows, [])
        with open(os.path.join(self.tmp, "a", "heights.tsv.gz"), "rb") as a, \
                open(os.path.join(self.tmp, "b", "heights.tsv.gz"), "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_load_without_failures_file(self):
        for n, rep in enumerate(({"kind": "digest"}, {"kind": "run", "failures": 0})):
            out = os.path.join(self.tmp, "out%d" % n)
            os.makedirs(out)
            report.write(out, rep, [], [])
            os.remove(os.path.join(out, "failures.tsv"))
            self.assertEqual(report.load(out).failures, [])

    def test_failures_file_and_the_report(self):
        """The rows of failures.tsv (None: no file) against the report's
        number of failures."""
        rows = [Row(0, "00" * 32, 0, 0, "11" * 32, "-")]
        failure = logscan.Failure(1, "01" * 32, "script", TX, "0", "test-error")
        run = {"kind": "run", "failures": 2}
        out = os.path.join(self.tmp, "out")
        tsv = os.path.join(out, "failures.tsv")
        os.makedirs(out)
        for rep, n, want in (
                (run, 2, None), (run, 0, "%s has 0 rows, the report 2 failures" % tsv),
                (run, 1, "%s has 1 rows, the report 2 failures" % tsv),
                (run, 3, "%s has 3 rows, the report 2 failures" % tsv),
                (run, None, "%s is missing, the report has 2 failures" % tsv),
                (dict(run, failures=0), 1, "%s has 1 rows, the report 0 failures" % tsv),
                ({"kind": "digest"}, 0, None), ({"kind": "digest"}, 1, "%s has 1 rows, a digest has no failures" % tsv),
                ({"kind": "run"}, 0, "%s: the report of a run has no number of failures"
                 % os.path.join(out, "report.json")),
                (dict(run, failures=None), 0, "%s: the report of a run has no number of failures"
                 % os.path.join(out, "report.json"))):
            with self.subTest(rep=rep, rows=n):
                report.write(out, rep, rows, [(failure, False)] * (n or 0))
                if n is None:
                    os.remove(tsv)
                if want is None:
                    self.assertEqual(report.load(out).failures, [failure] * n)
                    continue
                with self.assertRaises(report.ReportError) as cm:
                    report.load(out)
                self.assertEqual(str(cm.exception), want)

    def test_write_that_fails_leaves_no_report_json(self):
        rows = [Row(0, "00" * 32, 0, 0, "11" * 32, "-")]

        def marked():
            yield logscan.Failure(1, "01" * 32, "script", TX, "0", "test-error"), False
            raise OSError(28, "test-error")

        for name, bad_rows, failures, digest in (("heights", [("not a row",)], [], None),
                                                 ("failures", rows, marked(), None),
                                                 ("report", rows, [], object())):
            with self.subTest(name=name):
                out = os.path.join(self.tmp, name)
                os.makedirs(out)
                with self.assertRaises((OSError, TypeError)):
                    report.write(out, {"kind": "run", "status": "complete", "failures": 0, "digest": digest}, bad_rows,
                                 failures)
                self.assertIn("heights.tsv.gz", os.listdir(out))
                self.assertNotIn("report.json", os.listdir(out))

    def test_load_missing_report_is_an_error(self):
        with self.assertRaisesRegex(report.ReportError, "report.json"):
            report.load(self.tmp)


if __name__ == "__main__":
    unittest.main()
