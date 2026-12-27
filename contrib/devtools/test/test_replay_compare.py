"""Tests of the comparison of two reports of contrib/replay
(replaylib/compare.py and "replay.py compare").

The reports are synthetic: made-up hashes, heights below 200 and the
neutral error text "test-error".

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import copy
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import replay_testutil as tu
from replaylib import compare, logscan, report
from replaylib.digest import Row

TX = "d4" * 32
# A stored format-1 report: the report of "replay.py digest" of
# replay_testutil.make_mixed_datadir(heights=30), its datadir field set to
# /tmp/replay-fixture/datadir.
FORMAT_1_REPORT = os.path.join(tu.HERE, "data", "replay-format-1")


def h(height, salt=0):
    return tu.fake_hash(height, salt)[::-1].hex()


def make_rows(tip):
    return [Row(i, h(i), 10 * (i > 0), 10 * i, ("%02x" % (i % 256)) * 32, "-" if i == 0 else ("e%d" % (i % 10)) * 32)
            for i in range(tip + 1)]


SECTIONS = {
    "chain": {"count": 0, "sha256": "aa" * 32},
    "undo": {"count": 0, "sha256": "bb" * 32},
    "coins": {"count": 5, "sha256": "cc" * 32},
    "tokens": {"count": 0, "sha256": "dd" * 32},
    "tokenindex": {"count": 0, "sha256": "ee" * 32},
}


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="replay-compare-test.")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.n = 0

    def write(self, rows, failures=(), sections=None, tip=None, fields=None):
        self.n += 1
        out = os.path.join(self.tmp, "r%d" % self.n)
        os.makedirs(out)
        last = rows[-1]
        rep = {"kind": "run", "status": "complete",
               "tip": tip or {"height": last.height, "hash": last.hash},
               "sections": copy.deepcopy(sections or SECTIONS), "failures": len(failures)}
        rep.update(fields or {})
        report.write(out, rep, rows, logscan.mark_main_chain(list(failures), rows))
        return out

    def expected_file(self, text):
        path = os.path.join(self.tmp, "expected-%d.txt" % self.n)
        with open(path, "w") as f:
            f.write(text)
        return path

    def cli(self, *args):
        p = subprocess.run([sys.executable, "-I", tu.REPLAY_SCRIPT, "compare"] + list(args),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           cwd=self.tmp)
        return p.returncode, p.stdout, p.stderr

    def compare(self, a, b, expected=None):
        return compare.compare(report.load(a), report.load(b),
                               compare.load_expected(expected) if expected else set())

    def test_identical_reports(self):
        a = self.write(make_rows(150))
        b = self.write(make_rows(150))
        self.assertEqual(self.compare(a, b), [])
        self.assertEqual(self.cli(a, b), (0, "identical\n", ""))

    def test_changed_money_supply_names_its_height(self):
        rows = make_rows(150)
        rows[57] = rows[57]._replace(money_supply=1)
        rows[90] = rows[90]._replace(money_supply=2)
        a = self.write(make_rows(150))
        b = self.write(rows, sections=dict(SECTIONS, chain={"count": 0, "sha256": "ab" * 32}))
        lines = self.compare(a, b)
        self.assertEqual(lines[0], "first difference at height 57: moneysupply (A 570, B 1)")
        self.assertIn("sections that differ: chain", lines)
        code, out, _ = self.cli(a, b)
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(), lines)

    def test_changed_undo_digest_names_its_height(self):
        rows = make_rows(150)
        rows[33] = rows[33]._replace(undo="ff" * 32)
        lines = self.compare(self.write(make_rows(150)), self.write(rows))
        self.assertTrue(lines[0].startswith("first difference at height 33: undo (A "), lines)

    def test_several_columns_at_one_height(self):
        rows = make_rows(20)
        rows[5] = rows[5]._replace(mint=3, chain="00" * 32)
        lines = self.compare(self.write(make_rows(20)), self.write(rows))
        self.assertTrue(lines[0].startswith("first difference at height 5: mint (A 10, B 3), chain (A "), lines)

    def test_shorter_chain_names_first_height_present_in_one(self):
        a = self.write(make_rows(150))
        b = self.write(make_rows(120))
        lines = self.compare(a, b)
        self.assertEqual(lines[0], "first difference at height 121: only in A")
        self.assertIn("tip: A 150 %s, B 120 %s" % (h(150), h(120)), lines)
        self.assertEqual(self.compare(b, a)[0], "first difference at height 121: only in B")

    def test_coins_only_difference_names_section_without_height(self):
        a = self.write(make_rows(150))
        b = self.write(make_rows(150), sections=dict(SECTIONS, coins={"count": 5, "sha256": "00" * 32}))
        lines = self.compare(a, b)
        self.assertEqual(lines, ["sections that differ: coins"])
        self.assertEqual(self.cli(a, b)[0], 1)

    def test_token_section_difference(self):
        a = self.write(make_rows(10))
        b = self.write(make_rows(10), sections=dict(SECTIONS, tokens={"count": 1, "sha256": "dd" * 32},
                                                    tokenindex={"count": 0, "sha256": "01" * 32}))
        self.assertEqual(self.compare(a, b), ["sections that differ: tokens, tokenindex"])

    def test_section_missing_in_one_report(self):
        a = self.write(make_rows(10))
        sections = dict(SECTIONS)
        del sections["undo"]
        b = self.write(make_rows(10), sections=sections)
        self.assertEqual(self.compare(a, b), ["sections that differ: undo"])

    def test_unexpected_failure_names_its_height(self):
        rows = make_rows(150)
        fail = logscan.Failure(77, h(77), "script", TX, "1", "test-error")
        a = self.write(rows)
        b = self.write(rows, failures=[fail])
        lines = self.compare(a, b)
        self.assertEqual(lines[0], "first difference at height 77: unexpected failure in B: block=%s "
                                   "check=script tx=%s input=1 error=test-error" % (h(77), TX))
        self.assertEqual(self.cli(a, b)[0], 1)
        # The same failure in both reports is still a difference.
        self.assertEqual(self.compare(b, b)[0].split(":")[0], "first difference at height 77")

    def test_lowest_height_wins(self):
        rows = make_rows(150)
        rows[100] = rows[100]._replace(mint=0)
        fail = logscan.Failure(60, h(60), "script", TX, "0", "test-error")
        lines = self.compare(self.write(make_rows(150), failures=[fail]), self.write(rows))
        self.assertTrue(lines[0].startswith("first difference at height 60: unexpected failure in A"), lines)

    def test_expected_failure_is_identical(self):
        rows = make_rows(150)
        fails = [logscan.Failure(77, h(77), "script", TX, "1", "test-error"),
                 logscan.Failure(78, h(78), "script", "-", "-", "test-error")]
        a = self.write(rows, failures=fails)
        b = self.write(rows, failures=fails[:1])
        exp = self.expected_file("# expected\n%s script %s 1\n\n%s script - -  # trailing\n"
                                 % (h(77), TX, h(78)))
        self.assertEqual(self.compare(a, b, exp), [])
        self.assertEqual(self.cli(a, b, "--expected-failures", exp), (0, "identical\n", ""))

    def test_expected_entry_matches_without_error_text(self):
        rows = make_rows(100)
        a = self.write(rows, failures=[logscan.Failure(77, h(77), "script", TX, "1", "other text")])
        exp = self.expected_file("%s script %s 1\n" % (h(77), TX))
        self.assertEqual(self.compare(a, self.write(rows), exp), [])

    def test_expected_entry_needs_every_field(self):
        rows = make_rows(100)
        a = self.write(rows, failures=[logscan.Failure(77, h(77), "script", TX, "1", "test-error")])
        for line in ("%s script %s 2" % (h(77), TX), "%s other %s 1" % (h(77), TX),
                     "%s script %s 1" % (h(76), TX), "%s script %s 1" % (h(77), "00" * 32)):
            with self.subTest(line=line):
                self.assertNotEqual(self.compare(a, self.write(rows), self.expected_file(line + "\n")), [])

    def test_expected_entry_that_does_not_occur_is_identical(self):
        a = self.write(make_rows(150))
        b = self.write(make_rows(150))
        exp = self.expected_file("%s script %s 0\n" % (h(5), TX))
        self.assertEqual(self.compare(a, b, exp), [])
        self.assertEqual(self.cli(a, b, "--expected-failures", exp)[:2], (0, "identical\n"))

    def test_malformed_expected_line_is_an_error(self):
        a = self.write(make_rows(10))
        for text in ("%s script %s\n" % (h(1), TX), "%s script %s 0 extra\n" % (h(1), TX),
                     "nothex script %s 0\n" % TX, "%s script %s x\n" % (h(1), TX),
                     "%s script abc 0\n" % h(1)):
            with self.subTest(text=text):
                exp = self.expected_file("# header\n" + text)
                with self.assertRaisesRegex(compare.ExpectedFailuresError, "line 2"):
                    compare.load_expected(exp)
                code, out, err = self.cli(a, a, "--expected-failures", exp)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("line 2", err)

    def test_report_path_must_be_a_directory_or_report_json(self):
        a = self.write(make_rows(10))
        other = os.path.join(a, "heights.tsv.gz")
        with self.assertRaisesRegex(report.ReportError, "not a report directory or report.json: .*heights.tsv.gz"):
            report.load(other)
        code, out, err = self.cli(a, other)
        self.assertEqual(code, 2)
        self.assertIn(other, err)
        self.assertEqual(report.load(os.path.join(a, "report.json")).rows, report.load(a).rows)
        code, out, err = self.cli("report.json", a)
        self.assertEqual(code, 2)
        self.assertIn("report.json", err)

    def test_snapshot_runs(self):
        snap = {"mode": "snapshot", "snapshot": {"path": "/snapshots/s", "height": 100, "hash": h(100),
                                                 "digest": "5a" * 32},
                "block_file_check": {"blocks": 151, "not_in_index": 0, "stored_above_tip": None}}
        full = {"mode": "full", "snapshot": None,
                "block_file_check": {"blocks": 151, "not_in_index": 0, "stored_above_tip": None}}
        a = self.write(make_rows(150), fields=snap)
        b = self.write(make_rows(150), fields=snap)
        self.assertEqual(self.compare(a, b), [])
        self.assertEqual(self.cli(a, b), (0, "identical\n", ""))
        # A changed money supply above the snapshot's height.
        rows = make_rows(150)
        rows[120] = rows[120]._replace(money_supply=1)
        c = self.write(rows, fields=snap, sections=dict(SECTIONS, chain={"count": 0, "sha256": "ab" * 32}))
        lines = self.compare(a, c)
        self.assertEqual(lines[0], "first difference at height 120: moneysupply (A 1200, B 1)")
        self.assertEqual(self.cli(a, c)[0], 1)
        # A snapshot run and a full run of the same state.
        self.assertEqual(self.compare(a, self.write(make_rows(150), fields=full)), [])
        # A report written without the fields mode, snapshot and
        # block_file_check.
        old = self.write(make_rows(150), fields={"format": 1, "datadir": "/d"})
        self.assertNotIn("mode", report.load(old).report)
        self.assertEqual(self.compare(old, a), [])
        self.assertEqual(self.cli(a, old), (0, "identical\n", ""))
        # An incomplete snapshot run.
        incomplete = dict(snap, status="incomplete",
                          incomplete_reasons=["1 blocks of the block files are not in the block index"])
        d = self.write(make_rows(150), fields=incomplete)
        self.assertEqual(self.compare(a, d), ["status: A complete, B incomplete"])
        self.assertEqual(self.cli(a, d), (1, "status: A complete, B incomplete\n", ""))

    def test_report_of_a_run_killed_at_an_invalid_block_is_refused(self):
        a = self.write(make_rows(10))
        killed = os.path.join(self.tmp, "killed")
        os.makedirs(killed)
        report.write(killed, {"kind": "run", "status": "incomplete", "tip": None, "sections": {}, "digest": None,
                              "failures": 0, "kill_at_first_invalid_block": True,
                              "invalid_block": {"height": 7, "hash": h(7)}},
                     [], [])
        for args in ((a, killed), (killed, a), (killed, killed)):
            code, out, err = self.cli(*args)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("%s: killed at the first invalid block; no digest" % killed, err)
            self.assertNotIn("identical", err)
        # A run with the option and no invalid block compares as any run.
        b = self.write(make_rows(10), fields={"kill_at_first_invalid_block": True, "invalid_block": None})
        self.assertEqual(self.cli(a, b), (0, "identical\n", ""))

    def test_failures_file_that_does_not_hold_the_failures_is_refused(self):
        rows = make_rows(150)
        fails = [logscan.Failure(77, h(77), "script", TX, str(i), "test-error") for i in range(2)]
        a = self.write(rows)

        def edit(change):
            out = self.write(rows, failures=fails)
            path = os.path.join(out, "failures.tsv")
            with open(path) as f:
                lines = change(f.read().splitlines(True))
            with open(path, "w") as f:
                f.write("".join(lines))
            return out

        missing = self.write(rows, failures=fails)
        os.remove(os.path.join(missing, "failures.tsv"))
        no_number = self.write(rows, fields={"failures": None})
        for out, want in (
                (edit(lambda lines: lines[:1]), "failures.tsv has 0 rows, the report 2 failures"),
                (edit(lambda lines: lines[:-1]), "failures.tsv has 1 rows, the report 2 failures"),
                (edit(lambda lines: lines + lines[-1:]), "failures.tsv has 3 rows, the report 2 failures"),
                (missing, "failures.tsv is missing, the report has 2 failures"),
                (self.write(rows, failures=fails[:1], fields={"kind": "digest"}),
                 "failures.tsv has 1 rows, a digest has no failures"),
                (no_number, "report.json: the report of a run has no number of failures")):
            for args in ((a, out), (out, a)):
                with self.subTest(want=want, args=args):
                    self.assertEqual(self.cli(*args), (2, "", "replay: %s\n" % os.path.join(out, want)))

    def test_reports_without_failures_compare(self):
        """A run with 0 failures and no failures.tsv, a digest (which has no
        number of failures) and a run without the fields replay_validation and
        unread_failure_lines."""
        rows = make_rows(150)
        a = self.write(rows, fields={"replay_validation": True, "unread_failure_lines": 0})
        no_file = self.write(rows)
        os.remove(os.path.join(no_file, "failures.tsv"))
        digest = self.write(rows)
        rep = report.load(digest).report
        del rep["failures"]
        shutil.rmtree(digest)
        os.makedirs(digest)
        report.write(digest, dict(rep, kind="digest"), rows, [])
        for b in (no_file, digest, self.write(rows)):
            self.assertEqual(self.cli(a, b), (0, "identical\n", ""))
            self.assertEqual(self.cli(b, a), (0, "identical\n", ""))

    def test_missing_report_is_an_error(self):
        a = self.write(make_rows(10))
        code, out, err = self.cli(a, os.path.join(self.tmp, "nothing"))
        self.assertEqual(code, 2)
        self.assertIn("report.json", err)

    def test_stored_format_1_report(self):
        stored = report.load(FORMAT_1_REPORT)
        self.assertEqual((stored.report["format"], stored.report["kind"], stored.report["datadir"]),
                         (1, "digest", "/tmp/replay-fixture/datadir"))
        self.assertEqual(sorted(stored.rows), list(range(31)))
        self.assertEqual(stored.failures, [])
        datadir = os.path.join(self.tmp, "datadir")
        tu.make_mixed_datadir(datadir, heights=30)
        out = os.path.join(self.tmp, "digest")
        p = subprocess.run([sys.executable, "-I", tu.REPLAY_SCRIPT, "digest", datadir, out], stdout=subprocess.PIPE,
                           universal_newlines=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(report.load(out).rows, stored.rows)
        self.assertEqual(self.cli(FORMAT_1_REPORT, out), (0, "identical\n", ""))


if __name__ == "__main__":
    unittest.main()
