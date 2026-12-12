"""Tests of contrib/devtools/format-changed-lines.py.

The pure functions are called directly; main() runs as a program against a
stub clang-format (a Python script that prints a configured --dump-config
and replacements XML), so no clang-format is needed.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "format-changed-lines.py")

DUMP = "---\nLanguage:        Cpp\nSortIncludes:    CaseSensitive\nSortUsingDeclarations: LexicographicNumeric\nTabWidth: 8\n...\n"
EMPTY_XML = "<?xml version='1.0'?>\n<replacements xml:space='preserve' incomplete_format='false'>\n</replacements>\n"

STUB = r'''
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
conf = json.load(open(os.path.join(here, "stub.json")))
args = sys.argv[1:]
style = [a for a in args if a.startswith("-style=file:")]
with open(os.path.join(here, "stub.log"), "a") as log:
    log.write(json.dumps({"args": args, "style": open(style[0][12:]).read() if style else None}) + "\n")
if "--dump-config" in args:
    sys.stdout.write(conf["dump"])
    sys.exit(conf.get("dump_status", 0))
sys.stdout.write(conf["xml"].get(args[-1], conf.get("default_xml", "")))
sys.exit(conf.get("status", 0))
'''

_module = None


def fcl():
    global _module
    if _module is None:
        spec = importlib.util.spec_from_file_location("format_changed_lines", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _module = module
    return _module


def xml(*replacements, incomplete="false"):
    body = "".join("<replacement offset='%d' length='%d'>%s</replacement>\n" % r for r in replacements)
    return ("<?xml version='1.0'?>\n<replacements xml:space='preserve' incomplete_format='%s'>\n%s</replacements>\n"
            % (incomplete, body))


def diff(name, *hunks):
    """A -U0 diff of one file; a hunk is (old start, old lines, new start, new lines)."""
    out = "diff --git a/%s b/%s\nindex 1111111..2222222 100644\n--- a/%s\n+++ b/%s\n" % (name, name, name, name)
    for old_start, old, new_start, new in hunks:
        out += "@@ -%d,%d +%d,%d @@\n" % (old_start, len(old), new_start, len(new))
        out += "".join("-%s\n" % line for line in old) + "".join("+%s\n" % line for line in new)
    return out


class ParseDiffTest(unittest.TestCase):
    def test_added_runs_ranges_and_deleted_runs(self):
        files, deleted = fcl().parse_diff(diff("a.cpp", (2, ["int a=1;"], 2, ["int a = 1;"]),
                                               (5, ["x();"], 4, []), (9, [], 8, ["y();", "z();"])).encode())
        self.assertEqual(files, {"a.cpp": [(2, [b"int a = 1;"]), (8, [b"y();", b"z();"])]})
        self.assertEqual(fcl().added_ranges(files["a.cpp"]), [(2, 2), (8, 9)])
        self.assertEqual(deleted, [[b"int a=1;"], [b"x();"]])

    def test_a_count_of_one_may_be_left_out(self):
        text = "--- a/a.cpp\n+++ b/a.cpp\n@@ -3 +3 @@\n-x();\n+y();\n"
        self.assertEqual(fcl().parse_diff(text.encode())[0], {"a.cpp": [(3, [b"y();"])]})

    def test_a_deleted_file_has_no_added_lines(self):
        text = "diff --git a/a.cpp b/a.cpp\ndeleted file mode 100644\n--- a/a.cpp\n+++ /dev/null\n@@ -1 +0,0 @@\n-x();\n"
        self.assertEqual(fcl().parse_diff(text.encode()), ({}, [[b"x();"]]))

    def test_every_target_header_sets_the_name(self):
        text = diff("a.cpp", (1, [], 1, ["a();"])) + diff("b.h", (1, [], 1, ["b();"]))
        self.assertEqual(list(fcl().parse_diff(text.encode())[0]), ["a.cpp", "b.h"])

    def test_a_name_with_a_space_drops_the_tab_git_appends(self):
        text = "--- /dev/null\n+++ b/s p.cpp\t\n@@ -0,0 +1 @@\n+int a = 1;\n"
        self.assertEqual(fcl().parse_diff(text.encode())[0], {"s p.cpp": [(1, [b"int a = 1;"])]})

    def test_header_like_lines_inside_a_hunk_are_content(self):
        text = "--- a/a.cpp\n+++ b/a.cpp\n@@ -1,2 +1,2 @@\n--- x;\n-@@ y;\n+++ x;\n+@@ y;\n"
        files, deleted = fcl().parse_diff(text.encode())
        self.assertEqual(files, {"a.cpp": [(1, [b"++ x;", b"@@ y;"])]})
        self.assertEqual(deleted, [[b"-- x;", b"@@ y;"]])

    def test_the_no_newline_marker_is_skipped(self):
        text = "--- a/a.cpp\n+++ b/a.cpp\n@@ -1 +1 @@\n-x();\n\\ No newline at end of file\n+y();\n"
        self.assertEqual(fcl().parse_diff(text.encode())[0], {"a.cpp": [(1, [b"y();"])]})

    def test_lines_split_only_at_newlines(self):
        text = b"--- a/a.cpp\n+++ b/a.cpp\n@@ -0,0 +1 @@\n+int a;\x0c // b\r\n"
        self.assertEqual(fcl().parse_diff(text)[0], {"a.cpp": [(1, [b"int a;\x0c // b\r"])]})

    def test_unparsable_lines_are_errors(self):
        for text in ("--- a/a.cpp\n+++ c/a.cpp\n",
                     "--- a/a.cpp\n+++ b/a.cpp\n@@ -1 +x @@\n",
                     "--- a/a.cpp\n+++ b/a.cpp\n@@ -1 +1 @@\n x();\n",
                     "--- a/a.cpp\n+++ b/a.cpp\n@@ -1,2 +1 @@\n-x();\n"):
            with self.subTest(text=text), self.assertRaises(fcl().Error):
                fcl().parse_diff(text.encode())


class MovedLinesTest(unittest.TestCase):
    def moved(self, runs, deleted):
        return fcl().moved_lines([(start, [line.encode() for line in lines]) for start, lines in runs],
                                 [[line.encode() for line in run] for run in deleted])

    def test_a_block_moved_unchanged_counts_as_moved(self):
        block = ["int  first_value=1;", "int  second_value=2;"]
        self.assertEqual(self.moved([(7, block)], [block]), {7, 8})

    def test_a_block_with_fewer_than_twenty_alphanumerics_does_not(self):
        self.assertEqual(self.moved([(3, ["    }"])], [["    void g()", "    {", "        x();", "    }"]]), set())
        self.assertEqual(self.moved([(3, ["int  a=1;", "int  b=2;"])], [["int  a=1;", "int  b=2;"]]), set())

    def test_only_lines_in_the_same_order_count(self):
        a, b = "int  value_one=1;", "int  value_two=2;"
        self.assertEqual(self.moved([(1, [b, a])], [[a, b]]), set())
        self.assertEqual(self.moved([(1, ["x();", a, b])], [[a, b, "y();"]]), {2, 3})

    def test_whitespace_only_lines_never_count_as_moved(self):
        block = ["int  first_value=1;", "", "    ", "int  second_value=2;"]
        self.assertEqual(self.moved([(4, block)], [block]), {4, 7})

    def test_each_deleted_line_counts_for_one_added_line(self):
        block = [line.encode() for line in ("int  first_value=1;", "int  second_value=2;")]
        used = set()
        self.assertEqual(fcl().moved_lines([(1, block), (5, block)], [block], used), {1, 2})
        self.assertEqual(used, {(0, 0), (0, 1)})
        self.assertEqual(fcl().moved_lines([(9, block)], [block], used), set())

    def test_the_deleted_run_may_come_from_another_file(self):
        block = ["int  first_value=1;", "int  second_value=2;"]
        self.assertEqual(self.moved([(1, block)], [["x();"], block]), {1, 2})


class LinesCountedTest(unittest.TestCase):
    def counted(self, data, old, new, at=None):
        offset = data.index(old) if at is None else at
        return fcl().lines_counted(data, fcl().line_spans(data), offset, len(old), new)

    def test_without_a_newline_the_line_holding_the_offset(self):
        self.assertEqual(self.counted(b"a;\nint x=1;\n", b"", b" ", at=8), {2})
        self.assertEqual(self.counted(b"  int n = 1;\nint m = 2;\n", b"  ", b""), {1})
        self.assertEqual(self.counted(b"int n = 1;\n", b"", b"  ", at=0), {1})
        self.assertEqual(self.counted(b"a;\nb;\n", b"", b"  ", at=3), {2})
        self.assertEqual(self.counted(b"a;\nint  x;\n", b"  ", b" "), {2})
        self.assertEqual(self.counted(b"a;\nb;\n", b"\n", b"\n"), set())

    def test_trailing_whitespace_counts_against_its_own_line(self):
        self.assertEqual(self.counted(b"a;   \nb;\n", b"   \n", b"\n"), {1})

    def test_indentation_counts_against_the_line_after_the_newline(self):
        self.assertEqual(self.counted(b"{\n  b;\n}\n", b"\n  ", b"\n    "), {2})

    def test_an_inserted_empty_line_counts_against_the_line_after_it(self):
        self.assertEqual(self.counted(b"a;\nprivate:\n", b"\n", b"\n\n"), {2})

    def test_a_whitespace_only_inner_line_counts(self):
        self.assertEqual(self.counted(b"a();\n    \n    b();\n", b"\n    \n    ", b"\n\n    "), {2})

    def test_a_removed_empty_line_counts_the_inner_lines_and_the_last(self):
        data = b"    x();\n\n\n\n    y();\n"
        self.assertEqual(self.counted(data, b"\n\n\n\n    ", b"\n\n\n    "), {2, 3, 4, 5})

    def test_a_join_counts_both_end_lines(self):
        self.assertEqual(self.counted(b"a(1,\n    2);\n", b"\n    ", b" "), {1, 2})
        self.assertEqual(self.counted(b"a(1,\n2);\n", b"\n", b""), {1, 2})

    def test_carriage_returns_stay_in_their_part(self):
        self.assertEqual(self.counted(b"{\r\n  b;\r\n}\r\n", b"\r\n  ", b"\r\n    "), {2})


class RequiredTextTest(unittest.TestCase):
    def required(self, data, old, new, lines):
        return fcl().required_text(data, fcl().line_spans(data), data.index(old), len(old), new, lines)

    def test_only_the_parts_of_required_lines_change(self):
        data = b"a;   \n  b;\n"
        self.assertEqual(self.required(data, b"   \n  ", b"\n    ", {2}), b"   \n    ")
        self.assertEqual(self.required(data, b"   \n  ", b"\n    ", {1}), b"\n  ")
        self.assertEqual(self.required(data, b"   \n  ", b"\n    ", set()), b"   \n  ")

    def test_a_changed_newline_count_changes_the_tail_as_a_whole(self):
        data = b"    x();\n\n\n\n    y();\n"
        self.assertEqual(self.required(data, b"\n\n\n\n    ", b"\n\n\n    ", {3}), b"\n\n\n    ")
        self.assertEqual(self.required(data, b"\n\n\n\n    ", b"\n\n\n    ", {1}), b"\n\n\n\n    ")

    def test_a_join_changes_only_when_one_of_its_lines_is_required(self):
        data = b"a(1,\n    2);\n"
        self.assertEqual(self.required(data, b"\n    ", b" ", {2}), b" ")
        self.assertEqual(self.required(data, b"\n    ", b" ", {3}), b"\n    ")


class DeriveStyleTest(unittest.TestCase):
    def test_both_sort_keys_are_never(self):
        derived = fcl().derive_style(DUMP)
        self.assertIn("\nSortIncludes: Never\n", derived)
        self.assertIn("\nSortUsingDeclarations: Never\n", derived)
        self.assertEqual(derived.replace("SortIncludes: Never", "SortIncludes:    CaseSensitive")
                         .replace("SortUsingDeclarations: Never", "SortUsingDeclarations: LexicographicNumeric"), DUMP)

    def test_a_missing_or_repeated_key_is_an_error(self):
        for dump in (DUMP.replace("SortIncludes:    CaseSensitive\n", ""), DUMP + "SortUsingDeclarations: Never\n"):
            with self.subTest(dump=dump), self.assertRaises(fcl().Error):
                fcl().derive_style(dump)


class MainTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.tree = os.path.join(self.dir, "tree")
        os.makedirs(self.tree)
        self.stub = os.path.join(self.dir, "clang-format")
        with open(self.stub, "w") as f:
            f.write("#!%s\n%s" % (sys.executable, STUB))
        os.chmod(self.stub, 0o755)
        self.write("style", b"Language: Cpp\n")
        self.configure(xml={})

    def configure(self, **conf):
        conf.setdefault("dump", DUMP)
        with open(os.path.join(self.dir, "stub.json"), "w") as f:
            json.dump(conf, f)

    def write(self, name, text):
        with open(os.path.join(self.tree, name), "wb") as f:
            f.write(text)

    def run_main(self, text, *args):
        out = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "-binary", self.stub, "-style-file", "style",
                              "-note-heading", "NOTE  heading"] + list(args),
                             input=text.encode(), capture_output=True, cwd=self.tree)
        return out.returncode, out.stdout.decode(), out.stderr.decode()

    def calls(self):
        with open(os.path.join(self.dir, "stub.log")) as f:
            return [json.loads(line) for line in f]

    def test_a_formatted_change_passes_with_the_derived_style_and_its_ranges(self):
        self.write("a.cpp", b"int  a=1;\nint b = 2;\n")
        self.configure(xml={"a.cpp": EMPTY_XML})
        status, out, err = self.run_main(diff("a.cpp", (2, ["int b=2;"], 2, ["int b = 2;"])))
        self.assertEqual((status, out, err), (0, "", ""))
        dump, check = self.calls()
        self.assertEqual(dump["args"], ["-style=file:style", "--dump-config"])
        self.assertIn("\nSortIncludes: Never\n", check["style"])
        self.assertEqual(check["args"][1:], ["--output-replacements-xml", "--lines", "2:2", "a.cpp"])

    def test_a_required_replacement_fails_and_the_rest_is_a_note(self):
        self.write("a.cpp", b"int  a=1;\nint b=2;\n")
        self.configure(xml={"a.cpp": xml((3, 2, " "), (15, 0, " "), (16, 0, " "))})
        status, out, err = self.run_main(diff("a.cpp", (2, ["int b = 4;"], 2, ["int b=2;"])))
        self.assertEqual((status, err), (1, ""))
        self.assertEqual(out, "a.cpp:2: int b=2;\n"
                         "--- a.cpp\t(as checked)\n+++ a.cpp\t(required)\n@@ -1,2 +1,2 @@\n int  a=1;\n-int b=2;\n+int b = 2;\n"
                         "NOTE  heading\n"
                         "--- a.cpp\t(required)\n+++ a.cpp\t(not required)\n@@ -1,2 +1,2 @@\n-int  a=1;\n+int a=1;\n int b = 2;\n")

    def test_the_required_diff_keeps_the_parts_of_other_lines(self):
        self.write("a.cpp", b"int a = 1;   \n  int b = 2;\n")
        self.configure(xml={"a.cpp": xml((10, 6, "&#10;"))})
        status, out, err = self.run_main(diff("a.cpp", (2, ["int c = 3;"], 2, ["  int b = 2;"])))
        self.assertEqual((status, err), (1, ""))
        self.assertEqual(out, "a.cpp:2:   int b = 2;\n"
                         "--- a.cpp\t(as checked)\n+++ a.cpp\t(required)\n@@ -1,2 +1,2 @@\n int a = 1;   \n-  int b = 2;\n+int b = 2;\n"
                         "NOTE  heading\n"
                         "--- a.cpp\t(required)\n+++ a.cpp\t(not required)\n@@ -1,2 +1,2 @@\n-int a = 1;   \n+int a = 1;\n int b = 2;\n")

    def test_replacements_on_moved_lines_are_not_required(self):
        block = ["int  first_value=1;", "int  second_value=2;"]
        self.write("a.cpp", b"int c = 3;\nint  first_value=1;\nint  second_value=2;\n")
        self.configure(xml={"a.cpp": xml((15, 2, " "))})
        text = diff("a.cpp", (1, block, 0, []), (4, [], 2, block))
        self.assertEqual(self.run_main(text), (0, "", ""))

    def test_tool_errors_give_status_two(self):
        self.write("a.cpp", b"int b=2;\n")
        text = diff("a.cpp", (1, ["int b = 2;"], 1, ["int b=2;"]))
        cases = {"incomplete_format": dict(xml={"a.cpp": xml((5, 0, " "), incomplete="true")}),
                 "status 1": dict(xml={"a.cpp": EMPTY_XML}, status=1),
                 "--dump-config": dict(xml={}, dump_status=1),
                 "SortIncludes": dict(xml={}, dump=DUMP.replace("SortIncludes:    CaseSensitive\n", "")),
                 "not well-formed": dict(xml={"a.cpp": "<replacements"})}
        for want, conf in cases.items():
            with self.subTest(want=want):
                self.configure(**conf)
                status, out, err = self.run_main(text)
                self.assertEqual((status, out), (2, ""))
                self.assertIn(want, err)

    def test_input_errors_give_status_two(self):
        self.configure(xml={"a.cpp": EMPTY_XML, "b.cpp": EMPTY_XML})
        self.write("b.cpp", b"int b = 2;\n")
        for text, want in ((diff("a.cpp", (1, [], 1, ["x();"])), "a.cpp"),
                           (diff("b.cpp", (1, [], 2, ["x();"])), "b.cpp"),
                           ("--- a/a.cpp\n+++ c/a.cpp\n", "cannot parse")):
            with self.subTest(want=want):
                status, out, err = self.run_main(text)
                self.assertEqual((status, out), (2, ""))
                self.assertIn(want, err)

    def test_files_lists_the_files_with_added_lines(self):
        text = diff("a.cpp", (1, ["x();"], 0, [])) + diff("s p.h", (1, [], 1, ["y();"]))
        out = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "-files"], input=text.encode(), capture_output=True)
        self.assertEqual((out.returncode, out.stdout.decode()), (0, "s p.h\n"))


if __name__ == "__main__":
    unittest.main()
