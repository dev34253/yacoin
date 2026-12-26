"""Tests of contrib/devtools/static-analysis.py.

The reports here are synthetic lines in the formats clang-tidy and cppcheck
(with the script's template) print, for files under a tree mounted at /src;
none of the paths exists.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "static-analysis.py")
TREE = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
ROOT = "/src"
PREFIX = "/src/build/docker-debian.13/depends"

OUTPUT_LINE = re.compile(r"^(clang-tidy|cppcheck) [A-Za-z0-9-]+ [0-9]+$|^(clang-tidy|cppcheck) failed$|^total [0-9]+$")
TOKEN = "zqxvwk"

# Synthetic report lines.
NULLPTR_A = "/src/src/sample_a.cpp:12:9: warning: use nullptr [modernize-use-nullptr]"
NULLPTR_B = "/src/src/sample_b.cpp:40:17: warning: use nullptr [modernize-use-nullptr]"
STRING_INIT = "/src/src/sample_a.cpp:21:17: warning: redundant string initialization [readability-redundant-string-init]"
STRING_INIT_TOKEN = ("/src/src/sample_a.cpp:23:17: warning: redundant string initialization of '%s' "
                     "[readability-redundant-string-init]" % TOKEN)
HEADER_EMPLACE = "/src/src/sample.h:30:5: warning: use emplace_back instead of push_back [modernize-use-emplace]"
EXPLICIT = ("/src/src/sample_a.cpp:7:5: style: Class 'Sample' has a constructor with 1 argument that is not explicit. "
            "[noExplicitConstructor]")
CAST = "/src/src/sample_b.cpp:55:12: style: C-style pointer casting [cstyleCast]"
BY_VALUE = ("/src/src/sample.h:18:30: performance: Function parameter 'sample' should be passed by const reference. "
            "[passedByValue]")
UNCONFIGURED = "/src/src/sample_a.cpp:60:3: style: Sample message. [sampleErrorId]"


def load_module():
    spec = importlib.util.spec_from_file_location("static_analysis", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StaticAnalysisTest(unittest.TestCase):
    def setUp(self):
        self.sa = load_module()
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def run_script(self, *args):
        result = subprocess.run([sys.executable, "-I", "-B", SCRIPT] + list(args), capture_output=True, text=True,
                                check=False)
        return result.returncode, result.stdout, result.stderr

    def reports(self, tidy=(), tidy_status="0", cppcheck=(), cppcheck_status="0", raw=None):
        """Writes the four report files (None leaves one out) and returns the directory."""
        d = tempfile.mkdtemp(dir=self.dir)
        files = {"clang-tidy.txt": tidy, "clang-tidy.status": tidy_status, "cppcheck.txt": cppcheck,
                 "cppcheck.status": cppcheck_status}
        for name, content in files.items():
            if content is None:
                continue
            if isinstance(content, str):
                content = content + "\n"
            else:
                content = "".join(line + "\n" for line in content)
            with open(os.path.join(d, name), "w", encoding="utf8") as f:
                f.write(content)
        for name, data in (raw or {}).items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        return d

    def count(self, **kwargs):
        status, out, err = self.run_script("count", "--root", ROOT, "--reports", self.reports(**kwargs))
        self.assertEqual(status, 0, err)
        return out.splitlines()

    def counts(self, lines):
        """{"<tool> <name>": count} of the count lines."""
        result = {}
        for line in lines:
            words = line.split()
            if len(words) == 3:
                result[words[0] + " " + words[1]] = int(words[2])
        return result

    def expected_names(self):
        return (["clang-tidy " + c for c in self.sa.CLANG_TIDY_CHECKS] + ["cppcheck " + i for i in self.sa.CPPCHECK_IDS] +
                ["cppcheck other-" + c for c in self.sa.CPPCHECK_CLASSES])

    def assert_well_formed(self, lines):
        for line in lines:
            self.assertRegex(line, OUTPUT_LINE)
        self.assertEqual(lines[-1], "total %d" % sum(self.counts(lines).values()))

    # count

    def test_clang_tidy_checks_counted(self):
        lines = self.count(tidy=[NULLPTR_A, NULLPTR_B, STRING_INIT, "/src/src/sample_a.cpp:12:9: note: here"])
        c = self.counts(lines)
        self.assertEqual(c["clang-tidy modernize-use-nullptr"], 2)
        self.assertEqual(c["clang-tidy readability-redundant-string-init"], 1)
        self.assertEqual(c["clang-tidy modernize-use-emplace"], 0)
        self.assertEqual(lines[-1], "total 3")
        self.assert_well_formed(lines)

    def test_header_finding_of_two_units_counts_once(self):
        lines = self.count(tidy=[HEADER_EMPLACE, NULLPTR_A, HEADER_EMPLACE])
        c = self.counts(lines)
        self.assertEqual(c["clang-tidy modernize-use-emplace"], 1)
        self.assertEqual(lines[-1], "total 2")

    def test_finding_named_by_two_checks_counts_for_each(self):
        line = "/src/src/sample_a.cpp:9:3: warning: use nullptr [modernize-use-nullptr,modernize-use-emplace]"
        c = self.counts(self.count(tidy=[line]))
        self.assertEqual(c["clang-tidy modernize-use-nullptr"], 1)
        self.assertEqual(c["clang-tidy modernize-use-emplace"], 1)

    def test_cppcheck_ids_counted(self):
        lines = self.count(cppcheck=[EXPLICIT, CAST, CAST.replace(":55:", ":56:"), BY_VALUE])
        c = self.counts(lines)
        self.assertEqual(c["cppcheck noExplicitConstructor"], 1)
        self.assertEqual(c["cppcheck cstyleCast"], 2)
        self.assertEqual(c["cppcheck passedByValue"], 1)
        self.assertEqual(c["cppcheck postfixOperator"], 0)
        self.assertEqual(lines[-1], "total 4")
        self.assert_well_formed(lines)

    def test_unconfigured_id_counts_under_its_class_unnamed(self):
        lines = self.count(cppcheck=[UNCONFIGURED, UNCONFIGURED.replace(":60:3: style: ", ":61:3: performance: ")])
        c = self.counts(lines)
        self.assertEqual(c["cppcheck other-style"], 1)
        self.assertEqual(c["cppcheck other-performance"], 1)
        self.assertEqual(c["cppcheck other-portability"], 0)
        self.assertNotIn("sampleErrorId", "\n".join(lines))

    def test_other_classes_get_no_line(self):
        lines = self.count(cppcheck=[UNCONFIGURED.replace(" style: ", " error: "),
                                     UNCONFIGURED.replace(" style: ", " warning: "),
                                     "/src/src/sample_a.cpp:0:0: information: Limiting the analysis. [sampleErrorId]"])
        self.assertEqual(lines[-1], "total 0")
        self.assertNotIn("sampleErrorId", "\n".join(lines))
        names = [line.rsplit(" ", 1)[0] for line in lines[:-1]]
        self.assertEqual(names, self.expected_names())

    def test_no_finding_gives_every_line_zero(self):
        lines = self.count()
        self.assertEqual([line.rsplit(" ", 1)[0] for line in lines[:-1]], self.expected_names())
        self.assertTrue(all(line.endswith(" 0") for line in lines))
        self.assertEqual(lines[-1], "total 0")

    def test_line_set_order(self):
        lines = self.count(tidy=["Error while processing /src/src/sample_a.cpp."], cppcheck_status="1")
        self.assertEqual(lines[:-3], [name + " 0" for name in self.expected_names()])
        self.assertEqual(lines[-3:], ["clang-tidy failed", "cppcheck failed", "total 0"])

    def test_paths_outside_the_counted_tree_are_not_counted(self):
        lines = self.count(tidy=[NULLPTR_A.replace("/src/src/", "/src/src/leveldb/"),
                                 NULLPTR_A.replace("/src/src/sample_a.cpp", "/src/src/tinyformat.h"),
                                 NULLPTR_A.replace("/src/src/", PREFIX + "/include/"),
                                 NULLPTR_A.replace("/src/src/", "/src/build/docker-debian.13/static-analysis/src/"),
                                 NULLPTR_A.replace("/src/src/", "/usr/include/"),
                                 NULLPTR_A.replace("/src/src/", "/src/build/x/../../src/")])
        self.assertEqual(self.counts(lines)["clang-tidy modernize-use-nullptr"], 1)
        self.assertEqual(lines[-1], "total 1")

    def test_cppcheck_paths_outside_the_counted_tree_are_not_counted(self):
        lines = self.count(cppcheck=[EXPLICIT.replace("/src/src/", "/src/src/leveldb/"),
                                     EXPLICIT.replace("/src/src/sample_a.cpp", "/src/src/tinyformat.h"),
                                     EXPLICIT.replace("/src/src/", PREFIX + "/include/"),
                                     EXPLICIT.replace("/src/src/", "/src/build/docker-debian.13/static-analysis/src/"),
                                     EXPLICIT])
        self.assertEqual(self.counts(lines)["cppcheck noExplicitConstructor"], 1)
        self.assertEqual(lines[-1], "total 1")

    def test_cppcheck_finding_reported_twice_counts_once(self):
        lines = self.count(cppcheck=[BY_VALUE, EXPLICIT, BY_VALUE])
        self.assertEqual(self.counts(lines)["cppcheck passedByValue"], 1)
        self.assertEqual(lines[-1], "total 2")

    def test_no_input_text_in_the_output(self):
        lines = self.count(tidy=[STRING_INIT_TOKEN, "%s: error: tool crashed" % TOKEN],
                           cppcheck=[UNCONFIGURED.replace("Sample message", TOKEN)], cppcheck_status=TOKEN)
        text = "\n".join(lines)
        for word in (TOKEN, "/src/", "sample", ":23:", "redundant string initialization"):
            self.assertNotIn(word, text)
        self.assert_well_formed(lines)

    # tool failures

    def test_crash_and_nonzero_status_give_a_failed_line(self):
        lines = self.count(tidy=[NULLPTR_A, "error: tool crashed"], tidy_status="139")
        self.assertIn("clang-tidy failed", lines)
        self.assertNotIn("cppcheck failed", lines)
        self.assertEqual(self.counts(lines)["clang-tidy modernize-use-nullptr"], 1)
        self.assert_well_formed(lines)

    def test_time_out_status_gives_a_failed_line(self):
        self.assertIn("cppcheck failed", self.count(cppcheck=[EXPLICIT], cppcheck_status="124"))

    def test_missing_report_or_status_gives_a_failed_line(self):
        self.assertIn("clang-tidy failed", self.count(tidy=None))
        self.assertIn("clang-tidy failed", self.count(tidy_status=None))
        self.assertIn("cppcheck failed", self.count(cppcheck=None))
        lines = self.count(cppcheck_status=None)
        self.assertIn("cppcheck failed", lines)
        self.assertEqual(lines[-1], "total 0")

    def test_compile_error_gives_a_failed_line_wherever_it_is(self):
        error = "%s/include/sample.h:3:10: error: 'sample.h' file not found [clang-diagnostic-error]" % PREFIX
        lines = self.count(tidy=[NULLPTR_A, error])
        self.assertIn("clang-tidy failed", lines)
        self.assertNotIn("clang-diagnostic-error", "\n".join(lines))
        self.assertIn("clang-tidy failed", self.count(tidy=["Error while processing /src/src/sample_a.cpp."]))

    def test_failure_ids_give_a_failed_line_wherever_they_are(self):
        for ident in self.sa.FAILURE_IDS:
            for path in ("/src/src/sample_a.cpp", "/src/src/leveldb/sample.cpp"):
                lines = self.count(cppcheck=["%s:4:1: error: syntax error [%s]" % (path, ident)])
                self.assertIn("cppcheck failed", lines, (ident, path))
                self.assertEqual(lines[-1], "total 0")
                self.assertNotIn(ident, "\n".join(lines))

    def test_invalid_utf8_in_a_report(self):
        status, out, err = self.run_script("count", "--root", ROOT, "--reports", self.reports(
            tidy=None, raw={"clang-tidy.txt": b"/src/src/sample_a.cpp:5:1: warning: use \xff\xfe [modernize-use-nullptr]\n"
                            + (NULLPTR_B + "\n").encode()}))
        self.assertEqual(status, 0, err)
        lines = out.splitlines()
        self.assertEqual(self.counts(lines)["clang-tidy modernize-use-nullptr"], 2)
        self.assert_well_formed(lines)

    def test_bad_arguments_exit_2(self):
        self.assertEqual(self.run_script("count", "--root", ROOT)[0], 2)
        self.assertEqual(self.run_script("no-such-command")[0], 2)

    # configuration

    def test_exclusion_list(self):
        self.assertEqual(tuple(self.sa.EXCLUDED), ("src/leveldb/", "src/secp256k1/", "src/univalue/", "src/crypto/ctaes/",
                                                   "src/scrypt-jane/", "src/tinyformat.h"))

    def test_clang_tidy_checks_are_those_of_the_tree(self):
        with open(os.path.join(TREE, ".clang-tidy"), encoding="utf8") as f:
            text = f.read()
        checks = re.search(r"^Checks: '([^']*)'", text, re.M).group(1)
        names = [n.strip() for n in checks.replace("\n", "").split(",") if n.strip()]
        self.assertEqual(names[0], "-*")
        self.assertFalse([n for n in names[1:] if "*" in n or n.startswith("-")])
        self.assertEqual(names[1:], list(self.sa.CLANG_TIDY_CHECKS))

    def test_header_filter(self):
        status, out, err = self.run_script("header-filter", "--root", ROOT)
        self.assertEqual(status, 0, err)
        regex = re.compile(out.strip())
        for entry in self.sa.EXCLUDED:
            path = "/src/" + entry + ("sample.h" if entry.endswith("/") else "")
            self.assertTrue(regex.search(path), path)
        for path in ("/src/src/sample.h", "/src/src/crypto/sample.h", "/src/src/tinyformat.h.sample"):
            self.assertFalse(regex.search(path), path)

    def test_cppcheck_options(self):
        status, out, err = self.run_script("cppcheck-options", "--root", ROOT)
        self.assertEqual(status, 0, err)
        options = out.splitlines()
        self.assertIn("--enable=style,performance,portability", options)
        self.assertIn("--library=/src/contrib/devtools/cppcheck-boost.cfg", options)
        self.assertIn("--performance-valueflow-max-iterations=2", options)
        self.assertIn("--template={file}:{line}:{column}: {severity}: {message} [{id}]", options)
        self.assertFalse([o for o in options if o.startswith("--suppress")])

    def test_cppcheck_cfg_is_xml(self):
        import xml.etree.ElementTree as ET
        root = ET.parse(os.path.join(TREE, "contrib", "devtools", "cppcheck-boost.cfg")).getroot()
        self.assertEqual(root.tag, "def")
        self.assertTrue(root.findall("define"))

    # database

    def entry(self, path, *extra):
        return {"directory": "/src/build/docker-debian.13/static-analysis/src", "file": path,
                "arguments": ["/usr/bin/g++", "-I.", "-I../src/config", "-I%s/include" % PREFIX,
                              "-I%s/share/../include/" % PREFIX, "-I/src/src", *extra, "-c", "-o", "x.o", path]}

    def test_database(self):
        entries = [self.entry("/src/src/sample_a.cpp"), self.entry("../../../../src/sample_b.cpp"),
                   self.entry("/src/src/sample.S"), self.entry("/src/src/leveldb/sample.cpp"),
                   self.entry("/src/src/secp256k1/sample.c"), self.entry("/src/src/univalue/sample.cpp"),
                   self.entry("/src/src/crypto/ctaes/sample.c"), self.entry("/src/src/scrypt-jane/sample.c"),
                   self.entry("/src/other/sample.cpp"), self.entry("/src/build/docker-debian.13/sample.cpp")]
        source = os.path.join(self.dir, "compile_commands.json")
        with open(source, "w", encoding="utf8") as f:
            json.dump(entries, f)
        out_dir = os.path.join(self.dir, "out")
        status, out, err = self.run_script("database", "--root", ROOT, "--depends-prefix", PREFIX, source, out_dir)
        self.assertEqual(status, 0, err)
        self.assertEqual(out.split(), ["3", "10"])
        with open(os.path.join(out_dir, "clang-tidy", "compile_commands.json"), encoding="utf8") as f:
            tidy = json.load(f)
        with open(os.path.join(out_dir, "cppcheck", "compile_commands.json"), encoding="utf8") as f:
            cppcheck = json.load(f)
        self.assertEqual([e["file"] for e in tidy], ["/src/src/sample_a.cpp", "../../../../src/sample_b.cpp",
                                                     "/src/src/sample.S"])
        self.assertEqual(tidy, entries[:3])
        self.assertEqual([e["file"] for e in cppcheck], [e["file"] for e in tidy])
        for e in cppcheck:
            self.assertEqual(e["arguments"], ["/usr/bin/g++", "-I.", "-I../src/config", "-I/src/src", "-c", "-o", "x.o",
                                              e["file"]])

    def test_database_with_command_strings(self):
        entry = {"directory": "/src/build/docker-debian.13/static-analysis/src", "file": "/src/src/sample_a.cpp",
                 "command": "/usr/bin/g++ -I%s/include -I/src/src -c /src/src/sample_a.cpp" % PREFIX}
        source = os.path.join(self.dir, "compile_commands.json")
        with open(source, "w", encoding="utf8") as f:
            json.dump([entry], f)
        status, out, err = self.run_script("database", "--root", ROOT, "--depends-prefix", PREFIX, source,
                                           os.path.join(self.dir, "out"))
        self.assertEqual(status, 0, err)
        with open(os.path.join(self.dir, "out", "cppcheck", "compile_commands.json"), encoding="utf8") as f:
            self.assertEqual(json.load(f)[0]["arguments"], ["/usr/bin/g++", "-I/src/src", "-c", "/src/src/sample_a.cpp"])

    def test_system_include_paths(self):
        """-isystem is treated as -I is, in one word with its path or in two."""
        kept = ["-isystem/usr/local/include", "-isystem", "/usr/share/sample/include", "-I", "/src/src"]
        entry = self.entry("/src/src/sample_a.cpp", "-isystem%s/share/../include" % PREFIX, *kept, "-isystem",
                           "%s/include/sample" % PREFIX, "-I", "%s/include" % PREFIX)
        source = os.path.join(self.dir, "compile_commands.json")
        with open(source, "w", encoding="utf8") as f:
            json.dump([entry], f)
        status, _, err = self.run_script("database", "--root", ROOT, "--depends-prefix", PREFIX, source,
                                         os.path.join(self.dir, "out"))
        self.assertEqual(status, 0, err)
        with open(os.path.join(self.dir, "out", "cppcheck", "compile_commands.json"), encoding="utf8") as f:
            self.assertEqual(json.load(f)[0]["arguments"], ["/usr/bin/g++", "-I.", "-I../src/config", "-I/src/src", *kept,
                                                            "-c", "-o", "x.o", "/src/src/sample_a.cpp"])

    def test_database_unreadable_exits_2(self):
        source = os.path.join(self.dir, "compile_commands.json")
        with open(source, "w", encoding="utf8") as f:
            f.write("{")
        status, _, err = self.run_script("database", "--root", ROOT, "--depends-prefix", PREFIX, source,
                                         os.path.join(self.dir, "out"))
        self.assertEqual(status, 2)
        self.assertIn("error: ", err)


if __name__ == "__main__":
    unittest.main()
