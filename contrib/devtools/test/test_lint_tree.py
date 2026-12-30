"""Tests of contrib/devtools/lint-tree.py.

Each test builds a small git work tree in a temporary directory (git runs
only there) and runs the script's main() on it. The ruff output lines are in
the format ruff 0.17.5 prints with --output-format concise.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "lint-tree.py")

ALLOW = "contrib/devtools/lint-allow.txt"
ALLOW_HEADER = "# One exception per line: file and rule. An entry whose file does not exist fails the lint step.\n"
RUFF_CONFIG = 'target-version = "py310"\n\n[lint]\nselect = ["F401", "F821"]\n'
WIDGET = "src/example/widget.h"
WIDGET_GUARD = "BITCOIN_EXAMPLE_WIDGET_H"
WANT_WIDGET = "want BITCOIN_EXAMPLE_WIDGET_H or YACOIN_EXAMPLE_WIDGET_H"
NOT_NEEDED = "not needed (the rule reports nothing for this file)"
VENDORED = ("src/leveldb/", "src/secp256k1/", "src/univalue/", "src/crypto/ctaes/", "src/scrypt-jane/")
ATTRIBUTION = "doc/assets-attribution.txt"
# The attribution list of every tree the helper makes, with the files it names.
DEFAULT_ATTRIBUTION = ("Files: lib/example/\nCopyright: Example Author\nLicense: MIT\n"
                       "License text: lib/example/LICENSE\n")
DEFAULT_ATTRIBUTION_FILES = {"lib/example/example.c": "int f(void);\n", "lib/example/LICENSE": "License text.\n"}
INIT = "src/init.cpp"
PAGE = "contrib/debian/manpages/example.1"
COPYRIGHT = "contrib/debian/copyright"
CONTROL = "contrib/debian/control"
# The files the check of contrib/debian/ reads, in every tree the helper makes.
DEBIAN_FILES = {INIT: 'InitWarning(_("Unsupported argument -nosuchoption ignored."));\n',
                PAGE: ".TP\n\\fB\\-example=\\fR<n>\nAn example\n",
                COPYRIGHT: "Files: *\nCopyright: Example Author\nLicense: Expat\n",
                CONTROL: "Source: example\nBuild-Depends: debhelper,\n qtbase5-dev\n"}

_module = None


def lint():
    global _module
    if _module is None:
        spec = importlib.util.spec_from_file_location("lint_tree", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _module = module
    return _module


def guarded(name, body="", define=None):
    return "#ifndef %s\n#define %s\n%s#endif // %s\n" % (name, define or name, body, name)


def git_env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(HOME=home, GIT_CONFIG_NOSYSTEM="1")
    return env


class LintTreeTest(unittest.TestCase):
    def tree(self, files, allow=(), boost=0, untracked=None, config=RUFF_CONFIG, attribution=DEFAULT_ATTRIBUTION):
        """A git work tree with files (path: text, None: no such file), the allow file's entries,
        the recorded Boost value, the ruff configuration and the attribution
        list (the default one with the files it names); untracked files are
        written after git add."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        data = {ALLOW: ALLOW_HEADER + "".join(line + "\n" for line in allow),
                "contrib/devtools/lint-counts.json": json.dumps({"boost-includes": boost}) + "\n", **DEBIAN_FILES}
        if config is not None:
            data["contrib/devtools/lint-ruff.toml"] = config
        if attribution == DEFAULT_ATTRIBUTION:
            data.update(DEFAULT_ATTRIBUTION_FILES)
        if attribution is not None:
            data[ATTRIBUTION] = attribution
        data.update(files)
        for path, text in data.items():
            if text is not None:
                self.write(root, path, text)
        env = git_env(root)
        subprocess.run(["git", "-C", root, "init", "-q"], check=True, env=env)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True, env=env)
        for path, text in (untracked or {}).items():
            self.write(root, path, text)
        return root

    def write(self, root, path, text):
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf8") as f:
            f.write(text)

    def run_lint(self, root, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = lint().main(["--root", root] + list(args))
        return status, out.getvalue().splitlines()

    def check(self, files, **kwargs):
        return self.run_lint(self.tree(files, **kwargs), "check")

    def fails(self, lines):
        return [line[5:] for line in lines if line.startswith("FAIL ")]

    def assert_only_fail(self, result, text):
        status, lines = result
        self.assertEqual(status, 1, lines)
        self.assertEqual(self.fails(lines), [text])

    def assert_clean(self, result):
        status, lines = result
        self.assertEqual((status, self.fails(lines)), (0, []), lines)


class IncludeGuardTest(LintTreeTest):
    def test_bitcoin_prefix_passes(self):
        status, lines = self.check({WIDGET: guarded(WIDGET_GUARD)})
        self.assert_clean((status, lines))
        self.assertIn("PASS include guards in the path form in 1 headers under src/ (0 in the allow file)", lines)

    def test_yacoin_prefix_passes(self):
        self.assert_clean(self.check({"src/sample.h": guarded("YACOIN_SAMPLE_H")}))

    def test_define_with_a_value_passes(self):
        self.assert_clean(self.check({WIDGET: "#ifndef %s\n#define %s 1\n#endif\n" % (WIDGET_GUARD, WIDGET_GUARD)}))

    def test_guard_after_a_cplusplus_check_passes(self):
        text = "#ifndef __cplusplus\n#error This header needs C++\n#endif\n\n" + guarded(WIDGET_GUARD)
        self.assert_clean(self.check({WIDGET: text}))

    def test_comments_before_the_guard_pass(self):
        text = "// Copyright\n/* #ifndef OTHER_H\n   #define OTHER_H */\n" + guarded(WIDGET_GUARD)
        self.assert_clean(self.check({WIDGET: text}))

    def test_other_characters_of_the_path_become_underscores(self):
        self.assert_clean(self.check({"src/example/wide-widget.h": guarded("BITCOIN_EXAMPLE_WIDE_WIDGET_H")}))

    def test_wrong_path_part_fails(self):
        self.assert_only_fail(self.check({WIDGET: guarded("BITCOIN_EXAMPLE_GADGET_H")}),
                              "%s: include guard BITCOIN_EXAMPLE_GADGET_H, %s" % (WIDGET, WANT_WIDGET))

    def test_other_prefix_fails(self):
        self.assert_only_fail(self.check({WIDGET: guarded("PROJECT_EXAMPLE_WIDGET_H")}),
                              "%s: include guard PROJECT_EXAMPLE_WIDGET_H, %s" % (WIDGET, WANT_WIDGET))

    def test_underscores_around_the_name_fail(self):
        self.assert_only_fail(self.check({WIDGET: guarded("_BITCOIN_EXAMPLE_WIDGET_H_")}),
                              "%s: include guard _BITCOIN_EXAMPLE_WIDGET_H_, %s" % (WIDGET, WANT_WIDGET))

    def test_missing_guard_fails(self):
        self.assert_only_fail(self.check({WIDGET: "int f();\n"}), "%s: no include guard, %s" % (WIDGET, WANT_WIDGET))

    def test_ifndef_and_define_of_different_names_fail(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD, define="BITCOIN_EXAMPLE_GADGET_H")}),
                              "%s: no include guard, %s" % (WIDGET, WANT_WIDGET))

    def test_pragma_once_alone_fails(self):
        self.assert_only_fail(self.check({WIDGET: "#pragma once\nint f();\n"}),
                              "%s: no include guard, %s" % (WIDGET, WANT_WIDGET))

    def test_include_before_the_guard_fails(self):
        self.assert_only_fail(self.check({WIDGET: "#include <string>\n" + guarded(WIDGET_GUARD)}),
                              "%s: no include guard, %s" % (WIDGET, WANT_WIDGET))

    def test_two_headers_with_one_guard_fail_naming_both(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD), "src/example_widget.h": guarded(WIDGET_GUARD)}),
                              "include guard %s in more than one header: %s src/example_widget.h" % (WIDGET_GUARD, WIDGET))

    def test_vendored_headers_and_tinyformat_are_skipped(self):
        files = {d + "example.h": "int f();\n" for d in VENDORED}
        files["src/tinyformat.h"] = "int g();\n"
        files[WIDGET] = guarded(WIDGET_GUARD)
        status, lines = self.check(files)
        self.assert_clean((status, lines))
        self.assertIn("PASS include guards in the path form in 1 headers under src/ (0 in the allow file)", lines)

    def test_header_with_an_allow_entry_is_skipped(self):
        status, lines = self.check({WIDGET: guarded("EXAMPLE_H")}, allow=[WIDGET + " include-guard"])
        self.assert_clean((status, lines))
        self.assertIn("PASS include guards in the path form in 1 headers under src/ (1 in the allow file)", lines)

    def test_untracked_header_is_not_checked(self):
        self.assert_clean(self.check({WIDGET: guarded(WIDGET_GUARD)}, untracked={"src/example/gadget.h": "int f();\n"}))

    def test_tracked_header_missing_from_the_work_tree_fails(self):
        root = self.tree({WIDGET: guarded(WIDGET_GUARD), "src/example/gadget.h": guarded("BITCOIN_EXAMPLE_GADGET_H")})
        os.remove(os.path.join(root, "src/example/gadget.h"))
        self.assert_only_fail(self.run_lint(root, "check"),
                              "src/example/gadget.h: tracked by git but missing from the work tree")


class UsingNamespaceTest(LintTreeTest):
    def test_in_a_header_fails_with_file_and_line(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD, "\nusing namespace std;\n")}),
                              "%s:4: using namespace in a header" % WIDGET)

    def test_in_a_cpp_file_passes(self):
        self.assert_clean(self.check({WIDGET: guarded(WIDGET_GUARD), "src/example/widget.cpp": "using namespace std;\n"}))

    def test_in_comments_and_strings_of_a_header_passes(self):
        body = ('// using namespace std;\n/* a comment\n   using namespace std;\n*/\n'
                'const char* s = "using namespace std;";\n')
        status, lines = self.check({WIDGET: guarded(WIDGET_GUARD, body)})
        self.assert_clean((status, lines))
        self.assertIn("PASS no using namespace in 1 headers under src/", lines)

    def test_unclosed_quote_ends_at_the_end_of_its_line(self):
        text = "#ifndef __cplusplus\n#error This header isn't for C\n#endif\n" + guarded(WIDGET_GUARD, "using namespace std;\n")
        self.assert_only_fail(self.check({WIDGET: text}), "%s:6: using namespace in a header" % WIDGET)

    def test_header_with_an_allow_entry_is_skipped(self):
        self.assert_clean(self.check({WIDGET: guarded(WIDGET_GUARD, "using namespace std;\n")},
                                     allow=[WIDGET + " using-namespace"]))


class BoostTest(LintTreeTest):
    def files(self, n):
        return {WIDGET: guarded(WIDGET_GUARD),
                "src/example/widget.cpp": "".join("#include <boost/example%d.hpp>\n" % i for i in range(n))}

    def test_count_equal_to_the_recorded_value_passes(self):
        status, lines = self.check(self.files(2), boost=2)
        self.assert_clean((status, lines))
        self.assertIn("PASS 2 Boost includes under src/ (recorded 2)", lines)

    def test_one_more_fails(self):
        self.assert_only_fail(self.check(self.files(3), boost=2),
                              "3 Boost includes under src/, above the recorded 2 (contrib/devtools/lint-counts.json)")

    def test_one_fewer_passes_and_says_the_value_can_be_lowered(self):
        status, lines = self.check(self.files(1), boost=2)
        self.assert_clean((status, lines))
        self.assertIn("PASS 1 Boost includes under src/ (recorded 2); the recorded value in "
                      "contrib/devtools/lint-counts.json can be lowered to 1", lines)

    def test_what_counts(self):
        files = self.files(0)
        files["src/example/widget.cpp"] = ('#include "boost/example.hpp"\n  #  include <boost/other.hpp>\n'
                                           '//#include <boost/commented.hpp>\n/*\n#include <boost/in_comment.hpp>\n*/\n')
        files["src/example/widget.mm"] = "#include <boost/example.hpp>\n"
        files["src/leveldb/example.cpp"] = "#include <boost/example.hpp>\n"
        files["src/example/notes.py"] = "#include <boost/example.hpp>\n"
        files["src/Makefile.am"] = "#include <boost/example.hpp>\n"
        status, lines = self.check(files, boost=3)
        self.assert_clean((status, lines))
        self.assertIn("PASS 3 Boost includes under src/ (recorded 3)", lines)

    def test_malformed_values_file_fails(self):
        root = self.tree(self.files(0))
        self.write(root, "contrib/devtools/lint-counts.json", '{"boost-includes": "many"}\n')
        self.assert_only_fail(self.run_lint(root, "check"),
                              'contrib/devtools/lint-counts.json: want {"boost-includes": <count>}')


class AllowFileTest(LintTreeTest):
    def test_comments_and_blank_lines_are_accepted(self):
        self.assert_clean(self.check({WIDGET: guarded("EXAMPLE_H")}, allow=["", "# a comment", WIDGET + " include-guard"]))

    def test_entry_for_a_missing_file_fails_naming_the_line(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=["src/nosuchfile.h include-guard"]),
                              "%s:2: src/nosuchfile.h include-guard: no such file" % ALLOW)

    def test_unknown_rule_fails(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=[WIDGET + " nosuchrule"]),
                              "%s:2: %s nosuchrule: unknown rule (include-guard, using-namespace, F401, F821)"
                              % (ALLOW, WIDGET))

    def test_line_with_one_field_fails(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=[WIDGET]),
                              "%s:2: %s: want a file and a rule" % (ALLOW, WIDGET))

    def test_line_with_three_fields_fails(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=[WIDGET + " include-guard extra"]),
                              "%s:2: %s include-guard extra: want a file and a rule" % (ALLOW, WIDGET))

    def test_duplicate_entry_fails(self):
        entry = WIDGET + " include-guard"
        self.assert_only_fail(self.check({WIDGET: guarded("EXAMPLE_H")}, allow=[entry, entry]),
                              "%s:3: %s: repeats line 2" % (ALLOW, entry))

    def test_guard_entry_for_a_header_that_passes_is_not_needed(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=[WIDGET + " include-guard"]),
                              "%s:2: %s include-guard: %s" % (ALLOW, WIDGET, NOT_NEEDED))

    def test_using_namespace_entry_for_a_header_without_one_is_not_needed(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD)}, allow=[WIDGET + " using-namespace"]),
                              "%s:2: %s using-namespace: %s" % (ALLOW, WIDGET, NOT_NEEDED))

    def test_guard_entry_for_a_python_file_is_not_needed(self):
        self.assert_only_fail(self.check({WIDGET: guarded(WIDGET_GUARD), "contrib/example.py": "pass\n"},
                                         allow=["contrib/example.py include-guard"]),
                              "%s:2: contrib/example.py include-guard: %s" % (ALLOW, NOT_NEEDED))

    def test_missing_allow_file_fails(self):
        root = self.tree({WIDGET: guarded(WIDGET_GUARD)})
        os.remove(os.path.join(root, ALLOW))
        status, lines = self.run_lint(root, "check")
        self.assertEqual(status, 1)
        self.assertIn("%s: no such file" % ALLOW, self.fails(lines))

    def test_missing_ruff_configuration_fails(self):
        for config in (None, "[lint]\n"):
            status, lines = self.check({WIDGET: guarded(WIDGET_GUARD)}, config=config)
            self.assertEqual(status, 1)
            self.assertIn("contrib/devtools/lint-ruff.toml: no such file or no select list", self.fails(lines))


NO_MATCH = "no tracked file matches"
NOT_NAMED = "license file not named in " + ATTRIBUTION
NOT_FIELD = "not a field (Files:, Copyright:, License:, License text:, Comment:) or an indented line continuing one"


def entry(files, text="the header of each file"):
    return "Files: %s\nCopyright: Example Author\nLicense: MIT\nLicense text: %s\n" % (files, text)


class AttributionTest(LintTreeTest):
    def attribution(self, text, files, untracked=None):
        return self.check(files, attribution=text, untracked=untracked)

    def test_default_list_passes(self):
        status, lines = self.check({WIDGET: guarded(WIDGET_GUARD)})
        self.assert_clean((status, lines))
        self.assertIn("PASS %s: 2 paths and globs match tracked files, 1 license files named" % ATTRIBUTION, lines)

    def test_every_form_of_token_passes(self):
        text = ("The opening text is no field; its words are not checked: nosuchfile.txt\n\n"
                "Files: lib/one.c, lib/*.h lib/two.c,\n"
                "       lib/**/*.cpp\n"
                "  share/\nCopyright: Example Author\n"
                "License: MIT\n"
                "License text: share/LICENSE\n\n"
                "Files: lib/two.c\nCopyright: Another Author\nLicense: MIT\n"
                "License text: https://example.org/license\n")
        files = {"lib/one.c": "", "lib/two.c": "", "lib/one.h": "", "lib/sub/deep/three.cpp": "",
                 "share/LICENSE": "License text.\n", "share/data/image.png": ""}
        status, lines = self.attribution(text, files)
        self.assert_clean((status, lines))
        self.assertIn("PASS %s: 7 paths and globs match tracked files, 1 license files named" % ATTRIBUTION, lines)

    def test_missing_file_fails_naming_the_token_and_its_line(self):
        text = "Opening text.\n\n" + entry("lib/one.c, lib/nosuchfile.c")
        self.assert_only_fail(self.attribution(text, {"lib/one.c": ""}),
                              "%s:3: lib/nosuchfile.c: %s" % (ATTRIBUTION, NO_MATCH))

    def test_glob_matching_nothing_fails(self):
        self.assert_only_fail(self.attribution(entry("lib/*.png"), {"lib/one.c": ""}),
                              "%s:1: lib/*.png: %s" % (ATTRIBUTION, NO_MATCH))

    def test_star_does_not_cross_a_slash(self):
        self.assert_only_fail(self.attribution(entry("lib/*.c"), {"lib/x/y.c": ""}),
                              "%s:1: lib/*.c: %s" % (ATTRIBUTION, NO_MATCH))
        self.assert_clean(self.attribution(entry("lib/**/*.c"), {"lib/x/y.c": ""}))

    def test_question_mark_does_not_match_a_slash(self):
        self.assert_only_fail(self.attribution(entry("lib/x?y.c"), {"lib/x/y.c": ""}),
                              "%s:1: lib/x?y.c: %s" % (ATTRIBUTION, NO_MATCH))
        self.assert_clean(self.attribution(entry("lib/x/?.c"), {"lib/x/y.c": ""}))

    def test_directory_matching_no_tracked_file_fails(self):
        self.assert_only_fail(self.attribution(entry("lib/ share/"), {"lib/one.c": ""}, untracked={"share/one.c": ""}),
                              "%s:1: share/: %s" % (ATTRIBUTION, NO_MATCH))

    def test_two_tokens_on_one_line_are_both_checked(self):
        status, lines = self.attribution(entry("lib/nosuchfile.c lib/nosuchfile.h"), {"lib/one.c": ""})
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["%s:1: lib/nosuchfile.c: %s" % (ATTRIBUTION, NO_MATCH),
                                             "%s:1: lib/nosuchfile.h: %s" % (ATTRIBUTION, NO_MATCH)])

    def test_missing_token_on_a_continuation_line_gives_that_line(self):
        text = "Files: lib/one.c,\n       lib/two.c,\n       lib/nosuchfile.c\nLicense text: the header of each file\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": "", "lib/two.c": ""}),
                              "%s:3: lib/nosuchfile.c: %s" % (ATTRIBUTION, NO_MATCH))

    def test_untracked_file_does_not_count(self):
        self.assert_only_fail(self.attribution(entry("lib/one.c lib/two.c"), {"lib/one.c": ""},
                                               untracked={"lib/two.c": ""}),
                              "%s:1: lib/two.c: %s" % (ATTRIBUTION, NO_MATCH))

    def test_license_text_path_to_a_missing_file_fails(self):
        self.assert_only_fail(self.attribution(entry("lib/one.c", "lib/LICENSE"), {"lib/one.c": ""}),
                              "%s:4: lib/LICENSE: %s" % (ATTRIBUTION, NO_MATCH))

    def test_license_text_of_several_words_or_a_url_is_not_a_path(self):
        for text in ("the header of each file", "https://example.org/nosuchfile", "http://example.org/license.txt"):
            self.assert_clean(self.attribution(entry("lib/one.c", text), {"lib/one.c": ""}))

    def test_license_text_of_one_word_that_is_no_path_fails(self):
        self.assert_only_fail(self.attribution(entry("lib/one.c", "none"), {"lib/one.c": ""}),
                              "%s:4: none: %s" % (ATTRIBUTION, NO_MATCH))

    def test_license_text_on_a_continuation_line_gives_that_line(self):
        text = "Files: lib/one.c\nLicense text:\n  lib/LICENSE\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": ""}), "%s:3: lib/LICENSE: %s" % (ATTRIBUTION, NO_MATCH))

    def test_other_fields_are_not_checked(self):
        text = ("Files: lib/one.c\nCopyright: nosuchfile.c\nLicense: nosuchfile.c\n"
                "Comment: nosuchfile.c\n  nosuchfile.h\nLicense text: the header of each file\n")
        self.assert_clean(self.attribution(text, {"lib/one.c": ""}))

    def test_text_before_the_first_field_is_not_checked(self):
        text = "Opening text.\nIcon: nosuchfile.png\nfiles: nosuchfile.c\n  an indented line\n\n" + entry("lib/one.c")
        self.assert_clean(self.attribution(text, {"lib/one.c": ""}))

    def test_misspelled_field_fails_and_its_tokens_are_not_read(self):
        text = entry("lib/one.c") + "files: lib/nosuchfile.c\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": ""}),
                              "%s:5: files: lib/nosuchfile.c: %s" % (ATTRIBUTION, NOT_FIELD))

    def test_entry_of_another_format_after_a_field_fails(self):
        text = entry("lib/one.c") + "\nIcon: lib/one.c\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": ""}), "%s:6: Icon: lib/one.c: %s" % (ATTRIBUTION, NOT_FIELD))

    def test_continuation_line_without_indent_fails(self):
        text = "Files: lib/one.c,\nlib/two.c\nLicense text: the header of each file\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": "", "lib/two.c": ""}),
                              "%s:2: lib/two.c: %s" % (ATTRIBUTION, NOT_FIELD))

    def test_indented_line_after_a_blank_line_fails(self):
        text = entry("lib/one.c") + "\n  lib/one.c\n"
        self.assert_only_fail(self.attribution(text, {"lib/one.c": ""}), "%s:6: lib/one.c: %s" % (ATTRIBUTION, NOT_FIELD))

    def test_license_files_not_named_fail(self):
        files = {"lib/one.c": "", "sub/LICENSE": "", "sub/COPYING.txt": "", "sub/license.md": "", "sub/Copying": ""}
        status, lines = self.attribution(entry("lib/one.c"), files)
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["sub/COPYING.txt: " + NOT_NAMED, "sub/Copying: " + NOT_NAMED,
                                             "sub/LICENSE: " + NOT_NAMED, "sub/license.md: " + NOT_NAMED])

    def test_license_files_named_by_files_or_license_text_pass(self):
        files = {"lib/one.c": "", "sub/LICENSE": "", "sub/COPYING.txt": "", "sub/license.md": "", "other/Copying": ""}
        text = entry("lib/one.c sub/LICENSE sub/*.txt", "sub/license.md") + "\n" + entry("other/")
        status, lines = self.attribution(text, files)
        self.assert_clean((status, lines))
        self.assertIn("PASS %s: 5 paths and globs match tracked files, 4 license files named" % ATTRIBUTION, lines)

    def test_license_file_named_only_by_license_text_passes(self):
        self.assert_clean(self.attribution(entry("lib/one.c", "sub/LICENSE"), {"lib/one.c": "", "sub/LICENSE": ""}))

    def test_license_file_at_the_top_level_not_named_fails(self):
        self.assert_only_fail(self.attribution(entry("lib/one.c"), {"lib/one.c": "", "LICENSE.txt": ""}),
                              "LICENSE.txt: " + NOT_NAMED)

    def test_tracked_file_missing_from_the_work_tree_fails_once(self):
        root = self.tree({"lib/one.c": "", "lib/two.c": ""}, attribution=entry("lib/one.c lib/*.c lib/two.c"))
        os.remove(os.path.join(root, "lib/two.c"))
        status, lines = self.run_lint(root, "check")
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["lib/two.c: tracked by git but missing from the work tree",
                                             "%s:1: lib/two.c: %s" % (ATTRIBUTION, NO_MATCH)])

    def test_untracked_license_file_need_not_be_named(self):
        self.assert_clean(self.attribution(entry("lib/one.c"), {"lib/one.c": ""}, untracked={"sub/LICENSE": ""}))

    def test_name_that_only_contains_license_need_not_be_named(self):
        self.assert_clean(self.attribution(entry("lib/one.c"), {"lib/one.c": "", "sub/NOTLICENSE": "", "sub/copy.txt": ""}))

    def test_top_level_copying_need_not_be_named(self):
        self.assert_clean(self.attribution(entry("lib/one.c"), {"lib/one.c": "", "COPYING": "MIT\n"}))

    def test_missing_list_fails(self):
        self.assert_only_fail(self.attribution(None, {WIDGET: guarded(WIDGET_GUARD)}), ATTRIBUTION + ": no such file")


class PythonFilesTest(LintTreeTest):
    def python_files(self, files, untracked=None):
        root = self.tree(files, untracked=untracked)
        out = os.path.join(root, "files")
        status, lines = self.run_lint(root, "python-files", out)
        listed = None
        if os.path.exists(out):
            with open(out, "rb") as f:
                data = f.read()
            self.assertTrue(data == b"" or data.endswith(b"\0"))
            listed = data.decode().split("\0")[:-1]
        return status, lines, listed

    def test_selection(self):
        status, lines, listed = self.python_files({
            "test/functional/example.py": "pass\n",
            "contrib/example/example.py": "pass\n",
            "contrib/example/example-tool": "#!/usr/bin/env python3\npass\n",
            "contrib/example/example-shell": "#!/bin/sh\ntrue\n",
            "contrib/example/README": "Python\n",
            "share/example.py": "pass\n",
            "src/example.py": "pass\n",
        }, untracked={"contrib/example/untracked.py": "pass\n"})
        self.assertEqual((status, self.fails(lines)), (0, []))
        self.assertEqual(listed, ["contrib/example/example-tool", "contrib/example/example.py", "test/functional/example.py"])
        self.assertIn("PASS 3 Python files under test/functional/ and contrib/", lines)

    def test_non_utf8_first_line_is_read(self):
        root = self.tree({"contrib/example.py": "pass\n"})
        with open(os.path.join(root, "contrib/example-data"), "wb") as f:
            f.write(b"\xff\xfe\x00binary\n")
        subprocess.run(["git", "-C", root, "add", "-A"], check=True, env=git_env(root))
        out = os.path.join(root, "files")
        status, lines = self.run_lint(root, "python-files", out)
        self.assertEqual((status, self.fails(lines)), (0, []))

    def test_empty_set_fails(self):
        status, lines, _ = self.python_files({"share/example.py": "pass\n"})
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["no Python files under test/functional/ and contrib/"])

    def test_tracked_file_missing_from_the_work_tree_fails(self):
        root = self.tree({"contrib/example.py": "pass\n", "contrib/other.py": "pass\n"})
        os.remove(os.path.join(root, "contrib/other.py"))
        self.assert_only_fail(self.run_lint(root, "python-files", os.path.join(root, "files")),
                              "contrib/other.py: tracked by git but missing from the work tree")


UNDEFINED = "test/functional/undefined.py:1:7: F821 Undefined name `no_such_name`"
UNUSED = "test/functional/unused.py:1:8: F401 [*] `os` imported but unused"
SYNTAX = "test/functional/syntax.py:1:7: invalid-syntax: Expected a parameter or the end of the parameter list"
PY_FILES = {"test/functional/undefined.py": "print(no_such_name)\n", "test/functional/unused.py": "import os\n",
            "test/functional/syntax.py": "def f(:\n    pass\n"}


class RuffOutputTest(LintTreeTest):
    def ruff_output(self, output, status, allow=()):
        root = self.tree(PY_FILES, allow=allow)
        self.write(root, "ruff.out", "".join(line + "\n" for line in output))
        return self.run_lint(root, "ruff-output", os.path.join(root, "ruff.out"), str(status))

    def test_no_findings_pass(self):
        status, lines = self.ruff_output([], 0)
        self.assert_clean((status, lines))
        self.assertEqual(lines, ["PASS ruff (F401, F821 and syntax errors): no finding outside the allow file"])

    def test_findings_fail(self):
        status, lines = self.ruff_output([UNDEFINED, UNUSED, SYNTAX], 1)
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff: " + UNDEFINED, "ruff: " + UNUSED, "ruff: " + SYNTAX])

    def test_finding_with_an_allow_entry_passes(self):
        status, lines = self.ruff_output([UNUSED], 1, allow=["test/functional/unused.py F401"])
        self.assert_clean((status, lines))
        self.assertEqual(lines, ["PASS ruff (F401, F821 and syntax errors): no finding outside the allow file "
                                 "(1 allowed)"])

    def test_entry_for_another_rule_does_not_allow_a_finding(self):
        status, lines = self.ruff_output([UNUSED], 1, allow=["test/functional/unused.py F821"])
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff: " + UNUSED,
                                             "%s:2: test/functional/unused.py F821: %s" % (ALLOW, NOT_NEEDED)])

    def test_syntax_error_fails_whatever_the_allow_file_says(self):
        status, lines = self.ruff_output([SYNTAX], 1, allow=["test/functional/syntax.py F821"])
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff: " + SYNTAX,
                                             "%s:2: test/functional/syntax.py F821: %s" % (ALLOW, NOT_NEEDED)])

    def test_python_entry_without_a_finding_is_not_needed(self):
        self.assert_only_fail(self.ruff_output([], 0, allow=["test/functional/unused.py F401"]),
                              "%s:2: test/functional/unused.py F401: %s" % (ALLOW, NOT_NEEDED))

    def test_error_status_fails_with_the_output(self):
        output = ["ruff failed", "  Cause: Unknown rule selector `nosuchrule` in `select`"]
        status, lines = self.ruff_output(output, 2)
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff (status 2): ruff failed",
                                             "ruff (status 2):   Cause: Unknown rule selector `nosuchrule` in `select`"])

    def test_line_that_is_no_finding_fails(self):
        status, lines = self.ruff_output([UNUSED, "warning: something else"], 1)
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff: " + UNUSED, "ruff: unexpected output: warning: something else"])

    def test_status_1_without_a_finding_fails(self):
        self.assert_only_fail(self.ruff_output([], 1), "ruff: status 1 without a finding")

    def test_status_0_with_a_finding_fails(self):
        status, lines = self.ruff_output([UNDEFINED], 0)
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["ruff: " + UNDEFINED, "ruff: status 0 with a finding"])


class DebianTest(LintTreeTest):
    OPTION = "src/init.cpp calls it an unsupported argument"

    def page(self, *lines):
        return self.check({PAGE: ".TH EXAMPLE 1\n" + "".join(line + "\n" for line in lines)})

    def test_default_files_pass(self):
        status, lines = self.check({})
        self.assert_clean((status, lines))
        for text in ("no page of contrib/debian/manpages/ (1) has an option that src/init.cpp calls an unsupported argument (1)",
                     "contrib/debian/copyright: 1 patterns match tracked files",
                     "contrib/debian/control names no miniupnpc and no Qt 4 package"):
            self.assertIn("PASS " + text, lines)

    def test_unsupported_option_in_a_page_fails_with_its_line(self):
        for text in ("\\fB\\-nosuchoption\\fR", "\\fB\\-nosuchoption=\\fR<n>", "\\fB-nosuchoption\\fR", "\\-nosuchoption=1",
                     "\\-\\-nosuchoption", "\\f(CW\\-nosuchoption\\fR", "\\f[BI]\\-nosuchoption\\f[]",
                     "See \\fB\\-example\\fR and \\fB\\-nosuchoption\\fR."):
            with self.subTest(text=text):
                self.assert_only_fail(self.page(".TP", text), "%s:3: -nosuchoption: %s" % (PAGE, self.OPTION))

    def test_every_page_and_every_message_counts(self):
        init = DEBIAN_FILES[INIT] + 'return InitError(_("Unsupported argument -other found, use -example."));\n'
        page = "contrib/debian/manpages/second.5"
        status, lines = self.check({INIT: init, PAGE: "\\-other\n", page: "\\-nosuchoption\n"})
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["%s:1: -other: %s" % (PAGE, self.OPTION), "%s:1: -nosuchoption: %s" % (page, self.OPTION)])

    def test_parts_of_option_names_pass(self):
        self.assert_clean(self.page("\\fB\\-nosuch\\fR", "\\fB\\-nosuchoptions\\fR", "\\fB\\-nosuchoption\\-too\\fR", "\\-no\\-nosuchoption",
                                    "nosuchoption", "example\\-nosuchoption"))

    def test_only_unsupported_arguments_of_init_count(self):
        init = DEBIAN_FILES[INIT] + 'InitWarning(strprintf(_("Unsupported logging category %s=%s."), "-example", cat));\n'
        test = 'BOOST_CHECK_EQUAL(Lines(warnings), "Unsupported argument -example ignored.\\n");\n'
        self.assert_clean(self.check({INIT: init, "src/test/init_tests.cpp": test}))

    def test_nothing_to_check_fails(self):
        self.assert_only_fail(self.check({INIT: "int f();\n"}), "src/init.cpp calls no argument unsupported")
        self.assert_only_fail(self.check({PAGE: None}), "contrib/debian/manpages/ has no page")
        self.assert_only_fail(self.check({COPYRIGHT: "License: Expat\n"}), "contrib/debian/copyright has no Files: pattern")

    def test_a_missing_file_fails(self):
        for path in (INIT, COPYRIGHT, CONTROL):
            with self.subTest(path=path):
                status, lines = self.check({path: None})
                self.assertEqual((status, len(self.fails(lines))), (1, 1), lines)
                self.assertIn("No such file or directory", self.fails(lines)[0])
                self.assertIn(path, self.fails(lines)[0])

    def test_copyright_patterns(self):
        text = ("Upstream-Name: nosuchfile.c\n\nFiles: *\nLicense: Expat\n\nFiles: debian/*  lib/*.png\n\tlib/one?.c\nLicense: Expat\n"
                "Comment: nosuchfile.c\n nosuchfile.h\n")
        status, lines = self.check({COPYRIGHT: text, "lib/sub/a.png": "", "lib/one1.c": ""})
        self.assert_clean((status, lines))
        self.assertIn("PASS contrib/debian/copyright: 4 patterns match tracked files", lines)

    def test_copyright_pattern_without_a_file_fails_with_its_line(self):
        text = "Files: *\nLicense: Expat\n\nFiles: lib/one.c lib/nosuch.c\n       debian/nosuch*\nLicense: Expat\n"
        status, lines = self.check({COPYRIGHT: text, "lib/one.c": ""}, untracked={"lib/nosuch.c": ""})
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["%s:4: lib/nosuch.c: %s" % (COPYRIGHT, NO_MATCH), "%s:5: debian/nosuch*: %s" % (COPYRIGHT, NO_MATCH)])

    def test_a_comma_is_part_of_a_copyright_pattern(self):
        files = {"lib/one.c": "", "lib/two.c": "", "lib/three.c": ""}
        status, lines = self.check({COPYRIGHT: "Files: lib/one.c, lib/two.c\n       lib/two.c,lib/three.c\nLicense: Expat\n", **files})
        self.assertEqual(status, 1)
        self.assertEqual(self.fails(lines), ["%s:%s: %s" % (COPYRIGHT, text, NO_MATCH) for text in ("1: lib/one.c,", "2: lib/two.c,lib/three.c")])
        self.assert_clean(self.check({COPYRIGHT: "Files: lib/one.c,\nLicense: Expat\n", "lib/one.c,": ""}))

    def test_copyright_pattern_of_a_directory_fails(self):
        for pattern in ("lib/sub", "lib/sub/", "lib/su?", "debian/manpages", "debian/manpages/"):
            with self.subTest(pattern=pattern):
                text = "Files: *\nLicense: Expat\n\nFiles: %s\nLicense: Expat\n" % pattern
                self.assert_only_fail(self.check({COPYRIGHT: text, "lib/sub/one.c": ""}), "%s:4: %s: %s" % (COPYRIGHT, pattern, NO_MATCH))

    def test_copyright_pattern_matches_the_whole_name(self):
        text = "Files: %s\nLicense: Expat\n"
        files = {"lib/one.c": "", "lib/onexc": "", "lib/a+b.c": ""}
        for pattern in ("one.c", "lib/one", "ib/one.c", "lib/one.?.c", "lib/?ne", "lib/a.b.c"):
            with self.subTest(pattern=pattern):
                self.assert_only_fail(self.check({COPYRIGHT: text % pattern, **files}), "%s:1: %s: %s" % (COPYRIGHT, pattern, NO_MATCH))
        for pattern in ("lib/one.c", "lib?one.c", "*one.c", "l*c", "lib/a+b.c"):
            with self.subTest(pattern=pattern):
                self.assert_clean(self.check({COPYRIGHT: text % pattern, **files}))

    def test_a_page_that_is_not_utf8_is_checked(self):
        root = self.tree({})
        with open(os.path.join(root, PAGE), "wb") as f:
            f.write(b"J\xf6rg\n\\-nosuchoption\n")
        self.assert_only_fail(self.run_lint(root, "check"), "%s:2: -nosuchoption: %s" % (PAGE, self.OPTION))

    def test_qt5_packages_pass(self):
        self.assert_clean(self.check({CONTROL: "Build-Depends: qtbase5-dev, libqt5gui5, libqt5core5t64, qttools5-dev-tools\n"}))

    def test_control_packages(self):
        for package in ("libminiupnpc-dev", "qt4-qmake", "libqt4-dev", "libqtgui4", "libqtcore4"):
            with self.subTest(package=package):
                self.assert_only_fail(self.check({CONTROL: "Source: example\nBuild-Depends: debhelper,\n %s,\n qtbase5-dev\n" % package}),
                                      "%s:3: %s: miniupnpc or Qt 4" % (CONTROL, package))


class ShellScriptsTest(LintTreeTest):
    LISTED = {"ci/a.sh": "#!/bin/sh\n", "contrib/devtools/tool": "#!/usr/bin/env bash\n"}

    def shell_scripts(self, files, listed=(), untracked=None):
        root = self.tree(dict(self.LISTED, **files), untracked=untracked)
        return self.run_lint(root, "shell-scripts", *(list(self.LISTED) + list(listed)))

    def test_listed_scripts_pass(self):
        self.assertEqual(self.shell_scripts({}), (0, ["PASS 2 shell scripts under ci/, .github/ and contrib/devtools/ are listed"]))
        # A listed script may be elsewhere.
        self.assertEqual(self.shell_scripts({"dev.sh": "#!/bin/sh\n"}, ["dev.sh"])[0], 0)

    def test_a_script_that_is_not_listed_fails(self):
        for path, text in (("ci/new.sh", "#!/bin/sh\n"), ("ci/deep/new.sh", "echo\n"), (".github/actions/x/new.sh", ""),
                           ("contrib/devtools/new.sh", "#!/bin/bash\n"), ("contrib/devtools/test/new.sh", "#!/bin/sh\n"),
                           ("ci/new", "#!/bin/bash\n"), (".github/new", "#!/usr/bin/env -S bash -e\n"),
                           ("contrib/devtools/new", "#! /bin/sh -e\n"), ("ci/new.txt", "#!/bin/dash"),
                           ("ci/new-k", "#!/usr/bin/env ksh\n"), ("ci/new-z", "#!/bin/zsh\n")):
            with self.subTest(path=path):
                self.assert_only_fail(self.shell_scripts({path: text}),
                                      "%s: a shell script that is not in LINT_SCRIPTS (ci/containers/check.sh)" % path)

    def test_other_files_and_places_are_not_reported(self):
        self.assertEqual(self.shell_scripts({
            "ci/tool.py": "#!/usr/bin/env python3\n", "ci/Dockerfile.sh.in": "FROM x\n", "contrib/devtools/fish": "#!/usr/bin/fish\n",
            "ci/note": "Run #!/bin/sh\n", "contrib/other.sh": "#!/bin/sh\n", "other.sh": "", "contrib/devtools-2/a.sh": ""},
            untracked={"ci/untracked.sh": "#!/bin/sh\n"})[0], 0)

    def test_no_shell_script_fails(self):
        root = self.tree({"ci/tool.py": "#!/usr/bin/env python3\n"})
        self.assert_only_fail(self.run_lint(root, "shell-scripts", "dev.sh"),
                              "no shell scripts under ci/, .github/ and contrib/devtools/")


ACTION = """name: an action
description: >
  A text with
    steps:
  and run: words
inputs:
  one-input:
    description: x
  "quoted":
    default: 'a: b'
outputs:
  steps:
    value: ${{ steps.a.outputs.b }}
runs:
  using: composite
  steps:
    - id: a
      shell: bash
      run: |
        shell=sh
        echo "shell: sh" "${{ inputs.one-input }}"

    # A comment
    - uses: ./x
      with: {a: b}
branding:
  icon: x
"""


class ActionWorkflowsTest(LintTreeTest):
    PATH = ".github/actions/x/action.yml"

    def actions(self, files):
        """The status, the lines and the files action-workflows writes."""
        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        status, lines = self.run_lint(self.tree(files), "action-workflows", out.name)
        written = {}
        for base, _, names in os.walk(out.name):
            for name in names:
                with open(os.path.join(base, name), encoding="utf8") as f:
                    written[os.path.relpath(os.path.join(base, name), out.name)] = f.read()
        return status, lines, written

    def test_the_steps_become_a_job_line_for_line(self):
        status, lines, written = self.actions({self.PATH: ACTION})
        self.assertEqual((status, lines), (0, ["PASS 1 action files under .github/ read as workflows: " + self.PATH]))
        self.assertEqual(list(written), [self.PATH])
        got, action = written[self.PATH].split("\n"), ACTION.split("\n")
        steps = action.index("  using: composite") + 1
        end = action.index("branding:")
        self.assertEqual(got[:4], ['on: {"workflow_call": {"inputs": {"one-input": {"type": "string"}, "quoted": {"type": "string"}}}}',
                                   "jobs:", "  action:", "    runs-on: ubuntu-latest"])
        self.assertEqual(got[steps], "    steps:")
        self.assertEqual(got[steps + 1:end], action[steps + 1:end])
        self.assertEqual(set(got[4:steps] + got[end:]), {""})
        self.assertEqual(len(got), len(action))

    def test_every_action_file_is_read(self):
        other = ".github/actions/y/action.yaml"
        status, lines, written = self.actions({self.PATH: ACTION, other: ACTION, ".github/workflows/w.yml": "on: push\n"})
        self.assertEqual(status, 0, lines)
        self.assertEqual(sorted(written), [self.PATH, other])

    def test_no_action_file_fails(self):
        status, lines, _ = self.actions({".github/workflows/w.yml": "on: push\n"})
        self.assert_only_fail((status, lines), "no action.yml or action.yaml under .github/")

    def test_an_action_without_steps_fails(self):
        for name, old, new in (("none", "  steps:\n    - id: a", "  main: x.js\n    - id: a"), ("flow", "  steps:\n    - id", "  steps: []\n    - id"),
                               ("deeper", "  using: composite\n  steps:", "    using: composite\n    steps:"),
                               ("not under runs", "runs:\n", "other:\n")):
            with self.subTest(name=name):
                self.assertEqual(ACTION.count(old), 1)
                status, lines, _ = self.actions({self.PATH: ACTION.replace(old, new)})
                self.assert_only_fail((status, lines), self.PATH + ": no line '  steps:' under runs:")
        # The four lines of the workflow's head replace the first four.
        status, lines, _ = self.actions({self.PATH: "runs:\n  using: composite\n  steps:\n    - run: x=1\n"})
        self.assert_only_fail((status, lines), self.PATH + ": no line '  steps:' under runs:")

    def test_a_shell_other_than_bash_fails(self):
        for text in ("shell: sh", "shell: python", "shell: bash {0}", "shell: ${{ inputs.one-input }}", "shell:", '"shell": sh',
                     "- shell: pwsh", "- {run: x, shell: sh}", "- {shell: 'sh', run: x}"):
            with self.subTest(text=text):
                line = ("    " if text.startswith("-") else "      ") + text
                status, lines, _ = self.actions({self.PATH: ACTION.replace("      shell: bash", line)})
                self.assert_only_fail((status, lines), "%s:18: a step whose shell is not bash: %s" % (self.PATH, text))
        for text in ("shell: 'bash'", 'shell: "bash"', "shell: bash  # a comment", '"shell": bash', "shell : bash", "# shell: sh"):
            with self.subTest(text=text):
                status, lines, _ = self.actions({self.PATH: ACTION.replace("shell: bash", text)})
                self.assertEqual(status, 0, lines)
        status, lines, _ = self.actions({self.PATH: ACTION.replace("    - uses: ./x", "    - {run: x, shell: bash}")})
        self.assertEqual(status, 0, lines)


    def test_a_mapping_in_braces_that_does_not_end_on_its_line_fails(self):
        for text in ('- { run: "x=1",\n        name: y, shell: pwsh }', "- {shell: bash,\n       run: x}",
                     '- {run: "}", shell: bash,\n       name: x}', "- shell: bash\n      with: {a: {b: c},\n        d: e}",
                     "-\n      {run: x,\n       shell: sh}", "- &a {run: x,\n       shell: sh}"):
            with self.subTest(text=text):
                status, lines, _ = self.actions({self.PATH: ACTION.replace("- uses: ./x", text)})
                first = text[:text.index("{")].count("\n")
                line, n = text.split("\n")[first].strip(), ACTION[:ACTION.index("- uses: ./x")].count("\n") + 1 + first
                self.assertIn("%s:%d: a mapping in braces that does not end on its line: %s" % (self.PATH, n, line),
                              self.fails(lines))
                self.assertEqual(status, 1)
        for text in ('- {run: "a { b", shell: bash}', "- {run: \"${{ inputs.one-input }}\", shell: 'bash'}", "- {run: 'x, shell: sh', shell: bash}"):
            with self.subTest(text=text):
                status, lines, _ = self.actions({self.PATH: ACTION.replace("- uses: ./x", text)})
                self.assertEqual(status, 0, lines)

    def test_a_shell_beside_quotes_in_braces_fails(self):
        # Two have a lone quote in a plain value; in the last one only the text names another shell.
        for text in ('- {shell: sh, run: "x, shell: bash"}', '- {shell: sh, run: "x, shell: bash, y"}', "- {run: x=1 ', shell: pwsh, name: y'}",
                     '- {name: 5 " disk, shell: pwsh, run: x=1 "}', '- {shell: bash, run: "x, shell: sh"}'):
            with self.subTest(text=text):
                status, lines, _ = self.actions({self.PATH: ACTION.replace("- uses: ./x", text)})
                self.assert_only_fail((status, lines), "%s:24: a step whose shell is not bash: %s" % (self.PATH, text))

    def test_the_text_of_a_block_is_not_read(self):
        text = "f() {\n          { echo '${{ inputs.one-input }}'\n          }\n        }\n\n        shell: sh\n        - { run: x,"
        for head in ("run: |", "run: >-", "name: |  # a comment"):
            with self.subTest(head=head):
                action = ACTION.replace("- uses: ./x", "- shell: bash\n      %s\n        %s\n    - uses: ./y" % (head, text))
                status, lines, _ = self.actions({self.PATH: action})
                self.assertEqual(status, 0, lines)
                # The next key is read again.
                status, lines, _ = self.actions({self.PATH: action.replace("    - uses: ./y", "      shell: pwsh")})
                self.assertEqual((status, len(self.fails(lines))), (1, 1), lines)
        # Also after a block that is the first key of its step.
        status, lines, _ = self.actions({self.PATH: ACTION.replace("- uses: ./x", "- run: |\n        x\n      shell: pwsh")})
        self.assert_only_fail((status, lines), self.PATH + ":26: a step whose shell is not bash: shell: pwsh")


class CommandLineTest(LintTreeTest):
    def test_the_script_runs_as_a_program(self):
        root = self.tree({WIDGET: guarded(WIDGET_GUARD)})
        result = subprocess.run(["python3", "-I", "-B", SCRIPT, "--root", root, "check"], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertIn("PASS 0 Boost includes under src/ (recorded 0)", result.stdout.splitlines())

    def test_not_a_git_work_tree_fails(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for command in (["check"], ["shell-scripts", "ci/a.sh"], ["action-workflows", tmp.name]):
            with self.subTest(command=command):
                status, lines = self.run_lint(tmp.name, *command)
                self.assertEqual(status, 1)
                self.assertTrue(self.fails(lines)[0].startswith("git ls-files: "), lines)


if __name__ == "__main__":
    unittest.main()
