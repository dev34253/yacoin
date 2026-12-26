#!/usr/bin/env python3
"""The database, options and count lines of the static-analysis mode.

Usage:
  static-analysis.py database --root DIR --depends-prefix DIR IN OUTDIR
  static-analysis.py header-filter --root DIR
  static-analysis.py cppcheck-options --root DIR
  static-analysis.py count --root DIR --reports DIR

database writes OUTDIR/clang-tidy/compile_commands.json and
OUTDIR/cppcheck/compile_commands.json from the compilation database IN: the
entries of the files under DIR/src/ but those of EXCLUDED, the cppcheck copy
without the -I and -isystem paths (in one word with the option or in the
next one) under the depends prefix. It prints the number of entries kept and
the number in IN.

header-filter prints the regular expression of the excluded headers for
clang-tidy's --exclude-header-filter; cppcheck-options prints cppcheck's
options, one per line.

count reads clang-tidy.txt, clang-tidy.status, cppcheck.txt and
cppcheck.status from the reports directory and prints one line per
configured clang-tidy check and cppcheck id and per counted cppcheck class
("<tool> <name> <count>"), "<tool> failed" for a tool that failed, and
"total <count>". It prints nothing else from the reports. A finding counts
once per check, file, line and column, and only in the files under DIR/src/
but those of EXCLUDED. Of cppcheck's messages, only those of CPPCHECK_CLASSES
count. A tool failed when its status is missing or not 0, its
report is missing, or the report shows a unit it could not analyse (a
compile error of clang-tidy, an id of FAILURE_IDS of cppcheck). It exits 0
whatever the reports hold; bad arguments exit 2.
"""

import argparse
import json
import os
import re
import shlex
import sys

# Left out of the analysis: the vendored directories and file.
EXCLUDED = ("src/leveldb/", "src/secp256k1/", "src/univalue/", "src/crypto/ctaes/", "src/scrypt-jane/", "src/tinyformat.h")

# The checks of .clang-tidy, in its order.
CLANG_TIDY_CHECKS = (
    "modernize-avoid-bind",
    "modernize-deprecated-headers",
    "modernize-use-default-member-init",
    "modernize-use-emplace",
    "modernize-use-equals-default",
    "modernize-use-nullptr",
    "performance-for-range-copy",
    "performance-inefficient-vector-operation",
    "performance-unnecessary-copy-initialization",
    "readability-avoid-const-params-in-decls",
    "readability-const-return-type",
    "readability-redundant-string-init",
)

# cppcheck's ids with a line of their own; the other ids of the counted
# classes count under "other-<class>".
CPPCHECK_IDS = (
    "noExplicitConstructor",
    "cstyleCast",
    "passedByValue",
    "constParameterReference",
    "useInitializationList",
    "postfixOperator",
)
CPPCHECK_CLASSES = ("style", "performance", "portability")

# cppcheck's ids for a unit it could not analyse.
FAILURE_IDS = ("syntaxError", "unknownMacro", "preprocessorErrorDirective", "internalAstError", "internalError",
               "cppcheckError")

CPPCHECK_TEMPLATE = "{file}:{line}:{column}: {severity}: {message} [{id}]"

FINDING = re.compile(r"^(/[^:]+):(\d+):(\d+): ([a-z]+): .* \[([^\]\s]+)\]$")


def cppcheck_options(root):
    return [
        "--enable=" + ",".join(CPPCHECK_CLASSES),
        "--library=" + os.path.join(root, "contrib/devtools/cppcheck-boost.cfg"),
        "--performance-valueflow-max-iterations=2",
        "--template=" + CPPCHECK_TEMPLATE,
        "--quiet",
    ]


def header_filter(root):
    parts = []
    for entry in EXCLUDED:
        path = re.escape(os.path.join(root, entry))
        parts.append("^" + path if entry.endswith("/") else "^" + path + "$")
    return "|".join(parts)


def counted(path, root):
    """True if a finding in <path> counts: under <root>/src/, not excluded."""
    rel = os.path.relpath(os.path.normpath(path), root)
    return rel.startswith("src/") and not rel.startswith(EXCLUDED)


def entry_path(entry):
    return os.path.normpath(os.path.join(entry.get("directory", ""), entry["file"]))


def without_depends_includes(arguments, directory, prefix):
    result, skip = [], False
    for i, arg in enumerate(arguments):
        if skip:
            skip = False
            continue
        path = None
        option = next((o for o in ("-isystem", "-I") if arg.startswith(o)), None)
        if arg == option and i + 1 < len(arguments):
            path, skip = arguments[i + 1], True
        elif option:
            path = arg[len(option):]
        if path is not None:
            full = os.path.normpath(os.path.join(directory, path))
            if full == prefix or full.startswith(prefix.rstrip("/") + "/"):
                continue
            if skip:
                result.append(arg)
                result.append(arguments[i + 1])
                continue
        result.append(arg)
    return result


def database(args):
    try:
        with open(args.input, encoding="utf8") as f:
            entries = json.load(f)
        if not isinstance(entries, list):
            raise ValueError("not a list of entries")
    except (OSError, ValueError) as e:
        print("error: %s: %s" % (args.input, e), file=sys.stderr)
        return 2
    prefix = os.path.normpath(args.depends_prefix)
    kept, cppcheck = [], []
    for entry in entries:
        if not counted(entry_path(entry), args.root):
            continue
        kept.append(entry)
        arguments = entry.get("arguments")
        if arguments is None:
            arguments = shlex.split(entry.get("command", ""))
        copy = {k: v for k, v in entry.items() if k != "command"}
        copy["arguments"] = without_depends_includes(arguments, entry.get("directory", ""), prefix)
        cppcheck.append(copy)
    for tool, data in (("clang-tidy", kept), ("cppcheck", cppcheck)):
        os.makedirs(os.path.join(args.outdir, tool), exist_ok=True)
        with open(os.path.join(args.outdir, tool, "compile_commands.json"), "w", encoding="utf8") as f:
            json.dump(data, f, indent=1)
    print(len(kept), len(entries))
    return 0


def read_lines(path):
    """The lines of a report, or None when it cannot be read."""
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf8", errors="replace").splitlines()
    except OSError:
        return None


def status_ok(path):
    lines = read_lines(path)
    return lines is not None and [line.strip() for line in lines if line.strip()] == ["0"]


def count_clang_tidy(reports, root):
    counts = dict.fromkeys(CLANG_TIDY_CHECKS, 0)
    lines = read_lines(os.path.join(reports, "clang-tidy.txt"))
    failed = lines is None or not status_ok(os.path.join(reports, "clang-tidy.status"))
    seen = set()
    for line in lines or []:
        if line.startswith("Error while processing "):
            failed = True
            continue
        m = FINDING.match(line)
        if not m:
            continue
        path, ln, col, _, names = m.groups()
        for name in names.split(","):
            if name == "clang-diagnostic-error":
                failed = True
            elif name in counts and counted(path, root):
                key = (name, os.path.normpath(path), ln, col)
                if key not in seen:
                    seen.add(key)
                    counts[name] += 1
    return counts, failed


def count_cppcheck(reports, root):
    counts = dict.fromkeys(CPPCHECK_IDS, 0)
    counts.update(dict.fromkeys(("other-" + c for c in CPPCHECK_CLASSES), 0))
    lines = read_lines(os.path.join(reports, "cppcheck.txt"))
    failed = lines is None or not status_ok(os.path.join(reports, "cppcheck.status"))
    seen = set()
    for line in lines or []:
        m = FINDING.match(line)
        if not m:
            continue
        path, ln, col, severity, ident = m.groups()
        if ident in FAILURE_IDS:
            failed = True
            continue
        if severity not in CPPCHECK_CLASSES or not counted(path, root):
            continue
        key = (ident, os.path.normpath(path), ln, col)
        if key in seen:
            continue
        seen.add(key)
        counts[ident if ident in CPPCHECK_IDS else "other-" + severity] += 1
    return counts, failed


def count(args):
    tidy, tidy_failed = count_clang_tidy(args.reports, args.root)
    cppcheck, cppcheck_failed = count_cppcheck(args.reports, args.root)
    for name, n in tidy.items():
        print("clang-tidy %s %d" % (name, n))
    for name, n in cppcheck.items():
        print("cppcheck %s %d" % (name, n))
    if tidy_failed:
        print("clang-tidy failed")
    if cppcheck_failed:
        print("cppcheck failed")
    print("total %d" % (sum(tidy.values()) + sum(cppcheck.values())))
    return 0


def main():
    parser = argparse.ArgumentParser(description="The database, options and count lines of the static-analysis mode.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("database")
    p.add_argument("--root", required=True)
    p.add_argument("--depends-prefix", required=True)
    p.add_argument("input")
    p.add_argument("outdir")
    for name in ("header-filter", "cppcheck-options"):
        sub.add_parser(name).add_argument("--root", required=True)
    p = sub.add_parser("count")
    p.add_argument("--root", required=True)
    p.add_argument("--reports", required=True)
    args = parser.parse_args()
    args.root = os.path.normpath(args.root)
    if args.command == "database":
        return database(args)
    if args.command == "header-filter":
        print(header_filter(args.root))
    elif args.command == "cppcheck-options":
        print("\n".join(cppcheck_options(args.root)))
    else:
        return count(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
