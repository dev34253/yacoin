#!/usr/bin/env python3
"""The lines a change adds or modifies that clang-format would format otherwise (ci/containers/README.md, "Format").

Usage: format-changed-lines.py [-binary CLANG_FORMAT] -style-file FILE [-note-heading TEXT] < DIFF
       format-changed-lines.py -files < DIFF

DIFF is `git diff -U0` with the prefixes a/ and b/; the files are read from the current directory. clang-format runs per
file with --lines of the added and modified lines and the style of FILE without include and using-declaration sorting.
Each replacement counts against the lines whose text it changes: text within a line counts against that line, the
whitespace at the end of a line against that line, and the empty lines and indentation in front of a line against that
line. A line of a block of at least MOVED_MIN_ALNUM alphanumeric characters that the same diff deletes and adds unchanged
counts as existing code (whitespace-only lines never do).

Prints "<file>:<line>: <text>" for each added or modified line a replacement counts against, the diff of the file to
the file with only those changes (required), and, after TEXT, the diff to the file with all replacements (not
required); exits 1. Exits 0 and prints nothing when there is no such line, and 2 on any error (message on stderr).
-files prints the files with added or modified lines, one per line.
"""

import argparse
import difflib
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

MOVED_MIN_ALNUM = 20
SORT_KEYS = (("SortIncludes", "Never"), ("SortUsingDeclarations", "Never"))
HUNK = re.compile(rb"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?")


class Error(Exception):
    pass


def parse_diff(data):
    """The added runs per file ({name: [(first line, [lines])]}) and the deleted runs of all files ([[lines]])."""
    files, deleted, name = {}, [], None
    old_left = new_left = 0
    for line in data.split(b"\n")[:-1] if data.endswith(b"\n") else data.split(b"\n"):
        if old_left or new_left:
            if line.startswith(b"-") and old_left:
                old_left -= 1
                deleted[-1].append(line[1:])
            elif line.startswith(b"+") and new_left:
                new_left -= 1
                files[name][-1][1].append(line[1:])
            elif not line.startswith(b"\\"):
                raise Error("unexpected line in a hunk: %r" % line)
        elif line.startswith(b"+++ "):
            if line == b"+++ /dev/null":
                name = None
            elif line.startswith(b"+++ b/"):
                name = os.fsdecode(line[6:].removesuffix(b"\t"))
            else:
                raise Error("cannot parse: %r" % line)
        elif line.startswith(b"@@"):
            m = HUNK.fullmatch(line)
            if not m:
                raise Error("cannot parse: %r" % line)
            old_left = int(m.group(1) or b"1")
            new_left = int(m.group(3) or b"1")
            if old_left:
                deleted.append([])
            if new_left:
                if name is None:
                    raise Error("added lines without a file: %r" % line)
                files.setdefault(name, []).append((int(m.group(2)), []))
        elif line.startswith((b"-", b"+", b" ")) and not line.startswith(b"--- "):
            raise Error("cannot parse: %r" % line)
    if old_left or new_left:
        raise Error("the diff ends inside a hunk")
    return files, deleted


def added_ranges(runs):
    return [(start, start + len(lines) - 1) for start, lines in runs]


def moved_lines(runs, deleted, used=None):
    """The added lines (numbers) inside blocks the diff deletes and adds unchanged, in the same order, with at least
    MOVED_MIN_ALNUM alphanumeric characters; whitespace-only lines are never moved. Each deleted line counts for one
    added line at most: used holds the (run, line) of the deleted lines taken, also by earlier calls."""
    used = set() if used is None else used
    moved = set()
    for start, added in runs:
        i = 0
        while i < len(added):
            best = (0, 0, 0)
            for r, gone in enumerate(deleted):
                for j in range(len(gone)):
                    n = 0
                    while (i + n < len(added) and j + n < len(gone) and (r, j + n) not in used
                           and added[i + n] == gone[j + n]):
                        n += 1
                    best = max(best, (n, -r, -j))
            n, r, j = best[0], -best[1], -best[2]
            if n and len(re.findall(rb"[A-Za-z0-9]", b"".join(added[i:i + n]))) >= MOVED_MIN_ALNUM:
                used.update((r, j + k) for k in range(n))
                moved.update(start + i + k for k, line in enumerate(added[i:i + n]) if line.strip())
                i += n
            else:
                i += 1
    return moved


def line_spans(data):
    """(start, end) of each line's text, end at its newline (or the end of the data)."""
    spans, start = [], 0
    while start < len(data):
        end = data.find(b"\n", start)
        end = len(data) if end < 0 else end
        spans.append((start, end))
        start = end + 1
    return spans


def line_of(spans, offset):
    for k, (start, end) in enumerate(spans, 1):
        if start <= offset <= end:
            return k
    return len(spans) + 1


def lines_counted(data, spans, offset, length, new):
    """The lines a replacement counts against, from its old and new text split at newlines."""
    olds, news = data[offset:offset + length].split(b"\n"), new.split(b"\n")
    first = line_of(spans, offset)
    if len(olds) == 1:
        return {first} if olds != news else set()
    last = first + len(olds) - 1
    changed = len(olds) != len(news)
    hit = set()
    if olds[0] != news[0] or len(news) == 1:
        hit.add(first)
    if changed or olds[-1] != news[-1]:
        hit.add(last)
    hit.update(first + i for i in range(1, len(olds) - 1) if changed or olds[i] != news[i])
    return hit


def required_text(data, spans, offset, length, new, required):
    """The replacement's text with only the parts that count against a required line taken from the new text."""
    olds, news = data[offset:offset + length].split(b"\n"), new.split(b"\n")
    if len(olds) == 1 or len(news) == 1:
        return new if lines_counted(data, spans, offset, length, new) & required else data[offset:offset + length]
    first = line_of(spans, offset)
    if len(olds) == len(news):
        return b"\n".join(n if first + i in required else o for i, (o, n) in enumerate(zip(olds, news)))
    head = news[0] if first in required else olds[0]
    tail = news[1:] if set(range(first + 1, first + len(olds))) & required else olds[1:]
    return b"\n".join([head] + tail)


def derive_style(dump):
    """The --dump-config text with include and using-declaration sorting off."""
    lines = dump.split("\n")
    for key, value in SORT_KEYS:
        found = [i for i, line in enumerate(lines) if re.match(r"%s:\s" % key, line)]
        if len(found) != 1:
            raise Error("--dump-config has %d lines of %s" % (len(found), key))
        lines[found[0]] = "%s: %s" % (key, value)
    return "\n".join(lines)


def apply(data, replacements):
    for offset, length, text in sorted(replacements, reverse=True):
        data = data[:offset] + text + data[offset + length:]
    return data


def keep_lines(data):
    lines = [line + b"\n" for line in data.split(b"\n")]
    lines[-1] = lines[-1][:-1]
    return lines if lines[-1] else lines[:-1]


def udiff(a, b, name, a_label, b_label):
    name = os.fsencode(name)
    return b"".join(difflib.diff_bytes(difflib.unified_diff, keep_lines(a), keep_lines(b), name, name,
                                       a_label.encode(), b_label.encode()))


def run(cmd):
    out = subprocess.run(cmd, capture_output=True)
    if out.returncode:
        raise Error("%s exits with status %d: %s" % (" ".join(cmd), out.returncode, os.fsdecode(out.stderr).strip()))
    return out.stdout


def check_file(binary, style, name, runs, deleted, used):
    """(failing lines with their text, the required diff, the not-required diff) of one file."""
    cmd = [binary, "-style=file:" + style, "--output-replacements-xml"]
    for first, last in added_ranges(runs):
        cmd += ["--lines", "%d:%d" % (first, last)]
    out = run(cmd + [name])
    try:
        root = ET.fromstring(out)
    except ET.ParseError as e:
        raise Error("%s: the replacements of clang-format are not well-formed XML: %s" % (name, e))
    if root.get("incomplete_format") != "false":
        raise Error("%s: clang-format reports incomplete_format=%s" % (name, root.get("incomplete_format")))
    with open(name, "rb") as f:
        data = f.read()
    spans = line_spans(data)
    added = {k for first, last in added_ranges(runs) for k in range(first, last + 1)}
    if max(added) > len(spans):
        raise Error("%s: the diff adds line %d, the file has %d lines" % (name, max(added), len(spans)))
    required = added - moved_lines(runs, deleted, used)
    replacements = [(int(r.get("offset")), int(r.get("length")), (r.text or "").encode())
                    for r in root.iter("replacement")]
    failing, kept = set(), []
    for offset, length, new in replacements:
        failing |= lines_counted(data, spans, offset, length, new) & required
        kept.append((offset, length, required_text(data, spans, offset, length, new, required)))
    lines = [b"%s:%d: %s\n" % (os.fsencode(name), k, data[spans[k - 1][0]:spans[k - 1][1]]) for k in sorted(failing)]
    fixed = apply(data, kept)
    return (lines, udiff(data, fixed, name, "(as checked)", "(required)"),
            udiff(fixed, apply(data, replacements), name, "(required)", "(not required)"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("-binary", default="clang-format")
    parser.add_argument("-style-file")
    parser.add_argument("-note-heading", default="NOTE (not required):")
    parser.add_argument("-files", action="store_true")
    args = parser.parse_args(argv)
    try:
        files, deleted = parse_diff(sys.stdin.buffer.read())
        if args.files:
            sys.stdout.write("".join(name + "\n" for name in files))
            return 0
        if not args.style_file:
            raise Error("-style-file is required")
        failing, notes, used = [], [], set()
        with tempfile.TemporaryDirectory() as tmp:
            style = os.path.join(tmp, ".clang-format")
            with open(style, "w") as f:
                f.write(derive_style(os.fsdecode(run([args.binary, "-style=file:" + args.style_file, "--dump-config"]))))
            for name, runs in files.items():
                lines, required, rest = check_file(args.binary, style, name, runs, deleted, used)
                if lines:
                    failing += lines + [required]
                notes += [rest] if rest else []
    except Exception as e:  # any error is status 2, never a pass or a finding
        sys.stderr.write("format-changed-lines.py: %s: %s\n" % (type(e).__name__, e))
        return 2
    if not failing:
        return 0
    sys.stdout.buffer.write(b"".join(failing))
    if notes:
        sys.stdout.buffer.write(args.note_heading.encode() + b"\n" + b"".join(notes))
    sys.stdout.flush()
    return 1


if __name__ == "__main__":
    sys.exit(main())
