#!/usr/bin/env python3
"""Source checks of the lint step (ci/containers/README.md, "Lint"); only files tracked by git count.

Usage: lint-tree.py --root DIR check | python-files OUT | ruff-output FILE STATUS | shell-scripts NAME... |
           action-workflows OUT

Prints PASS and FAIL lines; exits 1 after a FAIL line.
"""

import json
import os
import re
import subprocess
import sys

ALLOW = "contrib/devtools/lint-allow.txt"
COUNTS = "contrib/devtools/lint-counts.json"
RUFF_CONFIG = "contrib/devtools/lint-ruff.toml"
ATTRIBUTION = "doc/assets-attribution.txt"
DEBIAN = "contrib/debian/"
VENDORED = ("src/leveldb/", "src/secp256k1/", "src/univalue/", "src/crypto/ctaes/", "src/scrypt-jane/")
CPP_RULES = ("include-guard", "using-namespace")
NOT_NEEDED = "not needed (the rule reports nothing for this file)"
# An #include line (kept), a comment, or a string or character literal (a literal ends at the end of its line).
TOKEN = re.compile(r"""(^[ \t]*#[ \t]*include[ \t]*["<][^\n]*)|//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?""",
                   re.S | re.M)
BOOST = re.compile(r'\s*#\s*include\s*[<"]boost/')
FINDING = re.compile(r"(.+?):\d+:\d+: (invalid-syntax:|[A-Z]+[0-9]+(?: \[\*\])?) ")
# A field of the attribution list at the start of a line; a line that starts with a blank continues the field.
FIELD = re.compile(r"(Files|Copyright|License text|License|Comment):(.*)")
NOT_FIELD = "not a field (Files:, Copyright:, License:, License text:, Comment:) or an indented line continuing one"
SHELL_LINE = re.compile(rb"#!.*[/ ](ba|da|k|z)?sh(\s|$)")
# A shell: key at the start of a line or in a mapping in braces, with the rest of the line.
SHELL_KEY = re.compile(r"""\s*(?:- +)?(?:\{(?:.*,)?\s*)?["']?shell["']?\s*:(.*)""")
# A key with a block (| or >), a value that is a mapping in braces, a quoted value.
BLOCK = re.compile(r"""(\s*(?:- +)*)["']?[\w-]+["']?\s*:\s+(?:[&!]\S+\s+)*[|>][-+\d]*\s*(?:#.*)?""")
BRACES = re.compile(r"""\s*(?:- +)*(?:["']?[\w-]+["']?\s*:\s+)?(?:[&!]\S+\s+)*\{""")
QUOTED = re.compile(r"""(?<=[\s{\[,:])(?:"(?:[^"\\]|\\.)*"|'[^']*')""")
BASH = re.compile(r"""\s+(["']?)bash\1\s*(?:[,}].*|\s#.*)?""")
LINES = []


def ok(text):
    LINES.append("PASS " + text)


def fail(text):
    LINES.append("FAIL " + text)


def tracked(root, *paths):
    """The files git tracks under paths that are in the work tree."""
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--"] + list(paths), env=env, capture_output=True, check=True)
    files = out.stdout.decode().split("\0")[:-1]
    for f in files:
        text = f + ": tracked by git but missing from the work tree"
        if not os.path.isfile(os.path.join(root, f)) and "FAIL " + text not in LINES:
            fail(text)
    return [f for f in files if os.path.isfile(os.path.join(root, f))]


def code_lines(root, path):
    """The lines of a C or C++ file, comments and literals blanked."""
    with open(os.path.join(root, path), encoding="utf8", errors="replace") as f:
        text = f.read()
    return TOKEN.sub(lambda m: m.group(1) or re.sub(r"[^\n]", " ", m.group()), text).split("\n")


def guard(lines):
    """The name of the #ifndef and #define that are the first two directives
    after a leading #ifndef __cplusplus block, or None."""
    directives = [re.sub(r"^#\s*", "#", line.strip()) for line in lines if line.strip().startswith("#")]
    if directives and re.fullmatch(r"#ifndef\s+__cplusplus", directives[0]):
        ends = [i for i, d in enumerate(directives) if re.match(r"#endif\b", d)] + [len(directives)]
        directives = directives[ends[0] + 1:]
    m = re.fullmatch(r"#ifndef\s+(\w+)", directives[0]) if directives else None
    if m and len(directives) > 1 and re.fullmatch(r"#define\s+%s(\s.*)?" % m.group(1), directives[1]):
        return m.group(1)
    return None


def ruff_rules(root):
    try:
        with open(os.path.join(root, RUFF_CONFIG), encoding="utf8") as f:
            m = re.search(r"^select\s*=\s*\[(.*?)\]", f.read(), re.M | re.S)
    except FileNotFoundError:
        m = None
    if not m:
        fail(RUFF_CONFIG + ": no such file or no select list")
    return tuple(re.findall(r'"([A-Z]+[0-9]+)"', m.group(1))) if m else ()


def read_allow(root, rules, report=True):
    """{(file, rule): line} of the allow file; reports bad lines when report is set."""
    entries, bad = {}, []
    if not os.path.isfile(os.path.join(root, ALLOW)):
        bad.append(ALLOW + ": no such file")
    else:
        with open(os.path.join(root, ALLOW), encoding="utf8") as f:
            for n, line in enumerate(f, 1):
                text = line.split("#", 1)[0].strip()
                key, where = tuple(text.split()), "%s:%d: %s: " % (ALLOW, n, text)
                if not text:
                    continue
                elif len(key) != 2:
                    bad.append(where + "want a file and a rule")
                elif key[1] not in rules:
                    bad.append(where + "unknown rule (%s)" % ", ".join(rules))
                elif key in entries:
                    bad.append(where + "repeats line %d" % entries[key])
                elif not os.path.isfile(os.path.join(root, key[0])):
                    bad.append(where + "no such file")
                else:
                    entries[key] = n
    for text in bad if report else ():
        fail(text)
    return entries


def not_needed(entries, rules, used):
    for (path, rule), n in sorted(entries.items(), key=lambda e: e[1]):
        if rule in rules and (path, rule) not in used:
            fail("%s:%d: %s %s: %s" % (ALLOW, n, path, rule, NOT_NEEDED))


def check(root):
    source_checks(root)
    attribution(root)
    debian(root)


def attribution(root):
    """From the first field on, each line that is not blank is a field or an
    indented line continuing one. Each token of a Files: field and a License
    text: value of one token without :// match a tracked file; every tracked
    license file but the top-level COPYING is matched by one of them."""
    if not os.path.isfile(os.path.join(root, ATTRIBUTION)):
        return fail(ATTRIBUTION + ": no such file")
    fields, field, failed = [], None, []
    with open(os.path.join(root, ATTRIBUTION), encoding="utf8") as f:
        for n, line in enumerate(f, 1):
            m = FIELD.match(line)
            if m:
                field = (m.group(1), [])
                fields.append(field)
            elif not line.strip():
                field = None
            elif fields and (field is None or not line[:1].isspace()):
                field = None
                failed.append("%s:%d: %s: %s" % (ATTRIBUTION, n, line.strip(), NOT_FIELD))
            if field:
                field[1].extend((word, n) for word in re.split(r"[\s,]+", m.group(2) if m else line) if word)
    tokens = [t for name, words in fields if name == "Files" or name == "License text" and len(words) == 1
              and "://" not in words[0][0] for t in words]
    named = set()
    for token, n in tokens:
        matches = tracked(root, ":(glob)" + token)
        named.update(matches)
        if not matches:
            failed.append("%s:%d: %s: no tracked file matches" % (ATTRIBUTION, n, token))
    licenses = [p for p in tracked(root, ":(glob,icase)**/license*", ":(glob,icase)**/copying*") if p != "COPYING"]
    failed += ["%s: license file not named in %s" % (p, ATTRIBUTION) for p in licenses if p not in named]
    report(failed, "%s: %d paths and globs match tracked files, %d license files named" % (ATTRIBUTION, len(tokens), len(licenses)))


def report(failed, text):
    for line in failed:
        fail(line)
    if not failed:
        ok(text)


def debian(root):
    """No page of contrib/debian/manpages/ has an option that src/init.cpp
    calls an unsupported argument; each pattern of a Files: field of
    contrib/debian/copyright matches a tracked file (debian/ stands for
    contrib/debian/); contrib/debian/control names no miniupnpc and no Qt 4
    package."""
    def lines(path):
        with open(os.path.join(root, path), encoding="utf8", errors="replace") as f:
            return [("%s:%d: " % (path, n), line) for n, line in enumerate(f, 1)]

    options = {o for _, line in lines("src/init.cpp") for o in re.findall(r'"Unsupported argument (-\w+)', line)}
    pages = tracked(root, DEBIAN + "manpages/")
    failed = [] if options else ["src/init.cpp calls no argument unsupported"]
    failed += [] if pages else [DEBIAN + "manpages/ has no page"]
    for where, line in [x for page in pages for x in lines(page)]:
        words = re.findall(r"(?<![\w-])-?(-\w[\w-]*)", re.sub(r"\\f(?:\(..|.)", " ", line).replace("\\-", "-"))
        failed += ["%s%s: src/init.cpp calls it an unsupported argument" % (where, o) for o in words if o in options]
    report(failed, "no page of %smanpages/ (%d) has an option that src/init.cpp calls an unsupported argument (%d)"
           % (DEBIAN, len(pages), len(options)))
    names, files, patterns = "\n".join(tracked(root)), False, []
    for where, line in lines(DEBIAN + "copyright"):
        files = line.startswith("Files:") or files and line[:1].isspace() and bool(line.strip())
        patterns += [(where, p) for p in line.replace("Files:", "").split()] if files else []
    globs = [re.escape(re.sub("^debian/", DEBIAN, p)).replace(r"\*", ".*").replace(r"\?", ".") for _, p in patterns]
    failed = ["%s%s: no tracked file matches" % (where, p) for (where, p), glob in zip(patterns, globs) if not re.search("^%s$" % glob, names, re.M)]
    report(failed if patterns else [DEBIAN + "copyright has no Files: pattern"],
           "%scopyright: %d patterns match tracked files" % (DEBIAN, len(patterns)))
    unwanted = re.compile(r"[\w.+-]*(?:miniupnpc|qt4|libqt[a-z]+4)[\w.+-]*")
    report([where + p + ": miniupnpc or Qt 4" for where, line in lines(DEBIAN + "control") for p in unwanted.findall(line)],
           DEBIAN + "control names no miniupnpc and no Qt 4 package")


def source_checks(root):
    files = tracked(root, "src")
    entries = read_allow(root, CPP_RULES + ruff_rules(root))
    sources = [f for f in files if f.endswith((".h", ".hpp", ".c", ".cpp", ".cc", ".mm")) and not f.startswith(VENDORED)]
    headers = [f for f in sources if f.endswith((".h", ".hpp")) and f != "src/tinyformat.h"]
    findings, guards, boost = {}, {}, 0
    for path in sources:
        lines = code_lines(root, path)
        boost += sum(1 for line in lines if BOOST.match(line))
        if path not in headers:
            continue
        name, base = guard(lines), re.sub(r"[^A-Z0-9]", "_", path[len("src/"):].upper())
        if name not in ("BITCOIN_" + base, "YACOIN_" + base):
            findings[(path, "include-guard")] = ["%s: %s, want BITCOIN_%s or YACOIN_%s" % (
                path, "include guard " + name if name else "no include guard", base, base)]
        guards.setdefault(name, []).append(path)
        using = ["%s:%d: using namespace in a header" % (path, n)
                 for n, line in enumerate(lines, 1) if re.search(r"\busing\s+namespace\b", line)]
        if using:
            findings[(path, "using-namespace")] = using
    failed = set()
    for key, texts in sorted(findings.items()):
        if key not in entries:
            failed.add(key[1])
            for text in texts:
                fail(text)
    not_needed(entries, CPP_RULES, findings)
    for name, paths in sorted((n, p) for n, p in guards.items() if n and len(p) > 1):
        failed.add("include-guard")
        fail("include guard %s in more than one header: %s" % (name, " ".join(paths)))
    if "include-guard" not in failed:
        ok("include guards in the path form in %d headers under src/ (%d in the allow file)"
           % (len(headers), sum(1 for _, rule in entries if rule == "include-guard")))
    if "using-namespace" not in failed:
        ok("no using namespace in %d headers under src/" % len(headers))
    try:
        with open(os.path.join(root, COUNTS), encoding="utf8") as f:
            recorded = json.load(f)["boost-includes"]
        if type(recorded) is not int or recorded < 0:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        return fail('%s: want {"boost-includes": <count>}' % COUNTS)
    if boost > recorded:
        fail("%d Boost includes under src/, above the recorded %d (%s)" % (boost, recorded, COUNTS))
    else:
        ok("%d Boost includes under src/ (recorded %d)%s" % (boost, recorded, "; the recorded value in %s can be lowered to %d"
                                                             % (COUNTS, boost) if boost < recorded else ""))


def python_script(root, path):
    with open(os.path.join(root, path), "rb") as f:
        line = f.readline()
    return "." not in os.path.basename(path) and line.startswith(b"#!") and b"python" in line


def python_files(root, out):
    selected = [f for f in tracked(root, "test/functional/", "contrib/") if f.endswith(".py") or python_script(root, f)]
    with open(out, "wb") as f:
        f.write(b"".join(path.encode() + b"\0" for path in selected))
    if selected:
        ok("%d Python files under test/functional/ and contrib/" % len(selected))
    else:
        fail("no Python files under test/functional/ and contrib/")


def ruff_output(root, path, status):
    rules = ruff_rules(root)
    entries = read_allow(root, CPP_RULES + rules, report=False)
    with open(path, encoding="utf8", errors="replace") as f:
        lines = [line for line in f.read().splitlines() if line.strip()]
    if status not in ("0", "1"):
        return [fail("ruff (status %s): %s" % (status, line)) for line in lines or ["no output"]]
    used, count = set(), 0
    for line in lines:
        m = FINDING.match(line)
        key = m and (m.group(1), m.group(2).split()[0].rstrip(":"))
        count += bool(m)
        if key in entries:
            used.add(key)
        else:
            fail("ruff: " + line if m else "ruff: unexpected output: " + line)
    if (status == "1") != bool(count):
        fail("ruff: status %s %s a finding" % (status, "without" if count == 0 else "with"))
    not_needed(entries, rules, used)
    if not any(line.startswith("FAIL ") for line in LINES):
        ok("ruff (%s and syntax errors): no finding outside the allow file%s"
           % (", ".join(rules), " (%d allowed)" % len(used) if used else ""))


def shell_scripts(root, *listed):
    """Each shell script (*.sh, or a shell in the #! line) of these directories is one of listed."""
    found = []
    for path in tracked(root, "ci/", ".github/", "contrib/devtools/"):
        with open(os.path.join(root, path), "rb") as f:
            if path.endswith(".sh") or SHELL_LINE.match(f.readline()):
                found.append(path)
    missing = [path for path in found if path not in listed]
    for path in missing:
        fail(path + ": a shell script that is not in LINT_SCRIPTS (ci/containers/check.sh)")
    if not found:
        fail("no shell scripts under ci/, .github/ and contrib/devtools/")
    elif not missing:
        ok("%d shell scripts under ci/, .github/ and contrib/devtools/ are listed" % len(found))


def action_workflow(path, lines):
    """The lines of a composite action as a workflow for actionlint: its steps as the steps of a job, each on its
    own line number, after a head that declares the action's inputs; every other line is empty."""
    section, inputs, start, block, out = None, {}, None, None, [""] * len(lines)
    for n, line in enumerate(lines):
        if re.match(r"[^\s#]", line):
            section = line.split(":")[0]
        key = re.match(r"""  (["']?)([\w-]+)\1:""", line)
        if section == "inputs" and key:
            inputs[key.group(2)] = {"type": "string"}
        elif section == "runs" and start is None and n > 3 and re.fullmatch(r"  steps:\s*(#.*)?", line):
            start, out[n] = n, "    steps:"
        elif section == "runs" and start is not None:
            out[n] = line
            if block and (not line.strip() or len(line) - len(line.lstrip()) > len(block.group(1))):
                continue
            block = BLOCK.fullmatch(line)
            # Quoted values of more than a word can hold braces and commas; a lone quote in a plain value is no quoted value.
            text = QUOTED.sub(lambda m: m.group() if m.group()[1:-1].isalnum() else "''", line)
            shells = [m.group(1) for m in map(SHELL_KEY.match, (line, text)) if m]
            if BRACES.match(text) and text.count("{") != text.count("}"):
                fail("%s:%d: a mapping in braces that does not end on its line: %s" % (path, n + 1, line.strip()))
            elif not all(BASH.fullmatch(shell) for shell in shells):
                fail("%s:%d: a step whose shell is not bash: %s" % (path, n + 1, line.strip()))
    if start is None:
        fail(path + ": no line '  steps:' under runs:")
    out[:4] = ["on: " + json.dumps({"workflow_call": {"inputs": inputs}}), "jobs:", "  action:", "    runs-on: ubuntu-latest"]
    return out


def action_workflows(root, out):
    """Writes each composite action under .github/ as a workflow (action_workflow) to the same path under out."""
    paths = [p for p in tracked(root, ".github/") if os.path.basename(p) in ("action.yml", "action.yaml")]
    for path in paths:
        with open(os.path.join(root, path), encoding="utf8") as f:
            lines = action_workflow(path, f.read().split("\n"))
        os.makedirs(os.path.dirname(os.path.join(out, path)), exist_ok=True)
        with open(os.path.join(out, path), "w", encoding="utf8") as f:
            f.write("\n".join(lines))
    if not paths:
        fail("no action.yml or action.yaml under .github/")
    elif not any(line.startswith("FAIL ") for line in LINES):
        ok("%d action files under .github/ read as workflows: %s" % (len(paths), " ".join(paths)))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    commands = {"check": (check, 3), "python-files": (python_files, 4), "ruff-output": (ruff_output, 5),
                "shell-scripts": (shell_scripts, max(4, len(argv))), "action-workflows": (action_workflows, 4)}
    if len(argv) < 3 or argv[0] != "--root" or commands.get(argv[2], (0, 0))[1] != len(argv):
        print(__doc__, file=sys.stderr)
        return 2
    del LINES[:]
    try:
        commands[argv[2]][0](argv[1], *argv[3:])
    except subprocess.CalledProcessError as e:
        fail("git ls-files: " + (e.stderr.decode(errors="replace").strip().splitlines() or ["status %d" % e.returncode])[0])
    except OSError as e:
        fail(str(e))
    if LINES:
        print("\n".join(LINES))
    return 1 if any(line.startswith("FAIL ") for line in LINES) else 0


if __name__ == "__main__":
    sys.exit(main())
