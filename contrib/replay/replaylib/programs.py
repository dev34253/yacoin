"""The replayed programs of replay-pr.py: the list of the programs replayed
against one reference folder, the build-info regions of a program (the
GNU build ID, the version string's 12 hex digits and the date's digits),
the comparison of two programs apart from them, and the append of a
replayed program to the list."""

import collections
import fcntl
import hashlib
import json
import os
import re
import stat
import struct

from .prconfig import Refused, _shared

KEYS = ("commit", "kind", "report", "result", "sha256")
VERSION = re.compile(rb"v[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+-([0-9a-f]{12})(?![0-9a-f])")
DATE = re.compile(rb"(?<![0-9])[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}(?![0-9])")
CHUNK = 1 << 16

# The offsets of the build ID, the version and the date, their texts, the masked offsets.
Regions = collections.namedtuple("Regions", "build_id version date version_text date_text masked")


class NotComparable(Exception):
    pass


def _check(path, what, kind=stat.S_ISREG):
    if not kind(os.lstat(path).st_mode):
        raise Refused("%s is not a %s" % (what, "directory" if kind is stat.S_ISDIR else "regular file"))
    if _shared(path):
        raise Refused("%s is writable by group or others" % what)


def load(state_dir, sums_sha256):
    """The entries of the list for the reference sums_sha256; raises Refused."""
    top = os.path.join(state_dir, "programs")
    path = os.path.join(top, sums_sha256, "list.jsonl")
    for p, kind in ((top, stat.S_ISDIR), (os.path.dirname(path), stat.S_ISDIR), (path, stat.S_ISREG)):
        if not os.path.lexists(p):
            return []
        _check(p, os.path.relpath(p, state_dir), kind)
    with open(path, "rb") as f:
        data = f.read()
    try:
        lines = data.decode().split("\n")
    except UnicodeDecodeError:
        raise Refused("the list of replayed programs is not UTF-8")
    entries = []
    for n, line in enumerate(lines[:-1] if lines[-1] == "" else lines, 1):
        why = "the list of replayed programs: line %d " % n
        try:
            e = json.loads(line)
        except ValueError:
            raise Refused(why + "is not JSON")
        if not isinstance(e, dict) or sorted(e) != list(KEYS):
            raise Refused(why + "must have the keys " + ", ".join(KEYS))
        if not (all(isinstance(v, str) for v in e.values()) and re.fullmatch("[0-9a-f]{64}", e["sha256"])
                and re.fullmatch("[0-9a-f]{40}", e["commit"])):
            raise Refused(why + "must have strings, a SHA-256 and a commit id")
        entries.append(e)
    return entries


def read(state_dir, sums_sha256, entry):
    """The content of entry's program file, checked; raises Refused."""
    path = os.path.join(state_dir, "programs", sums_sha256, entry["sha256"])
    what = "the program file of %s" % entry["commit"]
    if not os.path.lexists(path):
        raise Refused("%s is missing" % what)
    _check(path, what)
    with open(path, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise Refused("%s does not have the SHA-256 of its list entry" % what)
    return data


def candidates(state_dir, sums_sha256):
    """The entries of an identical full replay, their files checked."""
    out = [e for e in load(state_dir, sums_sha256) if (e["kind"], e["result"]) == ("full replay", "identical")]
    for e in out:
        read(state_dir, sums_sha256, e)
    return out


def append(state_dir, sums_sha256, program, entry):
    """Appends entry, an identical full replay of the file program, to the
    list for the reference sums_sha256, with the program file beside it,
    under slots/programs.lock; "already listed" when an identical full
    replay with its SHA-256 is listed. Raises Refused or OSError."""
    d = os.path.join(state_dir, "programs", sums_sha256)
    for p in (os.path.dirname(d), d):
        try:
            os.mkdir(p, 0o700)
        except FileExistsError:
            pass
    with open(os.path.join(state_dir, "slots", "programs.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if any(e["sha256"] == entry["sha256"] for e in candidates(state_dir, sums_sha256)):
            return "already listed"
        with open(program, "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise Refused("the program does not have the SHA-256 of its build")
        path = os.path.join(d, entry["sha256"])
        if os.path.lexists(path):
            read(state_dir, sums_sha256, entry)
        else:
            if os.path.lexists(path + ".tmp"):
                os.unlink(path + ".tmp")
            with os.fdopen(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400),
                           "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.rename(path + ".tmp", path)
        fd = os.open(os.path.join(d, "list.jsonl"), os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+b") as f:
            end = f.seek(0, os.SEEK_END)
            first = "" if end == 0 or os.pread(fd, 1, end - 1) == b"\n" else "\n"
            f.write((first + json.dumps(entry, sort_keys=True) + "\n").encode())
            f.flush()
            os.fsync(fd)
    return "appended"


def build_id(data):
    """The offset of the GNU build ID in the ELF64 program data."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        raise NotComparable("not an ELF64 little-endian file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    if shentsize != 64 or not 0 < shnum or shstrndx >= shnum or shoff + 64 * shnum > len(data):
        raise NotComparable("the section table is not inside the file")
    sections = [struct.unpack_from("<IIQQQQ", data, shoff + 64 * i) for i in range(shnum)]
    names_off, names_size = sections[shstrndx][4:6]
    if names_off + names_size > len(data):
        raise NotComparable("the section table is not inside the file")
    found = []
    for name, kind, _, _, off, size in sections:
        end = data.find(b"\0", names_off + name, names_off + names_size)
        if end < 0:
            raise NotComparable("the section table is not inside the file")
        if data[names_off + name:end] == b".note.gnu.build-id":
            found.append((kind, off, size))
    if len(found) != 1:
        raise NotComparable("%d sections .note.gnu.build-id" % len(found))
    kind, off, size = found[0]
    if (kind != 7 or size < 36 or off + size > len(data) or struct.unpack_from("<III", data, off) != (4, 20, 3)
            or data[off + 12:off + 16] != b"GNU\0"):
        raise NotComparable("the section .note.gnu.build-id holds no GNU build ID of 20 bytes")
    return off + 16


def regions(data, commit):
    """The regions of the program data built from commit."""
    bid = build_id(data)
    versions, dates = list(VERSION.finditer(data)), list(DATE.finditer(data))
    if len(versions) != 1 or len(dates) != 1:
        raise NotComparable("%d version strings and %d date strings" % (len(versions), len(dates)))
    v, d = versions[0], dates[0]
    if v.group(1) != commit[:12].encode():
        raise NotComparable("the version string names %s, not %s" % (v.group(1).decode(), commit[:12]))
    if data[v.end():v.end() + 6] == b"-dirty":
        raise NotComparable("the version string ends in -dirty")
    masked = (set(range(bid, bid + 20)) | set(range(v.start(1), v.end(1)))
              | {d.start() + i for i, c in enumerate(d.group()) if 48 <= c <= 57})
    return Regions(bid, v.start(), d.start(), v.group().decode(), d.group().decode(), masked)


def compare(a, ra, b, rb):
    """(equal, different or not comparable; differing bytes outside the masked ones; reason)."""
    if len(a) != len(b):
        return "not comparable", None, "the sizes differ"
    if ra[:3] != rb[:3]:
        return "not comparable", None, "the regions are at other offsets"
    x, y = bytearray(a), bytearray(b)
    for i in ra.masked:
        x[i] = y[i] = 0
    n = 0
    for s in range(0, len(x), CHUNK):
        if x[s:s + CHUNK] != y[s:s + CHUNK]:
            n += sum(p != q for p, q in zip(x[s:s + CHUNK], y[s:s + CHUNK]))
    return ("equal" if n == 0 else "different"), n, None


def choose(program, commit, entries, read_entry):
    """(the first entry whose program equals program apart from the regions, or None; the
    comparisons). Raises NotComparable when program is no build of commit."""
    rp = regions(program, commit)
    comparisons = []
    for e in entries:
        data = read_entry(e)
        try:
            verdict, n, why = compare(program, rp, data, regions(data, e["commit"]))
        except NotComparable as x:
            verdict, n, why = "not comparable", None, "the replayed program: %s" % x
        comparisons.append({"commit": e["commit"], "sha256": e["sha256"], "verdict": verdict, "differing_bytes": n,
                            "reason": why})
        if verdict == "equal":
            return e, comparisons
    return None, comparisons
