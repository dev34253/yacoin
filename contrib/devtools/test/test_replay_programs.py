"""Tests of contrib/replay/replaylib/programs.py: the replayed-programs list
of replay-pr.py and its append, the build-info regions of a program and the
comparison of two programs apart from them.

The programs are synthetic ELF64 files built here: a header, a GNU
build-ID note, a second note of type 3 with another owner, a text section
with one version and one date string, a NOBITS section, the section-name
table and the section table. The commits are made-up ids.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import fcntl
import hashlib
import json
import os
import shutil
import struct
import tempfile
import threading
import unittest
import unittest.mock

import replay_testutil  # noqa: F401  (puts contrib/replay on the path)
from replaylib import prconfig, programs

HEAD = "a1" * 20
CAND = "b2" * 20
THIRD = "c3" * 20
SUMS = "d4" * 32
OTHER_SUMS = "e5" * 32
DATE = b"2026-01-01 00:00:00 -0500"


class Program:
    """A synthetic ELF64 program and the offsets of its parts."""

    def __init__(self, commit, date=DATE, build_id=b"\x11" * 20, text=b"\x55\x48\x89\xe5program text", pad=b"",
                 suffix=b"-leveldb", extra=b"", id_name=b".note.gnu.build-id", note_type=3, owner=b"GNU\0",
                 descsz=20, id_type=7, prefix=b"v1.11.0.0-", decoy_name=b".note.stapsdt", id_size=None):
        names = [b"", id_name, decoy_name, b".text", b".bss", b".shstrtab"]
        shstrtab, name_off = b"", []
        for n in names:
            name_off.append(len(shstrtab))
            shstrtab += n + b"\0"
        note = struct.pack("<III", len(owner), descsz, note_type) + owner + build_id
        decoy = struct.pack("<III", 8, 8, 3) + b"stapsdt\0" + b"\x22" * 8
        self.version_text = prefix + commit[:12].encode()
        body = text + pad + b"\0YAC-" + self.version_text + suffix + b"\0" + date + b"\0" + extra
        out = bytearray(64)
        self.build_id = len(out) + 16
        note_off = len(out)
        out += note
        decoy_off = len(out)
        out += decoy
        self.text = len(out)
        out += body
        self.version = self.text + body.index(prefix)
        self.digits = self.version + 10
        self.date = self.text + body.index(date) if date else None
        strtab_off = len(out)
        out += shstrtab
        while len(out) % 8:
            out += b"\0"
        self.shoff = len(out)
        sections = [(0, 0, 0, 0), (name_off[1], id_type, note_off, id_size or len(note)), (name_off[2], 7, decoy_off, len(decoy)),
                    (name_off[3], 1, self.text, len(body)), (name_off[4], 8, len(out) + 6 * 64, 1 << 20),
                    (name_off[5], 3, strtab_off, len(shstrtab))]
        for name, typ, off, size in sections:
            out += struct.pack("<IIQQQQIIQQ", name, typ, 0, 0x400000 + off, off, size, 0, 0, 1, 0)
        out[0:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9, 3, 0x3e, 1, 0, 0,
                                self.shoff, 0, 64, 0, 0, 64, len(sections), len(sections) - 1)
        self.data = bytes(out)

    def changed(self, *offsets):
        d = bytearray(self.data)
        for o in offsets:
            d[o] ^= 0x01
        return bytes(d)


def masked_of(p):
    digits = [p.date + i for i, c in enumerate(DATE) if 48 <= c <= 57]
    return list(range(p.build_id, p.build_id + 20)) + list(range(p.digits, p.digits + 12)) + digits


class RegionTest(unittest.TestCase):
    def test_found(self):
        p = Program(HEAD)
        r = programs.regions(p.data, HEAD)
        self.assertEqual((r.build_id, r.version, r.date), (p.build_id, p.version, p.date))
        self.assertEqual(r.version_text, p.version_text.decode())
        self.assertEqual(r.date_text, DATE.decode())
        self.assertEqual(sorted(r.masked), sorted(masked_of(p)))
        self.assertEqual(len(r.masked), 20 + 12 + 18)
        q = Program(HEAD, pad=b"\0" * 7)
        self.assertEqual(programs.regions(q.data, HEAD).version, p.version + 7)

    def not_comparable(self, data, want, commit=HEAD):
        with self.assertRaises(programs.NotComparable) as cm:
            programs.regions(data, commit)
        self.assertIn(want, str(cm.exception))

    def test_not_comparable(self):
        p = Program(HEAD)
        self.not_comparable(b"\x7fELF", "ELF64")
        self.not_comparable(b"#!/bin/sh\n" + p.data[10:], "ELF64")
        self.not_comparable(b"\x7fELG" + p.data[4:], "ELF64")
        self.not_comparable(p.data[:4] + b"\x01" + p.data[5:], "ELF64")
        self.not_comparable(p.data[:5] + b"\x02" + p.data[5:], "ELF64")
        self.not_comparable(p.data[:p.shoff + 64 * 5], "section table")
        self.not_comparable(p.data[:0x3a] + struct.pack("<H", 40) + p.data[0x3c:], "section table")
        self.not_comparable(p.data[:0x3c] + struct.pack("<H", 0) + p.data[0x3e:], "section table")
        self.not_comparable(p.data[:0x3e] + struct.pack("<H", 6) + p.data[0x40:], "section table")
        self.not_comparable(Program(HEAD, id_name=b".note.gnu.build-xx").data, "0 sections .note.gnu.build-id")
        self.not_comparable(Program(HEAD, decoy_name=b".note.gnu.build-id").data, "2 sections .note.gnu.build-id")
        self.not_comparable(Program(HEAD, id_type=1).data, "GNU build ID")
        self.not_comparable(Program(HEAD, note_type=1).data, "GNU build ID")
        self.not_comparable(Program(HEAD, owner=b"GNX\0").data, "GNU build ID")
        self.not_comparable(Program(HEAD, id_size=20).data, "GNU build ID")
        self.not_comparable(Program(HEAD, descsz=16, build_id=b"\x11" * 16).data, "GNU build ID")
        self.not_comparable(Program(HEAD, extra=b"v1.11.0.0-" + HEAD[:12].encode()).data, "2 version strings")
        self.not_comparable(Program(HEAD, extra=b"v1.11.0.0-" + CAND[:12].encode()).data, "2 version strings")
        self.not_comparable(Program(HEAD, extra=DATE).data, "2 date strings")
        self.not_comparable(Program(HEAD, date=b"").data, "0 date strings")
        self.not_comparable(Program(HEAD, prefix=b"w1.11.0.0-").data, "0 version strings")
        self.not_comparable(Program(CAND).data, "names %s" % CAND[:12])
        self.not_comparable(Program(HEAD, suffix=b"-dirty-leveldb").data, "-dirty")
        self.assertEqual(programs.regions(Program(HEAD, suffix=b"-dirtx").data, HEAD).version, p.version)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.a = Program(HEAD)
        self.b = Program(CAND, date=b"2026-02-03 04:05:06 -0500", build_id=b"\x99" * 20)

    def compare(self, a, b, a_commit=HEAD, b_commit=CAND):
        return programs.compare(a, programs.regions(a, a_commit), b, programs.regions(b, b_commit))

    def test_masked_bytes_planted(self):
        a, b = self.a, self.b
        self.assertEqual(self.compare(a.data, b.data), ("equal", 0, None))
        d = [b.date + i for i, c in enumerate(DATE) if 48 <= c <= 57]
        base = Program(CAND)
        for planted in (list(range(base.build_id, base.build_id + 20)), list(range(base.digits, base.digits + 12)), d,
                        masked_of(base)):
            mutated = bytearray(base.data)
            for o in planted:
                mutated[o] = 0x30 + (mutated[o] + 1) % 10 if o >= base.text else mutated[o] ^ 0xff
            # The version's digits name the program's commit.
            commit = mutated[base.digits:base.digits + 12].decode() + CAND[12:]
            self.assertEqual(self.compare(a.data, bytes(mutated), b_commit=commit), ("equal", 0, None))

    def test_one_byte_outside(self):
        a, b = self.a, self.b
        for offset in (b.version + 1, b.version + 6, b.digits + 12, b.shoff + 3 * 64 + 24, b.text, b.build_id + 20,
                       b.build_id + 21):
            self.assertEqual(self.compare(a.data, b.changed(offset)), ("different", 1, None), offset)
        self.assertEqual(self.compare(a.data, b.changed(b.text, b.text + 2)), ("different", 2, None))
        sign = bytearray(b.data)
        sign[b.date + 20] = ord("+")
        self.assertEqual(self.compare(a.data, bytes(sign)), ("different", 1, None))
        # A separator changed to another character: the date string is not found.
        for offset in (b.date + 4, b.date + 10, b.date + 13):
            with self.assertRaises(programs.NotComparable):
                programs.regions(b.changed(offset), CAND)
        far = Program(CAND, date=b"2026-02-03 04:05:06 -0500", build_id=b"\x99" * 20, extra=b"\0" * 200000)
        near = Program(HEAD, extra=b"\0" * 199999 + b"\1")
        self.assertEqual(self.compare(near.data, far.data), ("different", 1, None))

    def test_not_comparable(self):
        a = self.a
        self.assertEqual(self.compare(a.data, Program(CAND, extra=b"\0" * 8).data),
                         ("not comparable", None, "the sizes differ"))
        longer, moved = Program(HEAD, extra=b"\0"), Program(CAND, pad=b"\0")
        self.assertEqual(len(moved.data), len(longer.data))
        self.assertEqual(self.compare(longer.data, moved.data),
                         ("not comparable", None, "the regions are at other offsets"))
        # Only the date moves: the build ID and the version are at the same offsets.
        date_moved = Program(CAND, suffix=b"-leveldbX", extra=b"\0" * 7)
        same = Program(HEAD, extra=b"\0" * 8)
        self.assertEqual((len(date_moved.data), date_moved.version, date_moved.build_id),
                         (len(same.data), same.version, same.build_id))
        self.assertNotEqual(date_moved.date, same.date)
        self.assertEqual(self.compare(same.data, date_moved.data),
                         ("not comparable", None, "the regions are at other offsets"))


class ListTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="replay-programs-test.")
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dir = os.path.join(self.tmp, "programs", SUMS)
        os.makedirs(self.dir)
        os.chmod(os.path.join(self.tmp, "programs"), 0o700)
        os.chmod(self.dir, 0o700)
        self.programs = {CAND: Program(CAND).data, THIRD: Program(THIRD).data}

    def program(self, commit, data=None, directory=None):
        data = self.programs[commit] if data is None else data
        sha = hashlib.sha256(data).hexdigest()
        path = os.path.join(directory or self.dir, sha)
        if not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, 0o400)
        return sha

    def entry(self, commit, kind="full replay", result="identical", **kw):
        e = {"sha256": self.program(commit), "commit": commit, "kind": kind, "result": result, "report": "/r/report.json"}
        e.update(kw)
        return e

    def write_list(self, entries, raw=None, directory=None):
        path = os.path.join(directory or self.dir, "list.jsonl")
        with open(path, "w") as f:
            f.write(raw if raw is not None else "".join(json.dumps(e) + "\n" for e in entries))
        os.chmod(path, 0o600)
        return path

    def refused(self, want):
        with self.assertRaises(prconfig.Refused) as cm:
            programs.candidates(self.tmp, SUMS)
        self.assertIn(want, str(cm.exception))

    def test_no_list(self):
        self.assertEqual(programs.candidates(self.tmp, SUMS), [])
        self.assertEqual(programs.candidates(self.tmp, OTHER_SUMS), [])
        shutil.rmtree(os.path.join(self.tmp, "programs"))
        self.assertEqual(programs.candidates(self.tmp, SUMS), [])

    def test_valid(self):
        entries = [self.entry(CAND), self.entry(THIRD, kind="snapshot replay"), self.entry(THIRD, result="different")]
        self.write_list(entries)
        self.assertEqual(programs.candidates(self.tmp, SUMS), entries[:1])
        self.write_list(entries, raw="")
        self.assertEqual(programs.candidates(self.tmp, SUMS), [])
        e = self.entry(CAND)
        self.write_list(None, raw=json.dumps(e))
        self.assertEqual(programs.candidates(self.tmp, SUMS), [e])

    def test_malformed(self):
        good = self.entry(CAND)
        for name, raw, want in (
                ("not JSON", "{\n", "line 1"),
                ("an empty line", json.dumps(good) + "\n\n" + json.dumps(good) + "\n", "line 2"),
                ("a list", "[]\n", "line 1"),
                ("a key missing", json.dumps({k: v for k, v in good.items() if k != "report"}) + "\n", "keys"),
                ("an unknown key", json.dumps(dict(good, extra="x")) + "\n", "keys"),
                ("null", json.dumps(dict(good, kind=None)) + "\n", "strings"),
                ("a number", json.dumps(dict(good, report=5)) + "\n", "strings"),
                ("a bad SHA-256", json.dumps(dict(good, sha256=good["sha256"].upper())) + "\n", "SHA-256"),
                ("a short SHA-256", json.dumps(dict(good, sha256=good["sha256"][:63])) + "\n", "SHA-256"),
                ("a bad commit", json.dumps(dict(good, commit=CAND[:39])) + "\n", "commit"),
                ("not UTF-8", "\udcff\n", "UTF-8")):
            path = self.write_list(None, raw="")
            with open(path, "w", errors="surrogateescape") as f:
                f.write(raw)
            self.refused(want)

    def test_candidate_files(self):
        e = self.entry(CAND)
        self.write_list([e])
        path = os.path.join(self.dir, e["sha256"])
        os.chmod(path, 0o600)
        with open(path, "ab") as f:
            f.write(b"x")
        self.refused("does not have")
        os.remove(path)
        self.refused("missing")
        os.symlink(os.path.join(self.tmp, "elsewhere"), path)
        with open(os.path.join(self.tmp, "elsewhere"), "wb") as f:
            f.write(self.programs[CAND])
        self.refused("not a regular file")
        os.remove(path)
        # A non-candidate's file is not read.
        self.write_list([self.entry(THIRD, result="different")])
        os.remove(os.path.join(self.dir, hashlib.sha256(self.programs[THIRD]).hexdigest()))
        self.assertEqual(programs.candidates(self.tmp, SUMS), [])

    def test_modes(self):
        e = self.entry(CAND)
        list_path = self.write_list([e])
        program_path = os.path.join(self.dir, e["sha256"])
        for path, mode, ok_mode in ((os.path.join(self.tmp, "programs"), 0o770, 0o755), (self.dir, 0o707, 0o755),
                                    (list_path, 0o620, 0o644), (program_path, 0o460, 0o444)):
            os.chmod(path, mode)
            self.refused("writable by group or others")
            os.chmod(path, ok_mode)
            self.assertEqual(programs.candidates(self.tmp, SUMS), [e])

    def test_other_reference(self):
        other = os.path.join(self.tmp, "programs", OTHER_SUMS)
        os.makedirs(other, mode=0o700)
        e = {"sha256": self.program(CAND, directory=other), "commit": CAND, "kind": "full replay",
             "result": "identical", "report": "/r"}
        self.write_list([e], directory=other)
        self.assertEqual(programs.candidates(self.tmp, SUMS), [])
        self.assertEqual(programs.candidates(self.tmp, OTHER_SUMS), [e])

    def test_read_again(self):
        e = self.entry(CAND)
        self.write_list([e])
        self.assertEqual(programs.read(self.tmp, SUMS, e), self.programs[CAND])
        path = os.path.join(self.dir, e["sha256"])
        os.chmod(path, 0o600)
        with open(path, "r+b") as f:
            f.write(b"\0")
        with self.assertRaises(prconfig.Refused) as cm:
            programs.read(self.tmp, SUMS, e)
        self.assertIn("does not have", str(cm.exception))


class AppendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="replay-append-test.")
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp)
        os.mkdir(os.path.join(self.tmp, "slots"))
        os.mkdir(os.path.join(self.tmp, "run"))
        self.dir = os.path.join(self.tmp, "programs", SUMS)
        self.list = os.path.join(self.dir, "list.jsonl")

    def built(self, commit=HEAD, data=None):
        """The run's program built from commit and its list entry."""
        data = Program(commit).data if data is None else data
        path = os.path.join(self.tmp, "run", "yacoind-" + commit[:4])
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, 0o500)
        return path, {"sha256": hashlib.sha256(data).hexdigest(), "commit": commit, "kind": "full replay",
                      "result": "identical", "report": "/state/runs/r1/report.json"}

    def append(self, path, entry):
        return programs.append(self.tmp, SUMS, path, entry)

    def lines(self):
        with open(self.list) as f:
            return [json.loads(line) for line in f.read().splitlines()]

    def test_append(self):
        path, e = self.built()
        self.assertEqual(self.append(path, e), "appended")
        with open(self.list) as f:
            self.assertEqual(f.read(), json.dumps(e, sort_keys=True) + "\n")
        with open(os.path.join(self.dir, e["sha256"]), "rb") as f:
            self.assertEqual(f.read(), Program(HEAD).data)
        for p in (os.path.join(self.tmp, "programs"), self.dir, self.list, os.path.join(self.dir, e["sha256"])):
            self.assertEqual(os.stat(p).st_mode & 0o022, 0, p)
        self.assertEqual(sorted(os.listdir(self.dir)), sorted([e["sha256"], "list.jsonl"]))
        self.assertEqual(programs.candidates(self.tmp, SUMS), [e])
        path2, e2 = self.built(CAND)
        self.assertEqual(self.append(path2, e2), "appended")
        self.assertEqual(programs.candidates(self.tmp, SUMS), [e, e2])

    def test_umask(self):
        old = os.umask(0o002)
        try:
            path, e = self.built()
            self.assertEqual(self.append(path, e), "appended")
            path2, e2 = self.built(CAND)
            self.assertEqual(self.append(path2, e2), "appended")
        finally:
            os.umask(old)
        for p in (os.path.join(self.tmp, "programs"), self.dir):
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o700, p)
        self.assertEqual(programs.candidates(self.tmp, SUMS), [e, e2])

    def test_directory_made_meanwhile(self):
        real = os.mkdir

        def mkdir(p, mode=0o777):
            real(p, mode)
            raise FileExistsError(p)

        path, e = self.built()
        with unittest.mock.patch("os.mkdir", mkdir):
            self.assertEqual(self.append(path, e), "appended")
        self.assertEqual(self.lines(), [e])

    def test_lock(self):
        path, e = self.built()
        done = []
        with open(os.path.join(self.tmp, "slots", "programs.lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            t = threading.Thread(target=lambda: done.append(self.append(path, e)))
            t.start()
            t.join(0.5)
            self.assertTrue(t.is_alive())
            self.assertFalse(os.path.exists(self.list))
        t.join(10)
        self.assertEqual(done, ["appended"])

    def test_already_listed(self):
        path, e = self.built()
        self.append(path, e)
        with open(self.list, "rb") as f:
            before = f.read()
        self.assertEqual(self.append(path, dict(e, commit=CAND)), "already listed")
        with open(self.list, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_listed_with_another_result(self):
        path, e = self.built()
        os.makedirs(self.dir, mode=0o700)
        os.chmod(os.path.dirname(self.dir), 0o700)
        with open(self.list, "w") as f:
            f.write(json.dumps(dict(e, result="different")) + "\n")
        os.chmod(self.list, 0o600)
        self.assertEqual(self.append(path, e), "appended")
        self.assertEqual(self.lines(), [dict(e, result="different"), e])

    def test_last_line_without_newline(self):
        path, e = self.built()
        os.makedirs(self.dir, mode=0o700)
        os.chmod(os.path.dirname(self.dir), 0o700)
        other = dict(e, result="different", commit=CAND)
        with open(self.list, "w") as f:
            f.write(json.dumps(other))
        os.chmod(self.list, 0o600)
        self.assertEqual(self.append(path, e), "appended")
        self.assertEqual(self.lines(), [other, e])
        self.assertEqual(programs.candidates(self.tmp, SUMS), [e])

    def test_program_file_exists(self):
        path, e = self.built()
        os.makedirs(self.dir, mode=0o700)
        os.chmod(os.path.dirname(self.dir), 0o700)
        target = os.path.join(self.dir, e["sha256"])
        with open(target, "wb") as f:
            f.write(Program(HEAD).data)
        os.chmod(target, 0o400)
        inode = os.stat(target).st_ino
        self.assertEqual(self.append(path, e), "appended")
        self.assertEqual(os.stat(target).st_ino, inode)
        self.assertEqual(self.lines(), [e])

    def test_program_file_with_other_content(self):
        path, e = self.built()
        os.makedirs(self.dir, mode=0o700)
        os.chmod(os.path.dirname(self.dir), 0o700)
        target = os.path.join(self.dir, e["sha256"])
        with open(target, "wb") as f:
            f.write(b"other content")
        os.chmod(target, 0o400)
        with self.assertRaises(prconfig.Refused) as cm:
            self.append(path, e)
        self.assertIn("does not have", str(cm.exception))
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"other content")
        self.assertFalse(os.path.exists(self.list))

    def test_program_changed_since_the_build(self):
        path, e = self.built()
        with self.assertRaises(prconfig.Refused) as cm:
            self.append(path, dict(e, sha256="f7" * 32))
        self.assertIn("SHA-256 of its build", str(cm.exception))
        self.assertEqual(os.listdir(self.dir), [])

    def test_stale_temporary_file(self):
        path, e = self.built()
        os.makedirs(self.dir, mode=0o700)
        os.chmod(os.path.dirname(self.dir), 0o700)
        stale = os.path.join(self.dir, e["sha256"] + ".tmp")
        with open(stale, "wb") as f:
            f.write(b"an earlier attempt")
        os.chmod(stale, 0o400)
        self.assertEqual(self.append(path, e), "appended")
        with open(os.path.join(self.dir, e["sha256"]), "rb") as f:
            self.assertEqual(f.read(), Program(HEAD).data)
        self.assertFalse(os.path.lexists(stale))


class KindRuleTest(unittest.TestCase):
    def setUp(self):
        self.head = Program(HEAD)
        self.files = {}

    def entry(self, commit, data, result="identical"):
        sha = hashlib.sha256(data).hexdigest()
        self.files[sha] = data
        return {"sha256": sha, "commit": commit, "kind": "full replay", "result": result, "report": "/r"}

    def choose(self, entries):
        return programs.choose(self.head.data, HEAD, entries, lambda e: self.files[e["sha256"]])

    def test_rule(self):
        same = Program(CAND, build_id=b"\x33" * 20).data
        other = Program(THIRD).changed(Program(THIRD).text)
        self.assertEqual(self.choose([]), (None, []))
        chosen, comparisons = self.choose([self.entry(THIRD, other)])
        self.assertIsNone(chosen)
        self.assertEqual([(c["commit"], c["verdict"], c["differing_bytes"]) for c in comparisons],
                         [(THIRD, "different", 1)])
        e1, e2 = self.entry(CAND, same), self.entry(THIRD, Program(THIRD).data)
        chosen, comparisons = self.choose([self.entry(THIRD, other), e1, e2])
        self.assertEqual(chosen, e1)
        self.assertEqual([c["verdict"] for c in comparisons], ["different", "equal"])
        chosen, comparisons = self.choose([e2, e1])
        self.assertEqual(chosen, e2)
        self.assertEqual(comparisons[0]["sha256"], e2["sha256"])
        chosen, comparisons = self.choose([self.entry(CAND, Program(HEAD).data)])
        self.assertIsNone(chosen)
        self.assertEqual(comparisons[0]["verdict"], "not comparable")
        self.assertIn("the replayed program", comparisons[0]["reason"])

    def test_not_a_build_of_the_head(self):
        self.head = Program(CAND)
        with self.assertRaises(programs.NotComparable):
            self.choose([])


if __name__ == "__main__":
    unittest.main()
