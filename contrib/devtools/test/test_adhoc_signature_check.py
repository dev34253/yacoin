"""Tests of contrib/devtools/adhoc-signature-check.py.

The files checked are small thin 64-bit Mach-O files written here: a header,
one LC_UUID and one LC_CODE_SIGNATURE load command, filler bytes up to the
code limit, and an embedded signature in the form lld writes when linking
with -adhoc_codesign: a SuperBlob with one CodeDirectory (version 0x20400,
SHA-256, 4096-byte pages) whose code slots hold the hash of each page of
the file before the signature. The code limit is not a multiple of the page
size, so the last slot hashes a partial page. Each failing case changes one
thing in such a file.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "adhoc-signature-check.py")

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
SUPERBLOB_MAGIC = 0xFADE0CC0
CODEDIRECTORY_MAGIC = 0xFADE0C02
CODEDIRECTORY_SLOT = 0
CODEDIRECTORY_HEADER = 88  # version 0x20400
ADHOC = 0x2
LINKER_SIGNED = 0x20000
SHA256 = 2
CODE_LIMIT = 10000  # 2 full pages and a partial one; a multiple of 16
IDENTIFIER = b"program\0"


def page_hashes(data, code_limit, page_log2):
    page = 1 << page_log2
    return [hashlib.sha256(data[i:min(i + page, code_limit)]).digest() for i in range(0, code_limit, page)]


def make_file(code_limit=CODE_LIMIT, flags=ADHOC | LINKER_SIGNED, hash_type=SHA256, hash_size=32,
              page_log2=12, cd_magic=CODEDIRECTORY_MAGIC, slot_type=CODEDIRECTORY_SLOT,
              superblob_magic=SUPERBLOB_MAGIC, signatures=1, signature_cmdsize=16, cd_slots=1,
              slot_count=None, cd_code_limit=None, datasize_extra=0):
    """Returns the bytes of a signed file whose signature is consistent in
    itself, so that a case fails on the one field it changes.

    The signature starts at code_limit. Code slot i holds the SHA-256 (cut
    or padded to hash_size) of the file's bytes from i * page up to the
    CodeDirectory's code limit: cd_code_limit, by default code_limit; a limit
    past it hashes the start of the SuperBlob (its header and index, which
    precede every hash). slot_count drops slots, or adds slots, which hash
    an empty page. The lengths follow the slot count and cd_slots (the
    number of CodeDirectory slots in the SuperBlob's index, all pointing at
    the one CodeDirectory); datasize_extra makes LC_CODE_SIGNATURE's size
    larger than the signature. Each other argument sets one field.
    """
    page = 1 << page_log2
    cd_limit = code_limit if cd_code_limit is None else cd_code_limit
    nslots = -(-cd_limit // page) if slot_count is None else slot_count
    index_length = 12 + 8 * cd_slots
    cd_length = CODEDIRECTORY_HEADER + len(IDENTIFIER) + nslots * hash_size
    blob_length = index_length + cd_length
    datasize = blob_length + datasize_extra
    commands = struct.pack("<2I16s", LC_UUID, 24, b"\x11" * 16)
    for _ in range(signatures):
        commands += struct.pack("<4I", LC_CODE_SIGNATURE, signature_cmdsize, code_limit, datasize)
        commands += b"\0" * (signature_cmdsize - 16)
    header = struct.pack("<8I", MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_EXECUTE, 1 + signatures, len(commands), 0, 0)
    head = header + commands
    filler = bytes((i * 7 + 3) % 251 for i in range(code_limit - len(head)))
    data = head + filler
    index = struct.pack(">3I", superblob_magic, blob_length, cd_slots)
    index += struct.pack(">2I", slot_type, index_length) * cd_slots
    covered = (data + index)[:cd_limit]
    assert len(covered) == cd_limit, "a code limit past the SuperBlob's index would hash the hashes"
    hashes = [hashlib.sha256(covered[i * page:(i + 1) * page]).digest() for i in range(nslots)]
    # magic .. codeLimit, hashSize .. pageSize, spare2, scatterOffset,
    # teamOffset, spare3, codeLimit64, execSegBase, execSegLimit, execSegFlags.
    cd = struct.pack(">9I4B4IQ3Q",
                     cd_magic, cd_length, 0x20400, flags,
                     CODEDIRECTORY_HEADER + len(IDENTIFIER), CODEDIRECTORY_HEADER, 0, nslots, cd_limit,
                     hash_size, hash_type, 0, page_log2,
                     0, 0, 0, 0, 0, 0, 0, 0)
    assert len(cd) == CODEDIRECTORY_HEADER
    cd += IDENTIFIER + b"".join(h[:hash_size].ljust(hash_size, b"\0") for h in hashes)
    return data + index + cd


def thin32(data):
    """The same file with a 32-bit header magic."""
    return struct.pack("<I", MH_MAGIC) + data[4:]


def fat(data):
    """A fat file holding the given thin file as its one architecture."""
    header = struct.pack(">2I", FAT_MAGIC, 1) + struct.pack(">5I", CPU_TYPE_ARM64, 0, 4096, len(data), 12)
    return header.ljust(4096, b"\0") + data


def changed(data, offset):
    """The file with the byte at offset changed."""
    return data[:offset] + bytes([data[offset] ^ 0x5A]) + data[offset + 1:]


class AdhocSignatureCheckTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def run_script(self, *args):
        return subprocess.run([sys.executable, "-I", SCRIPT, *args], capture_output=True, text=True, check=False)

    def assert_signed(self, data):
        res = self.run_script(self.write("program", data))
        self.assertEqual(res.stdout, "program: Signature=adhoc\n")
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.returncode, 0)

    def assert_not_signed(self, data):
        res = self.run_script(self.write("program", data))
        self.assertEqual(res.stdout, "program: no ad-hoc signature\n")
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.returncode, 1)

    def test_fixture(self):
        data = make_file()
        self.assertEqual(len(page_hashes(data, CODE_LIMIT, 12)), 3)
        self.assertNotEqual(CODE_LIMIT % 4096, 0)
        # The code slots of the default file are the pages before the signature.
        slots = data[-3 * 32:]
        self.assertEqual(slots, b"".join(page_hashes(data, CODE_LIMIT, 12)))

    def test_signed(self):
        self.assert_signed(make_file())

    def test_signed_whole_pages(self):
        self.assert_signed(make_file(code_limit=8192))

    def test_signed_without_linker_signed_flag(self):
        self.assert_signed(make_file(flags=ADHOC))

    def test_no_code_signature(self):
        data = make_file()
        self.assert_not_signed(data[:CODE_LIMIT].replace(struct.pack("<2I", LC_CODE_SIGNATURE, 16),
                                                         struct.pack("<2I", 0x26, 16)))

    def test_two_code_signatures(self):
        self.assert_not_signed(make_file(signatures=2))

    def test_changed_code_byte(self):
        self.assert_not_signed(changed(make_file(), 5000))

    def test_changed_header_byte(self):
        # A byte of the LC_UUID load command, inside the first page.
        self.assert_not_signed(changed(make_file(), 40))

    def test_changed_last_partial_page(self):
        self.assert_not_signed(changed(make_file(), CODE_LIMIT - 1))

    def test_adhoc_flag_cleared(self):
        self.assert_not_signed(make_file(flags=LINKER_SIGNED))

    def test_code_limit_short(self):
        self.assert_not_signed(make_file(cd_code_limit=CODE_LIMIT - 16))

    def test_code_limit_beyond_signature(self):
        self.assert_not_signed(make_file(cd_code_limit=CODE_LIMIT + 16))

    def test_wrong_slot_count(self):
        self.assert_not_signed(make_file(slot_count=2))

    def test_extra_slot(self):
        self.assert_not_signed(make_file(slot_count=4))

    def test_wrong_superblob_magic(self):
        self.assert_not_signed(make_file(superblob_magic=0xFADE0CC1))

    def test_wrong_code_directory_magic(self):
        self.assert_not_signed(make_file(cd_magic=0xFADE0C01))

    def test_two_code_directory_slots(self):
        self.assert_not_signed(make_file(cd_slots=2))

    def test_code_signature_command_size(self):
        self.assert_not_signed(make_file(signature_cmdsize=24))

    def test_wrong_slot_type(self):
        self.assert_not_signed(make_file(slot_type=0x1000))

    def test_unknown_hash_type(self):
        # Hash type 1 (SHA-1) with 32-byte SHA-256 slots: only the type is wrong.
        self.assert_not_signed(make_file(hash_type=1))

    def test_hash_size_mismatch(self):
        self.assert_not_signed(make_file(hash_size=20))

    def test_wrong_page_size(self):
        self.assert_not_signed(make_file(page_log2=14))

    def test_signature_beyond_file(self):
        self.assert_not_signed(make_file(datasize_extra=64))

    def test_truncated_file(self):
        self.assert_not_signed(make_file()[:CODE_LIMIT + 40])

    def test_truncated_header(self):
        self.assert_not_signed(make_file()[:20])

    def test_fat_file(self):
        self.assert_not_signed(fat(make_file()))

    def test_32bit_file(self):
        self.assert_not_signed(thin32(make_file()))

    def test_not_macho(self):
        self.assert_not_signed(b"#!/bin/sh\nexit 0\n")

    def test_empty_file(self):
        self.assert_not_signed(b"")

    def test_missing_file(self):
        res = self.run_script(os.path.join(self.tmp.name, "program"))
        self.assertEqual(res.stdout, "program: no ad-hoc signature\n")
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.returncode, 1)

    def test_several_files(self):
        paths = [self.write("one", make_file()), self.write("two", changed(make_file(), 5000)),
                 self.write("three", make_file())]
        res = self.run_script(*paths)
        self.assertEqual(res.stdout, "one: Signature=adhoc\ntwo: no ad-hoc signature\nthree: Signature=adhoc\n")
        self.assertEqual(res.returncode, 1)

    def test_several_files_signed(self):
        paths = [self.write("one", make_file()), self.write("two", make_file(code_limit=8192))]
        res = self.run_script(*paths)
        self.assertEqual(res.stdout, "one: Signature=adhoc\ntwo: Signature=adhoc\n")
        self.assertEqual(res.returncode, 0)

    def test_no_arguments(self):
        res = self.run_script()
        self.assertEqual(res.stdout, "")
        self.assertIn("usage", res.stderr.lower())
        self.assertEqual(res.returncode, 2)

    def test_executable(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        with open(SCRIPT, encoding="utf-8") as f:
            self.assertEqual(f.readline(), "#!/usr/bin/env python3\n")


if __name__ == "__main__":
    unittest.main()
