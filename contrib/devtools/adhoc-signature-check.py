#!/usr/bin/env python3
"""Checks that each file carries an ad-hoc code signature whose page hashes match its contents.

Usage: adhoc-signature-check.py FILE...

The form checked is the one lld writes when it links a macOS program with
-adhoc_codesign. A file passes when it is a thin 64-bit little-endian Mach-O
file with:

- exactly one LC_CODE_SIGNATURE load command, whose data lies inside the
  file;
- there, an embedded-signature SuperBlob whose index has a CodeDirectory slot
  (type 0) pointing at a CodeDirectory;
- in the CodeDirectory: the ad-hoc flag, hash type SHA-256 with 32-byte
  hashes, a page size of 4096 bytes (pageSize 12; the page size is
  1 << pageSize), a code limit equal to the signature's offset, so that
  every byte before the signature is covered, and one code slot per page up
  to the code limit;
- in code slot i, the SHA-256 of the file's bytes from i * 4096 up to
  (i + 1) * 4096 or the code limit, whichever is lower (the last slot hashes
  a partial page when the code limit is not a multiple of the page size).

Prints one line per file: "<name>: Signature=adhoc" when it passes, "<name>:
no ad-hoc signature" otherwise (also for a file that cannot be read), where
<name> is the file's base name. Exit status: 0 when every file passes, 1
when a file does not, 2 without arguments.

Example: contrib/devtools/adhoc-signature-check.py release-root/bin/*
"""
import hashlib
import os
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_CODE_SIGNATURE = 0x1D
SUPERBLOB_MAGIC = 0xFADE0CC0
CODEDIRECTORY_MAGIC = 0xFADE0C02
CODEDIRECTORY_SLOT = 0
ADHOC_FLAG = 0x2
HASH_TYPE_SHA256 = 2
SHA256_SIZE = 32
PAGE_SIZE_LOG2 = 12


def signature_location(data):
    """The (offset, size) of the file's one LC_CODE_SIGNATURE data, or None."""
    if len(data) < 32:
        return None
    magic, _cpu, _subtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from('<8I', data, 0)
    if magic != MH_MAGIC_64 or 32 + sizeofcmds > len(data):
        return None
    found = []
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > 32 + sizeofcmds:
            return None
        cmd, cmdsize = struct.unpack_from('<2I', data, offset)
        if cmdsize < 8 or offset + cmdsize > 32 + sizeofcmds:
            return None
        if cmd == LC_CODE_SIGNATURE:
            if cmdsize != 16:
                return None
            found.append(struct.unpack_from('<2I', data, offset + 8))
        offset += cmdsize
    if len(found) != 1:
        return None
    dataoff, datasize = found[0]
    if dataoff + datasize > len(data):
        return None
    return dataoff, datasize


def has_adhoc_signature(data):
    """Whether the file's bytes pass every rule of the module docstring."""
    location = signature_location(data)
    if location is None:
        return False
    dataoff, datasize = location
    blob = data[dataoff:dataoff + datasize]
    if len(blob) < 12:
        return False
    magic, _length, count = struct.unpack_from('>3I', blob, 0)
    if magic != SUPERBLOB_MAGIC or 12 + 8 * count > len(blob):
        return False
    slots = [struct.unpack_from('>2I', blob, 12 + 8 * i) for i in range(count)]
    cd_offsets = [offset for slot_type, offset in slots if slot_type == CODEDIRECTORY_SLOT]
    if len(cd_offsets) != 1:
        return False
    cd = cd_offsets[0]
    if cd + 44 > len(blob):
        return False
    (cd_magic, _length, _version, flags, hash_offset, _ident_offset, _special_slots, code_slots, code_limit,
     hash_size, hash_type, _platform, page_log2) = struct.unpack_from('>9I4B', blob, cd)
    # A hash size other than 32 also fails the comparison of each slot with a
    # 32-byte SHA-256 digest below; the rule names the form expected.
    if (cd_magic != CODEDIRECTORY_MAGIC or not flags & ADHOC_FLAG or hash_type != HASH_TYPE_SHA256
            or hash_size != SHA256_SIZE or page_log2 != PAGE_SIZE_LOG2 or code_limit != dataoff):
        return False
    page = 1 << page_log2
    if code_slots != -(-code_limit // page):
        return False
    hashes = cd + hash_offset
    if hashes + code_slots * hash_size > len(blob):
        return False
    for i in range(code_slots):
        start = i * page
        want = blob[hashes + i * hash_size:hashes + (i + 1) * hash_size]
        if hashlib.sha256(data[start:min(start + page, code_limit)]).digest() != want:
            return False
    return True


def check(path):
    """The line for one file and whether it passes."""
    name = os.path.basename(path)
    try:
        with open(path, 'rb') as f:
            data = f.read()
        ok = has_adhoc_signature(data)
    except (OSError, struct.error):
        ok = False
    return f'{name}: Signature=adhoc' if ok else f'{name}: no ad-hoc signature', ok


def main():
    if len(sys.argv) < 2:
        print(f'usage: {sys.argv[0]} FILE...', file=sys.stderr)
        return 2
    ok_all = True
    for path in sys.argv[1:]:
        line, ok = check(path)
        print(line)
        ok_all = ok_all and ok
    return 0 if ok_all else 1


if __name__ == '__main__':
    sys.exit(main())
