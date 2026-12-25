#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write a small LevelDB database for tests.

write_db() writes a new database whose records are all in one write-ahead
log: CURRENT, MANIFEST-000001 and 000002.log, in the file formats of LevelDB
1.20 (doc/log_format.md, doc/impl.md of LevelDB). LevelDB replays the log
into a table when it opens the database."""

import os
import struct

BLOCK_SIZE = 32768
TYPE_FULL = 1
TYPE_VALUE = 1


def _crc32c_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C_TABLE = _crc32c_table()


def crc32c(data):
    """CRC-32C (Castagnoli) of data."""
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def masked_crc(data):
    """The CRC as LevelDB stores it."""
    crc = crc32c(data)
    return (((crc >> 15) | (crc << 17)) + 0xA282EAD8) & 0xFFFFFFFF


def varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def length_prefixed(data):
    return varint(len(data)) + data


def log_bytes(records):
    """The log-format bytes of records; each record must fit in one 32 KiB block."""
    out = bytearray()
    for payload in records:
        left = BLOCK_SIZE - len(out) % BLOCK_SIZE
        if left < 7:
            out += b"\0" * left
            left = BLOCK_SIZE
        assert len(payload) + 7 <= left, "record does not fit in one log block"
        out += struct.pack("<IHB", masked_crc(bytes([TYPE_FULL]) + payload), len(payload), TYPE_FULL)
        out += payload
    return bytes(out)


def write_db(path, records):
    """Write a new database at path (which must not exist) holding records,
    a list of (key, value) byte strings, as one batch."""
    os.makedirs(path)
    batch = bytearray(struct.pack("<QI", 1, len(records)))  # sequence number, count
    for key, value in records:
        batch += bytes([TYPE_VALUE]) + length_prefixed(key) + length_prefixed(value)
    with open(os.path.join(path, "000002.log"), "wb") as f:
        f.write(log_bytes([bytes(batch)]))
    # VersionEdit: comparator (1), log number (2), next file number (3), last sequence (4)
    edit = varint(1) + length_prefixed(b"leveldb.BytewiseComparator")
    edit += varint(2) + varint(2) + varint(3) + varint(3) + varint(4) + varint(0)
    with open(os.path.join(path, "MANIFEST-000001"), "wb") as f:
        f.write(log_bytes([edit]))
    with open(os.path.join(path, "CURRENT"), "w", encoding="ascii") as f:
        f.write("MANIFEST-000001\n")
