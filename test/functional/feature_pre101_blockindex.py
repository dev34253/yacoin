#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test starting on a data directory in the layout with txleveldb/.

Mines a chain, then moves its block file into the layout of versions before
1.5.0 (blk0001.dat in the chain directory, no blocks/, chainstate/ or
tokens/) and writes a block index into txleveldb/ with a record for every
block, after a database version record and a transaction record:

- records in the format of versions before 1.0.1 (ending after blockHash):
  the node stops at startup with an error that asks for a resync, exit
  status 1; it creates no blocks/ and links no block files, the entries of
  the chain directory outside txleveldb/ are the same before and after, and
  a second start stops the same way;
- records of versions 1.0.1 to 1.4.0 (with nStatus): the upgrade links the
  block files and runs the fast reindex, and the node has the mined chain;
- no txleveldb/: the node starts and has the mined chain.
"""

import os
import shutil
import struct
import subprocess
import tempfile

from test_framework.leveldb_writer import write_db
from test_framework.mininode import MAGIC_BYTES
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, read_block_file

MESSAGE = ("This data directory has a block index in the format of versions before 1.0.1, which this version cannot "
           "upgrade. A resync is required: start the node with a new, empty data directory.")


def ser_string(s):
    return bytes([len(s)]) + s


def internal(hex_hash):
    return bytes.fromhex(hex_hash)[::-1]


class Pre101BlockIndexTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # The fast reindex of the upgrade needs a fork height above 0 on regtest.
        self.block_fork_1_0 = 1

    def run_test(self):
        node = self.nodes[0]
        self.mine_with_mocktime(node, 6)
        self.height = node.getblockcount()
        self.tip = node.getbestblockhash()
        self.headers = [node.getblockheader(node.getblockhash(h)) for h in range(self.height + 1)]
        self.coinbase = node.getblock(self.headers[1]['hash'])['tx'][0]
        self.stop_node(0)
        _, self.records = read_block_file(node.chain_path('blocks', 'blk00000.dat'), MAGIC_BYTES['regtest'])
        assert_equal(len(self.records), self.height + 1)
        self.saved = os.path.join(self.options.tmpdir, 'saved')
        shutil.copytree(node.chain_path(), self.saved)

        self.log.info("Records without nStatus: the node stops with the resync message")
        self.legacy_layout(with_status=False)
        before = self.entries()
        block_file = node.chain_path('blk0001.dat')
        with open(block_file, 'rb') as f:
            content = f.read()
        for _ in range(2):
            self.start_refused()
            assert not os.path.exists(node.chain_path('blocks'))
            assert_equal(self.entries(), before)
            with open(block_file, 'rb') as f:
                assert f.read() == content
            assert_equal(os.stat(block_file).st_nlink, 1)

        self.log.info("Records with nStatus: the upgrade links the block files and runs the fast reindex")
        self.legacy_layout(with_status=True)
        with node.assert_debug_log(["Reindexing block index and chainstate in fast mode"]):
            self.start_node(0)
        assert os.path.samefile(node.chain_path('blk0001.dat'), node.chain_path('blocks', 'blk00000.dat'))
        assert_equal(node.getblockcount(), self.height)
        assert_equal(node.getbestblockhash(), self.tip)
        self.stop_node(0)

        self.log.info("No txleveldb/: the node starts with the mined chain")
        self.legacy_layout(with_status=None)
        self.start_node(0)
        assert_equal(node.getblockcount(), self.height)
        assert_equal(node.getbestblockhash(), self.tip)
        self.stop_node(0)

    def legacy_layout(self, with_status):
        """The saved chain directory with its block file as blk0001.dat and without
        blocks/, chainstate/ and tokens/; a txleveldb/ unless with_status is None."""
        node = self.nodes[0]
        shutil.rmtree(node.chain_path())
        shutil.copytree(self.saved, node.chain_path())
        os.rename(node.chain_path('blocks', 'blk00000.dat'), node.chain_path('blk0001.dat'))
        for name in ('blocks', 'chainstate', 'tokens'):
            shutil.rmtree(node.chain_path(name))
        if with_status is not None:
            write_db(node.chain_path('txleveldb'), self.index_records(with_status))

    def index_records(self, with_status):
        """The database version, one transaction and a blockindex record for each mined block."""
        records = [
            (ser_string(b'version'), struct.pack('<i', 70507)),
            (ser_string(b'tx') + internal(self.coinbase),
             struct.pack('<iIII', 1000000, 1, 8, 89) + b'\x01' + struct.pack('<III', 0xffffffff, 0, 0)),
        ]
        for height, header in enumerate(self.headers):
            version = header['version']
            value = struct.pack('<i', 1000000)  # the leading version field
            value += b'\0' * 32  # hashNext
            value += struct.pack('<IIi', 1, self.records[height][0] + 8, height)  # nFile, nDataPos, nHeight
            value += struct.pack('<qqIQ', 0, 0, 0, 0)  # nMint, nMoneySupply, nFlags, nStakeModifier
            value += struct.pack('<i', version)
            value += internal(header.get('previousblockhash', '00' * 32)) + internal(header['merkleroot'])
            value += struct.pack('<q' if version >= 7 else '<I', header['time'])
            value += struct.pack('<II', int(header['bits'], 16), header['nonce'])
            value += internal(header['hash'])
            if with_status:
                value += struct.pack('<I', 8)  # nStatus
            records.append((ser_string(b'blockindex') + internal(header['hash']), value))
        return sorted(records)

    def entries(self):
        """The entries of the chain directory outside txleveldb/."""
        root = self.nodes[0].chain_path()
        found = set()
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = os.path.relpath(os.path.join(dirpath, name), root)
                if not path.startswith('txleveldb' + os.sep):
                    found.add(path)
        return found

    def start_refused(self):
        """Start the node without its wallet and check that it exits with status 1 and the message."""
        node = self.nodes[0]
        with tempfile.NamedTemporaryFile(dir=node.stderr_dir, delete=False) as stderr:
            process = subprocess.Popen(node.args + ['-disablewallet'], cwd=node.cwd,
                                       stdout=subprocess.DEVNULL, stderr=stderr)
            try:
                status = process.wait(timeout=60 * self.options.timeout_factor)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise AssertionError("yacoind did not exit")
            stderr.seek(0)
            text = stderr.read().decode('utf-8', 'replace')
        assert_equal(status, 1)
        assert MESSAGE in text, text


if __name__ == '__main__':
    Pre101BlockIndexTest().main()
