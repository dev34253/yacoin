#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test watch-only addresses and scripts, and key imports.

Node 1 watches coins that node 0 owns (node 0 locks them so that it never
spends them).

- importaddress of an address with a rescan: the balances with and without
  include_watchonly, getinfo, listunspent, listtransactions, gettransaction,
  listaccounts, listsinceblock, validateaddress;
- errors of importaddress, importpubkey, importprivkey, dumpprivkey;
  relabelling; abortrescan without a rescan;
- importpubkey without and with a rescan;
- a P2SH multisig script imported with the p2sh flag;
- redeem scripts imported with the p2sh flag whose keys the wallet has, all of
  them (timelock and multisig scripts) or not all, also after a restart;
- the label of an address that is imported again without a label, with an
  empty one and with another one;
- the size limit of redeem scripts in addredeemscript and importaddress, also
  after a restart;
- watch-only state after a restart;
- removeaddress of an address, a script and its P2SH address, its errors,
  after a restart;
- importprivkey of a watched address makes it spendable; importprivkey
  without a rescan, and of a key the wallet already has (relabels, never
  rescans), then a -rescan restart.
"""
from decimal import Decimal

from test_framework.address import script_to_p2sh
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    connect_nodes,
)


class WatchOnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()
        connect_nodes(self.nodes[1], 0)

    def restart_node1(self, extra_args=None):
        self.restart_node(1, extra_args)
        connect_nodes(self.nodes[1], 0)
        self.sync_blocks()

    def fund(self, address, amount, lock=True):
        """Pay amount from node 0 to address, mine it, and keep node 0 from spending it."""
        node0 = self.nodes[0]
        txid = node0.sendtoaddress(address, amount)
        if lock:
            vout = [o['n'] for o in node0.getrawtransaction(txid, 1)['vout']
                    if o['scriptPubKey'].get('addresses') == [address]][0]
            node0.lockunspent(False, [{'txid': txid, 'vout': vout}])
        node0.generate(1)
        self.sync_blocks()
        return txid

    def watched(self):
        """The watch-only part of node 1's balance."""
        node1 = self.nodes[1]
        return node1.getbalance('*', 1, True) - node1.getbalance()

    def run_test(self):
        self.nodes[0].generate(30)
        self.sync_blocks()
        self.test_importaddress()
        self.test_errors()
        self.test_importpubkey()
        self.test_script()
        self.test_own_script()
        self.test_labels()
        self.test_script_size()
        self.test_restart()
        self.test_removeaddress()
        self.test_importprivkey()

    def test_importaddress(self):
        self.log.info("importaddress with a rescan")
        node0, node1 = self.nodes
        self.a0 = node0.getnewaddress()
        txid = self.fund(self.a0, 2)
        assert_equal(node1.importaddress(self.a0, 'w'), None)
        assert_equal(node1.getbalance(), 0)
        assert_equal(node1.getbalance('*', 1, True), 2)
        assert_equal(node1.getbalance('w', 1, True), 2)
        info = node1.getinfo()
        assert_equal((info['balance'], info['unspendable']), (0, 2))
        unspent = [u for u in node1.listunspent() if u['address'] == self.a0]
        assert_equal(len(unspent), 1)
        # YACoin reports a watched address as solvable (Bitcoin Core 0.15:
        # not solvable without the public key)
        assert_equal((unspent[0]['spendable'], unspent[0]['solvable'], unspent[0]['safe'], unspent[0]['account']),
                     (False, True, True, 'w'))
        entries = [e for e in node1.listtransactions('*', 10, 0, True) if e['txid'] == txid]
        assert_equal([(e['category'], e['involvesWatchonly']) for e in entries], [('receive', True)])
        assert_equal(node1.listtransactions('*', 10, 0), [])
        details = node1.gettransaction(txid, True)['details']
        assert_equal([(d['category'], d['amount'], d['involvesWatchonly'], d['address']) for d in details],
                     [('receive', Decimal('2'), True, self.a0)])
        assert_equal(node1.gettransaction(txid)['details'], [])
        assert_equal(node1.listaccounts(1, True)['w'], 2)
        assert 'w' not in node1.listaccounts()
        assert_equal([t['txid'] for t in node1.listsinceblock('', 1, True)['transactions']].count(txid), 1)
        info = node1.validateaddress(self.a0)
        assert_equal((info['ismine'], info['iswatchonly'], info['account'], info['timestamp']), (False, True, 'w', 0))

    def test_errors(self):
        self.log.info("Import errors")
        node1 = self.nodes[1]
        own = node1.getnewaddress()
        assert_raises_rpc_error(-5, "Cannot use the p2sh flag with an address - use a script instead",
                                node1.importaddress, self.a0, '', False, True)
        assert_raises_rpc_error(-5, "Invalid Yacoin address or script", node1.importaddress, 'zz')
        already = "The wallet already contains the private key for this address or script"
        assert_raises_rpc_error(-4, already, node1.importaddress, own)
        assert_raises_rpc_error(-5, "Pubkey must be a hex string", node1.importpubkey, 'zz')
        assert_raises_rpc_error(-5, "Pubkey is not a valid public key", node1.importpubkey, '00' * 33)
        assert_raises_rpc_error(-4, already, node1.importpubkey, node1.validateaddress(own)['pubkey'])
        assert_raises_rpc_error(-4, "Private key for address %s is not known" % self.a0, node1.dumpprivkey, self.a0)
        assert_raises_rpc_error(-5, "Invalid private key encoding", node1.importprivkey, 'bad')
        # A text with a NUL byte is no address and no key, also when a valid one comes before it
        key = self.nodes[0].dumpprivkey(self.a0)['private_key']
        for end in ('\0', '\0x'):
            assert_equal(node1.validateaddress(self.a0 + end), {'isvalid': False})
            assert_raises_rpc_error(-5, "Invalid Yacoin address or script", node1.importaddress, self.a0 + end, '', False)
            assert_raises_rpc_error(-5, "Invalid private key encoding", node1.importprivkey, key + end, '', False)
        assert_equal(node1.validateaddress(self.a0)['isvalid'], True)
        assert_equal(node1.abortrescan(), False)
        # Importing again relabels
        node1.importaddress(self.a0, 'w2', False)
        assert_equal(node1.getaccount(self.a0), 'w2')

    def test_importpubkey(self):
        self.log.info("importpubkey without and with a rescan")
        node0, node1 = self.nodes
        a1 = node0.getnewaddress()
        self.fund(a1, 3)
        pubkey = node0.validateaddress(a1)['pubkey']
        watched = self.watched()
        node1.importpubkey(pubkey, 'p', False)
        assert_equal(self.watched(), watched)
        assert_equal(node1.validateaddress(a1)['iswatchonly'], True)
        node1.importpubkey(pubkey, 'p', True)
        assert_equal(self.watched(), watched + 3)

    def test_script(self):
        self.log.info("A P2SH script imported with the p2sh flag")
        node0, node1 = self.nodes
        pubkey = node0.validateaddress(node0.getnewaddress())['pubkey']
        self.multisig = node0.createmultisig(1, [pubkey])
        address = self.multisig['address']
        # Node 0 doesn't know the script, so it never spends the coin
        self.fund(address, 1, lock=False)
        watched = self.watched()
        node1.importaddress(self.multisig['redeemScript'], 's', True, True)
        info = node1.validateaddress(address)
        assert_equal((info['iswatchonly'], info['ismine'], info['account']), (True, False, 's'))
        unspent = [u for u in node1.listunspent() if u['address'] == address]
        assert_equal([(u['spendable'], u['solvable'], u['redeemScript']) for u in unspent],
                     [(False, True, self.multisig['redeemScript'])])
        assert_equal(self.watched(), watched + 1)

    def address_info(self, address):
        """What node 1's wallet knows of address: own, watched, label (None without an address book entry)."""
        info = self.nodes[1].validateaddress(address)
        return info['ismine'], info['iswatchonly'], info.get('account')

    def test_own_script(self):
        self.log.info("Redeem scripts of the wallet's own keys")
        node0, node1 = self.nodes
        height = node0.getblockcount()
        cltv = node0.createcltvaddress(height + 1000)
        csv = node0.createcsvaddress(1000, True)
        own_pubkey = node1.validateaddress(node1.getnewaddress())['pubkey']
        other_pubkeys = [node0.validateaddress(node0.getnewaddress())['pubkey'] for _ in range(2)]
        multisig = node1.createmultisig(1, [own_pubkey])
        already = "The wallet already contains the private key for this address or script"
        own = {}
        for label, address, script in (('cltv', cltv['cltv address'], cltv['redeemScript']),
                                       ('csv', csv['csv address'], csv['redeemScript']),
                                       ('multisig', multisig['address'], multisig['redeemScript'])):
            if label != 'multisig':
                node1.importprivkey(node0.dumpprivkey(address)['private_key'], '', False)
            assert_equal(node1.importaddress(script, label, False, True), None)
            own[address] = label
            assert_equal(self.address_info(address), (True, False, label))
            # The address is the wallet's own, and refused as every such address
            assert_raises_rpc_error(-4, already, node1.importaddress, script, 'again', False, True)
            assert_raises_rpc_error(-4, already, node1.importaddress, address, 'again', False)

        # A coin on a timelock address counts at once
        for address in (cltv['cltv address'], csv['csv address']):
            balance = node1.getbalance()
            self.fund(address, 6)
            assert_equal(node1.getbalance(), balance + 6)
            assert_equal(node1.getbalance(own[address]), 6)
            assert_equal(node1.getreceivedbyaddress(address), 6)

        # Without every key of a multisig script the wallet watches its address
        watched = {}
        for label, pubkeys in (('no key', other_pubkeys[:1]), ('one key of two', [own_pubkey, other_pubkeys[1]])):
            foreign = node1.createmultisig(1, pubkeys)
            node1.importaddress(foreign['redeemScript'], label, False, True)
            watched[foreign['address']] = label

        # The output script of an own P2SH address is no redeem script
        p2sh_script = node1.validateaddress(multisig['address'])['scriptPubKey']
        nested = script_to_p2sh(p2sh_script)
        assert_raises_rpc_error(-4, already, node1.importaddress, p2sh_script, 'nested', False, True)

        def check():
            for address, label in own.items():
                assert_equal(self.address_info(address), (True, False, label))
            for address, label in watched.items():
                assert_equal(self.address_info(address), (False, True, label))
            assert_equal(self.address_info(nested), (False, False, None))
        check()
        self.restart_node1()
        check()

    def test_labels(self):
        self.log.info("Labels of addresses that are imported again")
        node0, node1 = self.nodes
        known, watched, address, pub_address = [node0.getnewaddress() for _ in range(4)]
        known_key, watched_key = [node0.dumpprivkey(a)['private_key'] for a in (known, watched)]
        pubkey = node0.validateaddress(pub_address)['pubkey']
        multisig, own_script = [node0.createmultisig(1, [node0.validateaddress(node0.getnewaddress())['pubkey']]) for _ in range(2)]

        def check(address, call, *args, after=()):
            """call(*args) keeps the label unless a label is given; after: the arguments after the label."""
            call(*args, None, *after)
            # A new address without a label gets an empty one
            assert_equal(self.address_info(address)[2], '')
            for label in ('first', None, 'second', None, '', None):
                before = self.address_info(address)[2]
                call(*args, label, *after)
                assert_equal(self.address_info(address)[2], before if label is None else label)
            # The call without the argument
            call(*args, 'last', *after)
            call(*args)
            assert_equal(self.address_info(address)[2], 'last')

        check(known, node1.importprivkey, known_key, after=(False,))
        check(address, node1.importaddress, address, after=(False,))
        check(pub_address, node1.importpubkey, pubkey, after=(False,))
        check(multisig['address'], node1.importaddress, multisig['redeemScript'], after=(False, True))

        # The key of a watched address
        node1.importaddress(watched, 'watched', False)
        node1.importprivkey(watched_key, None, False)
        assert_equal(self.address_info(watched), (True, False, 'watched'))

        # addredeemscript has no argument after the account
        script, address = own_script['redeemScript'], own_script['address']
        for args, label in (((), ''), (('first',), 'first'), ((), 'first'), (('',), ''), (('last',), 'last'), ((), 'last')):
            assert_equal(node1.addredeemscript(script, *args), address)
            assert_equal(self.address_info(address)[2], label)

    def test_script_size(self):
        self.log.info("Redeem scripts of 520 and 521 bytes")
        node1 = self.nodes[1]
        nop, true = '61', '51'
        oversized = [nop * 521, nop * 520 + true]
        largest = [nop * 520, nop * 519 + true]
        p2sh = {script: node1.decodescript(script)['p2sh'] for script in oversized + largest}
        error = "redeemScript exceeds size limit: 521 > 520"
        for script in oversized:
            assert_raises_rpc_error(-8, error, node1.addredeemscript, script, 'large')
            assert_raises_rpc_error(-8, error, node1.importaddress, script, 'large', False, True)
        assert_equal(node1.addredeemscript(largest[0], 'largest'), p2sh[largest[0]])
        node1.importaddress(largest[1], 'largest', False, True)

        def check():
            entries = [e['address'] for e in node1.listreceivedbyaddress(0, True, True)]
            for script in oversized:
                # No address book entry; neither the address nor the script is watched
                assert p2sh[script] not in entries
                assert_equal(self.address_info(p2sh[script]), (False, False, None))
                assert_raises_rpc_error(-4, "The wallet does not contain this address or script", node1.removeaddress, script)
            assert_equal(self.address_info(p2sh[largest[0]]), (False, False, 'largest'))
            assert_equal(self.address_info(p2sh[largest[1]]), (False, True, 'largest'))
        check()
        self.restart_node1()
        check()
        # An output script has no such limit
        node1.importaddress(oversized[0], '', False)
        node1.removeaddress(oversized[0])

    def test_restart(self):
        self.log.info("Watch-only state after a restart")
        watched = self.watched()
        self.restart_node1()
        assert_equal(self.watched(), watched)
        assert_equal(self.nodes[1].validateaddress(self.a0)['iswatchonly'], True)

    def test_removeaddress(self):
        self.log.info("removeaddress")
        node1 = self.nodes[1]
        watched = self.watched()
        assert_equal(node1.removeaddress(self.a0), None)
        assert_equal(node1.validateaddress(self.a0)['iswatchonly'], False)
        assert_equal(self.watched(), watched - 2)
        assert_equal([u for u in node1.listunspent() if u['address'] == self.a0], [])
        # The address book entry stays
        assert_equal(node1.getaccount(self.a0), 'w2')
        assert_raises_rpc_error(-4, "The wallet does not contain this address or script", node1.removeaddress, self.a0)
        assert_raises_rpc_error(-4, "The wallet contains the private key for this address or script - can't remove it",
                                node1.removeaddress, node1.getnewaddress())
        assert_raises_rpc_error(-5, "Invalid Yacoin address or script", node1.removeaddress, 'zz')
        # The script and its P2SH address are separate watch-only entries
        node1.removeaddress(self.multisig['redeemScript'])
        node1.removeaddress(self.multisig['address'])
        assert_equal(node1.validateaddress(self.multisig['address'])['iswatchonly'], False)
        assert_equal(self.watched(), watched - 3)
        self.restart_node1()
        assert_equal(self.nodes[1].validateaddress(self.a0)['iswatchonly'], False)
        assert_equal(self.watched(), watched - 3)

    def test_importprivkey(self):
        self.log.info("importprivkey of a watched address")
        node0, node1 = self.nodes
        a2 = node0.getnewaddress()
        self.fund(a2, 4)
        node1.importaddress(a2, 'up')
        info = node1.validateaddress(a2)
        assert_equal((info['iswatchonly'], info['ismine']), (True, False))
        balance = node1.getbalance()
        node1.importprivkey(node0.dumpprivkey(a2)['private_key'], 'up2')
        info = node1.validateaddress(a2)
        assert_equal((info['iswatchonly'], info['ismine']), (False, True))
        assert_equal(node1.getbalance(), balance + 4)
        assert_equal(node1.getaccount(a2), 'up2')

        self.log.info("importprivkey without a rescan, and of a known key")
        a3 = node0.getnewaddress()
        self.fund(a3, 5)
        key = node0.dumpprivkey(a3)['private_key']
        balance = node1.getbalance()
        node1.importprivkey(key, 'lbl', False)
        assert_equal(node1.getbalance(), balance)
        # A known key is relabelled, and never rescanned
        node1.importprivkey(key, 'lbl2', False)
        assert_equal(node1.getaccount(a3), 'lbl2')
        node1.importprivkey(key, 'lbl3', True)
        assert_equal(node1.getbalance(), balance)
        self.restart_node1(['-rescan'])
        assert_equal(self.nodes[1].getbalance(), balance + 5)


if __name__ == '__main__':
    WatchOnlyTest().main()
