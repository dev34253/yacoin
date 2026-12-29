// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// What the wallet's listing calls report about its transactions, called through
// their RPC handlers: the category of received entries, the sums per address and
// account, and the token entries of gettransaction.

#include "amount.h"
#include "base58.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/script.h"
#include "sync.h"
#include "tokens/tokentypes.h"
#include "uint256.h"
#include "validation.h"
#include "wallet/rpcwallet.h"
#include "wallet/wallet.h"

#include "test/rpc_test_util.h"
#include "test/test_bitcoin.h"
#include "test/token_test_util.h"
#include "wallet/test/wallet_chain_setup.h"

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include <univalue.h>

namespace
{

const std::string ACCOUNT = "listed";

/** WalletChainSetup with token globals (TokenGlobalsGuard), its wallet as the node's only wallet, the
 * wallet's RPC commands, and the address of the wallet's key in the address book under ACCOUNT */
struct WalletRpcSetup : public WalletChainSetup, public TokenGlobalsGuard {
    ValueGuard<std::vector<CWallet*>> m_one_wallet;
    const std::string m_address;

    WalletRpcSetup()
        : m_one_wallet(vpwallets, {wallet.get()}), m_address(EncodeDestination(key.GetPubKey().GetID()))
    {
        RegisterWalletRPCCommands(tableRPC);
        BOOST_REQUIRE(wallet->SetAddressBook(key.GetPubKey().GetID(), ACCOUNT, "receive"));
    }

    /** Adds tx to the wallet; with block as a transaction of that block, else as an unconfirmed one */
    void AddTx(const CTransaction& tx, const CBlockIndex* block = nullptr)
    {
        LOCK2(cs_main, wallet->cs_wallet);
        CWalletTx wtx(wallet.get(), MakeTransactionRef(tx));
        if (block) wtx.SetMerkleBranch(block, 1);
        BOOST_REQUIRE(wallet->AddToWallet(wtx));
    }

    int BlocksToMaturity(const uint256& hash)
    {
        LOCK(cs_main);
        return Wtx(hash).GetBlocksToMaturity();
    }

    CBlockIndex* Tip()
    {
        LOCK(cs_main);
        return chainActive.Tip();
    }

    /** listtransactions, listsinceblock and gettransaction's details each have one received entry
     * for the transaction, with this category and amount */
    void CheckReceived(const uint256& hash, const std::string& category, CAmount amount)
    {
        const std::string txid = hash.GetHex();
        const UniValue tx = CallRPCHandler("gettransaction", RPCParams(txid));
        const std::vector<std::pair<std::string, UniValue>> replies{
            {"listtransactions", CallRPCHandler("listtransactions", RPCParams("*", 1000))},
            {"listsinceblock", find_value(CallRPCHandler("listsinceblock"), "transactions")},
            {"gettransaction", find_value(tx, "details")}};
        for (const auto& [method, entries] : replies) {
            BOOST_TEST_CONTEXT(method << " " << category)
            {
                std::vector<UniValue> received;
                for (const UniValue& entry : entries.getValues()) {
                    // The details of gettransaction have no txid
                    const UniValue entry_txid = find_value(entry, "txid");
                    if (!entry_txid.isNull() && entry_txid.get_str() != txid) continue;
                    if (find_value(entry, "category").get_str() != "send") received.push_back(entry);
                }
                BOOST_REQUIRE_EQUAL(received.size(), 1U);
                BOOST_CHECK_EQUAL(find_value(received[0], "category").get_str(), category);
                BOOST_CHECK_EQUAL(AmountFromValue(find_value(received[0], "amount")), amount);
                BOOST_CHECK_EQUAL(find_value(received[0], "address").get_str(), m_address);
            }
        }
    }
};

/** A transaction that spends prevout and pays outs; not signed */
CTransaction SpendOf(const COutPoint& prevout, const std::vector<CTxOut>& outs)
{
    CTransaction tx;
    tx.vin.push_back(CTxIn(prevout));
    tx.vout = outs;
    return tx;
}

/** A coinstake that spends prevout and pays amount to script */
CTransaction StakeOf(const COutPoint& prevout, CAmount amount, const CScript& script)
{
    const CTransaction tx = SpendOf(prevout, {CTxOut(0, CScript()), CTxOut(amount, script)});
    BOOST_REQUIRE(tx.IsCoinStake());
    return tx;
}

/** The entry of an array of objects whose field key is value */
UniValue EntryWith(const UniValue& entries, const std::string& key, const std::string& value)
{
    for (const UniValue& entry : entries.getValues())
        if (find_value(entry, key).get_str() == value) return entry;
    BOOST_ERROR("no entry with " + key + " " + value);
    return UniValue(UniValue::VOBJ);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(wallet_rpc_tests, WalletRpcSetup)

/* A received entry of a coinstake has a coinbase's categories: orphan without a block on the chain,
 * immature until its outputs can be spent, then generate. A payment is received. */
BOOST_AUTO_TEST_CASE(category_of_received_entries)
{
    const CTransaction payment = Fund(3 * COIN);
    CheckReceived(payment.GetHash(), "receive", 3 * COIN);

    // Without a block
    const CTransaction no_block = StakeOf(COutPoint(InsecureRand256(), 0), 4 * COIN, script);
    AddTx(no_block);
    CheckReceived(no_block.GetHash(), "orphan", 4 * COIN);

    // Two wallet transactions at depth 1; the second spends a coin of the wallet
    const CTransaction stake = StakeOf(COutPoint(InsecureRand256(), 0), 5 * COIN, script);
    const CTransaction own_stake = StakeOf(COutPoint(payment.GetHash(), 0), 6 * COIN, script);
    AddTx(stake, Tip());
    AddTx(own_stake, Tip());
    BOOST_REQUIRE_GT(BlocksToMaturity(stake.GetHash()), 1);
    while (BlocksToMaturity(stake.GetHash()) > 0) {
        CheckReceived(stake.GetHash(), "immature", 5 * COIN);
        CheckReceived(own_stake.GetHash(), "immature", 6 * COIN);
        Mine({}, false);
    }
    CheckReceived(stake.GetHash(), "generate", 5 * COIN);
    CheckReceived(own_stake.GetHash(), "generate", 6 * COIN);

    // A wallet transaction whose block left the chain
    const CTransaction off_chain = StakeOf(COutPoint(InsecureRand256(), 0), 7 * COIN, script);
    AddTx(off_chain, Tip());
    CheckReceived(off_chain.GetHash(), "immature", 7 * COIN);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
    }
    CheckReceived(off_chain.GetHash(), "orphan", 7 * COIN);
    CheckReceived(payment.GetHash(), "receive", 3 * COIN);
}

/* The sums per address and per account count the payments and leave coinstake outputs out */
BOOST_AUTO_TEST_CASE(received_sums)
{
    Fund(3 * COIN);
    AddTx(StakeOf(COutPoint(InsecureRand256(), 0), 5 * COIN, script), Tip());

    BOOST_CHECK_EQUAL(AmountFromValue(CallRPCHandler("getreceivedbyaddress", RPCParams(m_address))), 3 * COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(CallRPCHandler("getreceivedbyaccount", RPCParams(ACCOUNT))), 3 * COIN);
    const UniValue by_address = EntryWith(CallRPCHandler("listreceivedbyaddress"), "address", m_address);
    BOOST_CHECK_EQUAL(AmountFromValue(find_value(by_address, "amount")), 3 * COIN);
    const UniValue by_account = EntryWith(CallRPCHandler("listreceivedbyaccount"), "account", ACCOUNT);
    BOOST_CHECK_EQUAL(AmountFromValue(find_value(by_account, "amount")), 3 * COIN);
}

/* token_type is the type of the entry's name, `Invalid` for a name that is not valid */
BOOST_AUTO_TEST_CASE(token_details_type_of_a_name)
{
    BOOST_REQUIRE(AreTokensDeployed());
    const std::vector<std::pair<std::string, std::string>> names{
        {"AB", "Invalid"}, {std::string(41, 'A'), "Invalid"}, {"TOKENA", "YA-token"}};
    std::vector<CTxOut> outs{CTxOut(2 * COIN, script)};
    for (const auto& [name, type] : names) {
        CScript token_script = script;
        CTokenTransfer(name, COIN).ConstructTransaction(token_script);
        outs.push_back(CTxOut(0, token_script));
    }
    const CTransaction tx = SpendOf(COutPoint(InsecureRand256(), 0), outs);
    AddTx(tx);

    const UniValue reply = CallRPCHandler("gettransaction", RPCParams(tx.GetHash().GetHex()));
    const UniValue details = find_value(reply, "token_details");
    BOOST_REQUIRE_EQUAL(details.size(), names.size());
    for (size_t i = 0; i < names.size(); i++) {
        BOOST_CHECK_EQUAL(find_value(details[i], "token_operation").get_str(), "transfer_token");
        BOOST_CHECK_EQUAL(find_value(details[i], "token_name").get_str(), names[i].first);
        BOOST_CHECK_EQUAL(find_value(details[i], "token_type").get_str(), names[i].second);
        BOOST_CHECK_EQUAL(find_value(details[i], "amount").get_str(), "1.000000");
        BOOST_CHECK_EQUAL(find_value(details[i], "address").get_str(), m_address);
        BOOST_CHECK_EQUAL(find_value(details[i], "category").get_str(), "receive");
        BOOST_CHECK_EQUAL(find_value(details[i], "vout").get_int(), int(i) + 1);
    }

    // The listing calls return the transaction's YAC entry
    const UniValue listed = CallRPCHandler("listtransactions");
    const UniValue since = find_value(CallRPCHandler("listsinceblock"), "transactions");
    for (const UniValue& entries : {listed, since}) {
        BOOST_REQUIRE_EQUAL(entries.size(), 1U);
        BOOST_CHECK_EQUAL(find_value(entries[0], "txid").get_str(), tx.GetHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(entries[0], "vout").get_int(), 0);
        BOOST_CHECK_EQUAL(AmountFromValue(find_value(entries[0], "amount")), 2 * COIN);
    }
}

BOOST_AUTO_TEST_SUITE_END()
