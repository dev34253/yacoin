// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Signing of transactions by the wallet, transaction creation and its failures, the coins a new
// transaction may spend, and a send the mempool refuses, on a regtest chain with a mock wallet
// database.

#include "policy/policy.h"
#include "script/interpreter.h"
#include "tokens/tokens.h"
#include "util.h"
#include "wallet/coincontrol.h"

#include "wallet/test/wallet_chain_setup.h"

#include <set>

#include <boost/test/unit_test.hpp>

namespace {

/** All inputs of tx carry valid signatures for the outputs they spend in wallet */
bool SignaturesValid(const CWallet& wallet, const CTransaction& tx)
{
    LOCK(wallet.cs_wallet);
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxOut& prev = wallet.mapWallet.at(tx.vin[i].prevout.hash).tx->vout[tx.vin[i].prevout.n];
        ScriptError error;
        if (!VerifyScript(tx.vin[i].scriptSig, prev.scriptPubKey, STANDARD_SCRIPT_VERIFY_FLAGS,
                          TransactionSignatureChecker(&tx, i), &error))
            return false;
    }
    return true;
}

/** Outcome of a CreateTransaction call; nothing is sent */
struct CreateResult {
    bool ok;
    CTransactionRef tx;
    CAmount nFee;
    int nChangePos;
    std::string strFailReason;
};

CreateResult Create(CWallet& wallet, const std::vector<CRecipient>& vecSend, const CCoinControl& cc = CCoinControl())
{
    CreateResult r{false, nullptr, 0, -1, ""};
    CReserveKey reservekey(&wallet);
    CWalletTx wtx;
    r.ok = wallet.CreateTransaction(vecSend, wtx, reservekey, r.nFee, r.nChangePos, r.strFailReason, cc);
    r.tx = wtx.tx;
    return r;
}

/** The transaction was created and spends exactly the given outputs */
bool CreatedFrom(const CreateResult& r, const std::set<COutPoint>& prevouts)
{
    std::set<COutPoint> spent;
    if (r.ok)
        for (const CTxIn& in : r.tx->vin)
            spent.insert(in.prevout);
    return r.ok && spent == prevouts;
}

const std::string LATER_COINS = "Insufficient funds: some coins have a later time than this transaction and cannot be spent yet";

} // namespace

BOOST_FIXTURE_TEST_SUITE(wallet_spend_tests, WalletChainSetup)

BOOST_AUTO_TEST_CASE(sign_transaction)
{
    const CKey watchKey = NewWalletTestKey();
    const CScript watched = GetScriptForDestination(watchKey.GetPubKey().GetID());
    BOOST_REQUIRE(wallet->AddWatchOnly(watched, 1));
    const CTransaction fund = Fund({CTxOut(2 * COIN, script), CTxOut(3 * COIN, script), CTxOut(4 * COIN, watched)});
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());

    // Inputs spending outputs of the wallet get valid signatures
    CTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(fund.GetHash(), 0)));
    tx.vin.push_back(CTxIn(COutPoint(fund.GetHash(), 1)));
    tx.vout.push_back(CTxOut(4 * COIN, other));
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->SignTransaction(tx));
    }
    BOOST_CHECK(!tx.vin[0].scriptSig.empty());
    BOOST_CHECK(SignaturesValid(*wallet, tx));

    // An input the wallet does not know, an output index past the end and an output the
    // wallet only watches are refused
    LOCK(wallet->cs_wallet);
    for (const COutPoint& prevout : {COutPoint(InsecureRand256(), 0), COutPoint(fund.GetHash(), 3), COutPoint(fund.GetHash(), 2)}) {
        CTransaction refused;
        refused.vin.push_back(CTxIn(COutPoint(fund.GetHash(), 0)));
        refused.vin.push_back(CTxIn(prevout));
        refused.vout.push_back(CTxOut(COIN, other));
        BOOST_CHECK(!wallet->SignTransaction(refused));
    }
}

BOOST_AUTO_TEST_CASE(create_transaction)
{
    const CTransaction fund = Fund({CTxOut(COIN, script), CTxOut(5 * COIN, script)});
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    CReserveKey reservekey(wallet.get());
    CWalletTx wtx;
    CAmount nFee = 0;
    int nChangePos = -1;
    std::string strFailReason;

    // With the fee taken from the amount, the output pays the amount less the fee
    BOOST_CHECK(wallet->CreateTransaction({CRecipient{other, 2 * COIN, true}}, wtx, reservekey, nFee, nChangePos,
                                          strFailReason, CCoinControl()));
    BOOST_CHECK(nFee > 0);
    BOOST_REQUIRE_EQUAL(wtx.tx->vout.size(), 2U);
    BOOST_REQUIRE(nChangePos == 0 || nChangePos == 1);
    BOOST_CHECK(wtx.tx->vout[1 - nChangePos] == CTxOut(2 * COIN - nFee, other));

    // A selected input with other inputs allowed is spent together with another input
    const COutPoint selected(fund.GetHash(), 0);
    CCoinControl withOthers;
    withOthers.Select(selected);
    withOthers.fAllowOtherInputs = true;
    BOOST_CHECK(withOthers.IsSelected(selected));
    BOOST_CHECK(!withOthers.IsSelected(COutPoint(fund.GetHash(), 1)));
    nChangePos = -1;
    BOOST_CHECK(wallet->CreateTransaction({CRecipient{other, 3 * COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                          strFailReason, withOthers));
    BOOST_REQUIRE_EQUAL(wtx.tx->vin.size(), 2U);
    BOOST_CHECK(wtx.tx->vin[0].prevout == selected || wtx.tx->vin[1].prevout == selected);
}

BOOST_AUTO_TEST_CASE(create_transaction_failures)
{
    const CKey watchKey = NewWalletTestKey();
    const CScript watchedRaw = GetScriptForRawPubKey(watchKey.GetPubKey());
    const CScript watchedAddress = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    BOOST_REQUIRE(wallet->AddWatchOnly(watchedRaw, 1));
    BOOST_REQUIRE(wallet->AddWatchOnly(watchedAddress, 1));
    const CTransaction fund = Fund({CTxOut(5 * COIN, script), CTxOut(6 * COIN, watchedRaw), CTxOut(7 * COIN, watchedAddress)});
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    CReserveKey reservekey(wallet.get());
    CWalletTx wtx;
    CAmount nFee = 0;
    int nChangePos = -1;
    std::string strFailReason;

    // A negative amount
    BOOST_CHECK(!wallet->CreateTransaction({CRecipient{other, COIN, false}, CRecipient{other, -1, false}}, wtx, reservekey,
                                           nFee, nChangePos, strFailReason, CCoinControl()));
    BOOST_CHECK_EQUAL(strFailReason, "Transaction amounts must not be negative");

    // A watched output whose script the wallet could sign for, selected with watch-only
    // allowed, is taken, and then cannot be signed
    CCoinControl watchOnly;
    watchOnly.fAllowWatchOnly = true;
    watchOnly.Select(COutPoint(fund.GetHash(), 1));
    BOOST_CHECK(!wallet->CreateTransaction({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                           strFailReason, watchOnly));
    BOOST_CHECK_EQUAL(strFailReason, "Signing transaction failed");

    // A selected watch-only output that is not spendable is not taken
    CCoinControl notSpendable;
    notSpendable.Select(COutPoint(fund.GetHash(), 2));
    BOOST_CHECK(!wallet->CreateTransaction({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                           strFailReason, notSpendable));
    BOOST_CHECK_EQUAL(strFailReason, "Insufficient funds");

    // A selected input past the outputs of a wallet transaction, or one the wallet does not
    // know, with other inputs allowed: insufficient funds
    for (const COutPoint& prevout : {COutPoint(fund.GetHash(), 7), COutPoint(InsecureRand256(), 0)}) {
        CCoinControl withOthers;
        withOthers.Select(prevout);
        withOthers.fAllowOtherInputs = true;
        strFailReason.clear();
        BOOST_CHECK(!wallet->CreateTransaction({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                               strFailReason, withOthers));
        BOOST_CHECK_EQUAL(strFailReason, "Insufficient funds");
    }

    // A change position past the outputs
    nChangePos = 2;
    BOOST_CHECK(!wallet->CreateTransaction({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                           strFailReason, CCoinControl()));
    BOOST_CHECK_EQUAL(strFailReason, "Change index out of range");
    nChangePos = -1;

    // Token flags: refused before tokens are active, and a reissue without data
    const CTxDestination dest = key.GetPubKey().GetID();
    const CNewToken token;
    {
        ValueGuard<int32_t> notActive(nTokenSupportBlockNumber, chainActive.Height() + 10);
        strFailReason.clear();
        BOOST_CHECK(!wallet->CreateTransactionWithTransferToken({CRecipient{other, COIN, false}}, wtx, reservekey, nFee,
                                                                nChangePos, strFailReason, CCoinControl()));
        BOOST_CHECK_EQUAL(strFailReason, "Token transactions are not active yet");
    }
    strFailReason.clear();
    BOOST_CHECK(!wallet->CreateTransactionAll({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                              strFailReason, CCoinControl(), nullptr, false, false, token, dest, false,
                                              true, CReissueToken(), ETokenType::REISSUE));
    BOOST_CHECK_EQUAL(strFailReason, "The reissue data is missing or the destination address is not valid");

    // Two token flags at once are refused: new and transfer, reissue and transfer, reissue and new
    const CReissueToken reissue("TOKEN", COIN, 0, 1, "");
    const std::string onlyOneType = "Only one type of token transaction is allowed per transaction";
    const auto createWithFlags = [&](bool fNew, bool fTransfer, bool fReissue) {
        strFailReason.clear();
        return wallet->CreateTransactionAll({CRecipient{other, COIN, false}}, wtx, reservekey, nFee, nChangePos,
                                            strFailReason, CCoinControl(), nullptr, false, fNew, token, dest, fTransfer,
                                            fReissue, reissue, ETokenType::REISSUE);
    };
    bool created = true;
    BOOST_CHECK_NO_THROW(created = createWithFlags(true, true, false));
    BOOST_CHECK(!created);
    BOOST_CHECK_EQUAL(strFailReason, onlyOneType);
    created = true;
    BOOST_CHECK_NO_THROW(created = createWithFlags(false, true, true));
    BOOST_CHECK(!created);
    BOOST_CHECK_EQUAL(strFailReason, onlyOneType);
    created = true;
    BOOST_CHECK_NO_THROW(created = createWithFlags(true, false, true));
    BOOST_CHECK(!created);
    BOOST_CHECK_EQUAL(strFailReason, onlyOneType);

    // Without a change address and with a locked wallet whose keypool is empty
    CWallet locked;
    BOOST_REQUIRE(locked.LoadCryptedKey(watchKey.GetPubKey(), std::vector<unsigned char>(48, 0x01)));
    CReserveKey lockedReserve(&locked);
    strFailReason.clear();
    BOOST_CHECK(!locked.CreateTransaction({CRecipient{other, COIN, false}}, wtx, lockedReserve, nFee, nChangePos,
                                          strFailReason, CCoinControl()));
    BOOST_CHECK_EQUAL(strFailReason, "Keypool ran out, please call keypoolrefill first");
}

BOOST_AUTO_TEST_CASE(coins_later_than_the_transaction)
{
    // Two coins; the later one is worth exactly the amount plus the fee
    const CTransaction early = Fund(5 * COIN);
    const CTransaction late = Fund(2 * COIN);
    BOOST_REQUIRE_GT(late.nTime, early.nTime);
    const COutPoint earlyCoin(early.GetHash(), 0);
    const COutPoint lateCoin(late.GetHash(), 0);
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    const std::vector<CRecipient> exact = {CRecipient{other, 2 * COIN - MIN_TX_FEE, false}};
    const std::vector<CRecipient> both = {CRecipient{other, 6 * COIN, false}};
    const std::vector<CRecipient> tooMuch = {CRecipient{other, 8 * COIN, false}};
    CCoinControl selectLate;
    selectLate.Select(lateCoin);
    CCoinControl selectBoth = selectLate;
    selectBoth.Select(earlyCoin);

    // One second before the time of the later coin only the other one is spent, also when both
    // are selected
    SetMockTime(late.nTime - 1);
    BOOST_CHECK(CreatedFrom(Create(*wallet, exact), {earlyCoin}));
    BOOST_CHECK(CreatedFrom(Create(*wallet, exact, selectBoth), {earlyCoin}));

    // Without the later coin the rest is not enough
    CreateResult r = Create(*wallet, both);
    BOOST_CHECK(!r.ok);
    BOOST_CHECK_EQUAL(r.strFailReason, LATER_COINS);
    r = Create(*wallet, exact, selectLate);
    BOOST_CHECK(!r.ok);
    BOOST_CHECK_EQUAL(r.strFailReason, LATER_COINS);

    // The later coin is still listed
    std::vector<COutput> coins;
    wallet->AvailableCoins(coins);
    BOOST_CHECK_EQUAL(coins.size(), 2U);

    // At the time of the later coin it can be spent
    SetMockTime(late.nTime);
    BOOST_CHECK(CreatedFrom(Create(*wallet, exact), {lateCoin}));
    BOOST_CHECK(CreatedFrom(Create(*wallet, both), {earlyCoin, lateCoin}));
    r = Create(*wallet, tooMuch);
    BOOST_CHECK(!r.ok);
    BOOST_CHECK_EQUAL(r.strFailReason, "Insufficient funds");

    // A later coin that the wallet only watches does not change the reason
    const CScript watched = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    BOOST_REQUIRE(wallet->AddWatchOnly(watched, 1));
    const CTransaction lateWatched = Fund({CTxOut(20 * COIN, watched)});
    SetMockTime(lateWatched.nTime - 1);
    wallet->AvailableCoins(coins);
    BOOST_REQUIRE_EQUAL(coins.size(), 3U);
    r = Create(*wallet, tooMuch);
    BOOST_CHECK(!r.ok);
    BOOST_CHECK_EQUAL(r.strFailReason, "Insufficient funds");
}

BOOST_AUTO_TEST_CASE(transaction_too_large)
{
    // Many outputs: above the limit the transaction is refused, well below it it is created
    Fund(100 * COIN);
    const CRecipient recipient{GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID()), COIN / 1000, false};
    CreateResult r = Create(*wallet, std::vector<CRecipient>(5000, recipient));
    BOOST_CHECK(!r.ok);
    BOOST_CHECK_EQUAL(r.strFailReason, "Transaction too large");
    r = Create(*wallet, std::vector<CRecipient>(1000, recipient));
    BOOST_REQUIRE_MESSAGE(r.ok, r.strFailReason);
    BOOST_CHECK_EQUAL(r.tx->vout.size(), 1001U); // and the change
}

BOOST_AUTO_TEST_CASE(fee_not_smaller_than_the_amount)
{
    Fund(5 * COIN);
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    // The outputs without the change in the order of the recipients, which all pay a share of the
    // fee; empty: refused
    auto Outputs = [&](const std::vector<CAmount>& amounts) {
        std::vector<CRecipient> vecSend;
        for (const CAmount nAmount : amounts)
            vecSend.push_back(CRecipient{other, nAmount, true});
        const CreateResult r = Create(*wallet, vecSend);
        std::vector<CAmount> values;
        if (r.ok) {
            BOOST_CHECK_EQUAL(r.nFee, nTransactionFee);
            for (int i = 0; i < int(r.tx->vout.size()); i++)
                if (i != r.nChangePos) values.push_back(r.tx->vout[i].nValue);
        } else {
            BOOST_CHECK_EQUAL(r.strFailReason, "The transaction amount is too small to pay the fee");
        }
        return values;
    };
    const std::vector<CAmount> refused;
    ValueGuard<::int64_t> fee(nTransactionFee, 10000);

    // One recipient
    BOOST_CHECK(Outputs({9999}) == refused);
    BOOST_CHECK(Outputs({10000}) == refused);
    BOOST_CHECK(Outputs({10001}) == std::vector<CAmount>({1}));

    // Two recipients pay 5000 each: one is too small
    BOOST_CHECK(Outputs({COIN, 5000}) == refused);
    BOOST_CHECK(Outputs({5000, COIN}) == refused);
    BOOST_CHECK(Outputs({COIN, 5001}) == std::vector<CAmount>({COIN - 5000, 1}));

    // Three recipients: the first pays 3334, the others 3333
    BOOST_CHECK(Outputs({3335, 3334, 3334}) == std::vector<CAmount>({1, 1, 1}));
    BOOST_CHECK(Outputs({3334, 3334, 3334}) == refused);
    BOOST_CHECK(Outputs({3335, 3334, 3333}) == refused);

    // A recipient that does not pay a share of the fee may get less than the fee
    const CreateResult r = Create(*wallet, {CRecipient{other, COIN, true}, CRecipient{other, 1, false}});
    BOOST_CHECK_MESSAGE(r.ok, r.strFailReason);

    // With the fee setting 0, an amount below the minimum fee
    nTransactionFee = 0;
    BOOST_CHECK(Outputs({1}) == refused);
}

BOOST_AUTO_TEST_CASE(send_money_negative_amount)
{
    // A send that fails before the fee is known gives the reason, not a fee.
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    CWalletTx wtx;
    BOOST_CHECK_EQUAL(wallet->SendMoney(other, -1, wtx),
        "Error: Transaction creation failed: Transaction amounts must not be negative");
}

BOOST_AUTO_TEST_CASE(send_money_rejected_by_mempool)
{
    // The wallet's coin is spent by a block the wallet has not seen: the transaction
    // SendMoney builds on it is refused by the mempool, and abandoned.
    const CTransaction fund = Fund(5 * COIN);
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());
    Mine({SpendTx({COutPoint(fund.GetHash(), 0)}, {CTxOut(4 * COIN, other)})}, false);
    wallet->SetBroadcastTransactions(true);
    CWalletTx wtx;
    BOOST_CHECK_EQUAL(wallet->SendMoney(other, COIN, wtx),
                      "Error: The transaction was rejected.  This might happen if some of the coins in your wallet were "
                      "already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not "
                      "marked as spent here.");
    BOOST_REQUIRE(wallet->GetWalletTx(wtx.GetHash()) != nullptr);
    BOOST_CHECK(wallet->GetWalletTx(wtx.GetHash())->isAbandoned());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
