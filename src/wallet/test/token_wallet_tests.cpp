// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Token transactions built by the wallet (CreateTokenTransaction,
// CreateReissueTokenTransaction, CreateTransferTokenTransaction), mined on a
// regtest chain, the wallet's token balances and the token DB listings that
// follow from them, and the arguments of the token RPCs that use the wallet.

#include "base58.h"
#include "consensus/validation.h"
#include "policy/fees.h"
#include "rpc/protocol.h"
#include "script/ismine.h"
#include "script/standard.h"
#include "tinyformat.h"
#include "tokens/tokendb.h"
#include "tokens/tokens.h"
#include "utilmoneystr.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/db.h"
#include "wallet/wallet.h"

#include "test/rpc_test_util.h"
#include "test/test_bitcoin.h"
#include "test/token_test_util.h"

#include <algorithm>
#include <functional>
#include <limits>

#include <boost/test/unit_test.hpp>

typedef std::pair<int, std::string> RpcError;
typedef std::vector<std::pair<CTokenTransfer, std::string> > TransferList;

/** Outcome of a Create* call that is not sent */
struct CreateResult {
    bool ok;
    RpcError error;
    CAmount nFee;
};

#define CHECK_FAIL(result, code, message) do { \
    const CreateResult r_ = (result); \
    BOOST_CHECK(!r_.ok); \
    BOOST_CHECK_EQUAL(r_.error.first, (code)); \
    BOOST_CHECK_EQUAL(r_.error.second, (message)); \
} while (0)

static const std::string FEE_ERROR = "Error: This transaction requires a transaction fee of at least " + FormatMoney(MIN_TX_FEE);

static const std::string LATER_COINS = "Insufficient funds: some coins have a later time than this transaction and cannot be spent yet";
static const std::string LATER_TOKEN_COINS = "Insufficient token funds: some coins of this token have a later time than this transaction and cannot be spent yet";

static CNewToken TokenA() { return CNewToken("TOKENA", 1000 * COIN, 2, 1, 0, ""); }
static CNewToken TokenB() { return CNewToken("TOKENB", 10 * COIN, 0, 1, 0, ""); }
static CNewToken Unique(const std::string& name) { return CNewToken(name, UNIQUE_TOKEN_AMOUNT, 0, 0, 0, ""); }

/** "name amount address" of every transfer output of tx, sorted */
static std::vector<std::string> TransfersOf(const CTransaction& tx)
{
    std::vector<std::string> result;
    for (const CTxOut& out : tx.vout) {
        CTokenTransfer transfer;
        std::string address;
        if (TransferTokenFromScript(out.scriptPubKey, transfer, address))
            result.push_back(strprintf("%s %d %s", transfer.strName, transfer.nAmount, address));
    }
    std::sort(result.begin(), result.end());
    return result;
}

static std::string TransferOut(const std::string& name, CAmount amount, const std::string& address)
{
    return strprintf("%s %d %s", name, amount, address);
}

static int CountValue(const CTransaction& tx, CAmount nValue)
{
    return std::count_if(tx.vout.begin(), tx.vout.end(), [&](const CTxOut& out) { return out.nValue == nValue; });
}

static bool Spends(const CTransaction& tx, const COutPoint& outpoint)
{
    return std::any_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn& in) { return in.prevout == outpoint; });
}

/** Index of the first output of tx that `match` accepts */
static unsigned int FindOutput(const CTransaction& tx, std::function<bool(const CScript&)> match)
{
    for (unsigned int i = 0; i < tx.vout.size(); i++)
        if (match(tx.vout[i].scriptPubKey)) return i;
    BOOST_ERROR("output not found");
    return 0;
}

static void CheckNewToken(const CScript& script, const CNewToken& expected, const std::string& expectedAddress)
{
    CNewToken token;
    std::string address;
    BOOST_REQUIRE(TokenFromScript(script, token, address));
    BOOST_CHECK_EQUAL(token.strName, expected.strName);
    BOOST_CHECK_EQUAL(token.nAmount, expected.nAmount);
    BOOST_CHECK_EQUAL((int)token.units, (int)expected.units);
    BOOST_CHECK_EQUAL((int)token.nReissuable, (int)expected.nReissuable);
    BOOST_CHECK_EQUAL((int)token.nHasIPFS, (int)expected.nHasIPFS);
    BOOST_CHECK_EQUAL(address, expectedAddress);
}

/** Mock wallet database environment for the object's lifetime */
struct MockWalletDb {
    MockWalletDb() { bitdb.MakeMock(); }
    ~MockWalletDb()
    {
        bitdb.Flush(true);
        bitdb.Reset();
    }
    MockWalletDb(const MockWalletDb&) = delete;
    MockWalletDb& operator=(const MockWalletDb&) = delete;
};

/**
 * Regtest chain with token globals (TokenGlobalsGuard, as in TokenTestingSetup)
 * and a wallet at vpwallets[0]. Wallets are funded by a mined tx that spends a
 * coin added to the UTXO set directly, which is much cheaper than mining enough
 * coinbases for the token locks. Wallets aren't registered for validation
 * callbacks (no scheduler runs in unit tests); Mine() rescans the new block
 * instead. If the constructor fails, the members and bases undo what was set
 * up, and vpwallets, changed last, is untouched.
 */
struct TokenWalletSetup : public TestChain100Setup, public TokenGlobalsGuard {
    MockWalletDb mockWalletDb; // declared before the wallets, so it outlives them
    std::vector<CWallet*> prevWallets;
    std::unique_ptr<CWallet> wallet;
    std::unique_ptr<CWallet> walletB;
    CTxDestination tokenDest, changeDest, fundDest, destB, destB2;
    std::string tokenAddress, changeAddress;
    const std::string addrX = TestTokenAddress(7);
    const std::string addrY = TestTokenAddress(8);
    const CAmount L = GetIssueTokenLockAmount();
    int nFakeCoins = 0;

    TokenWalletSetup()
    {
        wallet = NewWallet("wallet_token_a.dat");
        tokenDest = NewDest(*wallet);
        changeDest = NewDest(*wallet);
        fundDest = NewDest(*wallet);
        tokenAddress = EncodeDestination(tokenDest);
        changeAddress = EncodeDestination(changeDest);
        prevWallets = vpwallets;
        vpwallets.insert(vpwallets.begin(), wallet.get());
    }

    ~TokenWalletSetup()
    {
        vpwallets = prevWallets;
        walletB.reset();
        wallet.reset();
        SetMockTime(0);
        mempool.clear();
    }

    static std::unique_ptr<CWallet> NewWallet(const std::string& file)
    {
        std::unique_ptr<CWallet> w(new CWallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, file))));
        bool fFirstRun;
        w->LoadWallet(fFirstRun);
        return w;
    }

    /** A new key of the wallet, not taken from the keypool */
    static CTxDestination NewDest(CWallet& w)
    {
        CKey key;
        key.MakeNewKey(true);
        LOCK(w.cs_wallet);
        BOOST_REQUIRE(w.AddKeyPubKey(key, key.GetPubKey()));
        return key.GetPubKey().GetID();
    }

    CWallet& WalletB()
    {
        if (!walletB) {
            walletB = NewWallet("wallet_token_b.dat");
            destB = NewDest(*walletB);
            destB2 = NewDest(*walletB);
        }
        return *walletB;
    }

    CCoinControl ChangeTo(const CTxDestination& dest)
    {
        CCoinControl cc;
        cc.destChange = dest;
        return cc;
    }

    /** Keep block times increasing (one second per block) */
    void Step()
    {
        SetMockTime(std::max(GetTime(), chainActive.Tip()->GetBlockTime()) + 1);
    }

    CBlock Mine(const std::vector<CTransaction>& txs)
    {
        Step();
        CBlock block = CreateAndProcessBlock(txs, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        for (CWallet* w : {wallet.get(), walletB.get()})
            if (w) w->ScanForWalletTransactions(chainActive.Tip(), true);
        return block;
    }

    /** Mine a tx paying the given outputs, funded by a coin added to the UTXO set */
    CTransaction Fund(const std::vector<std::pair<CTxDestination, CAmount> >& outs)
    {
        Step();
        CAmount nTotal = COIN;
        for (const auto& out : outs)
            nTotal += out.second;
        const CScript coinScript = GetScriptForRawPubKey(coinbaseKey.GetPubKey());
        const COutPoint fake(uint256S(strprintf("0xf00d%04x", ++nFakeCoins)), 0);
        {
            LOCK(cs_main);
            pcoinsTip->AddCoin(fake, Coin(CTxOut(nTotal, coinScript), chainActive.Height(), false, false,
                                          chainActive.Tip()->GetBlockTime()), false);
        }
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(fake));
        for (const auto& out : outs)
            mtx.vout.push_back(CTxOut(out.second, GetScriptForDestination(out.first)));
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(coinbaseKey.Sign(SignatureHash(coinScript, mtx, 0, SIGHASH_ALL), vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        mtx.vin[0].scriptSig = CScript() << vchSig;
        CTransaction tx(mtx);
        Mine({tx});
        return tx;
    }

    /** The fee is the only difference between inputs and outputs; small txs pay the minimum */
    static void CheckFee(const CWallet& w, const CTransaction& tx, CAmount nFee)
    {
        BOOST_REQUIRE_LT(::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), 1000U);
        BOOST_CHECK_EQUAL(nFee, MIN_TX_FEE);
        CAmount nIn = 0;
        {
            LOCK(w.cs_wallet);
            for (const CTxIn& in : tx.vin)
                nIn += w.mapWallet.at(in.prevout.hash).tx->vout[in.prevout.n].nValue;
        }
        BOOST_CHECK_EQUAL(nIn - tx.GetValueOut(), nFee);
    }

    /** Send (no broadcast: wallet only) and mine a created tx */
    CTransactionRef Commit(CWallet* w, CWalletTx& wtx, CReserveKey& reservekey, CAmount nFee)
    {
        CheckFee(*w, *wtx.tx, nFee);
        RpcError error(0, "");
        std::string txid;
        BOOST_REQUIRE(SendTokenTransaction(w, wtx, reservekey, error, txid));
        BOOST_CHECK_EQUAL(txid, wtx.GetHash().GetHex());
        BOOST_CHECK(w->GetWalletTx(wtx.GetHash()) != nullptr);
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
        Mine({*wtx.tx});
        return wtx.tx;
    }

    // Create* wrappers. nFee always starts at 0: some error paths read it before it is set.

    CreateResult TryIssue(CWallet* w, const std::vector<CNewToken>& tokens, const std::string& address, CCoinControl cc)
    {
        CreateResult r{false, RpcError(0, ""), 0};
        CReserveKey reservekey(w);
        CWalletTx wtx;
        r.ok = CreateTokenTransaction(w, cc, tokens, address, r.error, wtx, reservekey, r.nFee);
        return r;
    }

    CreateResult TryReissue(CWallet* w, const CReissueToken& reissue, const std::string& address, CCoinControl cc)
    {
        CreateResult r{false, RpcError(0, ""), 0};
        CReserveKey reservekey(w);
        CWalletTx wtx;
        r.ok = CreateReissueTokenTransaction(w, cc, reissue, address, r.error, wtx, reservekey, r.nFee);
        return r;
    }

    CreateResult TryTransfer(CWallet* w, const TransferList& transfers, const CCoinControl& cc)
    {
        CreateResult r{false, RpcError(0, ""), 0};
        CReserveKey reservekey(w);
        CWalletTx wtx;
        r.ok = CreateTransferTokenTransaction(w, cc, transfers, r.error, wtx, reservekey, r.nFee);
        return r;
    }

    CTransactionRef Issue(const std::vector<CNewToken>& tokens, const std::string& address)
    {
        CCoinControl cc = ChangeTo(changeDest);
        CReserveKey reservekey(wallet.get());
        CWalletTx wtx;
        RpcError error(0, "");
        CAmount nFee = 0;
        BOOST_REQUIRE(CreateTokenTransaction(wallet.get(), cc, tokens, address, error, wtx, reservekey, nFee));
        BOOST_CHECK(error == RpcError(0, ""));
        return Commit(wallet.get(), wtx, reservekey, nFee);
    }

    CTransactionRef Reissue(const CReissueToken& reissue, const std::string& address)
    {
        CCoinControl cc = ChangeTo(changeDest);
        CReserveKey reservekey(wallet.get());
        CWalletTx wtx;
        RpcError error(0, "");
        CAmount nFee = 0;
        BOOST_REQUIRE(CreateReissueTokenTransaction(wallet.get(), cc, reissue, address, error, wtx, reservekey, nFee));
        BOOST_CHECK(error == RpcError(0, ""));
        return Commit(wallet.get(), wtx, reservekey, nFee);
    }

    /** A transfer is created and spends exactly the given token output (and YAC) */
    bool TransferSpends(const TransferList& transfers, const COutPoint& tokenCoin)
    {
        CReserveKey reservekey(wallet.get());
        CWalletTx wtx;
        RpcError error(0, "");
        CAmount nFee = 0;
        if (!CreateTransferTokenTransaction(wallet.get(), ChangeTo(changeDest), transfers, error, wtx, reservekey, nFee))
            return false;
        return Spends(*wtx.tx, tokenCoin) && std::count_if(wtx.tx->vin.begin(), wtx.tx->vin.end(), [this](const CTxIn& in) {
            return wallet->GetWalletTx(in.prevout.hash)->tx->vout[in.prevout.n].nValue == 0;
        }) == 1;
    }

    CTransactionRef Transfer(const TransferList& transfers)
    {
        CReserveKey reservekey(wallet.get());
        CWalletTx wtx;
        RpcError error(0, "");
        CAmount nFee = 0;
        BOOST_REQUIRE(CreateTransferTokenTransaction(wallet.get(), ChangeTo(changeDest), transfers, error, wtx, reservekey, nFee));
        BOOST_CHECK(error == RpcError(0, ""));
        return Commit(wallet.get(), wtx, reservekey, nFee);
    }

    /** Token balance of vpwallets[0] */
    static CAmount Balance(const std::string& name, int nConf = 1)
    {
        CAmount balance = 0;
        BOOST_CHECK(GetMyTokenBalance(name, balance, nConf));
        return balance;
    }

    static std::vector<std::string> MyTokens(CWallet* w, int nMinConf, bool fIncludeAdmin, bool fOnlyAdmin)
    {
        std::vector<std::string> names;
        GetAllMyTokens(w, names, nMinConf, fIncludeAdmin, fOnlyAdmin);
        return names;
    }

    /** GetAllMyTokenBalances as "name=amount", plus the names it found outputs for */
    static std::vector<std::string> MyBalances(const std::string& prefix, int nConf, std::vector<std::string>* pOutputNames = nullptr)
    {
        std::map<std::string, std::vector<COutput> > outputs;
        std::map<std::string, CAmount> amounts;
        BOOST_CHECK(GetAllMyTokenBalances(outputs, amounts, nConf, prefix));
        if (pOutputNames) {
            pOutputNames->clear();
            for (const auto& entry : outputs)
                pOutputNames->push_back(entry.first);
        }
        return TokenEntries(std::vector<std::pair<std::string, CAmount> >(amounts.begin(), amounts.end()));
    }
};

/** Turns a log category on while it lives, and puts the categories back afterwards */
struct LogCategoryGuard {
    const uint32_t saved;
    explicit LogCategoryGuard(uint32_t category) : saved(logCategories.fetch_or(category)) {}
    ~LogCategoryGuard() { logCategories = saved; }
    LogCategoryGuard(const LogCategoryGuard&) = delete;
    LogCategoryGuard& operator=(const LogCategoryGuard&) = delete;
};

BOOST_FIXTURE_TEST_SUITE(token_wallet_tests, TokenWalletSetup)

BOOST_AUTO_TEST_CASE(issue_reissue_and_balances)
{
    // Every kind of issue, and a reissue, locks the same amount: L (per unique token)
    for (ETokenType type : {ETokenType::YATOKEN, ETokenType::SUB, ETokenType::UNIQUE, ETokenType::REISSUE})
        BOOST_CHECK_EQUAL(GetLockAmount(type), L);

    Fund({{fundDest, 2 * L + COIN}});

    // Without a wallet the lookups fail
    {
        ValueGuard<std::vector<CWallet*> > noWallets(vpwallets, {});
        CAmount balance = 42;
        BOOST_CHECK(!GetMyTokenBalance("TOKENA", balance, 1));
        BOOST_CHECK_EQUAL(balance, 42);
        std::map<std::string, std::vector<COutput> > outputs;
        std::map<std::string, CAmount> amounts;
        BOOST_CHECK(!GetAllMyTokenBalances(outputs, amounts));
        BOOST_CHECK(outputs.empty() && amounts.empty());
        RpcError error(0, "");
        BOOST_CHECK(!VerifyWalletHasToken("TOKENA", error));
        BOOST_CHECK_EQUAL(error.first, RPC_WALLET_ERROR);
        BOOST_CHECK_EQUAL(error.second, "Wallet not found. Can't verify if it contains: TOKENA");
    }

    // A wallet without tokens
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 1, true, false), {});
    TOKEN_CHECK_LIST(MyBalances("", 0), {});
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 0);
    RpcError error(0, "");
    BOOST_CHECK(!VerifyWalletHasToken("TOKENA", error));
    BOOST_CHECK_EQUAL(error.first, RPC_INVALID_REQUEST);
    BOOST_CHECK_EQUAL(error.second, "Wallet doesn't have token: TOKENA");

    // Issue without a change address: a new key from the keypool gets the change
    CCoinControl cc;
    CReserveKey reservekey(wallet.get());
    CWalletTx wtx;
    CAmount nFee = 0;
    error = RpcError(0, "");
    BOOST_REQUIRE(CreateTokenTransaction(wallet.get(), cc, TokenA(), tokenAddress, error, wtx, reservekey, nFee));
    BOOST_CHECK(error == RpcError(0, ""));
    BOOST_CHECK(IsValidDestination(cc.destChange));
    BOOST_CHECK(IsMine(*wallet, cc.destChange) == ISMINE_SPENDABLE);
    const CTransaction issue = *wtx.tx;
    BOOST_CHECK(issue.IsNewToken());
    CheckNewToken(issue.vout.back().scriptPubKey, TokenA(), tokenAddress);
    std::string ownerName, ownerAddress;
    BOOST_REQUIRE(OwnerFromTransaction(issue, ownerName, ownerAddress));
    BOOST_CHECK_EQUAL(ownerName, "TOKENA!");
    BOOST_CHECK_EQUAL(ownerAddress, tokenAddress);
    BOOST_CHECK_EQUAL(CountValue(issue, L), 1);
    BOOST_CHECK(TransfersOf(issue).empty());
    // Exactly one YAC change output, paying the new change key
    int nChange = 0;
    for (const CTxOut& out : issue.vout) {
        if (!out.scriptPubKey.IsTokenScript() && out.nValue != L) {
            BOOST_CHECK(out.scriptPubKey == GetScriptForDestination(cc.destChange));
            nChange++;
        }
    }
    BOOST_CHECK_EQUAL(nChange, 1);
    Commit(wallet.get(), wtx, reservekey, nFee);

    CNewToken meta;
    BOOST_CHECK(ptokens->CheckIfTokenExists("TOKENA"));
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 1000 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA!"), OWNER_TOKEN_AMOUNT);
    BOOST_CHECK_EQUAL(Balance("NOPE"), 0);
    BOOST_CHECK(VerifyWalletHasToken("TOKENA", error));
    BOOST_CHECK(VerifyWalletHasToken("TOKENA!", error));
    BOOST_CHECK(error == RpcError(0, ""));
    BOOST_CHECK_EQUAL(Balance("TOKENA", 2), 0);
    Mine({});
    BOOST_CHECK_EQUAL(Balance("TOKENA", 2), 1000 * COIN);

    // Reissue: owner token back to the change address, new amount to the token address
    const unsigned int ownerIndex = FindOutput(issue, [](const CScript& s) { return IsScriptOwnerToken(s); });
    const CReissueToken reissue("TOKENA", 500 * COIN, -1, 1, "");
    CTransactionRef reissueTx = Reissue(reissue, tokenAddress);
    BOOST_CHECK(reissueTx->IsReissueToken());
    CReissueToken parsed;
    std::string reissueAddress;
    BOOST_REQUIRE(ReissueTokenFromTransaction(*reissueTx, parsed, reissueAddress));
    BOOST_CHECK_EQUAL(parsed.strName, "TOKENA");
    BOOST_CHECK_EQUAL(parsed.nAmount, 500 * COIN);
    BOOST_CHECK_EQUAL((int)parsed.nUnits, -1);
    BOOST_CHECK_EQUAL((int)parsed.nReissuable, 1);
    BOOST_CHECK_EQUAL(parsed.strIPFSHash, "");
    BOOST_CHECK_EQUAL(reissueAddress, tokenAddress);
    TOKEN_CHECK_LIST(TransfersOf(*reissueTx), {TransferOut("TOKENA!", OWNER_TOKEN_AMOUNT, changeAddress)});
    BOOST_CHECK(Spends(*reissueTx, COutPoint(issue.GetHash(), ownerIndex)));
    BOOST_CHECK_EQUAL(CountValue(*reissueTx, L), 1);

    BOOST_REQUIRE(ptokens->GetTokenMetaDataIfExists("TOKENA", meta));
    BOOST_CHECK_EQUAL(meta.nAmount, 1500 * COIN);
    BOOST_CHECK_EQUAL((int)meta.units, 2);
    BOOST_CHECK_EQUAL((int)meta.nReissuable, 1);

    // Two TOKENA outputs now: the issued one (depth 3) and the reissued one (depth 1)
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 1500 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA", 2), 1000 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA", 3), 1000 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA", 4), 0);
    std::vector<std::string> outputNames;
    TOKEN_CHECK_LIST(MyBalances("", 0, &outputNames), {"TOKENA=1500000000", "TOKENA!=1000000"});
    TOKEN_CHECK_LIST(outputNames, {"TOKENA", "TOKENA!"});
    std::map<std::string, std::vector<COutput> > outputs;
    std::map<std::string, CAmount> amounts;
    BOOST_CHECK(GetAllMyTokenBalances(outputs, amounts));
    BOOST_CHECK_EQUAL(outputs["TOKENA"].size(), 2U);
}

BOOST_AUTO_TEST_CASE(sub_and_unique_issue_and_listing)
{
    Fund({{fundDest, 4 * L + COIN}});
    CTransactionRef issue = Issue({TokenA()}, tokenAddress);
    const unsigned int issueOwner = FindOutput(*issue, [](const CScript& s) { return IsScriptOwnerToken(s); });

    // Sub token: spends the parent owner token and sends it to the change address
    const CNewToken sub("TOKENA/SUB", 50 * COIN, 0, 0, 0, "");
    CTransactionRef subTx = Issue({sub}, tokenAddress);
    BOOST_CHECK(subTx->IsNewToken());
    CheckNewToken(subTx->vout.back().scriptPubKey, sub, tokenAddress);
    std::string ownerName, ownerAddress;
    BOOST_REQUIRE(OwnerFromTransaction(*subTx, ownerName, ownerAddress));
    BOOST_CHECK_EQUAL(ownerName, "TOKENA/SUB!");
    BOOST_CHECK_EQUAL(ownerAddress, tokenAddress);
    TOKEN_CHECK_LIST(TransfersOf(*subTx), {TransferOut("TOKENA!", OWNER_TOKEN_AMOUNT, changeAddress)});
    BOOST_CHECK(Spends(*subTx, COutPoint(issue->GetHash(), issueOwner)));
    BOOST_CHECK_EQUAL(CountValue(*subTx, L), 1);
    BOOST_CHECK_EQUAL(Balance("TOKENA/SUB"), 50 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA/SUB!"), OWNER_TOKEN_AMOUNT);
    BOOST_CHECK_EQUAL(Balance("TOKENA!"), OWNER_TOKEN_AMOUNT);

    // Two unique tokens in one tx: one lock for both, no owner tokens
    const unsigned int subOwnerChange = FindOutput(*subTx, [](const CScript& s) { return IsScriptTransferToken(s); });
    CTransactionRef uniqueTx = Issue({Unique("TOKENA#TAG1"), Unique("TOKENA#TAG2")}, tokenAddress);
    BOOST_CHECK(uniqueTx->IsNewUniqueToken());
    const size_t n = uniqueTx->vout.size();
    CheckNewToken(uniqueTx->vout[n - 2].scriptPubKey, Unique("TOKENA#TAG1"), tokenAddress);
    CheckNewToken(uniqueTx->vout[n - 1].scriptPubKey, Unique("TOKENA#TAG2"), tokenAddress);
    for (const CTxOut& out : uniqueTx->vout)
        BOOST_CHECK(!IsScriptOwnerToken(out.scriptPubKey));
    BOOST_CHECK_EQUAL(CountValue(*uniqueTx, 2 * L), 1);
    BOOST_CHECK_EQUAL(CountValue(*uniqueTx, L), 0);
    TOKEN_CHECK_LIST(TransfersOf(*uniqueTx), {TransferOut("TOKENA!", OWNER_TOKEN_AMOUNT, changeAddress)});
    BOOST_CHECK(Spends(*uniqueTx, COutPoint(subTx->GetHash(), subOwnerChange)));
    BOOST_CHECK_EQUAL(Balance("TOKENA#TAG1"), UNIQUE_TOKEN_AMOUNT);
    BOOST_CHECK_EQUAL(Balance("TOKENA#TAG2"), UNIQUE_TOKEN_AMOUNT);

    // Name listings. Depths now: TOKENA 3, TOKENA/SUB and TOKENA/SUB! 2,
    // TOKENA! (moved by the unique tx) and the tags 1.
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 1, false, false), {"TOKENA", "TOKENA#TAG1", "TOKENA#TAG2", "TOKENA/SUB"});
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 1, true, false), {"TOKENA", "TOKENA!", "TOKENA#TAG1", "TOKENA#TAG2", "TOKENA/SUB", "TOKENA/SUB!"});
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 1, false, true), {"TOKENA!", "TOKENA/SUB!"});
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 1, true, true), {"TOKENA!", "TOKENA/SUB!"});
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 2, false, false), {"TOKENA", "TOKENA/SUB"});
    TOKEN_CHECK_LIST(MyTokens(wallet.get(), 2, true, false), {"TOKENA", "TOKENA/SUB", "TOKENA/SUB!"});
    std::vector<std::string> names;
    GetAllAdministrativeTokens(wallet.get(), names, 1);
    TOKEN_CHECK_LIST(names, {"TOKENA!", "TOKENA/SUB!"});
    names = {"X"};
    GetAllAdministrativeTokens(nullptr, names, 1);
    GetAllMyTokens(nullptr, names, 1, true, false);
    TOKEN_CHECK_LIST(names, {"X"});

    // Balances by prefix; the outputs map is never filtered
    const std::vector<std::string> allNames = {"TOKENA", "TOKENA!", "TOKENA#TAG1", "TOKENA#TAG2", "TOKENA/SUB", "TOKENA/SUB!"};
    std::vector<std::string> outputNames;
    TOKEN_CHECK_LIST(MyBalances("", 0, &outputNames), {"TOKENA=1000000000", "TOKENA!=1000000", "TOKENA#TAG1=1000000",
                                                 "TOKENA#TAG2=1000000", "TOKENA/SUB=50000000", "TOKENA/SUB!=1000000"});
    TOKEN_CHECK_LIST(outputNames, allNames);
    TOKEN_CHECK_LIST(MyBalances("TOKENA", 0, &outputNames), {"TOKENA=1000000000", "TOKENA!=1000000", "TOKENA#TAG1=1000000",
                                                       "TOKENA#TAG2=1000000", "TOKENA/SUB=50000000", "TOKENA/SUB!=1000000"});
    TOKEN_CHECK_LIST(MyBalances("TOKENA/", 0, &outputNames), {"TOKENA/SUB=50000000", "TOKENA/SUB!=1000000"});
    TOKEN_CHECK_LIST(outputNames, allNames);
    TOKEN_CHECK_LIST(MyBalances("TOKENA#", 0), {"TOKENA#TAG1=1000000", "TOKENA#TAG2=1000000"});
    TOKEN_CHECK_LIST(MyBalances("SUB", 0, &outputNames), {}); // must be a prefix, not anywhere in the name
    TOKEN_CHECK_LIST(outputNames, allNames);
    TOKEN_CHECK_LIST(MyBalances("NOPE", 0), {});
    TOKEN_CHECK_LIST(MyBalances("", 2, &outputNames), {"TOKENA=1000000000", "TOKENA/SUB=50000000", "TOKENA/SUB!=1000000"});
    TOKEN_CHECK_LIST(outputNames, {"TOKENA", "TOKENA/SUB", "TOKENA/SUB!"});
}

BOOST_AUTO_TEST_CASE(transfer_tokens)
{
    Fund({{fundDest, 2 * L + COIN}});
    CTransactionRef issue = Issue({TokenA()}, tokenAddress);
    Issue({CNewToken("TOKENA/SUB", 50 * COIN, 0, 0, 0, "")}, tokenAddress);

    // One transfer: the rest comes back to the change address, no lock
    CTransactionRef t1 = Transfer({{CTokenTransfer("TOKENA", 300 * COIN), addrX}});
    TOKEN_CHECK_LIST(TransfersOf(*t1), {TransferOut("TOKENA", 300 * COIN, addrX), TransferOut("TOKENA", 700 * COIN, changeAddress)});
    BOOST_CHECK_EQUAL(CountValue(*t1, L), 0);
    BOOST_CHECK(Spends(*t1, COutPoint(issue->GetHash(), issue->vout.size() - 1)));
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 700 * COIN);

    // Several transfers in one tx, including the whole owner token
    CTransactionRef t2 = Transfer({{CTokenTransfer("TOKENA", 100 * COIN), addrX},
                                   {CTokenTransfer("TOKENA/SUB", 10 * COIN), addrY},
                                   {CTokenTransfer("TOKENA/SUB!", OWNER_TOKEN_AMOUNT), addrY}});
    TOKEN_CHECK_LIST(TransfersOf(*t2), {TransferOut("TOKENA", 100 * COIN, addrX), TransferOut("TOKENA", 600 * COIN, changeAddress),
                                  TransferOut("TOKENA/SUB", 10 * COIN, addrY), TransferOut("TOKENA/SUB", 40 * COIN, changeAddress),
                                  TransferOut("TOKENA/SUB!", OWNER_TOKEN_AMOUNT, addrY)});
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 600 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA/SUB"), 40 * COIN);
    BOOST_CHECK_EQUAL(Balance("TOKENA/SUB!"), 0);
    RpcError error(0, "");
    BOOST_CHECK(!VerifyWalletHasToken("TOKENA/SUB!", error));
    BOOST_CHECK_EQUAL(error.first, RPC_INVALID_REQUEST);
    BOOST_CHECK_EQUAL(error.second, "Wallet doesn't have token: TOKENA/SUB!");

    // Errors
    const int nHeight = chainActive.Height();
    const CCoinControl cc = ChangeTo(changeDest);
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA", COIN), addrX}, {CTokenTransfer("TOKENA", COIN), "notanaddress"}}, cc),
               RPC_INVALID_ADDRESS_OR_KEY, "Invalid Yacoin address: notanaddress");
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("NOPE", COIN), addrX}}, cc),
               RPC_INVALID_REQUEST, "Wallet doesn't have token: NOPE");
    const std::string ownerAmountError = "When transferring an 'Ownership Token' the amount must always be 1. Please try again with the amount of 1";
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA!", 2 * OWNER_TOKEN_AMOUNT), addrX}}, cc),
               RPC_INVALID_PARAMS, ownerAmountError);
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA!", OWNER_TOKEN_AMOUNT / 2), addrX}}, cc),
               RPC_INVALID_PARAMS, ownerAmountError);
    {
        ValueGuard<CTokensCache*> noTokens(ptokens, nullptr);
        CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA", COIN), addrX}}, cc),
                   RPC_DATABASE_ERROR, "ptokens isn't initialized");
    }
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA", 601 * COIN), addrX}}, cc),
               RPC_TRANSACTION_ERROR, "Insufficient token funds");
    CHECK_FAIL(TryTransfer(wallet.get(), {{CTokenTransfer("TOKENA", 0), addrX}}, cc),
               RPC_TRANSACTION_ERROR, "Token Transfer amounts must be greater than 0");
    CHECK_FAIL(TryTransfer(wallet.get(), {}, cc),
               RPC_TRANSACTION_ERROR, "Transaction must have at least one recipient");
    BOOST_CHECK_EQUAL(chainActive.Height(), nHeight);
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 600 * COIN);

    // Sending everything leaves no token change
    CTransactionRef t3 = Transfer({{CTokenTransfer("TOKENA", 600 * COIN), addrX}});
    TOKEN_CHECK_LIST(TransfersOf(*t3), {TransferOut("TOKENA", 600 * COIN, addrX)});
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 0);
}

BOOST_AUTO_TEST_CASE(token_coins_later_than_the_transaction)
{
    // Every transaction that is mined here spends a coin of exactly its amount and fee, so none
    // has YAC change, and the coin of 1 YAC stays
    Fund({{fundDest, L + MIN_TX_FEE}, {fundDest, L + MIN_TX_FEE}, {fundDest, L + MIN_TX_FEE}, {fundDest, MIN_TX_FEE}, {fundDest, COIN}});
    const CTransactionRef early = Issue({TokenA()}, tokenAddress);
    Step();
    const CTransactionRef late = Reissue(CReissueToken("TOKENA", 100 * COIN, -1, 1, ""), tokenAddress);
    BOOST_REQUIRE_GT(late->nTime, early->nTime);
    const COutPoint earlyCoin(early->GetHash(), early->vout.size() - 1);
    const COutPoint lateCoin(late->GetHash(), late->vout.size() - 1);
    const CCoinControl cc = ChangeTo(changeDest);
    const TransferList exact = {{CTokenTransfer("TOKENA", 100 * COIN), addrX}};
    const TransferList both = {{CTokenTransfer("TOKENA", 1050 * COIN), addrX}};
    const TransferList tooMuch = {{CTokenTransfer("TOKENA", 1200 * COIN), addrX}};

    // One second before the time of the later coin only the other one is spent
    SetMockTime(late->nTime - 1);
    BOOST_CHECK(TransferSpends(exact, earlyCoin));
    CHECK_FAIL(TryTransfer(wallet.get(), both, cc), RPC_TRANSACTION_ERROR, LATER_TOKEN_COINS);
    BOOST_CHECK_EQUAL(Balance("TOKENA"), 1100 * COIN);

    // At its time it can be spent
    SetMockTime(late->nTime);
    BOOST_CHECK(TransferSpends(exact, lateCoin));
    BOOST_CHECK(TryTransfer(wallet.get(), both, cc).ok);
    CHECK_FAIL(TryTransfer(wallet.get(), tooMuch, cc), RPC_TRANSACTION_ERROR, "Insufficient token funds");

    // The reason speaks of later coins only when the token that is short has one
    Step();
    const CTransactionRef other = Issue({TokenB()}, tokenAddress);
    BOOST_REQUIRE_GT(other->nTime, late->nTime);
    const std::pair<CTokenTransfer, std::string> transferB(CTokenTransfer("TOKENB", COIN), addrX);
    SetMockTime(other->nTime - 1);
    CHECK_FAIL(TryTransfer(wallet.get(), tooMuch, cc), RPC_TRANSACTION_ERROR, "Insufficient token funds");
    CHECK_FAIL(TryTransfer(wallet.get(), {tooMuch[0], transferB}, cc), RPC_TRANSACTION_ERROR, "Insufficient token funds");
    CHECK_FAIL(TryTransfer(wallet.get(), {transferB}, cc), RPC_TRANSACTION_ERROR, LATER_TOKEN_COINS);
    CHECK_FAIL(TryTransfer(wallet.get(), {exact[0], transferB}, cc), RPC_TRANSACTION_ERROR, LATER_TOKEN_COINS);
    SetMockTime(other->nTime);
    BOOST_CHECK(TryTransfer(wallet.get(), {exact[0], transferB}, cc).ok);

    // A later coin of a token that has enough without it does not change the reason either
    Step();
    const CTransactionRef again = Transfer({{CTokenTransfer("TOKENA", 100 * COIN), tokenAddress}});
    SetMockTime(again->nTime - 1);
    BOOST_CHECK(TryTransfer(wallet.get(), exact, cc).ok);
    CHECK_FAIL(TryTransfer(wallet.get(), {exact[0], {CTokenTransfer("TOKENB", 11 * COIN), addrX}}, cc), RPC_TRANSACTION_ERROR, "Insufficient token funds");
}

BOOST_AUTO_TEST_CASE(fee_coin_later_than_the_token_transfer)
{
    // The issue has no YAC change, so the coin that pays the fee of the transfer is the later one
    Fund({{fundDest, L + MIN_TX_FEE}});
    const CTransactionRef issue = Issue({TokenA()}, tokenAddress);
    Step();
    const CTransaction late = Fund({{fundDest, COIN}});
    BOOST_REQUIRE_GT(late.nTime, issue->nTime);
    const TransferList transfer = {{CTokenTransfer("TOKENA", COIN), addrX}};
    SetMockTime(late.nTime - 1);
    CHECK_FAIL(TryTransfer(wallet.get(), transfer, ChangeTo(changeDest)), RPC_TRANSACTION_ERROR, LATER_COINS);
    SetMockTime(late.nTime);
    BOOST_CHECK(TryTransfer(wallet.get(), transfer, ChangeTo(changeDest)).ok);
}

BOOST_AUTO_TEST_CASE(reserved_key_without_yac_change)
{
    // Coins of exactly the amount and the fee, so no transaction here has YAC change
    Fund({{fundDest, L + MIN_TX_FEE}, {fundDest, L + MIN_TX_FEE}, {fundDest, MIN_TX_FEE}, {fundDest, MIN_TX_FEE}, {fundDest, MIN_TX_FEE}});

    // The key that the wallet reserves next; it goes back to the key pool
    auto NextKey = [&]() {
        CReserveKey reservekey(wallet.get());
        CPubKey pubkey;
        BOOST_REQUIRE(reservekey.GetReservedKey(pubkey, true));
        return CTxDestination(pubkey.GetID());
    };
    // Creates a transaction without a YAC change address and commits it (not broadcast, not
    // mined). A block marks the keys it pays to as used, so the next key is read before one is mined.
    typedef std::function<bool(CCoinControl&, RpcError&, CWalletTx&, CReserveKey&, CAmount&)> CreateFunction;
    auto CreateAndCommit = [&](const CTxDestination& tokenChange, CAmount nValueOut, CreateFunction create) {
        CCoinControl cc;
        cc.tokenDestChange = tokenChange;
        CReserveKey reservekey(wallet.get());
        CWalletTx wtx;
        RpcError error(0, "");
        CAmount nFee = 0;
        BOOST_REQUIRE_MESSAGE(create(cc, error, wtx, reservekey, nFee), error.second);
        BOOST_REQUIRE_EQUAL(wtx.tx->GetValueOut(), nValueOut);
        std::string txid;
        BOOST_REQUIRE(SendTokenTransaction(wallet.get(), wtx, reservekey, error, txid));
        return wtx.tx;
    };
    auto Transfer300 = [&](CCoinControl& cc, RpcError& error, CWalletTx& wtx, CReserveKey& reservekey, CAmount& nFee) {
        return CreateTransferTokenTransaction(wallet.get(), cc, {{CTokenTransfer("TOKENA", 300 * COIN), addrX}}, error, wtx, reservekey, nFee);
    };

    // An issue and a reissue have an output that pays to the key: it is kept
    CTxDestination key = NextKey();
    CTransactionRef tx = CreateAndCommit(CNoDestination(), L, [&](CCoinControl& cc, RpcError& error, CWalletTx& wtx, CReserveKey& reservekey, CAmount& nFee) {
        return CreateTokenTransaction(wallet.get(), cc, TokenA(), tokenAddress, error, wtx, reservekey, nFee);
    });
    BOOST_CHECK_MESSAGE(NextKey() != key, "the key of an issue went back to the key pool");
    Mine({*tx});
    key = NextKey();
    tx = CreateAndCommit(CNoDestination(), L, [&](CCoinControl& cc, RpcError& error, CWalletTx& wtx, CReserveKey& reservekey, CAmount& nFee) {
        return CreateReissueTokenTransaction(wallet.get(), cc, CReissueToken("TOKENA", 100 * COIN, -1, 1, ""), tokenAddress, error, wtx, reservekey, nFee);
    });
    BOOST_CHECK_MESSAGE(NextKey() != key, "the key of a reissue went back to the key pool");
    Mine({*tx});

    // The token change of a transfer pays to the key: it is kept
    key = NextKey();
    tx = CreateAndCommit(CNoDestination(), 0, Transfer300);
    TOKEN_CHECK_LIST(TransfersOf(*tx), {TransferOut("TOKENA", 300 * COIN, addrX), TransferOut("TOKENA", 700 * COIN, EncodeDestination(key))});
    BOOST_CHECK_MESSAGE(NextKey() != key, "the key of a transfer with token change went back to the key pool");
    Mine({*tx});

    // The token change goes to another address: the key goes back to the key pool
    key = NextKey();
    tx = CreateAndCommit(changeDest, 0, Transfer300);
    TOKEN_CHECK_LIST(TransfersOf(*tx), {TransferOut("TOKENA", 300 * COIN, addrX), TransferOut("TOKENA", 400 * COIN, changeAddress)});
    BOOST_CHECK(NextKey() == key);
    Mine({*tx});

    // No token change: the key goes back to the key pool
    tx = CreateAndCommit(CNoDestination(), 0, [&](CCoinControl& cc, RpcError& error, CWalletTx& wtx, CReserveKey& reservekey, CAmount& nFee) {
        return CreateTransferTokenTransaction(wallet.get(), cc, {{CTokenTransfer("TOKENA", 500 * COIN), addrX}}, error, wtx, reservekey, nFee);
    });
    TOKEN_CHECK_LIST(TransfersOf(*tx), {TransferOut("TOKENA", 500 * COIN, addrX)});
    BOOST_CHECK(NextKey() == key);
}

BOOST_AUTO_TEST_CASE(second_wallet_funds_and_ownership)
{
    Fund({{fundDest, 3 * L + COIN}});
    Issue({TokenA()}, tokenAddress);
    CWallet& b = WalletB();
    const std::string addrB = EncodeDestination(destB);
    Transfer({{CTokenTransfer("TOKENA", 5 * COIN), addrB}, {CTokenTransfer("TOKENA!", OWNER_TOKEN_AMOUNT), addrB}});
    const CCoinControl ccB = ChangeTo(destB2);
    const CReissueToken reissue("TOKENA", COIN, -1, 1, "");

    // Tokens but no YAC to pay the fee
    CHECK_FAIL(TryTransfer(&b, {{CTokenTransfer("TOKENA", COIN), addrX}}, ccB),
               RPC_WALLET_INSUFFICIENT_FUNDS, "This wallet doesn't contain any YAC, transfering an token requires a network fee");

    {
        // The balance and has-token lookups (also inside the Create* functions) read
        // vpwallets[0], so the second wallet is made the only one there while it acts
        ValueGuard<std::vector<CWallet*> > onlyB(vpwallets, {&b});
        BOOST_CHECK_EQUAL(Balance("TOKENA"), 5 * COIN);
        BOOST_CHECK_EQUAL(Balance("TOKENA!"), OWNER_TOKEN_AMOUNT);

        // Less YAC than the fee
        Fund({{destB, 1}});
        CreateResult r = TryTransfer(&b, {{CTokenTransfer("TOKENA", COIN), addrX}}, ccB);
        CHECK_FAIL(r, RPC_WALLET_ERROR, FEE_ERROR);
        BOOST_CHECK_EQUAL(r.nFee, MIN_TX_FEE);
        CHECK_FAIL(TryIssue(&b, {TokenB()}, addrB, ccB), RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

        // One unit less than the lock
        Fund({{destB, L - 2}});
        BOOST_REQUIRE_EQUAL(b.GetBalance(), L - 1);
        CHECK_FAIL(TryIssue(&b, {TokenB()}, addrB, ccB), RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        CHECK_FAIL(TryReissue(&b, reissue, addrB, ccB), RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

        // Exactly the lock: enough for the check, not for lock plus fee
        Fund({{destB, 1}});
        BOOST_REQUIRE_EQUAL(b.GetBalance(), L);
        r = TryIssue(&b, {TokenB()}, addrB, ccB);
        CHECK_FAIL(r, RPC_WALLET_ERROR, FEE_ERROR);
        BOOST_CHECK_EQUAL(r.nFee, MIN_TX_FEE);
        CHECK_FAIL(TryReissue(&b, reissue, addrB, ccB), RPC_WALLET_ERROR, FEE_ERROR);
    }

    // The first wallet gave its owner token away
    CHECK_FAIL(TryReissue(wallet.get(), reissue, tokenAddress, ChangeTo(changeDest)),
               RPC_INVALID_REQUEST, "Wallet doesn't have token: TOKENA!");
    CHECK_FAIL(TryIssue(wallet.get(), {CNewToken("TOKENA/SUB", COIN, 0, 0, 0, "")}, tokenAddress, ChangeTo(changeDest)),
               RPC_INVALID_REQUEST, "Wallet doesn't have token: TOKENA!");
}

BOOST_AUTO_TEST_CASE(issue_and_reissue_errors)
{
    Fund({{fundDest, 2 * L + COIN}});
    Issue({TokenA()}, tokenAddress);
    const CTxDestination smallDest = NewDest(*wallet);
    CTransaction small = Fund({{smallDest, COIN}});
    const int nHeight = chainActive.Height();
    const CCoinControl cc = ChangeTo(changeDest);
    CCoinControl ccSmall = ChangeTo(changeDest);
    ccSmall.Select(COutPoint(small.GetHash(), 0));

    // An encrypted, locked wallet with an empty keypool can't make a change address
    CWallet locked;
    CKey key;
    key.MakeNewKey(true);
    BOOST_REQUIRE(locked.LoadCryptedKey(key.GetPubKey(), {1, 2, 3}));
    BOOST_REQUIRE(locked.IsLocked());

    const std::string invalidName = "Invalid parameter: token_name must only consist of valid characters and have a size between 3 and 30 characters. See help for more details.";
    CHECK_FAIL(TryIssue(wallet.get(), {CNewToken("abc", COIN, 0, 0, 0, "")}, tokenAddress, cc), RPC_INVALID_PARAMETER, invalidName);
    CHECK_FAIL(TryIssue(wallet.get(), {TokenA()}, tokenAddress, cc),
               RPC_INVALID_PARAMETER, "Invalid parameter: token_name 'TOKENA' has already been used");
    CHECK_FAIL(TryIssue(wallet.get(), {Unique("TOKENA#T1"), CNewToken("TOKENA#T2", 2 * UNIQUE_TOKEN_AMOUNT, 0, 0, 0, "")}, tokenAddress, cc),
               RPC_INVALID_PARAMETER, "Invalid parameter: amount must be 1000000");
    CHECK_FAIL(TryIssue(wallet.get(), {TokenB(), CNewToken("TOKENC", COIN, 0, 0, 0, "")}, tokenAddress, cc),
               RPC_INVALID_PARAMETER, "Only unique tokens can be issued in bulk.");
    CHECK_FAIL(TryIssue(wallet.get(), {Unique("TOKENA#T1"), TokenB()}, tokenAddress, cc),
               RPC_INVALID_PARAMETER, "Only unique tokens can be issued in bulk.");
    CHECK_FAIL(TryIssue(wallet.get(), {Unique("TOKENA#T1"), Unique("TOKENB#T1")}, tokenAddress, cc),
               RPC_INVALID_PARAMETER, "All tokens must have the same parent.");
    CHECK_FAIL(TryIssue(wallet.get(), {CNewToken("NOPARENT/SUB", COIN, 0, 0, 0, "")}, tokenAddress, cc),
               RPC_INVALID_REQUEST, "Wallet doesn't have token: NOPARENT!");
    CHECK_FAIL(TryIssue(wallet.get(), {Unique("NOPARENT#X")}, tokenAddress, cc),
               RPC_INVALID_REQUEST, "Wallet doesn't have token: NOPARENT!");
    CHECK_FAIL(TryIssue(wallet.get(), {TokenB()}, tokenAddress, ccSmall), RPC_WALLET_ERROR, "Insufficient funds");
    CHECK_FAIL(TryIssue(&locked, {TokenB()}, tokenAddress, CCoinControl()),
               RPC_WALLET_KEYPOOL_RAN_OUT, "Keypool ran out, please call keypoolrefill first");
    // The destination isn't checked up front; the wallet refuses it. (TryIssue starts the fee at
    // 0, so no fee message is added.)
    CHECK_FAIL(TryIssue(wallet.get(), {TokenB()}, "", cc), RPC_WALLET_ERROR,
        "The new token is missing or its destination address is not valid");

    const CReissueToken reissue("TOKENA", COIN, -1, 1, "");
    CHECK_FAIL(TryReissue(wallet.get(), reissue, "bad", cc), RPC_INVALID_ADDRESS_OR_KEY, "Invalid Yacoin address: bad");
    CHECK_FAIL(TryReissue(wallet.get(), reissue, "", cc), RPC_INVALID_ADDRESS_OR_KEY, "Invalid Yacoin address: ");
    CHECK_FAIL(TryReissue(&locked, reissue, tokenAddress, CCoinControl()),
               RPC_WALLET_KEYPOOL_RAN_OUT, "Keypool ran out, please call keypoolrefill first");
    // Without a change address (a keypool key is used) and with one
    CHECK_FAIL(TryReissue(wallet.get(), CReissueToken("TOKENA!", COIN, -1, 1, ""), tokenAddress, CCoinControl()),
               RPC_INVALID_PARAMS, "Owner Tokens are not able to be reissued");
    CHECK_FAIL(TryReissue(wallet.get(), CReissueToken("abc", COIN, -1, 1, ""), tokenAddress, cc),
               RPC_INVALID_PARAMS, "Invalid token name: abc");
    {
        ValueGuard<CTokensCache*> noTokens(ptokens, nullptr);
        CHECK_FAIL(TryReissue(wallet.get(), reissue, tokenAddress, cc), RPC_DATABASE_ERROR, "ptokens isn't initialized");
    }
    {
        ValueGuard<CLRUCache<std::string, CDatabasedTokenData>*> noCache(ptokensCache, nullptr);
        CHECK_FAIL(TryReissue(wallet.get(), reissue, tokenAddress, cc), RPC_DATABASE_ERROR, "ptokensCache isn't initialized");
    }
    CHECK_FAIL(TryReissue(wallet.get(), CReissueToken("NOTEXIST", COIN, -1, 1, ""), tokenAddress, cc), RPC_VERIFY_ERROR,
               "Failed to create reissue token object. Error: Unable to reissue token: token_name 'NOTEXIST' doesn't exist in the database");
    CHECK_FAIL(TryReissue(wallet.get(), reissue, tokenAddress, ccSmall), RPC_WALLET_ERROR, "Insufficient funds");

    BOOST_CHECK_EQUAL(chainActive.Height(), nHeight);
    BOOST_CHECK(!ptokens->CheckIfTokenExists("TOKENB"));
}

BOOST_AUTO_TEST_CASE(send_rejected_token_transaction)
{
    // Two issues built on the same coin: once the first is mined, the second can't be sent
    CTransaction fund = Fund({{fundDest, 3 * L}});
    CCoinControl cc = ChangeTo(changeDest);
    cc.Select(COutPoint(fund.GetHash(), 0));
    CReserveKey reserveA(wallet.get()), reserveB(wallet.get());
    CWalletTx wtxA, wtxB;
    RpcError error(0, "");
    CAmount nFeeA = 0, nFeeB = 0;
    BOOST_REQUIRE(CreateTokenTransaction(wallet.get(), cc, TokenA(), tokenAddress, error, wtxA, reserveA, nFeeA));
    BOOST_REQUIRE(CreateTokenTransaction(wallet.get(), cc, TokenB(), tokenAddress, error, wtxB, reserveB, nFeeB));
    BOOST_REQUIRE(Spends(*wtxB.tx, COutPoint(fund.GetHash(), 0)));
    Commit(wallet.get(), wtxA, reserveA, nFeeA);

    wallet->SetBroadcastTransactions(true);
    std::string txid = "unchanged";
    BOOST_CHECK(!SendTokenTransaction(wallet.get(), wtxB, reserveB, error, txid));
    BOOST_CHECK_EQUAL(error.first, RPC_WALLET_ERROR);
    BOOST_CHECK_EQUAL(error.second, strprintf("Error: The transaction %s was rejected!", wtxB.GetHash().GetHex()));
    BOOST_CHECK_EQUAL(txid, "unchanged");
    BOOST_CHECK(wallet->GetWalletTx(wtxB.GetHash())->isAbandoned());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
    BOOST_CHECK(!ptokens->CheckIfTokenExists("TOKENB"));
}

BOOST_AUTO_TEST_CASE(token_db_listings_after_issue_and_transfer)
{
    Fund({{fundDest, 2 * L + COIN}});
    Issue({TokenA()}, tokenAddress);
    const int hA = chainActive.Height();
    Issue({TokenB()}, tokenAddress);
    const int hB = chainActive.Height();
    Transfer({{CTokenTransfer("TOKENA", 300 * COIN), addrX},
              {CTokenTransfer("TOKENA", 200 * COIN), addrY},
              {CTokenTransfer("TOKENB", 1 * COIN), addrX}});

    // Token metadata, with the height and block of the issue
    std::vector<CDatabasedTokenData> tokens;
    BOOST_REQUIRE(ptokensdb->TokenDir(tokens));
    BOOST_REQUIRE_EQUAL(tokens.size(), 2U);
    const std::vector<std::pair<CNewToken, int> > expected = {{TokenA(), hA}, {TokenB(), hB}};
    for (size_t i = 0; i < 2; i++) {
        BOOST_CHECK_EQUAL(tokens[i].token.strName, expected[i].first.strName);
        BOOST_CHECK_EQUAL(tokens[i].token.nAmount, expected[i].first.nAmount);
        BOOST_CHECK_EQUAL((int)tokens[i].token.units, (int)expected[i].first.units);
        BOOST_CHECK_EQUAL((int)tokens[i].token.nReissuable, (int)expected[i].first.nReissuable);
        BOOST_CHECK_EQUAL(tokens[i].nHeight, expected[i].second);
        BOOST_CHECK(tokens[i].blockHash == chainActive[expected[i].second]->GetBlockHash());
    }
    tokens.clear();
    BOOST_CHECK(ptokensdb->TokenDir(tokens, "TOKENA", 10, 0));
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    BOOST_CHECK_EQUAL(tokens[0].token.strName, "TOKENA");
    tokens.clear();
    BOOST_CHECK(ptokensdb->TokenDir(tokens, "TOKEN*", 1, 1));
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    BOOST_CHECK_EQUAL(tokens[0].token.strName, "TOKENB");
    tokens.clear();
    BOOST_CHECK(ptokensdb->TokenDir(tokens, "*", 1, -1));
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    BOOST_CHECK_EQUAL(tokens[0].token.strName, "TOKENB");

    // Holders: the fully spent outputs at the token address are gone, the change is at changeAddress
    std::vector<std::pair<std::string, CAmount> > vec;
    int nTotal = 0;
    BOOST_CHECK(ptokensdb->TokenAddressDir(vec, nTotal, true, "TOKENA", 100, 0));
    BOOST_CHECK_EQUAL(nTotal, 3);
    TOKEN_CHECK_LIST(TokenHolders("TOKENA", 100, 0),
                     TokenEntriesInDbOrder({{changeAddress, 500 * COIN}, {addrX, 300 * COIN}, {addrY, 200 * COIN}}));
    TOKEN_CHECK_LIST(TokenHolders("TOKENB", 100, 0), TokenEntriesInDbOrder({{changeAddress, 9 * COIN}, {addrX, 1 * COIN}}));
    TOKEN_CHECK_LIST(TokenHolders("TOKENA!", 100, 0), {tokenAddress + "=1000000"});

    // Holdings per address
    BOOST_CHECK(ptokensdb->AddressDir(vec, nTotal, true, addrX, 100, 0));
    BOOST_CHECK_EQUAL(nTotal, 2);
    TOKEN_CHECK_LIST(TokenHoldings(addrX, 100, 0), {"TOKENA=300000000", "TOKENB=1000000"});
    TOKEN_CHECK_LIST(TokenHoldings(addrY, 100, 0), {"TOKENA=200000000"});
    TOKEN_CHECK_LIST(TokenHoldings(changeAddress, 100, 0), {"TOKENA=500000000", "TOKENB=9000000"});
    TOKEN_CHECK_LIST(TokenHoldings(changeAddress, 1, 1), {"TOKENB=9000000"});
    TOKEN_CHECK_LIST(TokenHoldings(tokenAddress, 100, 0), {"TOKENA!=1000000", "TOKENB!=1000000"});

    // The index agrees with what the wallet holds at its own addresses
    std::map<std::string, std::map<std::string, CAmount> > walletHoldings;
    std::map<std::string, std::vector<COutput> > outputs;
    wallet->AvailableTokens(outputs);
    for (const auto& entry : outputs) {
        for (const COutput& out : entry.second) {
            CTokenOutputEntry data;
            BOOST_REQUIRE(GetTokenData(out.tx->tx->vout[out.i].scriptPubKey, data));
            walletHoldings[EncodeDestination(data.destination)][data.tokenName] += data.nAmount;
        }
    }
    BOOST_CHECK_EQUAL(walletHoldings.size(), 2U);
    for (const auto& entry : walletHoldings) {
        std::vector<std::pair<std::string, CAmount> > held(entry.second.begin(), entry.second.end());
        TOKEN_CHECK_LIST(TokenHoldings(entry.first, 100, 0), TokenEntriesInDbOrder(held));
    }
}

BOOST_AUTO_TEST_CASE(list_tokens_and_limits)
{
    Fund({{fundDest, 2 * L + COIN}});
    CTransactionRef issue = Issue({TokenA()}, tokenAddress);
    BOOST_REQUIRE(issue);
    const CTxDestination d2 = NewDest(*wallet);
    const CTxDestination d3 = NewDest(*wallet);
    CTransactionRef split = Transfer({{CTokenTransfer("TOKENA", 100 * COIN), EncodeDestination(d2)},
                                      {CTokenTransfer("TOKENA", 200 * COIN), EncodeDestination(d3)}});
    std::map<std::string, std::vector<COutput> > available;
    wallet->AvailableTokens(available);
    BOOST_REQUIRE_EQUAL(available["TOKENA"].size(), 3U);
    BOOST_REQUIRE_EQUAL(available["TOKENA!"].size(), 1U);

    // ListTokens lists the spendable token coins by address (of the first non-change output
    // up their chain of parents), and locked token coins as not safe; locked coins without a
    // token are not listed
    auto Listed = [this](std::vector<COutPoint>& unsafe) {
        unsafe.clear();
        size_t nCoins = 0;
        for (const auto& entry : wallet->ListTokens()) {
            BOOST_CHECK(IsValidDestination(entry.first));
            for (const COutput& out : entry.second) {
                nCoins++;
                BOOST_CHECK(out.tx->tx->vout[out.i].scriptPubKey.IsTokenScript());
                if (!out.fSafe)
                    unsafe.push_back(COutPoint(out.tx->GetHash(), out.i));
            }
        }
        return nCoins;
    };
    std::vector<COutPoint> unsafe;
    BOOST_CHECK_EQUAL(Listed(unsafe), 4U);
    BOOST_CHECK(unsafe.empty());
    const COutPoint lockedToken(available["TOKENA"][0].tx->GetHash(), available["TOKENA"][0].i);
    const unsigned int nYac = FindOutput(*split, [](const CScript& s) { return !s.IsTokenScript(); });
    {
        LOCK2(cs_main, wallet->cs_wallet);
        wallet->LockCoin(lockedToken);
        wallet->LockCoin(COutPoint(split->GetHash(), nYac));
        wallet->LockCoin(COutPoint(uint256S("0x1234"), 0)); // not a wallet transaction
    }
    BOOST_CHECK_EQUAL(Listed(unsafe), 4U);
    BOOST_CHECK(unsafe == std::vector<COutPoint>({lockedToken}));
    {
        LOCK(wallet->cs_wallet);
        wallet->UnlockAllCoins();
    }

    // A minimum sum or a maximum count stops the search for a token once reached
    std::map<std::string, std::vector<COutput> > limited;
    wallet->AvailableTokens(limited, true, nullptr, 1, MAX_MONEY, 1);
    BOOST_CHECK_EQUAL(limited["TOKENA"].size(), 1U);
    BOOST_CHECK_EQUAL(limited["TOKENA!"].size(), 1U);
    limited.clear();
    wallet->AvailableTokens(limited, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 2);
    BOOST_CHECK_EQUAL(limited["TOKENA"].size(), 2U);
    BOOST_CHECK_EQUAL(limited["TOKENA!"].size(), 1U);

    // A transaction that spends only a token coin of the wallet is from the wallet
    CTransaction spendToken;
    spendToken.vin.push_back(CTxIn(lockedToken));
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetDebit(spendToken, ISMINE_ALL), 0);
        BOOST_CHECK(wallet->IsFromMe(spendToken));
    }
}

BOOST_AUTO_TEST_CASE(select_token_coins)
{
    // Coins of wallet transactions that are not in the wallet's map, as the selection gets them
    std::vector<std::unique_ptr<CWalletTx> > txs;
    auto Coin = [&](const CScript& script, int nDepth, bool fSpendable) {
        CMutableTransaction mtx;
        mtx.nLockTime = txs.size(); // unique hashes
        mtx.vout.push_back(CTxOut(0, script));
        txs.emplace_back(new CWalletTx(wallet.get(), MakeTransactionRef(mtx)));
        return COutput(txs.back().get(), 0, nDepth, fSpendable, true, true);
    };
    auto Token = [&](CAmount nAmount, int nDepth = 6, bool fSpendable = true) {
        CScript script = GetScriptForDestination(tokenDest);
        CTokenTransfer("TOKENA", nAmount).ConstructTransaction(script);
        return Coin(script, nDepth, fSpendable);
    };
    auto Select = [&](CAmount nTarget, const std::vector<COutput>& coins, CAmount& nValueRet) {
        std::set<CInputCoin> setCoins;
        const bool fFound = wallet->SelectTokensMinConf(nTarget, 1, 6, 0, "TOKENA", coins, setCoins, nValueRet);
        CAmount nSetValue = 0;
        for (const CInputCoin& coin : setCoins) {
            CTokenTransfer transfer;
            std::string address;
            BOOST_REQUIRE(TransferTokenFromScript(coin.txout.scriptPubKey, transfer, address));
            nSetValue += transfer.nAmount;
        }
        BOOST_CHECK_EQUAL(nSetValue, fFound ? nValueRet : 0);
        return fFound ? setCoins.size() : 0;
    };
    CAmount nValue = 0;

    // Coins that are not tokens, not spendable or too shallow are skipped; the smaller coins
    // that add up to the target exactly are all taken
    const COutput yac = Coin(GetScriptForDestination(tokenDest), 6, true);
    std::vector<COutput> coins = {Token(100 * COIN), Token(200 * COIN), Token(700 * COIN), yac,
                                  Token(300 * COIN, 6, false), Token(300 * COIN, 2)};
    BOOST_CHECK_EQUAL(Select(300 * COIN, coins, nValue), 2U);
    BOOST_CHECK_EQUAL(nValue, 300 * COIN);

    // The smaller coins cover the target with change: they are taken rather than a larger coin
    BOOST_CHECK_EQUAL(Select(250 * COIN, coins, nValue), 2U);
    BOOST_CHECK_EQUAL(nValue, 300 * COIN);

    // A larger coin that is not above what the smaller coins add up to is taken instead
    coins = {Token(100 * COIN), Token(200 * COIN), Token(290 * COIN)};
    BOOST_CHECK_EQUAL(Select(280 * COIN, coins, nValue), 1U);
    BOOST_CHECK_EQUAL(nValue, 290 * COIN);

    // Smaller coins that would leave change below the minimum lose to a larger coin
    coins = {Token(100 * COIN), Token(150 * COIN + MIN_CHANGE / 2), Token(400 * COIN)};
    BOOST_CHECK_EQUAL(Select(250 * COIN, coins, nValue), 1U);
    BOOST_CHECK_EQUAL(nValue, 400 * COIN);

    // A subset of the smaller coins that hits the target exactly (with the coin selection log
    // category on)
    {
        LogCategoryGuard selectCoinsLog(BCLog::SELECTCOINS);
        coins = {Token(100 * COIN), Token(200 * COIN), Token(250 * COIN), Token(700 * COIN)};
        BOOST_CHECK_EQUAL(Select(300 * COIN, coins, nValue), 2U);
        BOOST_CHECK_EQUAL(nValue, 300 * COIN);
    }

    // Of two larger coins the lower is taken; the loop lists them in both orders, and the
    // selection shuffles the coins before it picks
    for (const std::pair<CAmount, CAmount>& larger : {std::make_pair(400 * COIN, 500 * COIN), std::make_pair(500 * COIN, 400 * COIN)}) {
        coins = {Token(100 * COIN), Token(larger.first), Token(larger.second)};
        BOOST_CHECK_EQUAL(Select(250 * COIN, coins, nValue), 1U);
        BOOST_CHECK_EQUAL(nValue, 400 * COIN);
    }

    // Not enough
    coins = {Token(100 * COIN), Token(150 * COIN)};
    BOOST_CHECK_EQUAL(Select(300 * COIN, coins, nValue), 0U);

    // Selecting one of 100 coins of exactly the target amount depends on the shuffle: of five
    // pairs of selections, at least one pair differs
    coins.clear();
    for (int i = 0; i < 100; ++i)
        coins.push_back(Token(100 * COIN));
    int nSamePairs = 0;
    for (int j = 0; j < 5; ++j) {
        std::set<CInputCoin> setCoins1, setCoins2;
        CAmount nValue1 = 0, nValue2 = 0;
        BOOST_CHECK(wallet->SelectTokensMinConf(100 * COIN, 1, 6, 0, "TOKENA", coins, setCoins1, nValue1));
        BOOST_CHECK(wallet->SelectTokensMinConf(100 * COIN, 1, 6, 0, "TOKENA", coins, setCoins2, nValue2));
        BOOST_CHECK_EQUAL(setCoins1.size(), 1U);
        BOOST_CHECK_EQUAL(setCoins2.size(), 1U);
        BOOST_CHECK_EQUAL(nValue1, 100 * COIN);
        BOOST_CHECK_EQUAL(nValue2, 100 * COIN);
        if (setCoins1 == setCoins2)
            ++nSamePairs;
    }
    BOOST_CHECK_NE(nSamePairs, 5);
}

BOOST_AUTO_TEST_CASE(rpc_argument_errors)
{
    Fund(std::vector<std::pair<CTxDestination, CAmount>>(16, {fundDest, 2 * L}));
    for (const char* name : {"TOKENA", "TOKENB", "TOKENC"})
        Issue({CNewToken(name, 10 * COIN, 0, 1, 0, "")}, tokenAddress);

    size_t transaction_count, address_count;
    {
        LOCK(wallet->cs_wallet);
        transaction_count = wallet->mapWallet.size();
        address_count = wallet->mapAddressBook.size();
    }
    for (const int units : {-1, 7, 256, 262})
        CheckRPCError("issue", RPCParams("UNITS", 1, units, true, false, "", tokenAddress), RPC_INVALID_PARAMETER,
            "Invalid parameter: units must be between 0-6.");
    for (const auto& reissue : {std::make_pair("TOKENA", -2), std::make_pair("TOKENA", 7), std::make_pair("TOKENA", 255),
             std::make_pair("TOKENB", 258)})
        CheckRPCError("reissue", RPCParams(reissue.first, 1, true, "", "", reissue.second), RPC_INVALID_PARAMETER,
            "Unable to reissue token: unit must be between 6 and -1");
    CheckRPCError("reissue", RPCParams("TOKENC", 1, true, "", "notanaddress"), RPC_INVALID_ADDRESS_OR_KEY,
        "Invalid Change Address: Invalid Yacoin address: notanaddress");
    CheckRPCError("transfer", RPCParams("TOKENA", 0, addrX), RPC_TRANSACTION_ERROR,
        "Token Transfer amounts must be greater than 0");
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(wallet->mapWallet.size(), transaction_count);
    BOOST_CHECK_EQUAL(wallet->mapAddressBook.size(), address_count);
}

BOOST_AUTO_TEST_CASE(rpc_listmytokens)
{
    Fund({{fundDest, 2 * L + COIN}});
    Issue({TokenA()}, tokenAddress);
    Issue({CNewToken("TOKENAB", 5 * COIN, 0, 1, 0, "")}, tokenAddress);
    const auto Listed = [](const UniValue& params) { return CallRPCHandler("listmytokens", params).getKeys(); };
    const std::vector<std::string> all = {"TOKENA", "TOKENA!", "TOKENAB", "TOKENAB!"};

    // The token with that name, or every token whose name starts with the text before the '*'
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKENA")), {"TOKENA"});
    TOKEN_CHECK_LIST(Listed(RPCParams("tokena", true)), {"TOKENA"});
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKENA!")), {"TOKENA!"});
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKEN")), {});
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKENA*")), all);
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKENA", false, 1, 1)), {});
    TOKEN_CHECK_LIST(Listed(RPCParams("TOKENA", false, 1, -1)), {"TOKENA"});

    // A negative start counts back from the end, at most to the first token
    TOKEN_CHECK_LIST(Listed(RPCParams("*", false, 100, -3)), {"TOKENA!", "TOKENAB", "TOKENAB!"});
    for (const int start : {-4, -5, std::numeric_limits<int>::min()}) {
        TOKEN_CHECK_LIST(Listed(RPCParams("*", false, 100, start)), all);
        TOKEN_CHECK_LIST(Listed(RPCParams("*", false, 2, start)), {"TOKENA", "TOKENA!"});
    }
    TOKEN_CHECK_LIST(Listed(RPCParams("*", false, 100, std::numeric_limits<int>::max())), {});
}

BOOST_AUTO_TEST_SUITE_END()
