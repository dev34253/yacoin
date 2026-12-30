// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "test/fuzz/fuzz_util.h"
#include "test/activation_test_util.h"

#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "chainparamsbase.h"
#include "coins.h"
#include "consensus/params.h"
#include "consensus/validation.h"
#include "fs.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "random.h"
#include "scheduler.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "sync.h"
#include "tokens/tokendb.h"
#include "tokens/tokens.h"
#include "txdb.h"
#include "txmempool.h"
#include "uint256.h"
#include "util.h"
#include "utilstrencodings.h"
#include "utiltime.h"
#include "validation.h"
#include "validationinterface.h"
#include "version.h"

#include <cstdlib>
#include <ios>
#include <iostream>
#include <limits>
#include <vector>

bool OpenInput(const FuzzBufferType& buffer, CDataStream& ds)
{
    if (buffer.size() > MAX_FUZZ_INPUT_SIZE) return false;
    ds = CDataStream(buffer, SER_NETWORK, INIT_PROTO_VERSION);
    try {
        int nVersion;
        ds >> nVersion;
        ds.SetVersion(nVersion);
    } catch (const std::ios_base::failure&) {
        return false;
    }
    return true;
}

namespace {
fs::path g_datadir;

void RemoveDataDir()
{
    std::error_code ec;
    fs::remove_all(g_datadir, ec);
}

[[noreturn]] void SetUpFailed(const char* what)
{
    std::cerr << "error: fuzz node set-up: " << what << std::endl;
    std::abort();
}

/** Selects the regression test chain's parameters, with the activation heights
 * of the main network */
void SelectRegTestParams()
{
    const Consensus::Params mainParams = CreateChainParams(CBaseChainParams::MAIN)->GetConsensus();
    SelectParams(CBaseChainParams::REGTEST);
    for (int i = 0; i < Consensus::MAX_ACTIVATION_RULES; ++i) {
        const Consensus::ActivationRule rule = Consensus::ActivationRule(i);
        UpdateActivationHeight(rule, mainParams.ActivationHeight(rule));
    }
    SetHeightsFromActivationTable();
}

/** Adds the coins FUZZ_COIN_COUNT describes to the node's coins view */
void AddFuzzCoins()
{
    const CPubKey pubkey(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    const CScript scripts[] = {
        GetScriptForDestination(pubkey.GetID()),
        GetScriptForDestination(CScriptID(CScript() << OP_TRUE)),
    };
    const int64_t nTime = chainActive.Genesis()->GetBlockTime();
    for (uint32_t n = 0; n < FUZZ_COIN_COUNT; ++n) {
        const CTxOut out(FUZZ_COIN_VALUE, scripts[n % 2]);
        pcoinsTip->AddCoin(COutPoint(uint256S("01"), n), Coin(out, 0, false, false, nTime), false);
    }
}

/** Whether the mempool takes a transaction that spends one of the coins */
bool AcceptsSpend()
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 1);
    mtx.vin[0].scriptSig = CScript() << std::vector<unsigned char>(1, OP_TRUE);
    mtx.vout.emplace_back(FUZZ_COIN_VALUE / 2, GetScriptForDestination(CScriptID(CScript() << OP_TRUE)));
    CValidationState state;
    LOCK(cs_main);
    return AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr);
}
} // namespace

void InitFuzzNode()
{
    static bool fDone = false;
    if (fDone) return;
    fDone = true;

    // The consensus values as the node sets them at start (init.cpp), with
    // the test networks' N-factor
    nEpochInterval = 21000;
    nDifficultyInterval = nEpochInterval;
    nFactorAtHardfork = 4;
    SelectRegTestParams();
    SetMockTime(FUZZ_NODE_TIME);
    nMaxTipAge = std::numeric_limits<int64_t>::max();

    // The two caches at their smallest size, two entries each
    gArgs.ForceSetArg("-maxsigcachesize", "0");
    InitSignatureCache();
    InitScriptExecutionCache();

    g_datadir = fs::temp_directory_path() / strprintf("yacoin_fuzz_%s", GetRandHash().ToString().substr(0, 16));
    fs::create_directories(g_datadir);
    std::atexit(RemoveDataDir);
    gArgs.ForceSetArg("-datadir", fs::PathToString(g_datadir));
    ClearDatadirCache();

    // No thread services the scheduler: the validation callbacks wait in its
    // queue until a target runs them (FlushBackgroundCallbacks)
    static CScheduler scheduler;
    GetMainSignals().RegisterBackgroundSignalScheduler(scheduler);

    pblocktree = new CBlockTreeDB(1 << 20, true);
    pcoinsdbview = new CCoinsViewDB(1 << 23, true);
    pcoinsTip = new CCoinsViewCache(pcoinsdbview);
    ptokensdb = new CTokensDB(1 << 20, true);
    ptokensCache = new CLRUCache<std::string, CDatabasedTokenData>(MAX_CACHE_TOKENS_SIZE);
    ptokens = new CTokensCache();

    const CChainParams& chainparams = Params();
    if (!LoadBlockIndex(chainparams)) SetUpFailed("LoadBlockIndex failed");
    if (!LoadGenesisBlock(chainparams)) SetUpFailed("LoadGenesisBlock failed");
    CValidationState state;
    if (!ActivateBestChain(state, chainparams)) SetUpFailed("ActivateBestChain failed");
    if (chainActive.Height() != 0) SetUpFailed("the genesis block is not the tip");
    if (IsInitialBlockDownload()) SetUpFailed("the node is still in its initial download");
    AddFuzzCoins();
    if (!AcceptsSpend()) SetUpFailed("the mempool refuses a transaction that spends a coin");
    ResetFuzzNodeMempool();
}

void ResetFuzzNodeMempool()
{
    mempool.clear();
    {
        LOCK(mempool.cs);
        mempool.mapDeltas.clear();
        mempool.vTxHashes.clear();
        mempool.mapTokenToHash.clear();
        mempool.mapHashToToken.clear();
    }
    mapReissuedTokens.clear();
    mapReissuedTx.clear();
    GetMainSignals().FlushBackgroundCallbacks();
}
