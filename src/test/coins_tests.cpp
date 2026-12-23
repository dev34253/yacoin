// Copyright (c) 2014-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "coins.h"
#include "script/standard.h"
#include "uint256.h"
#include "undo.h"
#include "utilstrencodings.h"
#include "test/consensus_test_util.h"
#include "test/test_bitcoin.h"
#include "validation.h"
#include "consensus/validation.h"

#include <vector>
#include <map>

#include <boost/test/unit_test.hpp>

int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out, CTokensCache* tokensCache = nullptr);
void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, int nHeight);

namespace
{
//! equality test
bool operator==(const Coin &a, const Coin &b) {
    // Empty Coin objects are always equal.
    if (a.IsSpent() && b.IsSpent()) return true;
    return a.fCoinBase == b.fCoinBase &&
           a.nHeight == b.nHeight &&
           a.out == b.out;
}

class CCoinsViewTest : public CCoinsView
{
    uint256 hashBestBlock_;
    std::map<COutPoint, Coin> map_;

public:
    bool GetCoin(const COutPoint& outpoint, Coin& coin) const override
    {
        std::map<COutPoint, Coin>::const_iterator it = map_.find(outpoint);
        if (it == map_.end()) {
            return false;
        }
        coin = it->second;
        if (coin.IsSpent() && InsecureRandBool() == 0) {
            // Randomly return false in case of an empty entry.
            return false;
        }
        return true;
    }

    uint256 GetBestBlock() const override { return hashBestBlock_; }

    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock) override
    {
        for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end(); ) {
            if (it->second.flags & CCoinsCacheEntry::DIRTY) {
                // Same optimization used in CCoinsViewDB is to only write dirty entries.
                map_[it->first] = it->second.coin;
                if (it->second.coin.IsSpent() && InsecureRandRange(3) == 0) {
                    // Randomly delete empty entries on write.
                    map_.erase(it->first);
                }
            }
            mapCoins.erase(it++);
        }
        if (!hashBlock.IsNull())
            hashBestBlock_ = hashBlock;
        return true;
    }
};

class CCoinsViewCacheTest : public CCoinsViewCache
{
public:
    CCoinsViewCacheTest(CCoinsView* _base) : CCoinsViewCache(_base) {}

    void SelfTest() const
    {
        // Manually recompute the dynamic usage of the whole data, and compare it.
        size_t ret = memusage::DynamicUsage(cacheCoins);
        size_t count = 0;
        for (CCoinsMap::iterator it = cacheCoins.begin(); it != cacheCoins.end(); it++) {
            ret += it->second.coin.DynamicMemoryUsage();
            ++count;
        }
        BOOST_CHECK_EQUAL(GetCacheSize(), count);
        BOOST_CHECK_EQUAL(DynamicMemoryUsage(), ret);
    }

    CCoinsMap& map() { return cacheCoins; }
    size_t& usage() { return cachedCoinsUsage; }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(coins_tests, BasicTestingSetup)

static const unsigned int NUM_SIMULATION_ITERATIONS = 40000;

// This is a large randomized insert/remove simulation test on a variable-size
// stack of caches on top of CCoinsViewTest.
//
// It will randomly create/update/delete Coin entries to a tip of caches, with
// txids picked from a limited list of random 256-bit hashes. Occasionally, a
// new tip is added to the stack of caches, or the tip is flushed and removed.
//
// During the process, booleans are kept to make sure that the randomized
// operation hits all branches.
BOOST_AUTO_TEST_CASE(coins_cache_simulation_test)
{
    ConsensusGlobalsGuard globals; // as in access_by_txid
    globals.Set(Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS), nEpochInterval);

    // Various coverage trackers.
    bool removed_all_caches = false;
    bool reached_4_caches = false;
    bool added_an_entry = false;
    bool added_an_unspendable_entry = false;
    bool removed_an_entry = false;
    bool updated_an_entry = false;
    bool found_an_entry = false;
    bool missed_an_entry = false;
    bool uncached_an_entry = false;

    // A simple map to track what we expect the cache stack to represent.
    std::map<COutPoint, Coin> result;

    // The cache stack.
    CCoinsViewTest base;                             // A CCoinsViewTest at the bottom.
    std::vector<CCoinsViewCacheTest*> stack;         // A stack of CCoinsViewCaches on top.
    stack.push_back(new CCoinsViewCacheTest(&base)); // Start with one cache.

    // Use a limited set of random transaction ids, so we do test overwriting entries.
    std::vector<uint256> txids;
    txids.resize(NUM_SIMULATION_ITERATIONS / 8);
    for (unsigned int i = 0; i < txids.size(); i++) {
        txids[i] = InsecureRand256();
    }

    for (unsigned int i = 0; i < NUM_SIMULATION_ITERATIONS; i++) {
        // Do a random modification.
        {
            uint256 txid = txids[InsecureRandRange(txids.size())]; // txid we're going to modify in this iteration.
            Coin& coin = result[COutPoint(txid, 0)];

            // Determine whether to test HaveCoin before or after Access* (or both). As these functions
            // can influence each other's behaviour by pulling things into the cache, all combinations
            // are tested.
            bool test_havecoin_before = InsecureRandBits(2) == 0;
            bool test_havecoin_after = InsecureRandBits(2) == 0;

            bool result_havecoin = test_havecoin_before ? stack.back()->HaveCoin(COutPoint(txid, 0)) : false;
            const Coin& entry = (InsecureRandRange(500) == 0) ? AccessByTxid(*stack.back(), txid) : stack.back()->AccessCoin(COutPoint(txid, 0));
            BOOST_CHECK(coin == entry);
            BOOST_CHECK(!test_havecoin_before || result_havecoin == !entry.IsSpent());

            if (test_havecoin_after) {
                bool ret = stack.back()->HaveCoin(COutPoint(txid, 0));
                BOOST_CHECK(ret == !entry.IsSpent());
            }

            if (InsecureRandRange(5) == 0 || coin.IsSpent()) {
                Coin newcoin;
                newcoin.out.nValue = InsecureRand32();
                newcoin.nHeight = 1;
                if (InsecureRandRange(16) == 0 && coin.IsSpent()) {
                    newcoin.out.scriptPubKey.assign(1 + InsecureRandBits(6), OP_RETURN);
                    BOOST_CHECK(newcoin.out.scriptPubKey.IsUnspendable());
                    added_an_unspendable_entry = true;
                } else {
                    newcoin.out.scriptPubKey.assign(InsecureRandBits(6), 0); // Random sizes so we can test memory usage accounting
                    (coin.IsSpent() ? added_an_entry : updated_an_entry) = true;
                    coin = newcoin;
                }
                stack.back()->AddCoin(COutPoint(txid, 0), std::move(newcoin), !coin.IsSpent() || InsecureRand32() & 1);
            } else {
                removed_an_entry = true;
                coin.Clear();
                stack.back()->SpendCoin(COutPoint(txid, 0));
            }
        }

        // One every 10 iterations, remove a random entry from the cache
        if (InsecureRandRange(10) == 0) {
            COutPoint out(txids[InsecureRand32() % txids.size()], 0);
            int cacheid = InsecureRand32() % stack.size();
            stack[cacheid]->Uncache(out);
            uncached_an_entry |= !stack[cacheid]->HaveCoinInCache(out);
        }

        // Once every 1000 iterations and at the end, verify the full cache.
        if (InsecureRandRange(1000) == 1 || i == NUM_SIMULATION_ITERATIONS - 1) {
            for (auto it = result.begin(); it != result.end(); it++) {
                bool have = stack.back()->HaveCoin(it->first);
                const Coin& coin = stack.back()->AccessCoin(it->first);
                BOOST_CHECK(have == !coin.IsSpent());
                BOOST_CHECK(coin == it->second);
                if (coin.IsSpent()) {
                    missed_an_entry = true;
                } else {
                    BOOST_CHECK(stack.back()->HaveCoinInCache(it->first));
                    found_an_entry = true;
                }
            }
            for (const CCoinsViewCacheTest* test : stack) {
                test->SelfTest();
            }
        }

        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, flush an intermediate cache
            if (stack.size() > 1 && InsecureRandBool() == 0) {
                unsigned int flushIndex = InsecureRandRange(stack.size() - 1);
                stack[flushIndex]->Flush();
            }
        }
        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, change the cache stack.
            if (stack.size() > 0 && InsecureRandBool() == 0) {
                // Remove the top cache
                stack.back()->Flush();
                delete stack.back();
                stack.pop_back();
            }
            if (stack.size() == 0 || (stack.size() < 4 && InsecureRandBool())) {
                // Add a new cache
                CCoinsView* tip = &base;
                if (stack.size() > 0) {
                    tip = stack.back();
                } else {
                    removed_all_caches = true;
                }
                stack.push_back(new CCoinsViewCacheTest(tip));
                if (stack.size() == 4) {
                    reached_4_caches = true;
                }
            }
        }
    }

    // Clean up the stack.
    while (stack.size() > 0) {
        delete stack.back();
        stack.pop_back();
    }

    // Verify coverage.
    BOOST_CHECK(removed_all_caches);
    BOOST_CHECK(reached_4_caches);
    BOOST_CHECK(added_an_entry);
    BOOST_CHECK(added_an_unspendable_entry);
    BOOST_CHECK(removed_an_entry);
    BOOST_CHECK(updated_an_entry);
    BOOST_CHECK(found_an_entry);
    BOOST_CHECK(missed_an_entry);
    BOOST_CHECK(uncached_an_entry);
}

// Store of all necessary tx and undo data for next test
typedef std::map<COutPoint, std::tuple<CTransaction,CTxUndo,Coin>> UtxoData;
UtxoData utxoData;

UtxoData::iterator FindRandomFrom(const std::set<COutPoint> &utxoSet) {
    assert(utxoSet.size());
    auto utxoSetIt = utxoSet.lower_bound(COutPoint(InsecureRand256(), 0));
    if (utxoSetIt == utxoSet.end()) {
        utxoSetIt = utxoSet.begin();
    }
    auto utxoDataIt = utxoData.find(*utxoSetIt);
    assert(utxoDataIt != utxoData.end());
    return utxoDataIt;
}


// This test is similar to the previous test
// except the emphasis is on testing the functionality of UpdateCoins
// random txs are created and UpdateCoins is used to update the cache stack
// In particular it is tested that spending a duplicate coinbase tx
// has the expected effect (the other duplicate is overwitten at all cache levels)
BOOST_AUTO_TEST_CASE(updatecoins_simulation_test)
{
    bool spent_a_duplicate_coinbase = false;
    // A simple map to track what we expect the cache stack to represent.
    std::map<COutPoint, Coin> result;

    // The cache stack.
    CCoinsViewTest base; // A CCoinsViewTest at the bottom.
    std::vector<CCoinsViewCacheTest*> stack; // A stack of CCoinsViewCaches on top.
    stack.push_back(new CCoinsViewCacheTest(&base)); // Start with one cache.

    // Track the txids we've used in various sets
    std::set<COutPoint> coinbase_coins;
    std::set<COutPoint> disconnected_coins;
    std::set<COutPoint> duplicate_coins;
    std::set<COutPoint> utxoset;

    for (unsigned int i = 0; i < NUM_SIMULATION_ITERATIONS; i++) {
        uint32_t randiter = InsecureRand32();

        // 19/20 txs add a new transaction
        if (randiter % 20 < 19) {
            CMutableTransaction tx;
            tx.vin.resize(1);
            tx.vout.resize(1);
            tx.vout[0].nValue = i; //Keep txs unique unless intended to duplicate
            tx.vout[0].scriptPubKey.assign(InsecureRand32() & 0x3F, 0); // Random sizes so we can test memory usage accounting
            unsigned int height = InsecureRand32();
            Coin old_coin;

            // 2/20 times create a new coinbase
            if (randiter % 20 < 2 || coinbase_coins.size() < 10) {
                // 1/10 of those times create a duplicate coinbase
                if (InsecureRandRange(10) == 0 && coinbase_coins.size()) {
                    auto utxod = FindRandomFrom(coinbase_coins);
                    // Reuse the exact same coinbase
                    tx = std::get<0>(utxod->second);
                    // shouldn't be available for reconnection if its been duplicated
                    disconnected_coins.erase(utxod->first);

                    duplicate_coins.insert(utxod->first);
                }
                else {
                    coinbase_coins.insert(COutPoint(tx.GetHash(), 0));
                }
                assert(CTransaction(tx).IsCoinBase());
            }

            // 17/20 times reconnect previous or add a regular tx
            else {

                COutPoint prevout;
                // 1/20 times reconnect a previously disconnected tx
                if (randiter % 20 == 2 && disconnected_coins.size()) {
                    auto utxod = FindRandomFrom(disconnected_coins);
                    tx = std::get<0>(utxod->second);
                    prevout = tx.vin[0].prevout;
                    if (!CTransaction(tx).IsCoinBase() && !utxoset.count(prevout)) {
                        disconnected_coins.erase(utxod->first);
                        continue;
                    }

                    // If this tx is already IN the UTXO, then it must be a coinbase, and it must be a duplicate
                    if (utxoset.count(utxod->first)) {
                        assert(CTransaction(tx).IsCoinBase());
                        assert(duplicate_coins.count(utxod->first));
                    }
                    disconnected_coins.erase(utxod->first);
                }

                // 16/20 times create a regular tx
                else {
                    auto utxod = FindRandomFrom(utxoset);
                    prevout = utxod->first;

                    // Construct the tx to spend the coins of prevouthash
                    tx.vin[0].prevout = prevout;
                    assert(!CTransaction(tx).IsCoinBase());
                }
                // In this simple test coins only have two states, spent or unspent, save the unspent state to restore
                old_coin = result[prevout];
                // Update the expected result of prevouthash to know these coins are spent
                result[prevout].Clear();

                utxoset.erase(prevout);

                // The test is designed to ensure spending a duplicate coinbase will work properly
                // if that ever happens and not resurrect the previously overwritten coinbase
                if (duplicate_coins.count(prevout)) {
                    spent_a_duplicate_coinbase = true;
                }

            }
            // Update the expected result to know about the new output coins
            assert(tx.vout.size() == 1);
            const COutPoint outpoint(tx.GetHash(), 0);
            result[outpoint] = Coin(tx.vout[0], height, CTransaction(tx).IsCoinBase(), CTransaction(tx).IsCoinStake(), tx.nTime);

            // Call UpdateCoins on the top cache
            CTxUndo undo;
            UpdateCoins(tx, *(stack.back()), undo, height, uint256());

            // Update the utxo set for future spends
            utxoset.insert(outpoint);

            // Track this tx and undo info to use later
            utxoData.emplace(outpoint, std::make_tuple(tx,undo,old_coin));
        } else if (utxoset.size()) {
            //1/20 times undo a previous transaction
            auto utxod = FindRandomFrom(utxoset);

            CTransaction &tx = std::get<0>(utxod->second);
            CTxUndo &undo = std::get<1>(utxod->second);
            Coin &orig_coin = std::get<2>(utxod->second);

            // Update the expected result
            // Remove new outputs
            result[utxod->first].Clear();
            // If not coinbase restore prevout
            if (!tx.IsCoinBase()) {
                result[tx.vin[0].prevout] = orig_coin;
            }

            // Disconnect the tx from the current UTXO
            // See code in DisconnectBlock
            // remove outputs
            stack.back()->SpendCoin(utxod->first);
            // restore inputs
            if (!tx.IsCoinBase()) {
                const COutPoint &out = tx.vin[0].prevout;
                Coin coin = undo.vprevout[0];
                ApplyTxInUndo(std::move(coin), *(stack.back()), out);
            }
            // Store as a candidate for reconnection
            disconnected_coins.insert(utxod->first);

            // Update the utxoset
            utxoset.erase(utxod->first);
            if (!tx.IsCoinBase())
                utxoset.insert(tx.vin[0].prevout);
        }

        // Once every 1000 iterations and at the end, verify the full cache.
        if (InsecureRandRange(1000) == 1 || i == NUM_SIMULATION_ITERATIONS - 1) {
            for (auto it = result.begin(); it != result.end(); it++) {
                bool have = stack.back()->HaveCoin(it->first);
                const Coin& coin = stack.back()->AccessCoin(it->first);
                BOOST_CHECK(have == !coin.IsSpent());
                BOOST_CHECK(coin == it->second);
            }
        }

        // One every 10 iterations, remove a random entry from the cache
        if (utxoset.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(utxoset)->first);
        }
        if (disconnected_coins.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(disconnected_coins)->first);
        }
        if (duplicate_coins.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(duplicate_coins)->first);
        }

        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, flush an intermediate cache
            if (stack.size() > 1 && InsecureRandBool() == 0) {
                unsigned int flushIndex = InsecureRandRange(stack.size() - 1);
                stack[flushIndex]->Flush();
            }
        }
        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, change the cache stack.
            if (stack.size() > 0 && InsecureRandBool() == 0) {
                stack.back()->Flush();
                delete stack.back();
                stack.pop_back();
            }
            if (stack.size() == 0 || (stack.size() < 4 && InsecureRandBool())) {
                CCoinsView* tip = &base;
                if (stack.size() > 0) {
                    tip = stack.back();
                }
                stack.push_back(new CCoinsViewCacheTest(tip));
            }
        }
    }

    // Clean up the stack.
    while (stack.size() > 0) {
        delete stack.back();
        stack.pop_back();
    }

    // Verify coverage.
    BOOST_CHECK(spent_a_duplicate_coinbase);
}

BOOST_AUTO_TEST_CASE(ccoins_serialization)
{
    // Good example
    CDataStream ss1(ParseHex("80ed93525000e480473de775e89c7425ab353b8795f1acdaf96085c2d68f03"), SER_DISK, CLIENT_VERSION);
    Coin cc1;
    ss1 >> cc1;
    BOOST_CHECK_EQUAL(cc1.fCoinBase, false);
    BOOST_CHECK_EQUAL(cc1.nHeight, 1951017);
    BOOST_CHECK_EQUAL(cc1.out.nValue, 8000000000ULL);
    BOOST_CHECK_EQUAL(HexStr(cc1.out.scriptPubKey), HexStr(GetScriptForDestination(CKeyID(uint160(ParseHex("e480473de775e89c7425ab353b8795f1acdaf960"))))));

    // Good example
    CDataStream ss2(ParseHex("80ed975f95938b5b037a948767a89dc07499a58fc52a7eb61e928482ae2d3766f51f073d82aacb75f885c2f6c36a"), SER_DISK, CLIENT_VERSION);
    Coin cc2;
    ss2 >> cc2;
    BOOST_CHECK_EQUAL(cc2.fCoinBase, true);
    BOOST_CHECK_EQUAL(cc2.nHeight, 1951279);
    BOOST_CHECK_EQUAL(cc2.out.nValue, 5162962);
    BOOST_CHECK_EQUAL(HexStr(cc2.out.scriptPubKey), "21037a948767a89dc07499a58fc52a7eb61e928482ae2d3766f51f073d82aacb75f8ac");

    // Smallest possible example: code, compressed output, time and flags, all zero
    CDataStream ss3(ParseHex("0000060000"), SER_DISK, CLIENT_VERSION);
    Coin cc3;
    ss3 >> cc3;
    BOOST_CHECK_EQUAL(cc3.fCoinBase, false);
    BOOST_CHECK_EQUAL(cc3.nHeight, 0);
    BOOST_CHECK_EQUAL(cc3.out.nValue, 0);
    BOOST_CHECK_EQUAL(cc3.out.scriptPubKey.size(), 0);
    BOOST_CHECK_EQUAL(cc3.nTime, 0);
    BOOST_CHECK_EQUAL(cc3.fCoinStake, false);
    BOOST_CHECK(ss3.empty());

    // scriptPubKey that ends beyond the end of the stream
    CDataStream ss4(ParseHex("000007"), SER_DISK, CLIENT_VERSION);
    try {
        Coin cc4;
        ss4 >> cc4;
        BOOST_CHECK_MESSAGE(false, "We should have thrown");
    } catch (const std::ios_base::failure& e) {
    }

    // Very large scriptPubKey (3*10^9 bytes) past the end of the stream, followed by time and flags, both zero
    CDataStream tmp(SER_DISK, CLIENT_VERSION);
    uint64_t x = 3000000000ULL;
    tmp << VARINT(x);
    BOOST_CHECK_EQUAL(HexStr(tmp.begin(), tmp.end()), "8a95c0bb00");
    CDataStream ss5(ParseHex("00008a95c0bb000000"), SER_DISK, CLIENT_VERSION);
    try {
        Coin cc5;
        ss5 >> cc5;
        BOOST_CHECK_MESSAGE(false, "We should have thrown");
    } catch (const std::ios_base::failure& e) {
    }
}

/** A coin paying 8000 YAC to a P2PKH address */
static Coin RealCoin(int nHeight, bool fCoinBase, bool fCoinStake, int nTime)
{
    CTxOut out(8000000000LL, GetScriptForDestination(CKeyID(uint160(ParseHex("e480473de775e89c7425ab353b8795f1acdaf960")))));
    return Coin(out, nHeight, fCoinBase, fCoinStake, nTime);
}

static void CheckSameCoin(const Coin& a, const Coin& b)
{
    BOOST_CHECK(a.out == b.out);
    BOOST_CHECK_EQUAL(a.nHeight, b.nHeight);
    BOOST_CHECK_EQUAL(a.fCoinBase, b.fCoinBase);
    BOOST_CHECK_EQUAL(a.nTime, b.nTime);
}

/* Real (height, time) pairs of mainnet blocks below and above the hardfork
 * height, from which coins no longer store the coinstake flag */
static const std::pair<int, int> REAL_HEIGHT_TIMES[] = {
    {1608562, 1468654497},
    {1882539, 1602875767},
    {1890000, 1619048730},
    {1911210, 1682210698},
};

BOOST_AUTO_TEST_CASE(coin_serialization_real_times)
{
    const int nFork = Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS);
    for (const auto& ht : REAL_HEIGHT_TIMES) {
        for (bool fCoinBase : {false, true}) {
            for (bool fCoinStake : {false, true}) {
                if (fCoinBase && fCoinStake) continue;
                const Coin coin = RealCoin(ht.first, fCoinBase, fCoinStake, ht.second);
                CDataStream ss(SER_DISK, CLIENT_VERSION);
                ss << coin;
                Coin read;
                ss >> read;
                BOOST_CHECK(ss.empty());
                CheckSameCoin(read, coin);
                BOOST_CHECK_EQUAL(read.fCoinStake, fCoinStake && ht.first < nFork);
            }
        }
    }

    // The exact bytes: height and coinbase, compressed output, time, and the coinstake flag below the hardfork only
    CDataStream below(SER_DISK, CLIENT_VERSION), above(SER_DISK, CLIENT_VERSION);
    below << RealCoin(1608562, false, true, 1468654497);
    above << RealCoin(1911210, true, false, 1682210698);
    BOOST_CHECK_EQUAL(HexStr(below.begin(), below.end()),
                      "80c3ac64" "5000e480473de775e89c7425ab353b8795f1acdaf960" "84bba6c621" "01");
    BOOST_CHECK_EQUAL(HexStr(above.begin(), above.end()),
                      "80e8a555" "5000e480473de775e89c7425ab353b8795f1acdaf960" "85a190fe0a");
}

BOOST_AUTO_TEST_CASE(undo_serialization_real_times)
{
    const int nFork = Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS);
    for (const auto& ht : REAL_HEIGHT_TIMES) {
        for (bool fCoinBase : {false, true}) {
            for (bool fCoinStake : {false, true}) {
                if (fCoinBase && fCoinStake) continue;
                const Coin coin = RealCoin(ht.first, fCoinBase, fCoinStake, ht.second);
                CDataStream ss(SER_DISK, CLIENT_VERSION);
                ss << TxInUndoSerializer(&coin);
                Coin read;
                TxInUndoDeserializer reader(&read);
                ss >> reader;
                BOOST_CHECK(ss.empty());
                CheckSameCoin(read, coin);
                BOOST_CHECK_EQUAL(read.fCoinStake, fCoinStake && ht.first < nFork);
            }
        }
    }

    // The exact bytes: height and coinbase, time, the coinstake flag below the hardfork only, a zero byte, compressed output
    CDataStream below(SER_DISK, CLIENT_VERSION), above(SER_DISK, CLIENT_VERSION);
    const Coin coinBelow = RealCoin(1608562, false, true, 1468654497);
    const Coin coinAbove = RealCoin(1911210, true, false, 1682210698);
    below << TxInUndoSerializer(&coinBelow);
    above << TxInUndoSerializer(&coinAbove);
    BOOST_CHECK_EQUAL(HexStr(below.begin(), below.end()),
                      "80c3ac64" "84bba6c621" "01" "00" "5000e480473de775e89c7425ab353b8795f1acdaf960");
    BOOST_CHECK_EQUAL(HexStr(above.begin(), above.end()),
                      "80e8a555" "85a190fe0a" "00" "5000e480473de775e89c7425ab353b8795f1acdaf960");

    // A transaction's undo data with inputs from both sides of the hardfork. Reading
    // it checks the input count against the block size at the first input's height,
    // which from the hardfork on needs the chain's money supply: with the node's
    // hardfork height, the first input is from before it.
    ConsensusGlobalsGuard globals;
    globals.Set(nFork, nEpochInterval);
    CTxUndo undo;
    undo.vprevout.push_back(RealCoin(1608562, false, true, 1468654497));
    undo.vprevout.push_back(RealCoin(1911210, false, false, 1682210698));
    undo.vprevout.push_back(RealCoin(1890000, true, false, 1619048730));
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << undo;
    CTxUndo read;
    ss >> read;
    BOOST_CHECK(ss.empty());
    BOOST_REQUIRE_EQUAL(read.vprevout.size(), undo.vprevout.size());
    for (size_t i = 0; i < undo.vprevout.size(); i++) {
        CheckSameCoin(read.vprevout[i], undo.vprevout[i]);
        BOOST_CHECK_EQUAL(read.vprevout[i].fCoinStake, undo.vprevout[i].fCoinStake);
    }
}

/* Block undo data: the per-input records of each transaction, and their exact bytes */
BOOST_AUTO_TEST_CASE(block_undo_serialization_real_times)
{
    // Reading a transaction's undo data checks its input count against the block size at
    // its first input's height: every transaction's first input is from before the hardfork
    const int nFork = Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS);
    ConsensusGlobalsGuard globals;
    globals.Set(nFork, nEpochInterval);
    CBlockUndo blockundo;
    blockundo.vtxundo.resize(2);
    blockundo.vtxundo[0].vprevout = {RealCoin(1608562, false, true, 1468654497), RealCoin(1911210, false, true, 1682210698)};
    blockundo.vtxundo[1].vprevout = {RealCoin(1882539, true, false, 1602875767), RealCoin(1890000, true, false, 1619048730)};
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << blockundo;
    CBlockUndo read;
    ss >> read;
    BOOST_CHECK(ss.empty());
    BOOST_REQUIRE_EQUAL(read.vtxundo.size(), 2U);
    for (size_t t = 0; t < 2; t++) {
        BOOST_REQUIRE_EQUAL(read.vtxundo[t].vprevout.size(), 2U);
        for (size_t i = 0; i < 2; i++) {
            const Coin& coin = blockundo.vtxundo[t].vprevout[i];
            CheckSameCoin(read.vtxundo[t].vprevout[i], coin);
            BOOST_CHECK_EQUAL(read.vtxundo[t].vprevout[i].fCoinStake, coin.fCoinStake && coin.nHeight < (unsigned)nFork);
        }
    }

    // The exact bytes: the transaction count, each transaction's input count, the input records
    CBlockUndo one;
    one.vtxundo.resize(1);
    one.vtxundo[0].vprevout = {RealCoin(1608562, false, true, 1468654497)};
    CDataStream bytes(SER_DISK, CLIENT_VERSION);
    bytes << one;
    BOOST_CHECK_EQUAL(HexStr(bytes.begin(), bytes.end()),
                      "01" "01" "80c3ac64" "84bba6c621" "01" "00" "5000e480473de775e89c7425ab353b8795f1acdaf960");
}

/* A coin one block below the Heliopolis activation height, set to 10, has one byte more than
 * the same coin at it; both read back to the coin written */
BOOST_AUTO_TEST_CASE(coin_serialization_at_activation_height)
{
    SelectedParamsGuard restore(CBaseChainParams::REGTEST);
    UpdateActivationHeight(Consensus::ACTIVATION_HELIOPOLIS, 10);
    const unsigned int nTime = Params().GenesisBlock().nTime + 60;
    size_t nSize[2];
    for (int nHeight : {9, 10}) {
        const Coin coin = RealCoin(nHeight, false, false, nTime);
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << coin;
        nSize[nHeight - 9] = ss.size();
        Coin read;
        ss >> read;
        BOOST_CHECK(ss.empty());
        CheckSameCoin(read, coin);
        BOOST_CHECK(!read.fCoinStake);
    }
    BOOST_CHECK_EQUAL(nSize[0], nSize[1] + 1);
}

/* The same for an input's undo record */
BOOST_AUTO_TEST_CASE(undo_serialization_at_activation_height)
{
    SelectedParamsGuard restore(CBaseChainParams::REGTEST);
    UpdateActivationHeight(Consensus::ACTIVATION_HELIOPOLIS, 10);
    const unsigned int nTime = Params().GenesisBlock().nTime + 60;
    size_t nSize[2];
    for (int nHeight : {9, 10}) {
        const Coin coin = RealCoin(nHeight, false, false, nTime);
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << TxInUndoSerializer(&coin);
        nSize[nHeight - 9] = ss.size();
        Coin read;
        TxInUndoDeserializer reader(&read);
        ss >> reader;
        BOOST_CHECK(ss.empty());
        CheckSameCoin(read, coin);
        BOOST_CHECK(!read.fCoinStake);
    }
    BOOST_CHECK_EQUAL(nSize[0], nSize[1] + 1);
}

/* An input record with height 0 (old versions wrote these for all but the last spend of a
 * transaction's outputs): no version byte after the coinstake flag */
BOOST_AUTO_TEST_CASE(legacy_undo_serialization)
{
    const Coin legacy = RealCoin(0, false, false, 1468654497);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << TxInUndoSerializer(&legacy);
    BOOST_CHECK_EQUAL(HexStr(ss.begin(), ss.end()), "00" "84bba6c621" "00" "5000e480473de775e89c7425ab353b8795f1acdaf960");
    Coin read;
    TxInUndoDeserializer reader(&read);
    ss >> reader;
    BOOST_CHECK(ss.empty());
    CheckSameCoin(read, legacy);
    BOOST_CHECK(!read.fCoinStake);
}

/* The coins database keeps each coin's time, and the coinstake flag below the hardfork only */
BOOST_FIXTURE_TEST_CASE(coins_db_real_times, TestingSetup)
{
    const int nFork = Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS);
    CCoinsViewDB db(1 << 20, true);
    std::map<COutPoint, Coin> expected;
    CCoinsMap map;
    uint32_t n = 0;
    for (const auto& ht : REAL_HEIGHT_TIMES) {
        for (bool fCoinBase : {false, true}) {
            for (bool fCoinStake : {false, true}) {
                if (fCoinBase && fCoinStake) continue;
                const COutPoint out(uint256S("0c01"), n++);
                expected[out] = RealCoin(ht.first, fCoinBase, fCoinStake, ht.second);
                CCoinsCacheEntry entry;
                entry.coin = expected[out];
                entry.flags = CCoinsCacheEntry::DIRTY;
                map.emplace(out, std::move(entry));
            }
        }
    }
    const uint256 hashBlock = uint256S("0b01");
    BOOST_REQUIRE(db.BatchWrite(map, hashBlock));
    BOOST_CHECK(db.GetBestBlock() == hashBlock);

    for (const auto& e : expected) {
        Coin read;
        BOOST_REQUIRE(db.GetCoin(e.first, read));
        CheckSameCoin(read, e.second);
        BOOST_CHECK_EQUAL(read.fCoinStake, e.second.fCoinStake && e.second.nHeight < (unsigned)nFork);
    }

    std::unique_ptr<CCoinsViewCursor> cursor(db.Cursor());
    BOOST_CHECK(cursor->GetBestBlock() == hashBlock);
    size_t count = 0;
    for (; cursor->Valid(); cursor->Next(), count++) {
        COutPoint key;
        Coin read;
        BOOST_REQUIRE(cursor->GetKey(key) && cursor->GetValue(read));
        BOOST_REQUIRE(expected.count(key));
        CheckSameCoin(read, expected[key]);
        BOOST_CHECK_EQUAL(read.fCoinStake, expected[key].fCoinStake && expected[key].nHeight < (unsigned)nFork);
    }
    BOOST_CHECK_EQUAL(count, expected.size());
}

/** A cursor and a view that answer with their own best block (and the view with its own
 *  head blocks, size and one coin), to see which view a call reached */
class MarkedCursor : public CCoinsViewCursor
{
public:
    explicit MarkedCursor(const uint256& hashBlock) : CCoinsViewCursor(hashBlock) {}
    bool GetKey(COutPoint& key) const override { return false; }
    bool GetValue(Coin& coin) const override { return false; }
    unsigned int GetValueSize() const override { return 0; }
    bool Valid() const override { return false; }
    void Next() override {}
};

class MarkedView : public CCoinsView
{
public:
    uint256 mark;
    COutPoint have;
    size_t size;
    int writes = 0;

    MarkedView(const uint256& markIn, const COutPoint& haveIn, size_t sizeIn) : mark(markIn), have(haveIn), size(sizeIn) {}
    bool GetCoin(const COutPoint& outpoint, Coin& coin) const override
    {
        if (outpoint == have) coin = RealCoin(1608562, false, false, 1468654497);
        return outpoint == have;
    }
    uint256 GetBestBlock() const override { return mark; }
    std::vector<uint256> GetHeadBlocks() const override { return {mark}; }
    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock) override
    {
        writes++;
        return true;
    }
    CCoinsViewCursor* Cursor() const override { return new MarkedCursor(mark); }
    size_t EstimateSize() const override { return size; }
};

BOOST_AUTO_TEST_CASE(coins_view_defaults_and_backed)
{
    const COutPoint outA(uint256S("0a01"), 0), outB(uint256S("0b02"), 1);

    // The base view has nothing
    CCoinsView empty;
    Coin coin;
    CCoinsMap map;
    BOOST_CHECK(!empty.GetCoin(outA, coin));
    BOOST_CHECK(!empty.HaveCoin(outA));
    BOOST_CHECK(empty.GetBestBlock().IsNull());
    BOOST_CHECK(empty.GetHeadBlocks().empty());
    BOOST_CHECK(!empty.BatchWrite(map, uint256S("0b01")));
    BOOST_CHECK(empty.Cursor() == nullptr);
    BOOST_CHECK_EQUAL(empty.EstimateSize(), 0U);

    // A backed view forwards every call to its base; SetBackend switches the base.
    // MarkedView keeps the default HaveCoin, which asks GetCoin.
    MarkedView a(uint256S("0a"), outA, 11), b(uint256S("0b"), outB, 22);
    CCoinsViewBacked backed(&a);
    for (MarkedView* base : {&a, &b}) {
        if (base == &b) backed.SetBackend(b);
        const COutPoint& other = base == &a ? outB : outA;
        BOOST_CHECK(backed.GetCoin(base->have, coin));
        CheckSameCoin(coin, RealCoin(1608562, false, false, 1468654497));
        BOOST_CHECK(!backed.GetCoin(other, coin));
        BOOST_CHECK(backed.HaveCoin(base->have));
        BOOST_CHECK(!backed.HaveCoin(other));
        BOOST_CHECK(backed.GetBestBlock() == base->mark);
        BOOST_CHECK(backed.GetHeadBlocks() == std::vector<uint256>{base->mark});
        BOOST_CHECK(backed.BatchWrite(map, base->mark));
        BOOST_CHECK_EQUAL(base->writes, 1);
        std::unique_ptr<CCoinsViewCursor> cursor(backed.Cursor());
        BOOST_REQUIRE(cursor);
        BOOST_CHECK(cursor->GetBestBlock() == base->mark);
        BOOST_CHECK_EQUAL(backed.EstimateSize(), base->size);
    }
    BOOST_CHECK_EQUAL(a.writes, 1);
}

/* AccessByTxid's search covers the outputs of a transaction of the largest block before and
 * after the hardfork: with the node's hardfork height and no chain, both are the genesis
 * block size */
BOOST_AUTO_TEST_CASE(access_by_txid)
{
    ConsensusGlobalsGuard globals;
    globals.Set(Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS), nEpochInterval);
    CCoinsView empty;
    CCoinsViewCache base(&empty);
    const uint256 txid = uint256S("0c02");
    const Coin first = RealCoin(1882539, true, false, 1602875767), fourth = RealCoin(1911210, false, false, 1682210698);

    // An unspent output 0
    base.AddCoin(COutPoint(txid, 0), Coin(first), false);
    CheckSameCoin(AccessByTxid(base, txid), first);

    // Only output 3 is left: output 2 is absent, outputs 0 and 1 are spent in the cache
    base.AddCoin(COutPoint(txid, 1), Coin(first), false);
    base.AddCoin(COutPoint(txid, 3), Coin(fourth), false);
    CCoinsViewCache cache(&base);
    BOOST_REQUIRE(cache.SpendCoin(COutPoint(txid, 0)));
    BOOST_REQUIRE(cache.SpendCoin(COutPoint(txid, 1)));
    BOOST_REQUIRE(cache.AccessCoin(COutPoint(txid, 0)).IsSpent());
    CheckSameCoin(AccessByTxid(cache, txid), fourth);

    // No unspent output: a spent coin
    BOOST_CHECK(AccessByTxid(cache, uint256S("0c03")).IsSpent());
}

/* Restoring a spent coin from its undo record (DisconnectBlock) */
BOOST_AUTO_TEST_CASE(apply_tx_in_undo)
{
    // DisconnectResult values
    const int OK = 0, UNCLEAN = 1, FAILED = 2;
    ConsensusGlobalsGuard globals; // as in access_by_txid
    globals.Set(Params().GetConsensus().ActivationHeight(Consensus::ACTIVATION_HELIOPOLIS), nEpochInterval);
    CCoinsView empty;
    CCoinsViewCache view(&empty);
    const uint256 txid = uint256S("0c04");
    const COutPoint out0(txid, 0), out1(txid, 1);

    // A full record into an empty view: the coin with all its fields
    const Coin stake = RealCoin(1608562, false, true, 1468654497);
    BOOST_CHECK_EQUAL(ApplyTxInUndo(Coin(stake), view, out0), OK);
    CheckSameCoin(view.AccessCoin(out0), stake);
    BOOST_CHECK(view.AccessCoin(out0).fCoinStake);

    // The coin is already there: overwritten, unclean
    const Coin other = RealCoin(1882539, true, false, 1602875767);
    BOOST_CHECK_EQUAL(ApplyTxInUndo(Coin(other), view, out0), UNCLEAN);
    CheckSameCoin(view.AccessCoin(out0), other);
    BOOST_CHECK(!view.AccessCoin(out0).fCoinStake);

    // A record with height 0 takes height, coinbase, coinstake and time from an unspent
    // output of the same transaction
    BOOST_CHECK_EQUAL(ApplyTxInUndo(Coin(stake), view, out0), UNCLEAN);
    const Coin legacy = RealCoin(0, false, false, 1682210698);
    BOOST_CHECK_EQUAL(ApplyTxInUndo(Coin(legacy), view, out1), OK);
    const Coin& restored = view.AccessCoin(out1);
    BOOST_CHECK(restored.out == legacy.out);
    BOOST_CHECK_EQUAL(restored.nHeight, stake.nHeight);
    BOOST_CHECK_EQUAL(restored.fCoinBase, stake.fCoinBase);
    BOOST_CHECK(restored.fCoinStake);
    BOOST_CHECK_EQUAL(restored.nTime, stake.nTime);

    // ... and fails if there is none, without adding the coin
    const COutPoint lone(uint256S("0c05"), 1);
    BOOST_CHECK_EQUAL(ApplyTxInUndo(Coin(legacy), view, lone), FAILED);
    BOOST_CHECK(!view.HaveCoin(lone));
}

/* UpdateCoins without undo data: spends the inputs and adds the outputs with the
 * transaction's flags and time */
BOOST_AUTO_TEST_CASE(update_coins)
{
    CCoinsView empty;
    CCoinsViewCache view(&empty);
    const COutPoint prev(uint256S("0c06"), 0);
    const Coin prevCoin = RealCoin(1608562, false, false, 1468654497);
    const CAmount nValue = prevCoin.out.nValue;
    view.AddCoin(prev, Coin(prevCoin), false);

    CMutableTransaction tx;
    tx.nTime = 1682210698;
    tx.vin.emplace_back(prev);
    tx.vout.emplace_back(nValue / 2, CScript() << OP_TRUE);
    tx.vout.emplace_back(nValue / 4, CScript() << OP_TRUE);
    const CTransaction spend(tx);
    BOOST_CHECK_EQUAL(view.GetValueIn(spend), nValue);
    UpdateCoins(spend, view, 1911210);
    BOOST_CHECK(!view.HaveCoin(prev));
    for (uint32_t n = 0; n < 2; n++) {
        const Coin& coin = view.AccessCoin(COutPoint(spend.GetHash(), n));
        BOOST_CHECK(coin.out == spend.vout[n]);
        BOOST_CHECK_EQUAL(coin.nHeight, 1911210U);
        BOOST_CHECK(!coin.fCoinBase);
        BOOST_CHECK(!coin.fCoinStake);
        BOOST_CHECK_EQUAL(coin.nTime, 1682210698);
    }

    // A coinstake (first output empty)
    CMutableTransaction stake;
    stake.nTime = 1468654497;
    stake.vin.emplace_back(COutPoint(spend.GetHash(), 0));
    stake.vout.emplace_back();
    stake.vout[0].SetEmpty();
    stake.vout.emplace_back(nValue, CScript() << OP_TRUE);
    const CTransaction coinstake(stake);
    BOOST_REQUIRE(coinstake.IsCoinStake());
    UpdateCoins(coinstake, view, 1608562);
    BOOST_CHECK(!view.HaveCoin(COutPoint(spend.GetHash(), 0)));
    const Coin& staked = view.AccessCoin(COutPoint(coinstake.GetHash(), 1));
    BOOST_CHECK_EQUAL(staked.nHeight, 1608562U);
    BOOST_CHECK(!staked.fCoinBase);
    BOOST_CHECK(staked.fCoinStake);
    BOOST_CHECK_EQUAL(staked.nTime, 1468654497);

    // A coinbase spends nothing
    CMutableTransaction cb;
    cb.nTime = 1602875767;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vout.emplace_back(nValue, CScript() << OP_TRUE);
    const CTransaction coinbase(cb);
    BOOST_REQUIRE(coinbase.IsCoinBase());
    BOOST_CHECK_EQUAL(view.GetValueIn(coinbase), 0);
    const unsigned int nCached = view.GetCacheSize();
    UpdateCoins(coinbase, view, 1882539);
    BOOST_CHECK_EQUAL(view.GetCacheSize(), nCached + 1);
    BOOST_CHECK(view.HaveCoin(COutPoint(spend.GetHash(), 1)));
    const Coin& minted = view.AccessCoin(COutPoint(coinbase.GetHash(), 0));
    BOOST_CHECK_EQUAL(minted.nHeight, 1882539U);
    BOOST_CHECK(minted.fCoinBase);
    BOOST_CHECK(!minted.fCoinStake);
    BOOST_CHECK_EQUAL(minted.nTime, 1602875767);
}

const static COutPoint OUTPOINT;
const static CAmount PRUNED = -1;
const static CAmount ABSENT = -2;
const static CAmount FAIL = -3;
const static CAmount VALUE1 = 100;
const static CAmount VALUE2 = 200;
const static CAmount VALUE3 = 300;
const static char DIRTY = CCoinsCacheEntry::DIRTY;
const static char FRESH = CCoinsCacheEntry::FRESH;
const static char NO_ENTRY = -1;

const static auto FLAGS = {char(0), FRESH, DIRTY, char(DIRTY | FRESH)};
const static auto CLEAN_FLAGS = {char(0), FRESH};
const static auto ABSENT_FLAGS = {NO_ENTRY};

void SetCoinsValue(CAmount value, Coin& coin)
{
    assert(value != ABSENT);
    coin.Clear();
    assert(coin.IsSpent());
    if (value != PRUNED) {
        coin.out.nValue = value;
        coin.nHeight = 1;
        assert(!coin.IsSpent());
    }
}

size_t InsertCoinsMapEntry(CCoinsMap& map, CAmount value, char flags)
{
    if (value == ABSENT) {
        assert(flags == NO_ENTRY);
        return 0;
    }
    assert(flags != NO_ENTRY);
    CCoinsCacheEntry entry;
    entry.flags = flags;
    SetCoinsValue(value, entry.coin);
    auto inserted = map.emplace(OUTPOINT, std::move(entry));
    assert(inserted.second);
    return inserted.first->second.coin.DynamicMemoryUsage();
}

void GetCoinsMapEntry(const CCoinsMap& map, CAmount& value, char& flags)
{
    auto it = map.find(OUTPOINT);
    if (it == map.end()) {
        value = ABSENT;
        flags = NO_ENTRY;
    } else {
        if (it->second.coin.IsSpent()) {
            value = PRUNED;
        } else {
            value = it->second.coin.out.nValue;
        }
        flags = it->second.flags;
        assert(flags != NO_ENTRY);
    }
}

void WriteCoinsViewEntry(CCoinsView& view, CAmount value, char flags)
{
    CCoinsMap map;
    InsertCoinsMapEntry(map, value, flags);
    view.BatchWrite(map, {});
}

class SingleEntryCacheTest
{
public:
    SingleEntryCacheTest(CAmount base_value, CAmount cache_value, char cache_flags)
    {
        WriteCoinsViewEntry(base, base_value, base_value == ABSENT ? NO_ENTRY : DIRTY);
        cache.usage() += InsertCoinsMapEntry(cache.map(), cache_value, cache_flags);
    }

    CCoinsView root;
    CCoinsViewCacheTest base{&root};
    CCoinsViewCacheTest cache{&base};
};

void CheckAccessCoin(CAmount base_value, CAmount cache_value, CAmount expected_value, char cache_flags, char expected_flags)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);
    test.cache.AccessCoin(OUTPOINT);
    test.cache.SelfTest();

    CAmount result_value;
    char result_flags;
    GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

BOOST_AUTO_TEST_CASE(ccoins_access)
{
    /* Check AccessCoin behavior, requesting a coin from a cache view layered on
     * top of a base view, and checking the resulting entry in the cache after
     * the access.
     *
     *               Base    Cache   Result  Cache        Result
     *               Value   Value   Value   Flags        Flags
     */
    CheckAccessCoin(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(PRUNED, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(VALUE1, ABSENT, VALUE1, NO_ENTRY   , 0          );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
}

void CheckSpendCoins(CAmount base_value, CAmount cache_value, CAmount expected_value, char cache_flags, char expected_flags)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);
    test.cache.SpendCoin(OUTPOINT);
    test.cache.SelfTest();

    CAmount result_value;
    char result_flags;
    GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
};

BOOST_AUTO_TEST_CASE(ccoins_spend)
{
    /* Check SpendCoin behavior, requesting a coin from a cache view layered on
     * top of a base view, spending, and then checking
     * the resulting entry in the cache after the modification.
     *
     *              Base    Cache   Result  Cache        Result
     *              Value   Value   Value   Flags        Flags
     */
    CheckSpendCoins(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckSpendCoins(ABSENT, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(ABSENT, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(ABSENT, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(ABSENT, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(ABSENT, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(ABSENT, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(ABSENT, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(ABSENT, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(PRUNED, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckSpendCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(PRUNED, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(PRUNED, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(PRUNED, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(PRUNED, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(PRUNED, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(VALUE1, ABSENT, PRUNED, NO_ENTRY   , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(VALUE1, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(VALUE1, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(VALUE1, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(VALUE1, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
}

/** A coin of height 1 and time 0 with a script of n zero bytes, as in coins_cache_simulation_test */
static Coin ZeroScriptCoin(size_t n)
{
    Coin coin = RealCoin(1, false, false, 0);
    coin.out.scriptPubKey.assign(n, 0);
    return coin;
}

/** The entry of a coin that was spent while not fresh: spent, dirty, and without script memory; the
 * cache's memory figure equals a recount */
static void CheckSpentEntry(CCoinsViewCacheTest& cache, const COutPoint& out)
{
    cache.SelfTest();
    const auto it = cache.map().find(out);
    BOOST_REQUIRE(it != cache.map().end());
    BOOST_CHECK(it->second.coin.IsSpent());
    BOOST_CHECK_EQUAL(it->second.flags, DIRTY);
    BOOST_CHECK_EQUAL(it->second.coin.DynamicMemoryUsage(), 0U);
}

BOOST_AUTO_TEST_CASE(spend_coin_memory_figure)
{
    const COutPoint out(uint256S("0c06"), 0);
    const Coin coins[] = {RealCoin(1608562, false, false, 1468654497), ZeroScriptCoin(40), ZeroScriptCoin(100)};
    for (const Coin& coin : coins) {
        BOOST_REQUIRE(coin.DynamicMemoryUsage() > 0);
        for (bool fMoveOut : {false, true}) {
            // A dirty entry that is not fresh: added with a possible overwrite
            {
                CCoinsView root;
                CCoinsViewCacheTest cache(&root);
                cache.AddCoin(out, Coin(coin), true);
                BOOST_REQUIRE_EQUAL(cache.map().at(out).flags, DIRTY);
                Coin moved;
                BOOST_CHECK(cache.SpendCoin(out, fMoveOut ? &moved : nullptr));
                CheckSpentEntry(cache, out);
                if (fMoveOut) CheckSameCoin(moved, coin);
            }
            // A clean entry: fetched from the parent cache; then flush the child cache into its parent
            {
                CCoinsView root;
                CCoinsViewCacheTest base(&root);
                base.AddCoin(out, Coin(coin), true);
                CCoinsViewCacheTest cache(&base);
                BOOST_REQUIRE(!cache.AccessCoin(out).IsSpent());
                BOOST_REQUIRE_EQUAL(cache.map().at(out).flags, 0);
                Coin moved;
                BOOST_CHECK(cache.SpendCoin(out, fMoveOut ? &moved : nullptr));
                CheckSpentEntry(cache, out);
                if (fMoveOut) CheckSameCoin(moved, coin);
                BOOST_CHECK(cache.Flush());
                base.SelfTest();
                BOOST_CHECK(base.AccessCoin(out).IsSpent());
            }
            // A fresh entry is erased
            {
                CCoinsView root;
                CCoinsViewCacheTest cache(&root);
                cache.AddCoin(out, Coin(coin), false);
                BOOST_REQUIRE_EQUAL(cache.map().at(out).flags, DIRTY | FRESH);
                Coin moved;
                BOOST_CHECK(cache.SpendCoin(out, fMoveOut ? &moved : nullptr));
                BOOST_CHECK_EQUAL(cache.map().count(out), 0U);
                cache.SelfTest();
                if (fMoveOut) CheckSameCoin(moved, coin);
            }
        }
        // A new coin for an entry that was spent while not fresh; a copy of a coin holds exactly its script
        {
            CCoinsView root;
            CCoinsViewCacheTest cache(&root);
            cache.AddCoin(out, Coin(coin), true);
            BOOST_CHECK(cache.SpendCoin(out));
            const Coin added = ZeroScriptCoin(40);
            const Coin copy(added);
            cache.AddCoin(out, Coin(added), false);
            cache.SelfTest();
            BOOST_CHECK_EQUAL(cache.map().at(out).coin.DynamicMemoryUsage(), copy.DynamicMemoryUsage());
        }
    }

    // An empty script
    CCoinsView root;
    CCoinsViewCacheTest cache(&root);
    cache.AddCoin(out, ZeroScriptCoin(0), true);
    BOOST_CHECK(cache.SpendCoin(out));
    CheckSpentEntry(cache, out);
}

BOOST_AUTO_TEST_CASE(cleared_coin_memory)
{
    for (size_t n : {40, 100}) {
        Coin coin = ZeroScriptCoin(n);
        BOOST_REQUIRE(coin.DynamicMemoryUsage() > 0);
        coin.Clear();
        BOOST_CHECK(coin.IsSpent());
        BOOST_CHECK_EQUAL(coin.DynamicMemoryUsage(), 0U);
    }
}

void CheckAddCoinBase(CAmount base_value, CAmount cache_value, CAmount modify_value, CAmount expected_value, char cache_flags, char expected_flags, bool coinbase)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);

    CAmount result_value;
    char result_flags;
    try {
        CTxOut output;
        output.nValue = modify_value;
        ::int64_t nTime = GetTime();
        test.cache.AddCoin(OUTPOINT, Coin(std::move(output), 1, coinbase, false, nTime), coinbase);
        test.cache.SelfTest();
        GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    } catch (std::logic_error& e) {
        result_value = FAIL;
        result_flags = NO_ENTRY;
    }

    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

// Simple wrapper for CheckAddCoinBase function above that loops through
// different possible base_values, making sure each one gives the same results.
// This wrapper lets the coins_add test below be shorter and less repetitive,
// while still verifying that the CoinsViewCache::AddCoin implementation
// ignores base values.
template <typename... Args>
void CheckAddCoin(Args&&... args)
{
    for (CAmount base_value : {ABSENT, PRUNED, VALUE1})
        CheckAddCoinBase(base_value, std::forward<Args>(args)...);
}

BOOST_AUTO_TEST_CASE(ccoins_add)
{
    /* Check AddCoin behavior, requesting a new coin from a cache view,
     * writing a modification to the coin, and then checking the resulting
     * entry in the cache after the modification. Verify behavior with the
     * with the AddCoin potential_overwrite argument set to false, and to true.
     *
     *           Cache   Write   Result  Cache        Result       potential_overwrite
     *           Value   Value   Value   Flags        Flags
     */
    CheckAddCoin(ABSENT, VALUE3, VALUE3, NO_ENTRY   , DIRTY|FRESH, false);
    CheckAddCoin(ABSENT, VALUE3, VALUE3, NO_ENTRY   , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, 0          , DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, 0          , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY      , DIRTY      , false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY      , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , 0          , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, 0          , DIRTY      , true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , FRESH      , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , DIRTY      , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, DIRTY      , DIRTY      , true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , DIRTY|FRESH, NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, true );
}

void CheckWriteCoins(CAmount parent_value, CAmount child_value, CAmount expected_value, char parent_flags, char child_flags, char expected_flags)
{
    SingleEntryCacheTest test(ABSENT, parent_value, parent_flags);

    CAmount result_value;
    char result_flags;
    try {
        WriteCoinsViewEntry(test.cache, child_value, child_flags);
        test.cache.SelfTest();
        GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    } catch (std::logic_error& e) {
        result_value = FAIL;
        result_flags = NO_ENTRY;
    }

    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

BOOST_AUTO_TEST_CASE(ccoins_write)
{
    /* Check BatchWrite behavior, flushing one entry from a child cache to a
     * parent cache, and checking the resulting entry in the parent cache
     * after the write.
     *
     *              Parent  Child   Result  Parent       Child        Result
     *              Value   Value   Value   Flags        Flags        Flags
     */
    CheckWriteCoins(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   , NO_ENTRY   );
    CheckWriteCoins(ABSENT, PRUNED, PRUNED, NO_ENTRY   , DIRTY      , DIRTY      );
    CheckWriteCoins(ABSENT, PRUNED, ABSENT, NO_ENTRY   , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(ABSENT, VALUE2, VALUE2, NO_ENTRY   , DIRTY      , DIRTY      );
    CheckWriteCoins(ABSENT, VALUE2, VALUE2, NO_ENTRY   , DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, 0          , NO_ENTRY   , 0          );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, FRESH      , NO_ENTRY   , FRESH      );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, DIRTY      , NO_ENTRY   , DIRTY      );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, DIRTY|FRESH, NO_ENTRY   , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, FRESH      , DIRTY      , NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, DIRTY      , NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, 0          , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, FRESH      , DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, FRESH      , DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, 0          , NO_ENTRY   , 0          );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, FRESH      , NO_ENTRY   , FRESH      );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, DIRTY      , NO_ENTRY   , DIRTY      );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, DIRTY|FRESH, NO_ENTRY   , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, PRUNED, PRUNED, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , 0          , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, ABSENT, FRESH      , DIRTY      , NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , DIRTY      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, ABSENT, DIRTY|FRESH, DIRTY      , NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , 0          , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, FRESH      , DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , DIRTY      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, DIRTY|FRESH, DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );

    // The checks above omit cases where the child flags are not DIRTY, since
    // they would be too repetitive (the parent cache is never updated in these
    // cases). The loop below covers these cases and makes sure the parent cache
    // is always left unchanged.
    for (CAmount parent_value : {ABSENT, PRUNED, VALUE1})
        for (CAmount child_value : {ABSENT, PRUNED, VALUE2})
            for (char parent_flags : parent_value == ABSENT ? ABSENT_FLAGS : FLAGS)
                for (char child_flags : child_value == ABSENT ? ABSENT_FLAGS : CLEAN_FLAGS)
                    CheckWriteCoins(parent_value, child_value, parent_value, parent_flags, child_flags, parent_flags);
}

BOOST_AUTO_TEST_SUITE_END()
