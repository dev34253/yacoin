// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The signature cache (script/sigcache.cpp): what a signature check stores and finds in it.
//
// script/sigcache.cpp is compiled here a second time under other names, with a base class that
// counts its signature checks: a check that the base class did not make was answered from the cache.

#include "key.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "random.h"
#include "script/interpreter.h"
#include "uint256.h"

#include "test/test_bitcoin.h"

#include <vector>

#include <boost/test/unit_test.hpp>

/** TransactionSignatureChecker that counts its signature checks */
class CountingSignatureChecker : public TransactionSignatureChecker
{
public:
    CountingSignatureChecker(const CTransaction* tx, unsigned int input) : TransactionSignatureChecker(tx, input) {}

    static int Checks() { return m_checks; }

protected:
    bool VerifySignature(const std::vector<unsigned char>& signature, const CPubKey& pubkey, const uint256& sighash) const override
    {
        ++m_checks;
        return TransactionSignatureChecker::VerifySignature(signature, pubkey, sighash);
    }

private:
    static inline int m_checks{0};
};

#define TransactionSignatureChecker CountingSignatureChecker
#define CachingTransactionSignatureChecker CountedCachingSignatureChecker
#define InitSignatureCache InitCountedSignatureCache
#include "script/sigcache.cpp"
#undef InitSignatureCache
#undef CachingTransactionSignatureChecker
#undef TransactionSignatureChecker

namespace
{

/** A hash with a valid signature, and a signature over another hash */
struct SignatureCacheSetup : public BasicTestingSetup {
    const CTransaction tx;
    const uint256 sighash{GetRandHash()};
    CPubKey pubkey;
    std::vector<unsigned char> vchSig;
    std::vector<unsigned char> vchOther;

    SignatureCacheSetup()
    {
        CKey key;
        key.MakeNewKey(true);
        pubkey = key.GetPubKey();
        BOOST_REQUIRE(key.Sign(sighash, vchSig));
        BOOST_REQUIRE(key.Sign(GetRandHash(), vchOther));
    }

    void CheckValid(bool store, int base_checks) const { Check(vchSig, store, true, base_checks); }
    void CheckInvalid(bool store) const { Check(vchOther, store, false, 1); }

    /** A check without storing adds no entry; a check with storing does; an invalid signature is
     * never stored. */
    void CheckStoreAndLookup() const
    {
        CheckValid(false, 1);
        CheckValid(false, 1);
        CheckValid(true, 1);
        CheckValid(true, 0);
        CheckValid(false, 0);
        CheckValid(true, 0);

        CheckInvalid(true);
        CheckInvalid(true);
        CheckInvalid(false);
    }

private:
    /** Checks the signature: the result, and how often the base class checked it */
    void Check(const std::vector<unsigned char>& signature, bool store, bool valid, int base_checks) const
    {
        const int before = CountingSignatureChecker::Checks();
        const CountedCachingSignatureChecker checker(&tx, 0, store);
        BOOST_CHECK_EQUAL(checker.VerifySignature(signature, pubkey, sighash), valid);
        BOOST_CHECK_EQUAL(CountingSignatureChecker::Checks() - before, base_checks);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(sigcache_tests, SignatureCacheSetup)

BOOST_AUTO_TEST_CASE(default_size)
{
    InitCountedSignatureCache();
    CheckStoreAndLookup();
}

/* -maxsigcachesize=0 gives the smallest cache, which holds two entries */
BOOST_AUTO_TEST_CASE(smallest_size)
{
    ArgGuard size("-maxsigcachesize", "0");
    InitCountedSignatureCache();
    CheckStoreAndLookup();
}

BOOST_AUTO_TEST_SUITE_END()
