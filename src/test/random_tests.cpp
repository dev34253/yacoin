// Copyright (c) 2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "random.h"

#include "test/test_bitcoin.h"
#include "uint256.h"
#include "utilstrencodings.h"

#include <string.h>

#include <algorithm>
#include <limits>
#include <random>
#include <type_traits>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(random_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(osrandom_tests)
{
    BOOST_CHECK(Random_SanityCheck());
}

BOOST_AUTO_TEST_CASE(seed_sleep_then_strong_random)
{
    // RandAddSeedSleep (which an idle scheduler thread calls) adds to the
    // state GetStrongRandBytes draws from; later draws still differ.
    RandAddSeedSleep();
    unsigned char a[32], b[32];
    GetStrongRandBytes(a, sizeof(a));
    GetStrongRandBytes(b, sizeof(b));
    BOOST_CHECK(memcmp(a, b, sizeof(a)) != 0);
    BOOST_CHECK(GetRandHash() != GetRandHash());
}

BOOST_AUTO_TEST_CASE(fastrandom_tests)
{
    // Check that deterministic FastRandomContexts are deterministic
    FastRandomContext ctx1(true);
    FastRandomContext ctx2(true);

    BOOST_CHECK_EQUAL(ctx1.rand32(), ctx2.rand32());
    BOOST_CHECK_EQUAL(ctx1.rand32(), ctx2.rand32());
    BOOST_CHECK_EQUAL(ctx1.rand64(), ctx2.rand64());
    BOOST_CHECK_EQUAL(ctx1.randbits(3), ctx2.randbits(3));
    BOOST_CHECK(ctx1.randbytes(17) == ctx2.randbytes(17));
    BOOST_CHECK(ctx1.rand256() == ctx2.rand256());
    BOOST_CHECK_EQUAL(ctx1.randbits(7), ctx2.randbits(7));
    BOOST_CHECK(ctx1.randbytes(128) == ctx2.randbytes(128));
    BOOST_CHECK_EQUAL(ctx1.rand32(), ctx2.rand32());
    BOOST_CHECK_EQUAL(ctx1.randbits(3), ctx2.randbits(3));
    BOOST_CHECK(ctx1.rand256() == ctx2.rand256());
    BOOST_CHECK(ctx1.randbytes(50) == ctx2.randbytes(50));

    // Check that a nondeterministic ones are not
    FastRandomContext ctx3;
    FastRandomContext ctx4;
    BOOST_CHECK(ctx3.rand64() != ctx4.rand64()); // extremely unlikely to be equal
    BOOST_CHECK(ctx3.rand256() != ctx4.rand256());
    BOOST_CHECK(ctx3.randbytes(7) != ctx4.randbytes(7));
}

BOOST_AUTO_TEST_CASE(fastrandom_randbytes)
{
    // As the first call on a new context, randbytes gives each context other bytes
    {
        FastRandomContext ctx1;
        FastRandomContext ctx2;
        BOOST_CHECK(ctx1.randbytes(32) != ctx2.randbytes(32));
        BOOST_CHECK(ctx1.randbytes(32) != ctx2.randbytes(32));
        BOOST_CHECK(ctx1.rand256() != ctx2.rand256());
    }
    // also after a call for no bytes
    {
        FastRandomContext ctx1;
        FastRandomContext ctx2;
        BOOST_CHECK(ctx1.randbytes(0).empty());
        BOOST_CHECK(ctx2.randbytes(0).empty());
        BOOST_CHECK(ctx1.randbytes(32) != ctx2.randbytes(32));
    }

    // The sequence of a deterministic context
    FastRandomContext deterministic(true);
    BOOST_CHECK(deterministic.randbytes(0).empty());
    BOOST_CHECK_EQUAL(HexStr(deterministic.randbytes(17)), "76b8e0ada0f13d90405d6ae55386bd28bd");
    BOOST_CHECK_EQUAL(HexStr(deterministic.randbytes(8)), "9f07e7be5551387a");

    // and of one with a seed
    const uint256 seed(ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    FastRandomContext seeded(seed);
    BOOST_CHECK_EQUAL(HexStr(seeded.randbytes(17)), "39fd2b7dd9c5196a8dbd0377b8dc4a498a");
    BOOST_CHECK_EQUAL(HexStr(seeded.randbytes(8)), "18b84231ade6a6d1");
}

BOOST_AUTO_TEST_CASE(fastrandom_randbits)
{
    FastRandomContext ctx1;
    FastRandomContext ctx2;
    for (int bits = 0; bits < 63; ++bits) {
        for (int j = 0; j < 1000; ++j) {
            uint64_t rangebits = ctx1.randbits(bits);
            BOOST_CHECK_EQUAL(rangebits >> bits, 0);
            uint64_t range = ((uint64_t)1) << bits | rangebits;
            uint64_t rand = ctx2.randrange(range);
            BOOST_CHECK(rand < range);
        }
    }
}

BOOST_AUTO_TEST_CASE(fastrandom_standard_generator)
{
    // The uniform random bit generator interface, with constant-expression limits
    static_assert(std::is_same<FastRandomContext::result_type, uint64_t>::value, "result_type is uint64_t");
    static_assert(FastRandomContext::min() == 0, "min() is 0");
    static_assert(FastRandomContext::max() == std::numeric_limits<uint64_t>::max(), "max() is the largest uint64_t");
    BOOST_CHECK_EQUAL(FastRandomContext::min(), uint64_t{0});
    BOOST_CHECK_EQUAL(FastRandomContext::max(), std::numeric_limits<uint64_t>::max());

    // operator() returns the same sequence as rand64() of a context with the same seed
    FastRandomContext gen(true);
    FastRandomContext ref(true);
    for (int i = 0; i < 1000; ++i) {
        const uint64_t value = gen();
        BOOST_CHECK(value >= FastRandomContext::min() && value <= FastRandomContext::max());
        BOOST_CHECK_EQUAL(value, ref.rand64());
    }

    // std::shuffle with a deterministic context returns a permutation of its input in another order
    std::vector<int> input(100);
    for (int i = 0; i < 100; ++i) {
        input[i] = i;
    }
    std::vector<int> shuffled = input;
    FastRandomContext shuffle_ctx(true);
    std::shuffle(shuffled.begin(), shuffled.end(), shuffle_ctx);
    BOOST_CHECK(shuffled != input);
    std::vector<int> sorted = shuffled;
    std::sort(sorted.begin(), sorted.end());
    BOOST_CHECK(sorted == input);

    // Two contexts with the same seed shuffle into the same order
    std::vector<int> shuffled_again = input;
    FastRandomContext shuffle_ctx2(true);
    std::shuffle(shuffled_again.begin(), shuffled_again.end(), shuffle_ctx2);
    BOOST_CHECK(shuffled_again == shuffled);

    // An empty vector stays empty; a vector of one element keeps it
    std::vector<int> empty;
    std::shuffle(empty.begin(), empty.end(), shuffle_ctx);
    BOOST_CHECK(empty.empty());
    std::vector<int> single{42};
    std::shuffle(single.begin(), single.end(), shuffle_ctx);
    BOOST_CHECK(single == std::vector<int>{42});

    // A standard distribution over a context stays within its bounds
    FastRandomContext ctx;
    std::uniform_int_distribution<int> distribution(3, 9);
    for (int i = 0; i < 100; ++i) {
        const int x = distribution(ctx);
        BOOST_CHECK(x >= 3 && x <= 9);
    }
}

BOOST_AUTO_TEST_SUITE_END()
