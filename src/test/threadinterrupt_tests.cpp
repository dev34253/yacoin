// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "threadinterrupt.h"

#include "test/test_bitcoin.h"

#include <chrono>
#include <cstddef>
#include <new>
#include <thread>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(threadinterrupt_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(starts_not_interrupted)
{
    alignas(CThreadInterrupt) unsigned char memory[sizeof(CThreadInterrupt)];
    // The compiler may not leave out writes through a pointer to volatile.
    volatile unsigned char* const bytes = memory;
    for (size_t i = 0; i < sizeof(memory); ++i) {
        bytes[i] = 1;
    }
    // Without parentheses after the class name, which would let the memory be zeroed first.
    CThreadInterrupt* const interrupt = new (memory) CThreadInterrupt;
    const bool interrupted = bool(*interrupt);
    interrupt->~CThreadInterrupt();
    BOOST_CHECK(!interrupted);
}

BOOST_AUTO_TEST_CASE(interrupt_and_reset)
{
    CThreadInterrupt interrupt;
    interrupt();
    BOOST_CHECK(bool(interrupt));
    interrupt();
    BOOST_CHECK(bool(interrupt));
    interrupt.reset();
    BOOST_CHECK(!bool(interrupt));
}

BOOST_AUTO_TEST_CASE(sleep_for_result)
{
    CThreadInterrupt interrupt;
    interrupt.reset();
    // A sleep that lasts its whole time returns true.
    BOOST_CHECK(interrupt.sleep_for(std::chrono::milliseconds(5)));

    // After an interrupt every sleep ends at once with false.
    interrupt();
    const auto start = std::chrono::steady_clock::now();
    BOOST_CHECK(!interrupt.sleep_for(std::chrono::milliseconds(60000)));
    BOOST_CHECK(!interrupt.sleep_for(std::chrono::seconds(60)));
    BOOST_CHECK(!interrupt.sleep_for(std::chrono::minutes(1)));
    BOOST_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(30));

    interrupt.reset();
    BOOST_CHECK(interrupt.sleep_for(std::chrono::milliseconds(5)));
}

BOOST_AUTO_TEST_CASE(interrupt_ends_sleep_of_other_thread)
{
    CThreadInterrupt interrupt;
    interrupt.reset();
    bool whole_time = true;
    const auto start = std::chrono::steady_clock::now();
    std::thread sleeper([&] { whole_time = interrupt.sleep_for(std::chrono::minutes(1)); });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    interrupt();
    sleeper.join();
    BOOST_CHECK(!whole_time);
    BOOST_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(30));
}

BOOST_AUTO_TEST_SUITE_END()
