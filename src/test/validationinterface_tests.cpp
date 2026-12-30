// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// RegisterValidationInterface, UnregisterValidationInterface and
// UnregisterAllValidationInterfaces with interfaces that count the calls of
// each of their nine methods. The signals are fired on the test thread through
// GetMainSignals(); each signal calls its slots before it returns.

#include "consensus/validation.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "scheduler.h"
#include "uint256.h"
#include "validationinterface.h"

#include "test/test_bitcoin.h"

#include <array>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

/** The nine methods of CValidationInterface, in the order of the counters */
enum Method {
    UPDATED_BLOCK_TIP,
    TRANSACTION_ADDED_TO_MEMPOOL,
    BLOCK_CONNECTED,
    BLOCK_DISCONNECTED,
    SET_BEST_CHAIN,
    INVENTORY,
    RESEND_WALLET_TRANSACTIONS,
    BLOCK_CHECKED,
    NEW_POW_VALID_BLOCK,
    METHOD_COUNT
};

const char* const METHOD_NAMES[METHOD_COUNT] = {
    "UpdatedBlockTip", "TransactionAddedToMempool", "BlockConnected", "BlockDisconnected", "SetBestChain",
    "Inventory", "ResendWalletTransactions", "BlockChecked", "NewPoWValidBlock"};

typedef std::array<int, METHOD_COUNT> Counts;

/** Counts the calls of each of its nine methods */
struct CountingInterface final : public CValidationInterface {
    Counts counts{};

    void UpdatedBlockTip(const CBlockIndex*, const CBlockIndex*, bool) override { ++counts[UPDATED_BLOCK_TIP]; }
    void TransactionAddedToMempool(const CTransactionRef&) override { ++counts[TRANSACTION_ADDED_TO_MEMPOOL]; }
    void BlockConnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*, const std::vector<CTransactionRef>&) override
    {
        ++counts[BLOCK_CONNECTED];
    }
    void BlockDisconnected(const std::shared_ptr<const CBlock>&) override { ++counts[BLOCK_DISCONNECTED]; }
    void SetBestChain(const CBlockLocator&) override { ++counts[SET_BEST_CHAIN]; }
    void Inventory(const uint256&) override { ++counts[INVENTORY]; }
    void ResendWalletTransactions(int64_t, CConnman*) override { ++counts[RESEND_WALLET_TRANSACTIONS]; }
    void BlockChecked(const CBlock&, const CValidationState&) override { ++counts[BLOCK_CHECKED]; }
    void NewPoWValidBlock(const CBlockIndex*, const std::shared_ptr<const CBlock>&) override { ++counts[NEW_POW_VALID_BLOCK]; }

    /** Returns the counts since the last call and sets them to 0 */
    Counts Take()
    {
        Counts taken = counts;
        counts.fill(0);
        return taken;
    }
};

/** Fires each of the nine signals once */
void FireAll()
{
    CMainSignals& signals = GetMainSignals();
    const std::shared_ptr<const CBlock> block = std::make_shared<const CBlock>();
    signals.UpdatedBlockTip(nullptr, nullptr, false);
    signals.TransactionAddedToMempool(MakeTransactionRef());
    signals.BlockConnected(block, nullptr, std::vector<CTransactionRef>());
    signals.BlockDisconnected(block);
    signals.SetBestChain(CBlockLocator());
    signals.Inventory(uint256());
    signals.Broadcast(0, nullptr);
    signals.BlockChecked(*block, CValidationState());
    signals.NewPoWValidBlock(nullptr, block);
}

/** Checks that each method was called n times since the last Take() */
void CheckEach(CountingInterface& listener, int n, const std::string& who)
{
    const Counts counts = listener.Take();
    for (int m = 0; m < METHOD_COUNT; ++m) {
        BOOST_CHECK_MESSAGE(counts[m] == n, who << ": " << METHOD_NAMES[m] << " called " << counts[m] << " times, expected " << n);
    }
}

/** Gives the main signals an instance of their own for the case and takes it
 * away again at the end, after unregistering every interface */
struct SignalsSetup : public BasicTestingSetup {
    CScheduler scheduler;
    SignalsSetup() { GetMainSignals().RegisterBackgroundSignalScheduler(scheduler); }
    ~SignalsSetup()
    {
        UnregisterAllValidationInterfaces();
        GetMainSignals().FlushBackgroundCallbacks();
        GetMainSignals().UnregisterBackgroundSignalScheduler();
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(validationinterface_tests, SignalsSetup)

BOOST_AUTO_TEST_CASE(registered_interface_gets_each_signal)
{
    CountingInterface listener;
    FireAll();
    CheckEach(listener, 0, "before registering");

    RegisterValidationInterface(&listener);
    FireAll();
    CheckEach(listener, 1, "registered");
}

BOOST_AUTO_TEST_CASE(unregistered_interface_gets_no_signal)
{
    CountingInterface listener;
    RegisterValidationInterface(&listener);
    UnregisterValidationInterface(&listener);
    FireAll();
    CheckEach(listener, 0, "unregistered");
}

BOOST_AUTO_TEST_CASE(unregistering_an_unknown_interface_changes_nothing)
{
    CountingInterface registered, unknown;
    BOOST_CHECK_NO_THROW(UnregisterValidationInterface(&unknown));

    RegisterValidationInterface(&registered);
    BOOST_CHECK_NO_THROW(UnregisterValidationInterface(&unknown));
    FireAll();
    CheckEach(registered, 1, "registered");
    CheckEach(unknown, 0, "never registered");
}

BOOST_AUTO_TEST_CASE(unregistering_one_leaves_the_other)
{
    CountingInterface first, second;
    RegisterValidationInterface(&first);
    RegisterValidationInterface(&second);
    FireAll();
    CheckEach(first, 1, "first");
    CheckEach(second, 1, "second");

    UnregisterValidationInterface(&first);
    FireAll();
    CheckEach(first, 0, "first, unregistered");
    CheckEach(second, 1, "second, still registered");
}

BOOST_AUTO_TEST_CASE(registered_twice_gets_two_calls_until_unregistered)
{
    CountingInterface listener;
    RegisterValidationInterface(&listener);
    RegisterValidationInterface(&listener);
    FireAll();
    CheckEach(listener, 2, "registered twice");

    UnregisterValidationInterface(&listener);
    FireAll();
    CheckEach(listener, 0, "registered twice, unregistered once");
}

BOOST_AUTO_TEST_CASE(unregister_all_then_register_again)
{
    CountingInterface first, second;
    RegisterValidationInterface(&first);
    RegisterValidationInterface(&second);
    UnregisterAllValidationInterfaces();
    FireAll();
    CheckEach(first, 0, "first, after unregistering all");
    CheckEach(second, 0, "second, after unregistering all");

    RegisterValidationInterface(&first);
    FireAll();
    CheckEach(first, 1, "first, registered again");
    CheckEach(second, 0, "second, not registered again");
}

BOOST_AUTO_TEST_CASE(register_unregister_register)
{
    CountingInterface listener;
    RegisterValidationInterface(&listener);
    UnregisterValidationInterface(&listener);
    RegisterValidationInterface(&listener);
    FireAll();
    CheckEach(listener, 1, "registered again");
}

BOOST_AUTO_TEST_CASE(register_and_unregister_on_several_threads)
{
    // Each thread registers and unregisters its own interface again and
    // again; no signal is fired until every thread has been joined.
    const int THREADS = 4;
    const int ROUNDS = 1000;
    std::vector<CountingInterface> listeners(THREADS);
    std::vector<std::thread> threads;
    for (int t = 0; t < THREADS; ++t) {
        CountingInterface* listener = &listeners[t];
        threads.emplace_back([listener] {
            for (int i = 0; i < ROUNDS; ++i) {
                RegisterValidationInterface(listener);
                UnregisterValidationInterface(listener);
            }
        });
    }
    for (std::thread& thread : threads) {
        thread.join();
    }
    FireAll();
    for (int t = 0; t < THREADS; ++t) {
        CheckEach(listeners[t], 0, "thread " + std::to_string(t) + ", unregistered");
    }

    RegisterValidationInterface(&listeners[0]);
    FireAll();
    CheckEach(listeners[0], 1, "thread 0, registered again");
    for (int t = 1; t < THREADS; ++t) {
        CheckEach(listeners[t], 0, "thread " + std::to_string(t) + ", unregistered");
    }
}

/* Without a registered scheduler there is nothing to unregister or to flush: the calls return */
BOOST_FIXTURE_TEST_CASE(calls_without_scheduler, BasicTestingSetup)
{
    CountingInterface listener;
    UnregisterValidationInterface(&listener);
    UnregisterAllValidationInterfaces();
    GetMainSignals().FlushBackgroundCallbacks();
    CheckEach(listener, 0, "without a scheduler");
}

BOOST_AUTO_TEST_SUITE_END()
