// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2024 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "validationinterface.h"

#include "init.h"
#include "primitives/block.h"
#include "scheduler.h"
#include "sync.h"
#include "util.h"

#include <list>
#include <atomic>
#include <tuple>
#include <unordered_map>
#include <utility>

#include <boost/signals2/signal.hpp>

/** The connections made by one RegisterValidationInterface call; destroying them disconnects the slots */
struct ValidationInterfaceConnections {
    boost::signals2::scoped_connection UpdatedBlockTip;
    boost::signals2::scoped_connection TransactionAddedToMempool;
    boost::signals2::scoped_connection BlockConnected;
    boost::signals2::scoped_connection BlockDisconnected;
    boost::signals2::scoped_connection SetBestChain;
    boost::signals2::scoped_connection Inventory;
    boost::signals2::scoped_connection Broadcast;
    boost::signals2::scoped_connection BlockChecked;
    boost::signals2::scoped_connection NewPoWValidBlock;
};

struct MainSignalsInstance {
    boost::signals2::signal<void (const CBlockIndex *, const CBlockIndex *, bool fInitialDownload)> UpdatedBlockTip;
    boost::signals2::signal<void (const CTransactionRef &)> TransactionAddedToMempool;
    boost::signals2::signal<void (const std::shared_ptr<const CBlock> &, const CBlockIndex *pindex, const std::vector<CTransactionRef>&)> BlockConnected;
    boost::signals2::signal<void (const std::shared_ptr<const CBlock> &)> BlockDisconnected;
    boost::signals2::signal<void (const CBlockLocator &)> SetBestChain;
    boost::signals2::signal<void (const uint256 &)> Inventory;
    boost::signals2::signal<void (int64_t nBestBlockTime, CConnman* connman)> Broadcast;
    boost::signals2::signal<void (const CBlock&, const CValidationState&)> BlockChecked;
    boost::signals2::signal<void (const CBlockIndex *, const std::shared_ptr<const CBlock>&)> NewPoWValidBlock;

    // We are not allowed to assume the scheduler only runs in one thread,
    // but must ensure all callbacks happen in-order, so we end up creating
    // our own queue here :(
    SingleThreadedSchedulerClient m_schedulerClient;

    /** Guards the map of connections; RegisterValidationInterface and
     * UnregisterValidationInterface can be called from several threads. */
    CCriticalSection cs_connMainSignals;
    /** One entry per RegisterValidationInterface call. Declared after the
     * signals, so its connections are destroyed before them. */
    std::unordered_multimap<CValidationInterface*, ValidationInterfaceConnections> m_connMainSignals GUARDED_BY(cs_connMainSignals);

    MainSignalsInstance(CScheduler *pscheduler) : m_schedulerClient(pscheduler) {}
};

static CMainSignals g_signals;

void CMainSignals::RegisterBackgroundSignalScheduler(CScheduler& scheduler) {
    assert(!m_internals);
    m_internals.reset(new MainSignalsInstance(&scheduler));
}

void CMainSignals::UnregisterBackgroundSignalScheduler() {
    m_internals.reset(nullptr);
}

void CMainSignals::FlushBackgroundCallbacks() {
    if (!m_internals) return;
    m_internals->m_schedulerClient.EmptyQueue();
}

CMainSignals& GetMainSignals()
{
    return g_signals;
}

void RegisterValidationInterface(CValidationInterface* pwalletIn) {
    MainSignalsInstance& internals = *g_signals.m_internals;
    LOCK(internals.cs_connMainSignals);
    // A pointer registered again gets a second set of connections.
    ValidationInterfaceConnections& conns = internals.m_connMainSignals.emplace(std::piecewise_construct,
        std::forward_as_tuple(pwalletIn), std::forward_as_tuple())->second;
    conns.UpdatedBlockTip = internals.UpdatedBlockTip.connect([pwalletIn](const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) {
        pwalletIn->UpdatedBlockTip(pindexNew, pindexFork, fInitialDownload);
    });
    conns.TransactionAddedToMempool = internals.TransactionAddedToMempool.connect([pwalletIn](const CTransactionRef& ptx) {
        pwalletIn->TransactionAddedToMempool(ptx);
    });
    conns.BlockConnected = internals.BlockConnected.connect([pwalletIn](const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex, const std::vector<CTransactionRef>& vtxConflicted) {
        pwalletIn->BlockConnected(pblock, pindex, vtxConflicted);
    });
    conns.BlockDisconnected = internals.BlockDisconnected.connect([pwalletIn](const std::shared_ptr<const CBlock>& pblock) {
        pwalletIn->BlockDisconnected(pblock);
    });
    conns.SetBestChain = internals.SetBestChain.connect([pwalletIn](const CBlockLocator& locator) {
        pwalletIn->SetBestChain(locator);
    });
    conns.Inventory = internals.Inventory.connect([pwalletIn](const uint256& hash) {
        pwalletIn->Inventory(hash);
    });
    conns.Broadcast = internals.Broadcast.connect([pwalletIn](int64_t nBestBlockTime, CConnman* connman) {
        pwalletIn->ResendWalletTransactions(nBestBlockTime, connman);
    });
    conns.BlockChecked = internals.BlockChecked.connect([pwalletIn](const CBlock& block, const CValidationState& state) {
        pwalletIn->BlockChecked(block, state);
    });
    conns.NewPoWValidBlock = internals.NewPoWValidBlock.connect([pwalletIn](const CBlockIndex* pindex, const std::shared_ptr<const CBlock>& pblock) {
        pwalletIn->NewPoWValidBlock(pindex, pblock);
    });
}

void UnregisterValidationInterface(CValidationInterface* pwalletIn) {
    if (!g_signals.m_internals) return;
    MainSignalsInstance& internals = *g_signals.m_internals;
    LOCK(internals.cs_connMainSignals);
    // Erases every set of connections of the pointer; an unknown pointer has none.
    internals.m_connMainSignals.erase(pwalletIn);
}

void UnregisterAllValidationInterfaces() {
    if (!g_signals.m_internals) return;
    LOCK(g_signals.m_internals->cs_connMainSignals);
    g_signals.m_internals->BlockChecked.disconnect_all_slots();
    g_signals.m_internals->Broadcast.disconnect_all_slots();
    g_signals.m_internals->Inventory.disconnect_all_slots();
    g_signals.m_internals->SetBestChain.disconnect_all_slots();
    g_signals.m_internals->TransactionAddedToMempool.disconnect_all_slots();
    g_signals.m_internals->BlockConnected.disconnect_all_slots();
    g_signals.m_internals->BlockDisconnected.disconnect_all_slots();
    g_signals.m_internals->UpdatedBlockTip.disconnect_all_slots();
    g_signals.m_internals->NewPoWValidBlock.disconnect_all_slots();
    g_signals.m_internals->m_connMainSignals.clear();
}

void CMainSignals::UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) {
    m_internals->UpdatedBlockTip(pindexNew, pindexFork, fInitialDownload);
}

void CMainSignals::TransactionAddedToMempool(const CTransactionRef &ptx) {
    m_internals->TransactionAddedToMempool(ptx);
}

void CMainSignals::BlockConnected(const std::shared_ptr<const CBlock> &pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
    m_internals->BlockConnected(pblock, pindex, vtxConflicted);
}

void CMainSignals::BlockDisconnected(const std::shared_ptr<const CBlock> &pblock) {
    m_internals->BlockDisconnected(pblock);
}

void CMainSignals::SetBestChain(const CBlockLocator &locator) {
    m_internals->SetBestChain(locator);
}

void CMainSignals::Inventory(const uint256 &hash) {
    m_internals->Inventory(hash);
}

void CMainSignals::Broadcast(int64_t nBestBlockTime, CConnman* connman) {
    m_internals->Broadcast(nBestBlockTime, connman);
}

void CMainSignals::BlockChecked(const CBlock& block, const CValidationState& state) {
    m_internals->BlockChecked(block, state);
}

void CMainSignals::NewPoWValidBlock(const CBlockIndex *pindex, const std::shared_ptr<const CBlock> &block) {
    m_internals->NewPoWValidBlock(pindex, block);
}
