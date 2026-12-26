// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_PROCESSING_H
#define BITCOIN_NET_PROCESSING_H

#include "checkqueue.h"
#include "net.h"
#include "validationinterface.h"
#include <boost/array.hpp>
#include <boost/thread/thread.hpp>

/** Default for -maxorphantx, maximum number of orphan transactions kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100;
/** The maximum size for transactions we're willing to relay/mine */
static const unsigned int MAX_STANDARD_TX_SIZE = 100000;
/** Expiration time for orphan transactions in seconds */
static const int64_t ORPHAN_TX_EXPIRE_TIME = 20 * 60;
/** Minimum time between orphan transactions expire time checks in seconds */
static const int64_t ORPHAN_TX_EXPIRE_INTERVAL = 5 * 60;
/** Default number of orphan+recently-replaced txn to keep around for block reconstruction */
static const unsigned int DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN = 100;
static const unsigned int DEFAULT_BANSCORE_THRESHOLD = 100;
/** Protect at least this many outbound peers from disconnection due to slow/
 * behind headers chain.
 */
static constexpr int32_t MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT = 4;
/** Timeout for (unprotected) outbound peers to sync to our chainwork, in seconds */
static constexpr int64_t CHAIN_SYNC_TIMEOUT = 20 * 60; // 20 minutes
/** How frequently to check for stale tips, in seconds */
static constexpr int64_t STALE_CHECK_INTERVAL = 3 * 60; // 3 minutes
/** How frequently to check for extra outbound peers and disconnect, in seconds */
static constexpr int64_t EXTRA_PEER_CHECK_INTERVAL = 45;
/** Minimum time an outbound-peer-eviction candidate must be connected for, in order to evict, in seconds */
static constexpr int64_t MINIMUM_CONNECT_TIME = 30;

extern CCriticalSection cs_main;
extern boost::mutex mapHashmutex;
extern std::map<uint256, uint256> mapHash; // map of (SHA256-hash, chacha-hash)
extern int nHashCalcThreads;

class PeerLogicValidation final : public CValidationInterface, public NetEventsInterface
{
private:
    CConnman* const connman;

public:
    explicit PeerLogicValidation(CConnman* connman, CScheduler &scheduler);

    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexConnected, const std::vector<CTransactionRef>& vtxConflicted) override;
    void UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) override;
    void BlockChecked(const CBlock& block, const CValidationState& state) override;
    void NewPoWValidBlock(const CBlockIndex *pindex, const std::shared_ptr<const CBlock>& pblock) override;


    void InitializeNode(CNode* pnode) override;
    void FinalizeNode(NodeId nodeid, bool& fUpdateConnectionTime) override;
    /** Process protocol messages received from a given node */
    bool ProcessMessages(CNode* pfrom, std::atomic<bool>& interrupt) override;
    /**
    * Send queued protocol messages to be sent to a give node.
    *
    * @param[in]   pto             The node which we are sending messages to.
    * @param[in]   interrupt       Interrupt condition for processing threads
    * @return                      True if there is more work to be done
    */
    bool SendMessages(CNode* pto, std::atomic<bool>& interrupt) override;

    void ConsiderEviction(CNode *pto, int64_t time_in_seconds);
    void CheckForStaleTipAndEvictPeers();
    void EvictExtraOutboundPeers(int64_t time_in_seconds);

private:
    int64_t m_stale_tip_check_time; //! Next time to check for stale tip
};

struct CNodeStateStats {
    int nMisbehavior;
    int nSyncHeight;
    int nCommonHeight;
    std::vector<int> vHeightInFlight;
};

class CBlockHeader;
/** Closure representing one block hash calculation
 *  Note that this stores pointer to the block*/
class CHashCalculation
{
private:
    CBlockHeader *pBlock;
    CNode* pNode;

public:
    CHashCalculation() : pBlock(nullptr), pNode(nullptr) {}
    CHashCalculation(CBlockHeader* pBlock, CNode* pNode) :
        pBlock(pBlock), pNode(pNode) { }

    bool operator()();
    void swap(CHashCalculation &check) {
        std::swap(pBlock, check.pBlock);
        std::swap(pNode, check.pNode);
    }
};

/** Closure representing one block hash calculation of a block file import: computes the
 *  block's hash, which the block keeps. Note that this stores pointer to the block */
class CImportHashCalculation
{
private:
    CBlockHeader* pBlock;

public:
    CImportHashCalculation() : pBlock(nullptr) {}
    explicit CImportHashCalculation(CBlockHeader* pBlockIn) : pBlock(pBlockIn) {}

    bool operator()();
    void swap(CImportHashCalculation& check) { std::swap(pBlock, check.pBlock); }
};

/** Hash workers of one block file import: a queue of their own and nThreads - 1 worker
 *  threads, started by the constructor and interrupted and joined when the object is
 *  destroyed. If a thread cannot be started, the workers started so far are kept. */
class CImportHashWorkers
{
public:
    explicit CImportHashWorkers(int nThreads);
    CImportHashWorkers(const CImportHashWorkers&) = delete;
    CImportHashWorkers& operator=(const CImportHashWorkers&) = delete;

    /** Number of worker threads */
    unsigned int Workers() const;
    /** Computes the hash of every block in vBlocks on the worker threads and the calling
     *  thread; returns when all are done, with the number of hashes queued */
    unsigned int Hash(const std::vector<CBlockHeader*>& vBlocks);

private:
    /** Interrupts and joins its threads when destroyed, also during stack unwinding */
    struct ThreadJoiner {
        boost::thread_group group;
        ~ThreadJoiner();
    };

    CCheckQueue<CImportHashCalculation> m_queue;
    //! Declared after m_queue, so the threads have ended before the queue is destroyed
    ThreadJoiner m_threads;
};

/** Get statistics from node state */
bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats);
/** Increase a node's misbehavior score. */
void Misbehaving(NodeId nodeid, int howmuch);

// Run an instance of the hash calculation thread
void ThreadHashCalculation();

/* Wallet functions */
void RelayTransaction(const CTransaction& tx, CConnman* connman);

class CTransaction;
#endif // BITCOIN_NET_PROCESSING_H
