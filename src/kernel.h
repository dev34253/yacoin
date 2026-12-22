// Copyright (c) 2012-2013 The PPCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef PPCOIN_KERNEL_H
#define PPCOIN_KERNEL_H

#include "main.h"
#include "wallet/wallet.h"

extern bool fCoinsDataActual;

struct PosMiningStuff {
    uint256 hashBlockFrom;
    ::uint64_t nStakeModifier;
    int nStakeModifierHeight;
    ::int64_t nStakeModifierTime;
};
// MODIFIER_INTERVAL_RATIO:
// ratio of group interval length between the last group and the first group
static const int MODIFIER_INTERVAL_RATIO = 3;

// Whether the given block is subject to new modifier protocol
bool IsFixedModifierInterval(unsigned int nTimeBlock);

// Compute the hash modifier for proof-of-stake
bool ComputeNextStakeModifier(
                              const CBlockIndex* pindexCurrent, 
                              ::uint64_t& nStakeModifier, 
                              bool& fGeneratedStakeModifier
                             );

// Check whether stake kernel meets hash target
// Sets hashProofOfStake on success return
bool CheckStakeKernelHash(unsigned int nBits, CBlockIndex* pindexPrev,
                          const CBlockHeader& blockFrom,
                          ::uint32_t nTxPrevOffset, const CTransaction& txPrev,
                          const COutPoint& prevout, ::uint32_t nTimeTx,
                          uint256& hashProofOfStake,
                          uint256& targetProofOfStake,
                          bool fPrintProofOfStake = false);

// Check kernel hash target and coinstake signature
// Sets hashProofOfStake on success return
bool CheckProofOfStake(CValidationState &state, CBlockIndex* pindexPrev, const CTransaction& tx, unsigned int nBits, uint256& hashProofOfStake, uint256& targetProofOfStake);

// Get stake modifier checksum
::uint32_t GetStakeModifierChecksum(const CBlockIndex* pindex);

// Check stake modifier hard checkpoints
bool CheckStakeModifierCheckpoints(int nHeight, ::uint32_t nStakeModifierChecksum);

// Get time weight using supplied timestamps
::int64_t GetWeight(::int64_t nIntervalBeginning, ::int64_t nIntervalEnd);

// Get the proof-of-stake kernel hash
uint256 GetProofOfStakeHash(::uint64_t nStakeModifier, ::uint32_t nTimeBlockFrom, ::uint32_t nTxPrevOffset, ::uint32_t nTxPrevTime, ::uint32_t nPrevoutn, ::uint32_t nTimeTx, ::uint64_t nCoinDayWeight);

#endif // PPCOIN_KERNEL_H
