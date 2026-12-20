// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2025 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_CONSENSUS_PARAMS_H
#define YACOIN_CONSENSUS_PARAMS_H

#include "amount.h"
#include "uint256.h"
#include "bignum.h"
#include <map>
#include <string>

namespace Consensus {

/**
 * The consensus rules that activate at a block height: an index into
 * Params::nActivationHeight.
 */
enum ActivationRule
{
    ACTIVATION_HELIOPOLIS,
    ACTIVATION_CLTV,
    ACTIVATION_CSV,
    ACTIVATION_NEW_LOGIC,
    ACTIVATION_TOKENS,
    // NOTE: Also add new rules to the names of -testactivationheight in chainparams.cpp
    MAX_ACTIVATION_RULES
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
//    int nSubsidyHalvingInterval;
//    /** Block height and hash at which BIP34 becomes active */
//    int BIP34Height;
//    uint256 BIP34Hash;
//    /** Block height at which BIP66 becomes active */
//    int BIP66Height;
    /** Block height at which each rule of ActivationRule activates */
    int nActivationHeight[MAX_ACTIVATION_RULES];
    int ActivationHeight(ActivationRule rule) const { return nActivationHeight[rule]; }
    /** Proof of work parameters */
    CBigNum powLimit;
    int64_t initialMoneySupply;
    CBigNum initialHashTarget;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }

    /** Proof of stake stuff */
    int64_t nStakeMinAge;
    int64_t nStakeMaxAge;
    int64_t nModifierInterval;

    /** Token fee lock: the amount and its lock duration in blocks */
    CAmount nTokenFeeLockAmount;
    uint32_t nTokenFeeLockDuration;
};
} // namespace Consensus

#endif // YACOIN_CONSENSUS_PARAMS_H
