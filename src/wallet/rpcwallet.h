// Copyright (c) 2016 The Bitcoin Core developers
// Copyright (c) 2017-2025 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_WALLET_RPCWALLET_H
#define YACOIN_WALLET_RPCWALLET_H

#include "script/standard.h"

#include <optional>
#include <string>

class CRPCTable;
class CScript;
class CWallet;
class JSONRPCRequest;

void RegisterWalletRPCCommands(CRPCTable &t);

/**
 * Figures out what wallet, if any, to use for a JSONRPCRequest.
 *
 * @param[in] request JSONRPCRequest that wishes to access a wallet
 * @return nullptr if no wallet should be used, or a pointer to the CWallet
 */
CWallet *GetWalletForJSONRPCRequest(const JSONRPCRequest& request);

std::string HelpRequiringPassphrase(CWallet *);
void EnsureWalletIsUnlocked(CWallet *);
bool EnsureWalletIsAvailable(CWallet *, bool avoidException);

/** Throws when a script is too large to be spent as a P2SH redeem script. */
void EnsureRedeemScriptSize(const CScript& redeem_script);

/**
 * Makes dest a receiving address of the address book. The caller holds pwallet->cs_wallet.
 *
 * @param[in] label the label the call gives; without one an address that is in the address book keeps its own
 */
void SetReceivingAddress(CWallet* pwallet, const CTxDestination& dest, const std::optional<std::string>& label);

#endif //YACOIN_WALLET_RPCWALLET_H
