// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_COINCONTROLPREVIEW_H
#define BITCOIN_QT_COINCONTROLPREVIEW_H

#include "amount.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <optional>

/** What coin control shows for the selected coins. */
struct CoinControlPreview {
    unsigned int m_bytes{0};
    CAmount m_fee{0};
    CAmount m_change{0};
    CAmount m_after_fee{0};
    //! How many units the fee can vary per input whose size is estimated wrong
    std::optional<double> m_fee_vary_per_input;
};

/**
 * Estimates fee and change for the selected coins.
 *
 * @param[in] amount        value of the selected coins
 * @param[in] pay_amount    sum of the amounts to pay, 0 if none is entered yet
 * @param[in] recipients    number of recipients
 * @param[in] bytes_inputs  estimated size of the selected coins as inputs, 0 without a selection
 * @param[in] subtract_fee  whether the fee is subtracted from the amounts to pay
 * @param[in] set_fee       the fee per 1000 bytes that the user set
 */
inline CoinControlPreview PreviewCoinControl(CAmount amount, CAmount pay_amount, unsigned int recipients, unsigned int bytes_inputs, bool subtract_fee, CAmount set_fee)
{
    CoinControlPreview preview;
    if (bytes_inputs > 0) {
        // Bytes
        preview.m_bytes = bytes_inputs + (std::max(recipients, 1u) + 1) * 34 + 10; // always assume +1 output for change here

        // in the subtract fee from amount case, we can tell if zero change already and subtract the bytes, so that fee calculation afterwards is accurate
        if (subtract_fee && amount - pay_amount == 0) preview.m_bytes -= 34;

        // Fee
        preview.m_fee = std::max<CAmount>(set_fee * (1 + int64_t(preview.m_bytes) / 1000), GetMinFee(preview.m_bytes));

        if (pay_amount > 0) {
            preview.m_change = amount - pay_amount;
            if (!subtract_fee) preview.m_change -= preview.m_fee;

            // Never create dust outputs; if we would, just add the dust to the fee.
            if (preview.m_change > 0 && preview.m_change < MIN_CHANGE && IsDust(CTxOut(preview.m_change, CScript()))) {
                preview.m_fee += preview.m_change;
                preview.m_change = 0;
                if (subtract_fee) preview.m_bytes -= 34; // we didn't detect lack of change above
            }

            if (preview.m_change == 0 && !subtract_fee) preview.m_bytes -= 34;
        }

        // after fee
        preview.m_after_fee = std::max<CAmount>(amount - preview.m_fee, 0);
    }
    // how many satoshis the estimated fee can vary per byte we guess wrong
    preview.m_fee_vary_per_input = double(preview.m_fee) / preview.m_bytes;
    return preview;
}

#endif // BITCOIN_QT_COINCONTROLPREVIEW_H
