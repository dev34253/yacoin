// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_COINCONTROLPREVIEW_H
#define BITCOIN_QT_COINCONTROLPREVIEW_H

#include "amount.h"
#include "policy/fees.h"

#include <algorithm>
#include <optional>

/** What coin control shows for the selected coins. */
struct CoinControlPreview {
    unsigned int m_bytes{0};
    CAmount m_fee{0};
    CAmount m_change{0};
    CAmount m_after_fee{0};
    //! How many units the fee can vary per input, whose size is estimated; no value without a selection
    std::optional<double> m_fee_vary_per_input;
};

/**
 * Estimates fee and change for the selected coins. The fee starts at the set fee and is raised to
 * the fee for the estimated size, as the wallet does when it creates a transaction.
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
    const unsigned int OUTPUT_SIZE = 34;
    const unsigned int FIXED_SIZE = 18; // version 4, time 8, lock time 4, two counts of 1 byte

    CoinControlPreview preview;
    if (bytes_inputs == 0) return preview;

    // The fee only rises and a change output can only go away, so this ends
    preview.m_fee = set_fee;
    while (true) {
        if (pay_amount > 0) preview.m_change = amount - pay_amount - (subtract_fee ? 0 : preview.m_fee);
        // The wallet makes a change output for any change above 0. Without an amount to pay, count one
        const bool change_output = pay_amount == 0 || preview.m_change > 0;
        preview.m_bytes = bytes_inputs + (std::max(recipients, 1u) + change_output) * OUTPUT_SIZE + FIXED_SIZE;
        const CAmount needed_fee = std::max<CAmount>(preview.m_bytes * set_fee / 1000, GetMinFee(preview.m_bytes));
        if (preview.m_fee >= needed_fee) break;
        preview.m_fee = needed_fee;
    }
    preview.m_after_fee = std::max<CAmount>(amount - preview.m_fee, 0);

    // The size of a signature varies. That changes the fee only once it is above the set fee
    preview.m_fee_vary_per_input = preview.m_fee > set_fee ? std::max(set_fee, MIN_TX_FEE) / 1000.0 : 0;
    return preview;
}

#endif // BITCOIN_QT_COINCONTROLPREVIEW_H
