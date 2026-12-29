// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The coin control preview: size, fee and change for a selection of coins, and the
// preview next to transactions the wallet creates from the same coins.

#include "qt/coincontrolpreview.h"

#include "amount.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/standard.h"
#include "serialize.h"
#include "test/test_bitcoin.h"
#include "validation.h"
#include "version.h"
#include "wallet/coincontrol.h"
#include "wallet/test/wallet_chain_setup.h"
#include "wallet/wallet.h"

#include <string>
#include <vector>

namespace
{

const unsigned int OUTPUT_SIZE = 34;
const unsigned int FIXED_SIZE = 18; // version 4, time 8, lock time 4, two counts of 1 byte
const unsigned int INPUT_SIZE = 148;

/** The size of the inputs of a transaction of `bytes` bytes with `outputs` outputs */
unsigned int InputBytes(unsigned int bytes, unsigned int outputs)
{
    return bytes - outputs * OUTPUT_SIZE - FIXED_SIZE;
}

/** The preview for a payment of 1 YAC to one recipient out of 1 YAC + `left` */
CoinControlPreview PreviewWithLeft(CAmount left, unsigned int bytes_inputs, bool subtract_fee = false, CAmount set_fee = CENT)
{
    return PreviewCoinControl(COIN + left, COIN, 1, bytes_inputs, subtract_fee, set_fee);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(coincontrolpreview_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(size_of_the_transaction)
{
    // One recipient and change
    BOOST_CHECK_EQUAL(PreviewWithLeft(5 * CENT, INPUT_SIZE).m_bytes, INPUT_SIZE + 2 * OUTPUT_SIZE + FIXED_SIZE);
    // Any change above 0 is an output
    BOOST_CHECK_EQUAL(PreviewWithLeft(CENT + 1, INPUT_SIZE).m_bytes, INPUT_SIZE + 2 * OUTPUT_SIZE + FIXED_SIZE);
    // No change
    BOOST_CHECK_EQUAL(PreviewWithLeft(CENT, INPUT_SIZE).m_bytes, INPUT_SIZE + OUTPUT_SIZE + FIXED_SIZE);
    // Three recipients and change
    BOOST_CHECK_EQUAL(PreviewCoinControl(2 * COIN, COIN, 3, INPUT_SIZE, false, CENT).m_bytes, INPUT_SIZE + 4 * OUTPUT_SIZE + FIXED_SIZE);
}

BOOST_AUTO_TEST_CASE(fee_and_change_at_1000_bytes)
{
    for (const unsigned int bytes : {999, 1000}) {
        const CoinControlPreview preview = PreviewWithLeft(5 * CENT, InputBytes(bytes, 2));
        BOOST_CHECK_EQUAL(preview.m_fee, 10000);
        BOOST_CHECK_EQUAL(preview.m_change, 40000);
        BOOST_CHECK_EQUAL(preview.m_after_fee, COIN + 40000);
    }
}

BOOST_AUTO_TEST_CASE(fee_and_change_above_1000_bytes)
{
    const CoinControlPreview preview1001 = PreviewWithLeft(5 * CENT, InputBytes(1001, 2));
    BOOST_CHECK_EQUAL(preview1001.m_fee, 10010);
    BOOST_CHECK_EQUAL(preview1001.m_change, 39990);
    BOOST_CHECK_EQUAL(preview1001.m_after_fee, COIN + 39990);

    const CoinControlPreview preview1500 = PreviewWithLeft(5 * CENT, InputBytes(1500, 2));
    BOOST_CHECK_EQUAL(preview1500.m_fee, 15000);
    BOOST_CHECK_EQUAL(preview1500.m_change, 35000);
    BOOST_CHECK_EQUAL(preview1500.m_after_fee, COIN + 35000);
}

BOOST_AUTO_TEST_CASE(set_fee_above_the_minimum)
{
    BOOST_CHECK_EQUAL(PreviewWithLeft(10 * CENT, InputBytes(999, 2), false, 3 * CENT).m_fee, 30000);
    BOOST_CHECK_EQUAL(PreviewWithLeft(10 * CENT, InputBytes(1500, 2), false, 3 * CENT).m_fee, 45000);
}

BOOST_AUTO_TEST_CASE(set_fee_below_the_minimum)
{
    BOOST_CHECK_EQUAL(PreviewWithLeft(5 * CENT, InputBytes(400, 2), false, CENT / 2).m_fee, 5000);
    BOOST_CHECK_EQUAL(PreviewWithLeft(5 * CENT, InputBytes(800, 2), false, CENT / 2).m_fee, 8000);
}

BOOST_AUTO_TEST_CASE(small_change)
{
    for (const CAmount change : {CAmount(1), CENT - 1}) {
        const CoinControlPreview preview = PreviewWithLeft(CENT + change, INPUT_SIZE);
        BOOST_CHECK_EQUAL(preview.m_fee, CENT);
        BOOST_CHECK_EQUAL(preview.m_change, change);
    }
}

BOOST_AUTO_TEST_CASE(other_change)
{
    for (const CAmount change : {CENT, CENT + 1, CAmount(0), CAmount(-1)}) {
        const CoinControlPreview preview = PreviewWithLeft(CENT + change, INPUT_SIZE);
        BOOST_CHECK_EQUAL(preview.m_fee, CENT);
        BOOST_CHECK_EQUAL(preview.m_change, change);
    }
}

BOOST_AUTO_TEST_CASE(fee_uses_up_the_change)
{
    // 1010 bytes with a change output, 976 without: the fee for the larger size stays
    const unsigned int bytes_inputs = InputBytes(1010, 2);

    const CoinControlPreview one_left = PreviewWithLeft(10101, bytes_inputs);
    BOOST_CHECK_EQUAL(one_left.m_fee, 10100);
    BOOST_CHECK_EQUAL(one_left.m_change, 1);
    BOOST_CHECK_EQUAL(one_left.m_bytes, 1010U);

    const CoinControlPreview none_left = PreviewWithLeft(10100, bytes_inputs);
    BOOST_CHECK_EQUAL(none_left.m_fee, 10100);
    BOOST_CHECK_EQUAL(none_left.m_change, 0);
    BOOST_CHECK_EQUAL(none_left.m_bytes, 976U);
    BOOST_CHECK_EQUAL(none_left.m_fee_vary_per_input.value_or(-1), 10);

    const CoinControlPreview not_enough = PreviewWithLeft(10050, bytes_inputs);
    BOOST_CHECK_EQUAL(not_enough.m_fee, 10100);
    BOOST_CHECK_EQUAL(not_enough.m_change, -50);
    BOOST_CHECK_EQUAL(not_enough.m_bytes, 976U);
    BOOST_CHECK_EQUAL(not_enough.m_fee_vary_per_input.value_or(-1), 10);
}

BOOST_AUTO_TEST_CASE(fee_subtracted_from_the_amount)
{
    const CoinControlPreview with_change = PreviewWithLeft(5 * CENT, InputBytes(1500, 2), true);
    BOOST_CHECK_EQUAL(with_change.m_fee, 15000);
    BOOST_CHECK_EQUAL(with_change.m_change, 5 * CENT);

    const CoinControlPreview small_change = PreviewWithLeft(1, INPUT_SIZE, true);
    BOOST_CHECK_EQUAL(small_change.m_fee, CENT);
    BOOST_CHECK_EQUAL(small_change.m_change, 1);
    BOOST_CHECK_EQUAL(small_change.m_bytes, INPUT_SIZE + 2 * OUTPUT_SIZE + FIXED_SIZE);

    const CoinControlPreview no_change = PreviewWithLeft(0, INPUT_SIZE, true);
    BOOST_CHECK_EQUAL(no_change.m_fee, CENT);
    BOOST_CHECK_EQUAL(no_change.m_change, 0);
    BOOST_CHECK_EQUAL(no_change.m_bytes, INPUT_SIZE + OUTPUT_SIZE + FIXED_SIZE);
}

BOOST_AUTO_TEST_CASE(no_amount_to_pay)
{
    // One recipient and change are counted, whether or not there is a recipient entry
    for (const unsigned int recipients : {0, 1}) {
        const CoinControlPreview preview = PreviewCoinControl(COIN, 0, recipients, InputBytes(1500, 2), false, CENT);
        BOOST_CHECK_EQUAL(preview.m_bytes, 1500U);
        BOOST_CHECK_EQUAL(preview.m_fee, 15000);
        BOOST_CHECK_EQUAL(preview.m_change, 0);
        BOOST_CHECK_EQUAL(preview.m_after_fee, COIN - 15000);
    }
    // Coins worth less than the fee
    BOOST_CHECK_EQUAL(PreviewCoinControl(CENT - 1, 0, 1, INPUT_SIZE, false, CENT).m_after_fee, 0);
}

BOOST_AUTO_TEST_CASE(no_coin_selected)
{
    const CoinControlPreview preview = PreviewCoinControl(0, COIN, 1, 0, false, CENT);
    BOOST_CHECK_EQUAL(preview.m_bytes, 0U);
    BOOST_CHECK_EQUAL(preview.m_fee, 0);
    BOOST_CHECK_EQUAL(preview.m_change, 0);
    BOOST_CHECK_EQUAL(preview.m_after_fee, 0);
    BOOST_CHECK(!preview.m_fee_vary_per_input);
}

BOOST_AUTO_TEST_CASE(fee_vary_per_input)
{
    const auto vary = [](unsigned int bytes, CAmount set_fee) {
        return PreviewWithLeft(10 * CENT, InputBytes(bytes, 2), false, set_fee).m_fee_vary_per_input.value_or(-1);
    };
    // The fee is the set fee
    BOOST_CHECK_EQUAL(vary(234, CENT), 0);
    BOOST_CHECK_EQUAL(vary(1000, CENT), 0);
    BOOST_CHECK_EQUAL(vary(500, CENT / 2), 0);
    // The fee is above the set fee: the fee of one byte
    BOOST_CHECK_EQUAL(vary(1001, CENT), 10);
    BOOST_CHECK_EQUAL(vary(1500, CENT), 10);
    BOOST_CHECK_EQUAL(vary(1500, 3 * CENT), 30);
    BOOST_CHECK_EQUAL(vary(501, CENT / 2), 10);
}

// The coins are pay-to-pubkey-hash outputs; the preview counts 148 bytes for such an input,
// which can be up to 2 bytes more than its real size.
BOOST_FIXTURE_TEST_CASE(transactions_of_the_wallet, WalletChainSetup)
{
    const ValueGuard<int64_t> set_fee_guard(nTransactionFee, CENT);
    const CTransaction fund = Fund(std::vector<CTxOut>(10, CTxOut(COIN, script)));
    const CScript other = GetScriptForDestination(NewWalletTestKey().GetPubKey().GetID());

    struct Payment {
        unsigned int m_inputs;
        CAmount m_left; // value of the coins less the amount to pay
        bool m_subtract_fee;
    };
    for (const Payment& payment : std::vector<Payment>{
             // Below 1000 bytes
             {1, CENT - 1, false},
             {1, CENT, false},
             {1, CENT + 1, false},
             {1, 5 * CENT, false},
             {1, 0, true},
             {1, 1, true},
             // Above 1000 bytes
             {10, CENT, false},
             {10, 2 * CENT, false},
             {10, 5 * CENT, false},
             {10, 0, true},
             {10, 1, true},
         }) {
        BOOST_TEST_MESSAGE("inputs " << payment.m_inputs << ", left " << payment.m_left << ", subtract fee " << payment.m_subtract_fee);
        const CAmount amount = payment.m_inputs * COIN;
        const CAmount pay_amount = amount - payment.m_left;
        const CoinControlPreview preview = PreviewCoinControl(amount, pay_amount, 1, payment.m_inputs * INPUT_SIZE, payment.m_subtract_fee, nTransactionFee);

        CCoinControl coin_control;
        for (unsigned int i = 0; i < payment.m_inputs; ++i) {
            coin_control.Select(COutPoint(fund.GetHash(), i));
        }
        CWalletTx wtx;
        CReserveKey reserve_key(wallet.get());
        CAmount fee = 0;
        int change_pos = -1;
        std::string fail_reason;
        const bool created = wallet->CreateTransaction({CRecipient{other, pay_amount, payment.m_subtract_fee}}, wtx, reserve_key, fee, change_pos, fail_reason, coin_control);

        BOOST_CHECK_EQUAL(created, preview.m_change >= 0);
        if (!created) {
            BOOST_CHECK_EQUAL(fail_reason, "Insufficient funds");
            continue;
        }
        const CAmount change = change_pos < 0 ? 0 : wtx.tx->vout.at(change_pos).nValue;
        BOOST_CHECK_EQUAL(wtx.tx->vin.size(), payment.m_inputs);
        BOOST_CHECK_EQUAL(change > 0, preview.m_change > 0);
        BOOST_CHECK_GE(preview.m_bytes, ::GetSerializeSize(*wtx.tx, SER_NETWORK, PROTOCOL_VERSION));
        if (preview.m_bytes < 1000) {
            BOOST_CHECK_EQUAL(preview.m_fee, fee);
            BOOST_CHECK_EQUAL(preview.m_change, change);
        } else {
            // The size of a signature varies
            const CAmount tolerance = 2 * payment.m_inputs * nTransactionFee / 1000;
            BOOST_CHECK_GE(preview.m_fee, fee);
            BOOST_CHECK_LE(preview.m_fee, fee + tolerance);
            BOOST_CHECK_LE(preview.m_change, change);
            BOOST_CHECK_GE(preview.m_change, change - tolerance);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
