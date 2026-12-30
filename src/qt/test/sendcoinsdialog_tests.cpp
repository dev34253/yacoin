// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "amount.h"
#include "qt/bitcoinunits.h"
#include "qt/coincontroldialog.h"
#include "qt/optionsmodel.h"
#include "qt/sendcoinsdialog.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/wallet.h"

#include <string>

#include <QCheckBox>
#include <QLabel>
#include <QLineEdit>

/** Coin control is on; its selection and change address are cleared before and after a case. */
struct CoinControlSetup : public GuiWalletTestingSetup {
    CoinControlSetup()
    {
        CoinControlDialog::coinControl->SetNull();
        SetCoinControl(true);
    }
    ~CoinControlSetup()
    {
        CoinControlDialog::coinControl->SetNull();
        CoinControlDialog::payAmounts.clear();
        CoinControlDialog::fSubtractFeeFromAmount = false;
    }

    void SetCoinControl(bool on)
    {
        BOOST_REQUIRE(m_options.setData(m_options.index(OptionsModel::CoinControlFeatures), on, Qt::EditRole));
    }
};

/** The fields that show a fee, an amount less the fee or a change, with their captions */
static const char* const FEE_FIELDS[] = {
    "labelCoinControlFee",
    "labelCoinControlFeeText",
    "labelCoinControlAfterFee",
    "labelCoinControlAfterFeeText",
    "labelCoinControlChange",
    "labelCoinControlChangeText",
};

BOOST_FIXTURE_TEST_SUITE(sendcoinsdialog_tests, CoinControlSetup)

BOOST_AUTO_TEST_CASE(coin_control_preview)
{
    const ValueGuard<int64_t> set_fee_guard(nTransactionFee, 3 * CENT);
    for (const COutPoint& coin : AddCoins(*pwalletMain, 10, COIN)) {
        CoinControlDialog::coinControl->Select(coin);
    }
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    const auto approximately = [this](CAmount amount) {
        return "~" + BitcoinUnits::formatWithUnit(m_options.getDisplayUnit(), amount).toStdString();
    };

    // 10 inputs of 148 bytes, 2 outputs of 34 bytes and 18 bytes: 1566 bytes
    for (const CAmount left : {10 * CENT, 5 * CENT}) {
        SendCoinsDialog dialog(m_style.get());
        dialog.setModel(&model);
        dialog.pasteEntry(SendCoinsRecipient(AddressText(OtherAddress(1)), "", 10 * COIN - left, ""));
        const auto text = [&dialog](const char* name) { return Child<QLabel>(dialog, name).text().replace(ASYMP_UTF8, "~").toStdString(); };

        BOOST_CHECK_EQUAL(text("labelCoinControlBytes"), "~1566");
        BOOST_CHECK_EQUAL(text("labelCoinControlFee"), approximately(46980));
        BOOST_CHECK_EQUAL(text("labelCoinControlAfterFee"), approximately(10 * COIN - 46980));
        BOOST_CHECK_EQUAL(text("labelCoinControlChange"), approximately(left - 46980));
        BOOST_CHECK(Child<QLabel>(dialog, "labelCoinControlInsuffFunds").isHidden());
        for (const char* name : FEE_FIELDS) {
            BOOST_CHECK_EQUAL(Child<QLabel>(dialog, name).toolTip().toStdString(), "Can vary +/- 30 satoshi(s) per input.");
        }

        // With the fee subtracted from the amount, the change does not depend on the fee
        Child<QCheckBox>(dialog, "checkboxSubtractFeeFromAmount").click();
        BOOST_CHECK_EQUAL(text("labelCoinControlFee"), approximately(46980));
        BOOST_CHECK_EQUAL("~" + text("labelCoinControlChange"), approximately(left));
    }

    // The coins do not cover the fee
    SendCoinsDialog dialog(m_style.get());
    dialog.setModel(&model);
    dialog.pasteEntry(SendCoinsRecipient(AddressText(OtherAddress(1)), "", 10 * COIN - CENT, ""));
    BOOST_CHECK(!Child<QLabel>(dialog, "labelCoinControlInsuffFunds").isHidden());
}

// The fee is the set fee, so the tooltip shows 0.
BOOST_AUTO_TEST_CASE(tooltip_with_one_coin_selected)
{
    const ValueGuard<int64_t> set_fee_guard(nTransactionFee, CENT);
    CoinControlDialog::coinControl->Select(AddCoins(*pwalletMain, 1, COIN)[0]);
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    SendCoinsDialog dialog(m_style.get());
    dialog.setModel(&model);
    dialog.pasteEntry(SendCoinsRecipient(AddressText(OtherAddress(1)), "", COIN / 2, ""));
    for (const char* name : FEE_FIELDS) {
        BOOST_CHECK_EQUAL(Child<QLabel>(dialog, name).toolTip().toStdString(), "Can vary +/- 0 satoshi(s) per input.");
    }
}

BOOST_AUTO_TEST_CASE(coin_control_preview_without_a_selection)
{
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    CoinControlDialog dialog(m_style.get());
    dialog.setModel(&model);
    for (const char* name : FEE_FIELDS) {
        BOOST_CHECK_EQUAL(Child<QLabel>(dialog, name).toolTip().toStdString(), "");
    }
}

BOOST_AUTO_TEST_CASE(custom_change_address_and_coin_control_off)
{
    const CKeyID own = AddKey(*pwalletMain);
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    DialogCloser closer;
    SendCoinsDialog dialog(m_style.get());
    dialog.setModel(&model);
    QCheckBox& box = Child<QCheckBox>(dialog, "checkBoxCoinControlChange");
    QLineEdit& edit = Child<QLineEdit>(dialog, "lineEditCoinControlChange");
    const CTxDestination& change = CoinControlDialog::coinControl->destChange;

    edit.setText(AddressText(own));
    box.click();
    BOOST_CHECK(box.isChecked());
    BOOST_CHECK(change == CTxDestination(own));

    for (const bool on : {false, true}) {
        SetCoinControl(on);
        BOOST_CHECK(!box.isChecked());
        BOOST_CHECK(!edit.isEnabled());
        BOOST_CHECK(edit.text() == AddressText(own));
        BOOST_CHECK(!IsValidDestination(change));
    }

    // Ticked again, the box applies the address that is still in the field
    box.click();
    BOOST_CHECK(box.isChecked());
    BOOST_CHECK(edit.isEnabled());
    BOOST_CHECK(change == CTxDestination(own));

    // The options were saved with coin control still on
    SetCoinControl(true);
    BOOST_CHECK(box.isChecked());
    BOOST_CHECK(change == CTxDestination(own));
    BOOST_CHECK_EQUAL(closer.TakeClosed(), "");
}

BOOST_AUTO_TEST_SUITE_END()
