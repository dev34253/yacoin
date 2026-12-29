// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "amount.h"
#include "key.h"
#include "qt/bitcoinamountfield.h"
#include "qt/receivecoinsdialog.h"
#include "qt/receiverequestdialog.h"
#include "qt/recentrequeststablemodel.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"
#include "sync.h"
#include "test/test_bitcoin.h"
#include "wallet/wallet.h"

#include <string>
#include <vector>

#include <QLineEdit>
#include <QPushButton>

BOOST_FIXTURE_TEST_SUITE(receivecoinsdialog_tests, GuiWalletTestingSetup)

static void FillForm(const ReceiveCoinsDialog& dialog)
{
    Child<QLineEdit>(dialog, "reqLabel").setText("label");
    Child<QLineEdit>(dialog, "reqMessage").setText("message");
    Child<BitcoinAmountField>(dialog, "reqAmount").setValue(COIN);
}

static void CheckForm(const ReceiveCoinsDialog& dialog, const std::string& label, const std::string& message, CAmount amount)
{
    BOOST_CHECK_EQUAL(Child<QLineEdit>(dialog, "reqLabel").text().toStdString(), label);
    BOOST_CHECK_EQUAL(Child<QLineEdit>(dialog, "reqMessage").text().toStdString(), message);
    BOOST_CHECK_EQUAL(Child<BitcoinAmountField>(dialog, "reqAmount").value(), amount);
}

BOOST_AUTO_TEST_CASE(request_with_a_new_address)
{
    const ArgGuard keypool("-keypool", "1");
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    DialogCloser closer;
    ReceiveCoinsDialog dialog(m_style.get());
    dialog.setModel(&model);
    FillForm(dialog);
    Child<QPushButton>(dialog, "receiveButton").click();

    BOOST_CHECK_EQUAL(closer.TakeClosed(), "");
    BOOST_CHECK_EQUAL(dialog.findChildren<ReceiveRequestDialog*>().size(), 1);
    BOOST_CHECK_EQUAL(model.getRecentRequestsTableModel()->rowCount(QModelIndex()), 1);
    CheckForm(dialog, "", "", 0);
}

// The wallet gives no new address
BOOST_AUTO_TEST_CASE(request_without_new_address)
{
    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(pwalletMain->cs_wallet);
        BOOST_REQUIRE(pwalletMain->LoadCryptedKey(key.GetPubKey(), std::vector<unsigned char>(48, 1)));
        BOOST_REQUIRE_EQUAL(pwalletMain->GetKeyPoolSize(), 0U);
    }
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    BOOST_REQUIRE(model.getEncryptionStatus() == WalletModel::Locked);
    // The wallet stays locked, as when the user cancels the passphrase dialog
    int unlock_requests = 0;
    QObject::connect(&model, &WalletModel::requireUnlock, [&unlock_requests] { ++unlock_requests; });

    DialogCloser closer;
    ReceiveCoinsDialog dialog(m_style.get());
    dialog.setModel(&model);
    FillForm(dialog);
    Child<QPushButton>(dialog, "receiveButton").click();

    BOOST_CHECK_EQUAL(unlock_requests, 1);
    BOOST_CHECK_EQUAL(closer.TakeClosed(), "New receiving address: Could not unlock wallet.\n");
    BOOST_CHECK_EQUAL(dialog.findChildren<ReceiveRequestDialog*>().size(), 0);
    BOOST_CHECK_EQUAL(model.getRecentRequestsTableModel()->rowCount(QModelIndex()), 0);
    CheckForm(dialog, "label", "message", COIN);
}

BOOST_AUTO_TEST_SUITE_END()
