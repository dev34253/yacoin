// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "base58.h"
#include "pubkey.h"
#include "qt/addresstablemodel.h"
#include "qt/editaddressdialog.h"
#include "qt/test/gui_test_setup.h"
#include "qt/walletmodel.h"
#include "uint256.h"
#include "wallet/wallet.h"

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <QApplication>
#include <QDialog>
#include <QLineEdit>
#include <QModelIndex>
#include <QString>

BOOST_FIXTURE_TEST_SUITE(editaddressdialog_tests, GuiWalletTestingSetup)

// The text of the dialog's line edit of the given name
static std::string TextOf(const QDialog& dialog, const char* name)
{
    const QLineEdit* edit = dialog.findChild<QLineEdit*>(name);
    BOOST_REQUIRE(edit && edit->isVisible());
    return edit->text().toStdString();
}

// Opened on an entry of the wallet's address book, the dialog shows the entry's label and address
BOOST_AUTO_TEST_CASE(shows_the_stored_label_and_address)
{
    const CKeyID first(uint160(std::vector<unsigned char>(20, 1)));
    const CKeyID second(uint160(std::vector<unsigned char>(20, 2)));
    BOOST_REQUIRE(pwalletMain->SetAddressBook(first, "first label", "send"));
    BOOST_REQUIRE(pwalletMain->SetAddressBook(second, "second label", "send"));

    WalletModel model(m_style.get(), pwalletMain, &m_options);
    AddressTableModel* table = model.getAddressTableModel();
    BOOST_REQUIRE_EQUAL(table->rowCount(QModelIndex()), 2);

    for (const CKeyID& id : {first, second}) {
        const std::string address = CBitcoinAddress(id).ToString();
        EditAddressDialog dialog(EditAddressDialog::EditSendingAddress, nullptr);
        dialog.setModel(table);
        dialog.loadRow(table->lookupAddress(QString::fromStdString(address)));
        dialog.show();
        QApplication::processEvents();

        BOOST_CHECK_EQUAL(dialog.windowTitle().toStdString(), "Edit sending address");
        BOOST_CHECK_EQUAL(TextOf(dialog, "labelEdit"), id == first ? "first label" : "second label");
        BOOST_CHECK_EQUAL(TextOf(dialog, "addressEdit"), address);
    }
}

BOOST_AUTO_TEST_SUITE_END()
