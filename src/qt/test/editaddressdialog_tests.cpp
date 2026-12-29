// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "base58.h"
#include "pubkey.h"
#include "qt/addresstablemodel.h"
#include "qt/editaddressdialog.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"
#include "sync.h"
#include "ui_interface.h"
#include "uint256.h"
#include "wallet/wallet.h"

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QLineEdit>
#include <QModelIndex>
#include <QPushButton>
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

/** Each address of the wallet's address book with its label and purpose */
static std::map<QString, std::pair<std::string, std::string>> AddressBook()
{
    LOCK(pwalletMain->cs_wallet);
    std::map<QString, std::pair<std::string, std::string>> book;
    for (const auto& item : pwalletMain->mapAddressBook) {
        book[QString::fromStdString(CBitcoinAddress(item.first).ToString())] = {item.second.name, item.second.purpose};
    }
    return book;
}

/** An address book with two sending addresses and a receiving address of the wallet */
struct EditSetup : public GuiWalletTestingSetup {
    const QString m_first{AddressText(OtherAddress(1))};
    const QString m_second{AddressText(OtherAddress(2))};
    const QString m_new{AddressText(OtherAddress(3))};
    const CKeyID m_receiving_id{AddKey(*pwalletMain)};
    const QString m_receiving{AddressText(m_receiving_id)};
    std::unique_ptr<WalletModel> m_model;
    AddressTableModel* m_table;
    DialogCloser m_closer;

    EditSetup()
    {
        BOOST_REQUIRE(pwalletMain->SetAddressBook(OtherAddress(1), "first label", "send"));
        BOOST_REQUIRE(pwalletMain->SetAddressBook(OtherAddress(2), "second label", "send"));
        BOOST_REQUIRE(pwalletMain->SetAddressBook(m_receiving_id, "receiving label", "receive"));
        m_model.reset(new WalletModel(m_style.get(), pwalletMain, &m_options));
        m_table = m_model->getAddressTableModel();
    }

    /** Opens the dialog on an entry, sets both fields, presses OK, and returns whether the dialog closed. */
    bool Edit(EditAddressDialog::Mode mode, const QString& entry, const QString& label, const QString& address)
    {
        EditAddressDialog dialog(mode, nullptr);
        dialog.setModel(m_table);
        dialog.loadRow(m_table->lookupAddress(entry));
        dialog.show();
        Child<QLineEdit>(dialog, "labelEdit").setText(label);
        Child<QLineEdit>(dialog, "addressEdit").setText(address);
        Child<QDialogButtonBox>(dialog, "buttonBox").button(QDialogButtonBox::Ok)->click();
        QApplication::processEvents();
        return !dialog.isVisible();
    }

    /** The label the table model shows for an address, or "none" */
    std::string TableLabel(const QString& address) const
    {
        const int row = m_table->lookupAddress(address);
        if (row < 0) return "none";
        return m_table->index(row, AddressTableModel::Label, QModelIndex()).data(Qt::EditRole).toString().toStdString();
    }
};

BOOST_FIXTURE_TEST_CASE(edit_to_an_invalid_address, EditSetup)
{
    const auto before = AddressBook();
    for (const char* label : {"first label", "new label"}) {
        BOOST_CHECK(!Edit(EditAddressDialog::EditSendingAddress, m_first, label, "invalid"));
        BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "Edit sending address: The entered address \"invalid\" is not a valid Yacoin address.\n");
        BOOST_CHECK(AddressBook() == before);
    }
}

BOOST_FIXTURE_TEST_CASE(edit_to_an_address_in_the_address_book, EditSetup)
{
    const auto before = AddressBook();
    for (const QString& address : {m_second, m_receiving}) {
        for (const char* label : {"first label", "new label"}) {
            BOOST_CHECK(!Edit(EditAddressDialog::EditSendingAddress, m_first, label, address));
            BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "Edit sending address: The entered address \"" + address.toStdString() + "\" is already in the address book.\n");
            BOOST_CHECK(AddressBook() == before);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(edit_nothing, EditSetup)
{
    const auto before = AddressBook();
    BOOST_CHECK(Edit(EditAddressDialog::EditSendingAddress, m_first, "first label", m_first));
    BOOST_CHECK(Edit(EditAddressDialog::EditReceivingAddress, m_receiving, "receiving label", m_receiving));
    BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "");
    BOOST_CHECK(AddressBook() == before);
}

BOOST_FIXTURE_TEST_CASE(edit_the_label, EditSetup)
{
    auto expected = AddressBook();
    BOOST_CHECK(Edit(EditAddressDialog::EditSendingAddress, m_first, "new label", m_first));
    BOOST_CHECK(Edit(EditAddressDialog::EditReceivingAddress, m_receiving, "new receiving label", m_receiving));
    BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "");
    expected[m_first].first = "new label";
    expected[m_receiving].first = "new receiving label";
    BOOST_CHECK(AddressBook() == expected);
    BOOST_CHECK_EQUAL(TableLabel(m_first), "new label");
    BOOST_CHECK_EQUAL(TableLabel(m_receiving), "new receiving label");
}

BOOST_FIXTURE_TEST_CASE(edit_the_address, EditSetup)
{
    auto expected = AddressBook();
    BOOST_CHECK(Edit(EditAddressDialog::EditSendingAddress, m_first, "first label", m_new));
    BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "");
    expected.erase(m_first);
    expected[m_new] = {"first label", "send"};
    BOOST_CHECK(AddressBook() == expected);
    BOOST_CHECK_EQUAL(TableLabel(m_first), "none");
    BOOST_CHECK_EQUAL(TableLabel(m_new), "first label");
}

BOOST_FIXTURE_TEST_CASE(edit_label_and_address, EditSetup)
{
    auto expected = AddressBook();
    BOOST_CHECK(Edit(EditAddressDialog::EditSendingAddress, m_first, "new label", m_new));
    BOOST_CHECK_EQUAL(m_closer.TakeClosed(), "");
    expected.erase(m_first);
    expected[m_new] = {"new label", "send"};
    BOOST_CHECK(AddressBook() == expected);
    BOOST_CHECK_EQUAL(TableLabel(m_first), "none");
    BOOST_CHECK_EQUAL(TableLabel(m_new), "new label");
}

BOOST_FIXTURE_TEST_CASE(edit_writes_the_new_entry_first, EditSetup)
{
    std::vector<ChangeType> changes;
    const boost::signals2::scoped_connection connection(pwalletMain->NotifyAddressBookChanged.connect(
        [&changes](CWallet*, const CTxDestination&, const std::string&, bool, const std::string&, ChangeType status) { changes.push_back(status); }));
    BOOST_CHECK(Edit(EditAddressDialog::EditSendingAddress, m_first, "first label", m_new));
    BOOST_CHECK(changes == std::vector<ChangeType>({CT_NEW, CT_DELETED}));
}

// A cell of the address book page, edited in the table
BOOST_FIXTURE_TEST_CASE(edit_a_table_cell, EditSetup)
{
    const auto set = [this](const QString& entry, int column, const QString& value) {
        const bool changed = m_table->setData(m_table->index(m_table->lookupAddress(entry), column, QModelIndex()), value, Qt::EditRole);
        QApplication::processEvents();
        return changed;
    };
    auto expected = AddressBook();

    BOOST_CHECK(!set(m_first, AddressTableModel::Address, "invalid"));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::INVALID_ADDRESS);
    BOOST_CHECK(!set(m_first, AddressTableModel::Address, m_second));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::DUPLICATE_ADDRESS);
    BOOST_CHECK(!set(m_first, AddressTableModel::Address, m_first));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::NO_CHANGES);
    BOOST_CHECK(!set(m_first, AddressTableModel::Label, "first label"));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::NO_CHANGES);
    set(m_receiving, AddressTableModel::Address, m_new);
    BOOST_CHECK(AddressBook() == expected);

    BOOST_CHECK(set(m_first, AddressTableModel::Label, "new label"));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::OK);
    expected[m_first].first = "new label";
    BOOST_CHECK(AddressBook() == expected);

    BOOST_CHECK(set(m_first, AddressTableModel::Address, m_new));
    BOOST_CHECK_EQUAL(m_table->getEditStatus(), AddressTableModel::OK);
    expected.erase(m_first);
    expected[m_new] = {"new label", "send"};
    BOOST_CHECK(AddressBook() == expected);
}

BOOST_AUTO_TEST_SUITE_END()
