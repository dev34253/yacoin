// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The label of a recipient entry when the address changes

#include "amount.h"
#include "qt/sendcoinsentry.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"
#include "wallet/wallet.h"

#include <memory>
#include <string>

#include <QLineEdit>

/** An entry, and an address book with two addresses with a label and one without */
struct EntrySetup : public GuiWalletTestingSetup {
    const QString m_first{AddressText(OtherAddress(1))};
    const QString m_second{AddressText(OtherAddress(2))};
    const QString m_no_label{AddressText(OtherAddress(3))};
    const QString m_unknown{AddressText(OtherAddress(4))};
    const QString m_other_unknown{AddressText(OtherAddress(5))};
    std::unique_ptr<WalletModel> m_model;
    std::unique_ptr<SendCoinsEntry> m_entry;

    EntrySetup()
    {
        BOOST_REQUIRE(pwalletMain->SetAddressBook(OtherAddress(1), "first label", "send"));
        BOOST_REQUIRE(pwalletMain->SetAddressBook(OtherAddress(2), "second label", "send"));
        BOOST_REQUIRE(pwalletMain->SetAddressBook(OtherAddress(3), "", "send"));
        m_model.reset(new WalletModel(m_style.get(), pwalletMain, &m_options));
        m_entry.reset(new SendCoinsEntry(m_style.get()));
        m_entry->setModel(m_model.get());
    }

    void SetAddress(const QString& address) { Child<QLineEdit>(*m_entry, "payTo").setText(address); }
    void TypeLabel(const QString& label) { Child<QLineEdit>(*m_entry, "addAsLabel").setText(label); }
    std::string Label() const { return Child<QLineEdit>(*m_entry, "addAsLabel").text().toStdString(); }
};

BOOST_FIXTURE_TEST_SUITE(sendcoinsentry_tests, EntrySetup)

BOOST_AUTO_TEST_CASE(label_of_the_address_book_goes)
{
    for (const QString& address : {m_unknown, m_no_label, QString()}) {
        SetAddress(m_first);
        BOOST_CHECK_EQUAL(Label(), "first label");
        SetAddress(address);
        BOOST_CHECK_EQUAL(Label(), "");
    }
}

BOOST_AUTO_TEST_CASE(label_of_the_address_book_changes)
{
    SetAddress(m_first);
    SetAddress(m_second);
    BOOST_CHECK_EQUAL(Label(), "second label");
}

BOOST_AUTO_TEST_CASE(label_of_a_uri_goes)
{
    for (const QString& address : {m_unknown, m_first}) {
        m_entry->setValue(SendCoinsRecipient(address, "uri label", COIN, ""));
        BOOST_CHECK_EQUAL(Label(), "uri label");
        SetAddress(m_other_unknown);
        BOOST_CHECK_EQUAL(Label(), "");
    }
}

BOOST_AUTO_TEST_CASE(typed_label_stays)
{
    TypeLabel("typed label");
    SetAddress(m_unknown);
    BOOST_CHECK_EQUAL(Label(), "typed label");
    SetAddress(m_other_unknown);
    BOOST_CHECK_EQUAL(Label(), "typed label");
}

BOOST_AUTO_TEST_CASE(edited_label_stays)
{
    SetAddress(m_first);
    TypeLabel("first label, edited");
    SetAddress(m_unknown);
    BOOST_CHECK_EQUAL(Label(), "first label, edited");
}

BOOST_AUTO_TEST_CASE(typed_label_stays_after_a_filled_one)
{
    SetAddress(m_first);
    SetAddress(m_unknown);
    TypeLabel("first label");
    SetAddress(m_other_unknown);
    BOOST_CHECK_EQUAL(Label(), "first label");
}

BOOST_AUTO_TEST_SUITE_END()
