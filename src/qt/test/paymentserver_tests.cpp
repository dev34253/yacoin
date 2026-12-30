// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The connections of the payment server and the links on the command line

#include "amount.h"
#include "chainparams.h"
#include "chainparamsbase.h"
#include "qt/bitcoinamountfield.h"
#include "qt/paymentserver.h"
#include "qt/sendcoinsdialog.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"

#include <functional>
#include <string>
#include <vector>

#include <QByteArray>
#include <QDataStream>
#include <QLabel>
#include <QLineEdit>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QString>

/** A payment server, its connection, the addresses of the requests it got and its messages */
struct PaymentServerSetup : public GuiWalletTestingSetup {
    DialogCloser m_closer;
    PaymentServer m_server{nullptr};
    QLocalServer& m_local_server{*m_server.findChild<QLocalServer*>()};
    QLocalSocket m_client;
    QPointer<QLocalSocket> m_connection;
    bool m_connected{false};
    std::vector<std::string> m_addresses;
    //! Each message as "<title>: <text>"
    std::vector<std::string> m_messages;
    //! Called with the number of the wait when bytes have arrived while the server waits
    std::function<void(int)> m_on_bytes;

    PaymentServerSetup()
    {
        BOOST_REQUIRE(m_local_server.isListening());
        QObject::connect(&m_server, &PaymentServer::receivedPaymentRequest,
            [this](const SendCoinsRecipient& recipient) { m_addresses.push_back(recipient.address.toStdString()); });
        QObject::connect(&m_server, &PaymentServer::message,
            [this](const QString& title, const QString& text) { m_messages.push_back((title + ": " + text).toStdString()); });
        m_server.uiReady();

        // The slot of the test runs before the one of the server
        BOOST_REQUIRE(QObject::disconnect(&m_local_server, SIGNAL(newConnection()), &m_server, nullptr));
        QObject::connect(&m_local_server, &QLocalServer::newConnection, [this] {
            m_connected = true;
            m_connection = m_local_server.findChild<QLocalSocket*>();
            QObject::connect(m_connection.data(), &QLocalSocket::readyRead, [this, count = 0]() mutable {
                ++count;
                if (m_on_bytes) m_on_bytes(count);
            });
        });
        BOOST_REQUIRE(QObject::connect(&m_local_server, SIGNAL(newConnection()), &m_server, SLOT(handleURIConnection())));
    }

    static std::string Address() { return AddressText(OtherAddress(1)).toStdString(); }

    static QByteArray Request()
    {
        QByteArray bytes;
        QDataStream out(&bytes, QIODevice::WriteOnly);
        out.setVersion(QDataStream::Qt_4_0);
        out << "yacoin:" + AddressText(OtherAddress(1));
        return bytes;
    }

    void Connect(const QByteArray& bytes)
    {
        m_connected = false;
        m_client.connectToServer(m_local_server.fullServerName(), QIODevice::WriteOnly);
        BOOST_REQUIRE(m_client.waitForConnected(1000));
        Write(bytes);
    }

    void Write(const QByteArray& bytes)
    {
        BOOST_REQUIRE_EQUAL(m_client.write(bytes), bytes.size());
        m_client.flush();
    }

    /** Handles a link as yacoin-qt does with one on its command line, and checks that the chain stays the same. */
    void CommandLine(const QString& link)
    {
        const std::string chain = Params().NetworkIDString();
        std::string program = "yacoin-qt", argument = link.toStdString();
        char* argv[] = {&program[0], &argument[0]};
        BOOST_CHECK_NO_THROW(PaymentServer::ipcParseCommandLine(2, argv));
        BOOST_CHECK_EQUAL(Params().NetworkIDString(), chain);
        m_server.uiReady();
    }

    /** The server has handled the connection, and its socket is deleted. */
    bool Handled()
    {
        return WaitUntil([this] { return m_connected && m_connection.isNull(); });
    }
};

BOOST_FIXTURE_TEST_SUITE(paymentserver_tests, PaymentServerSetup)

BOOST_AUTO_TEST_CASE(whole_request)
{
    Connect(Request());
    m_client.disconnectFromServer();
    BOOST_CHECK(Handled());
    BOOST_REQUIRE_EQUAL(m_addresses.size(), 1U);
    BOOST_CHECK_EQUAL(m_addresses[0], Address());
}

BOOST_AUTO_TEST_CASE(connection_closed_without_a_byte)
{
    Connect({});
    m_client.disconnectFromServer();
    BOOST_CHECK(Handled());
    BOOST_CHECK(m_addresses.empty());
}

BOOST_AUTO_TEST_CASE(connection_closed_after_two_bytes)
{
    Connect(Request().left(2));
    m_client.disconnectFromServer();
    BOOST_CHECK(Handled());
    BOOST_CHECK(m_addresses.empty());
}

BOOST_AUTO_TEST_CASE(request_after_a_closed_connection)
{
    Connect({});
    m_client.disconnectFromServer();
    BOOST_CHECK(Handled());
    Connect(Request());
    m_client.disconnectFromServer();
    BOOST_CHECK(Handled());
    BOOST_REQUIRE_EQUAL(m_addresses.size(), 1U);
    BOOST_CHECK_EQUAL(m_addresses[0], Address());
}

BOOST_AUTO_TEST_CASE(request_in_two_parts)
{
    m_on_bytes = [this](int count) {
        if (count == 1) Write(Request().mid(2));
        // The connection ends in the wait that brings the rest
        if (count == 2) m_connection->disconnectFromServer();
    };
    Connect(Request().left(2));
    BOOST_CHECK(Handled());
    BOOST_REQUIRE_EQUAL(m_addresses.size(), 1U);
    BOOST_CHECK_EQUAL(m_addresses[0], Address());
}

// Without a request the handler returns after its time limit, and the connection is deleted.
BOOST_AUTO_TEST_CASE(returns_after_the_time_limit)
{
    Connect({});
    BOOST_CHECK(Handled());
    BOOST_CHECK(m_addresses.empty());
}

BOOST_AUTO_TEST_CASE(valid_link_on_the_command_line)
{
    for (const std::string& chain : {CBaseChainParams::MAIN, CBaseChainParams::REGTEST}) {
        for (const char* prefix : {"yacoin:", "yacoin://"}) {
            BOOST_TEST_CONTEXT("chain " << chain << ", prefix " << prefix)
            {
                SelectParams(chain);
                m_addresses.clear();
                m_messages.clear();
                CommandLine(prefix + AddressText(OtherAddress(1)));
                BOOST_CHECK(m_addresses == std::vector<std::string>{Address()});
                BOOST_CHECK(m_messages.empty());
            }
        }
    }
    SelectParams(CBaseChainParams::MAIN);
}

// Not an address, an address of another network, and none
BOOST_AUTO_TEST_CASE(wrong_address_on_the_command_line)
{
    for (const char* prefix : {"yacoin:", "yacoin://"}) {
        for (const char* address : {"NotAnAddress123", "1BitcoinEaterAddressDontSendf59kuE", ""}) {
            BOOST_TEST_CONTEXT("prefix " << prefix << ", address " << address)
            {
                m_messages.clear();
                CommandLine(QString(prefix) + address);
                BOOST_CHECK(m_addresses.empty());
                BOOST_REQUIRE_EQUAL(m_messages.size(), 1U);
                BOOST_CHECK_EQUAL(m_messages[0], std::string("URI handling: Invalid payment address ") + address);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(link_fills_the_send_form)
{
    WalletModel model(m_style.get(), pwalletMain, &m_options);
    for (const char* prefix : {"yacoin:", "yacoin://"}) {
        BOOST_TEST_CONTEXT("prefix " << prefix)
        {
            SendCoinsDialog dialog(m_style.get());
            dialog.setModel(&model);
            QObject::connect(&m_server, &PaymentServer::receivedPaymentRequest, &dialog, &SendCoinsDialog::handlePaymentRequest);
            CommandLine(prefix + AddressText(OtherAddress(1)) + "?amount=1.5&label=Two%20words&message=Three%20more%20words");
            BOOST_CHECK_EQUAL(Child<QLineEdit>(dialog, "payTo").text().toStdString(), Address());
            BOOST_CHECK_EQUAL(Child<QLineEdit>(dialog, "addAsLabel").text().toStdString(), "Two words");
            BOOST_CHECK_EQUAL(Child<BitcoinAmountField>(dialog, "payAmount").value(), 3 * COIN / 2);
            BOOST_CHECK_EQUAL(Child<QLabel>(dialog, "messageTextLabel").text().toStdString(), "Three more words");
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
