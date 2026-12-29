// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The connections of the payment server

#include "qt/paymentserver.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "qt/walletmodel.h"

#include <functional>
#include <string>
#include <vector>

#include <QByteArray>
#include <QDataStream>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>

/** A payment server, its connection and the addresses of the requests it got */
struct PaymentServerSetup : public GuiWalletTestingSetup {
    DialogCloser m_closer;
    PaymentServer m_server{nullptr};
    QLocalServer& m_local_server{*m_server.findChild<QLocalServer*>()};
    QLocalSocket m_client;
    QPointer<QLocalSocket> m_connection;
    bool m_connected{false};
    std::vector<std::string> m_addresses;
    //! Called with the number of the wait when bytes have arrived while the server waits
    std::function<void(int)> m_on_bytes;

    PaymentServerSetup()
    {
        BOOST_REQUIRE(m_local_server.isListening());
        QObject::connect(&m_server, &PaymentServer::receivedPaymentRequest,
            [this](const SendCoinsRecipient& recipient) { m_addresses.push_back(recipient.address.toStdString()); });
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

BOOST_AUTO_TEST_SUITE_END()
