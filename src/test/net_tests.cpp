// Copyright (c) 2012-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "addrman.h"
#include "test/p2p_test_util.h"
#include "test/rpc_test_util.h"
#include "test/test_bitcoin.h"
#include <string>
#include <boost/test/unit_test.hpp>
#include "hash.h"
#include "serialize.h"
#include "streams.h"
#include "net.h"
#include "netbase.h"
#include "chainparams.h"
#include "rpc/protocol.h"
#include "ui_interface.h"
#include "util.h"
#include "utiltime.h"

#include <atomic>
#include <map>
#include <memory>
#include <set>
#include <thread>
#include <vector>

#include <univalue.h>

class CAddrManSerializationMock : public CAddrMan
{
public:
    virtual void Serialize(CDataStream& s) const = 0;

    //! Ensure that bucket placement is always the same for testing purposes.
    void MakeDeterministic()
    {
        nKey.SetNull();
        insecure_rand = FastRandomContext(true);
    }
};

class CAddrManUncorrupted : public CAddrManSerializationMock
{
public:
    void Serialize(CDataStream& s) const override
    {
        CAddrMan::Serialize(s);
    }
};

class CAddrManCorrupted : public CAddrManSerializationMock
{
public:
    void Serialize(CDataStream& s) const override
    {
        // Produces corrupt output that claims addrman has 20 addrs when it only has one addr.
        unsigned char nVersion = 1;
        s << nVersion;
        s << ((unsigned char)32);
        s << nKey;
        s << 10; // nNew
        s << 10; // nTried

        int nUBuckets = ADDRMAN_NEW_BUCKET_COUNT ^ (1 << 30);
        s << nUBuckets;

        CService serv;
        Lookup("252.1.1.1", serv, 7777, false);
        CAddress addr = CAddress(serv, NODE_NONE);
        CNetAddr resolved;
        LookupHost("252.2.2.2", resolved, false);
        CAddrInfo info = CAddrInfo(addr, resolved);
        s << info;
    }
};

/** Puts nodes without sockets, with the given starting heights, into the list of a new
 * connection manager and runs its socket handler loop until it reports the number of
 * connections; returns nMedianStartingHeight as the loop left it and restores the global. */
static int MedianStartingHeightOf(const std::vector<int>& heights)
{
    // A value no case expects, so the result comes from the loop
    ValueGuard<int> median(nMedianStartingHeight, -1000);

    CClientUIInterface ui;
    CConnman connman(0x1337, 0x1337);
    CConnman::Options options;
    options.uiInterface = &ui;
    connman.Init(options);

    std::vector<std::unique_ptr<CNode> > nodes;
    for (size_t i = 0; i < heights.size(); i++) {
        const bool fInbound = i >= (size_t)MAX_OUTBOUND_CONNECTIONS;
        nodes.emplace_back(new CNode(i, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(), 0, 0, CAddress(), "", fInbound));
        nodes.back()->nStartingHeight = heights[i];
        CConnmanTest::AddNode(connman, *nodes.back());
    }

    int nConnections = 0;
    const bool fNotified = CConnmanTest::RunSocketHandlerUntilNotified(connman, ui, nConnections);
    // The loop has stopped; the nodes leave the list before the connection manager is destroyed
    CConnmanTest::ClearNodes(connman);
    BOOST_CHECK(fNotified);
    BOOST_CHECK_EQUAL(nConnections, (int)heights.size());

    const int nMedian = nMedianStartingHeight;
    return nMedian;
}

/** Switches the mock time between two times on a thread of its own while it lives. On destruction
 * the thread ends and the mock time is as before. */
class SwitchingMockTime
{
public:
    SwitchingMockTime(int64_t first, int64_t second)
        : m_thread([this, first, second] {
              // Counting after each switch lets the other thread see both times about equally often
              while (!m_stop) {
                  SetMockTime(second);
                  ++m_switches;
                  SetMockTime(first);
                  ++m_switches;
              }
          })
    {
        while (m_switches < 1000) {
            std::this_thread::yield();
        }
    }
    ~SwitchingMockTime()
    {
        m_stop = true;
        m_thread.join();
    }
    SwitchingMockTime(const SwitchingMockTime&) = delete;
    SwitchingMockTime& operator=(const SwitchingMockTime&) = delete;

private:
    const MockTimeGuard m_saved;
    std::atomic<bool> m_stop{false};
    std::atomic<int> m_switches{0};
    std::thread m_thread; // last: it uses the members above
};

CDataStream AddrmanToStream(CAddrManSerializationMock& _addrman)
{
    CDataStream ssPeersIn(SER_DISK, CLIENT_VERSION);
    ssPeersIn << FLATDATA(Params().MessageStart());
    ssPeersIn << _addrman;
    std::string str = ssPeersIn.str();
    std::vector<unsigned char> vchData(str.begin(), str.end());
    return CDataStream(vchData, SER_DISK, CLIENT_VERSION);
}

BOOST_FIXTURE_TEST_SUITE(net_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(cnode_listen_port)
{
    // test default
    unsigned short port = GetListenPort();
    BOOST_CHECK(port == Params().GetDefaultPort());
    // test set port
    unsigned short altPort = 12345;
    ArgGuard portArg("-port", std::to_string(altPort));
    port = GetListenPort();
    BOOST_CHECK(port == altPort);
}

BOOST_AUTO_TEST_CASE(caddrdb_read)
{
    CAddrManUncorrupted addrmanUncorrupted;
    addrmanUncorrupted.MakeDeterministic();

    CService addr1, addr2, addr3;
    Lookup("250.7.1.1", addr1, 8333, false);
    Lookup("250.7.2.2", addr2, 9999, false);
    Lookup("250.7.3.3", addr3, 9999, false);

    // Add three addresses to new table.
    CService source;
    Lookup("252.5.1.1", source, 8333, false);
    addrmanUncorrupted.Add(CAddress(addr1, NODE_NONE), source);
    addrmanUncorrupted.Add(CAddress(addr2, NODE_NONE), source);
    addrmanUncorrupted.Add(CAddress(addr3, NODE_NONE), source);

    // Test that the de-serialization does not throw an exception.
    CDataStream ssPeers1 = AddrmanToStream(addrmanUncorrupted);
    bool exceptionThrown = false;
    CAddrMan addrman1;

    BOOST_CHECK(addrman1.size() == 0);
    try {
        unsigned char pchMsgTmp[4];
        ssPeers1 >> FLATDATA(pchMsgTmp);
        ssPeers1 >> addrman1;
    } catch (const std::exception& e) {
        exceptionThrown = true;
    }

    BOOST_CHECK(addrman1.size() == 3);
    BOOST_CHECK(exceptionThrown == false);

    // Test that CAddrDB::Read creates an addrman with the correct number of addrs.
    CDataStream ssPeers2 = AddrmanToStream(addrmanUncorrupted);

    CAddrMan addrman2;
    CAddrDB adb;
    BOOST_CHECK(addrman2.size() == 0);
    adb.Read(addrman2, ssPeers2);
    BOOST_CHECK(addrman2.size() == 3);
}


BOOST_AUTO_TEST_CASE(caddrdb_read_corrupted)
{
    CAddrManCorrupted addrmanCorrupted;
    addrmanCorrupted.MakeDeterministic();

    // Test that the de-serialization of corrupted addrman throws an exception.
    CDataStream ssPeers1 = AddrmanToStream(addrmanCorrupted);
    bool exceptionThrown = false;
    CAddrMan addrman1;
    BOOST_CHECK(addrman1.size() == 0);
    try {
        unsigned char pchMsgTmp[4];
        ssPeers1 >> FLATDATA(pchMsgTmp);
        ssPeers1 >> addrman1;
    } catch (const std::exception& e) {
        exceptionThrown = true;
    }
    // Even through de-serialization failed addrman is not left in a clean state.
    BOOST_CHECK(addrman1.size() == 1);
    BOOST_CHECK(exceptionThrown);

    // Test that CAddrDB::Read leaves addrman in a clean state if de-serialization fails.
    CDataStream ssPeers2 = AddrmanToStream(addrmanCorrupted);

    CAddrMan addrman2;
    CAddrDB adb;
    BOOST_CHECK(addrman2.size() == 0);
    adb.Read(addrman2, ssPeers2);
    BOOST_CHECK(addrman2.size() == 0);
}

BOOST_AUTO_TEST_CASE(message_header_command)
{
    struct Case {
        const char* name;
        std::string command;
    };
    // The bytes after the zero that ends a name are not part of it.
    const Case cases[] = {
        {"\0otherbytes", ""},
        {"ping\0otherbytes", "ping"},
        {"twelveletter", "twelveletter"},
        {"thirteenchars", "thirteenchar"},
    };
    for (const Case& c : cases) {
        BOOST_TEST_CONTEXT("name " << c.name)
        {
            const CMessageHeader header(c.name, 0);
            std::string field = c.command;
            field.resize(CMessageHeader::COMMAND_SIZE, '\0');
            BOOST_CHECK(std::string(header.pchCommand, CMessageHeader::COMMAND_SIZE) == field);
            BOOST_CHECK_EQUAL(header.GetCommand(), c.command);
            BOOST_CHECK(header.IsValid());
        }
    }
}

BOOST_AUTO_TEST_CASE(cnode_simple_test)
{
    SOCKET hSocket = INVALID_SOCKET;
    NodeId id = 0;
    int height = 0;

    in_addr ipv4Addr;
    ipv4Addr.s_addr = 0xa0b0c001;
    
    CAddress addr = CAddress(CService(ipv4Addr, 7777), NODE_NETWORK);
    std::string pszDest = "";
    bool fInboundIn = false;

    // Test that fFeeler is false by default.
    std::unique_ptr<CNode> pnode1(new CNode(id++, NODE_NETWORK, height, hSocket, addr, 0, 0, CAddress(), pszDest, fInboundIn));
    BOOST_CHECK(pnode1->fInbound == false);
    BOOST_CHECK(pnode1->fFeeler == false);

    fInboundIn = true;
    std::unique_ptr<CNode> pnode2(new CNode(id++, NODE_NETWORK, height, hSocket, addr, 1, 1, CAddress(), pszDest, fInboundIn));
    BOOST_CHECK(pnode2->fInbound == true);
    BOOST_CHECK(pnode2->fFeeler == false);
}

// Each case runs the socket handler loop over nodes without sockets and checks the median starting
// height it computed

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_one_node)
{
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({5}), 5);
}

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_odd_count_unsorted)
{
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({30, 10, 20}), 20);
}

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_even_count_takes_upper_middle)
{
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({10, 40, 20, 30}), 30);
}

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_counts_unreported_heights)
{
    // A node that has not reported its height has nStartingHeight -1
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({-1, -1, 7}), -1);
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({-1, 7, 9}), 7);
}

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_duplicates)
{
    BOOST_CHECK_EQUAL(MedianStartingHeightOf({5, 9, 5}), 5);
}

BOOST_AUTO_TEST_CASE(socket_handler_median_starting_height_full_connection_set)
{
    // DEFAULT_MAX_PEER_CONNECTIONS nodes, the first MAX_OUTBOUND_CONNECTIONS outbound, with
    // heights 124 down to 0
    std::vector<int> heights;
    for (int nHeight = (int)DEFAULT_MAX_PEER_CONNECTIONS - 1; nHeight >= 0; nHeight--)
        heights.push_back(nHeight);
    BOOST_CHECK_EQUAL(MedianStartingHeightOf(heights), 62);
}

/* The order and "chance" use the same time: the clock switches between a time shortly after the
 * last try of half the entries and a time a day later, and each answer belongs to one of them */
BOOST_FIXTURE_TEST_CASE(getaddrmaninfo_order_and_chance_use_the_same_time, TestingSetup)
{
    const int64_t now = 1700000000;
    std::map<std::string, bool> tried; // by address: marked good at the time now
    {
        MockTimeGuard clock(now);
        for (int i = 0; i < 100; ++i) {
            CAddress address(LookupNumeric(strprintf("%d.%d.1.1", 20 + i, i + 1).c_str(), 7688), NODE_NETWORK);
            address.nTime = now;
            const CAddress source(LookupNumeric(strprintf("%d.1.1.1", 20 + i).c_str(), 7688), NODE_NETWORK);
            g_connman->AddNewAddresses({address}, source);
            tried[address.ToString()] = i % 2 == 0;
            if (i % 2 == 0) g_connman->MarkAddressGood(address);
        }
    }

    SwitchingMockTime clock(now, now + 24 * 60 * 60);
    for (int call = 0; call < 50; ++call) {
        const UniValue result = CallRPCHandler("getaddrmaninfo");
        BOOST_REQUIRE(result.size() > 0);
        std::set<double> tried_chances;
        int tried_count = 0;
        int untried_count = 0;
        double previous = 1;
        // The last element is the size
        for (size_t i = 0; i + 1 < result.size(); ++i) {
            const double chance = find_value(result[i], "chance").get_real();
            BOOST_REQUIRE_LE(chance, previous);
            previous = chance;
            const auto it = tried.find(find_value(result[i], "address").get_str());
            BOOST_REQUIRE(it != tried.end());
            if (it->second) {
                ++tried_count;
                tried_chances.insert(chance);
            } else {
                ++untried_count;
                BOOST_REQUIRE_EQUAL(chance, 1);
            }
        }
        // The address manager can drop an address whose place is taken
        BOOST_REQUIRE_GE(tried_count, 30);
        BOOST_REQUIRE_GE(untried_count, 30);
        BOOST_REQUIRE_EQUAL(tried_chances.size(), 1U);
        BOOST_REQUIRE(*tried_chances.begin() == 1 || *tried_chances.begin() == 0.01);
    }
}

/* getaddrmaninfo without a connection manager gives error -31 */
BOOST_FIXTURE_TEST_CASE(getaddrmaninfo_without_connection_manager, TestingSetup)
{
    NoConnman no_connman;
    CheckRPCError("getaddrmaninfo", UniValue(UniValue::VARR), RPC_CLIENT_P2P_DISABLED,
        "Error: Peer-to-peer functionality missing or disabled");
}

BOOST_AUTO_TEST_SUITE_END()
