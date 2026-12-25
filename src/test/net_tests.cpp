// Copyright (c) 2012-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include "addrman.h"
#include "test/p2p_test_util.h"
#include "test/test_bitcoin.h"
#include <string>
#include <boost/test/unit_test.hpp>
#include "hash.h"
#include "serialize.h"
#include "streams.h"
#include "net.h"
#include "netbase.h"
#include "chainparams.h"
#include "ui_interface.h"
#include "util.h"

#include <memory>
#include <vector>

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

BOOST_AUTO_TEST_SUITE_END()
