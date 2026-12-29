// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Initial download with the main network's parameters: IsInitialBlockDownload, getblocktemplate
// and getwork, and the getheaders and inv messages of a peer.
//
// The checks are the cases of the suite initial_download_cases. Each case runs in a process of its
// own, so that its result does not depend on the suites that ran before. The suite is off by
// default; initial_download_tests starts the program again for each case.

#if !defined(WIN32) && !defined(LOW_DIFFICULTY_FOR_DEVELOPMENT)

#if defined(HAVE_CONFIG_H)
#include "config/yacoin-config.h"
#endif

#include "chain.h"
#include "checkpoints.h"
#include "net_processing.h"
#include "primitives/block.h"
#include "protocol.h"
#include "random.h"
#include "rpc/protocol.h"
#include "sync.h"
#include "tinyformat.h"
#include "utiltime.h"
#include "validation.h"
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#endif

#include "test/consensus_test_util.h"
#include "test/p2p_test_util.h"
#include "test/rpc_test_util.h"
#include "test/test_bitcoin.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <boost/test/tree/traverse.hpp>
#include <boost/test/unit_test.hpp>
#include <univalue.h>

extern char** environ;

namespace
{

const char* const CASES_SUITE = "initial_download_cases";
const char* const TESTS_SUITE = "initial_download_tests";
/** The case of initial_download_tests that compares the suites */
const char* const COMPARE_CASE = "suites_have_the_same_cases";

/** The main network's genesis block as the tip, and a peer-to-peer set-up as the node's */
struct InitialDownloadSetup : public TestingSetup {
    InitialDownloadSetup()
    {
        InitP2PTestConnman(*connman);
        BOOST_REQUIRE_MESSAGE(IsInitialBlockDownload(), "this case needs a new process");
    }
};

void SetTip(SyntheticChain& chain, int height, int64_t time)
{
    CBlockIndex* index = chain.Add(nullptr, time, TEST_BITS);
    index->nHeight = height;
    chain.SetActiveTip(index);
}

void CheckRefusedInInitialDownload(const std::string& method, const UniValue& params)
{
    CheckRPCError(method, params, RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Yacoin is downloading blocks...");
}

/** The names of a suite's cases, whether they are enabled or not */
std::set<std::string> CaseNames(const std::string& suite)
{
    struct Collector : public boost::unit_test::test_tree_visitor {
        std::set<std::string> m_names;
        void visit(const boost::unit_test::test_case& test_case) override { m_names.insert(test_case.p_name); }
    };
    const boost::unit_test::test_unit_id id = boost::unit_test::framework::master_test_suite().get(suite);
    BOOST_REQUIRE_MESSAGE(id != boost::unit_test::INV_TEST_UNIT_ID, "no suite " + suite);
    Collector collector;
    boost::unit_test::traverse_test_tree(id, collector, true);
    return collector.m_names;
}

/** text as one word of a shell command */
std::string ShellQuote(const std::string& text)
{
    std::string quoted = "'";
    for (const char c : text) {
        if (c == '\'') {
            quoted += "'\\''";
        } else {
            quoted += c;
        }
    }
    return quoted + "'";
}

/** The shell command that removes the Boost.Test settings from the environment ("" if there are
 * none): they would change which cases run and what is reported */
std::string UnsetBoostTestVariables()
{
    const std::string prefix = "BOOST_TEST_";
    const std::string name_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    std::string command;
    for (char** entry = environ; *entry != nullptr; ++entry) {
        const std::string variable = *entry;
        const std::string name = variable.substr(0, variable.find('='));
        if (name.compare(0, prefix.size(), prefix) != 0) continue;
        if (name.find_first_not_of(name_chars) != std::string::npos) continue; // no name for a shell
        command += "unset " + name + "; ";
    }
    return command;
}

/** The test program as it was started: run-unit-suites.sh names it in TEST_BITCOIN_PROGRAM, which
 * can be a script that starts this program */
std::string TestProgram()
{
    const char* const program = std::getenv("TEST_BITCOIN_PROGRAM");
    return program != nullptr ? program : boost::unit_test::framework::master_test_suite().argv[0];
}

/** Runs the case of initial_download_cases that has the name of the current case, in a new process
 * of the test program, and checks that it ran and passed */
void RunInNewProcess()
{
    const std::string name = boost::unit_test::framework::current_test_case().p_name;
    const std::string options = "--log_level=test_suite --report_level=confirm --report_format=HRF --report_sink=stderr --color_output=no";
    const std::string command = strprintf("%sexec %s --run_test=%s/%s %s 2>&1", UnsetBoostTestVariables(), ShellQuote(TestProgram()), CASES_SUITE, name, options);
    fflush(nullptr);
    FILE* const pipe = popen(command.c_str(), "r");
    BOOST_REQUIRE_MESSAGE(pipe != nullptr, "popen fails");
    std::string output;
    char buffer[4096];
    size_t size;
    while ((size = fread(buffer, 1, sizeof(buffer), pipe)) > 0) {
        output.append(buffer, size);
    }
    const int status = pclose(pipe);

    bool entered = false;
    bool no_errors = false;
    std::string indented; // so that a line of the new process is not read as one of this process
    std::istringstream lines(output);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.find("Entering test case \"" + name + "\"") != std::string::npos) entered = true;
        if (line == "*** No errors detected") no_errors = true;
        if (line.find("is skipped because disabled") != std::string::npos) continue; // the cases that were not named
        indented += "\n    " + line;
    }
    BOOST_CHECK_MESSAGE(status == 0 && entered && no_errors,
        strprintf("%s/%s in a new process: wait status %d, %s, %s; its output:%s", CASES_SUITE, name, status,
            entered ? "entered" : "not entered", no_errors ? "no errors reported" : "no report without errors", indented));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(initial_download_cases, InitialDownloadSetup, *boost::unit_test::disabled())

/* No tip */
BOOST_AUTO_TEST_CASE(no_tip)
{
    SyntheticChain chain;
    chain.SetActiveTip(nullptr);
    BOOST_CHECK(IsInitialBlockDownload());
}

/* A tip one block below the last checkpoint's height, with the current time */
BOOST_AUTO_TEST_CASE(tip_below_estimate)
{
    SyntheticChain chain;
    SetTip(chain, Checkpoints::GetTotalBlocksEstimate() - 1, GetTime());
    BOOST_CHECK(IsInitialBlockDownload());
}

/* A tip at the last checkpoint's height, older than nMaxTipAge */
BOOST_AUTO_TEST_CASE(tip_older_than_max_age)
{
    SyntheticChain chain;
    SetTip(chain, Checkpoints::GetTotalBlocksEstimate(), GetTime() - nMaxTipAge - 60 * 60);
    BOOST_CHECK(IsInitialBlockDownload());
}

/* In initial download the call answers with RPC_CLIENT_IN_INITIAL_DOWNLOAD. */
BOOST_AUTO_TEST_CASE(getblocktemplate)
{
    P2PTestPeer peer(*peerLogic);
    UniValue request(UniValue::VOBJ);
    request.pushKV("mode", "template");
    CheckRefusedInInitialDownload("getblocktemplate", UniValue(UniValue::VARR));
    CheckRefusedInInitialDownload("getblocktemplate", RPCParams(request));
}

#ifdef ENABLE_WALLET
/* In initial download the call answers with RPC_CLIENT_IN_INITIAL_DOWNLOAD. */
BOOST_AUTO_TEST_CASE(getwork)
{
    P2PTestPeer peer(*peerLogic);
    CWallet wallet;
    ValueGuard<std::vector<CWallet*>> one_wallet(vpwallets, {&wallet});
    CheckRefusedInInitialDownload("getwork", UniValue(UniValue::VARR));
    CheckRefusedInInitialDownload("getwork", RPCParams("00"));
}
#endif

/* In initial download, getheaders from a peer that is not whitelisted gets no answer; the ping
 * after it does */
BOOST_AUTO_TEST_CASE(getheaders_not_whitelisted)
{
    CBlockLocator genesis;
    {
        LOCK(cs_main);
        genesis = chainActive.GetLocator(chainActive.Genesis());
    }
    P2PTestPeer peer(*peerLogic);
    peer.Send(NetMsgType::GETHEADERS, genesis, uint256());
    peer.Send(NetMsgType::PING, uint64_t(7));
    const std::vector<std::string> answers = Commands(peer.TakeReceived());
    BOOST_REQUIRE_EQUAL(answers.size(), 1U);
    BOOST_CHECK_EQUAL(answers[0], NetMsgType::PONG);
}

/* In initial download, an inv of an unknown transaction is not requested. */
BOOST_AUTO_TEST_CASE(inv_of_unknown_transaction)
{
    P2PTestPeer peer(*peerLogic);
    peer.Send(NetMsgType::INV, std::vector<CInv>{CInv(MSG_TX, GetRandHash())});
    peer.Send(NetMsgType::PING, uint64_t(7));
    peer.RunSendMessages();
    const std::vector<P2PTestMessage> received = peer.TakeReceived();
    BOOST_CHECK_EQUAL(WithCommand(received, NetMsgType::PONG).size(), 1U);
    BOOST_CHECK_EQUAL(WithCommand(received, NetMsgType::GETDATA).size(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(initial_download_tests)

BOOST_AUTO_TEST_CASE(no_tip) { RunInNewProcess(); }
BOOST_AUTO_TEST_CASE(tip_below_estimate) { RunInNewProcess(); }
BOOST_AUTO_TEST_CASE(tip_older_than_max_age) { RunInNewProcess(); }
BOOST_AUTO_TEST_CASE(getblocktemplate) { RunInNewProcess(); }
#ifdef ENABLE_WALLET
BOOST_AUTO_TEST_CASE(getwork) { RunInNewProcess(); }
#endif
BOOST_AUTO_TEST_CASE(getheaders_not_whitelisted) { RunInNewProcess(); }
BOOST_AUTO_TEST_CASE(inv_of_unknown_transaction) { RunInNewProcess(); }

/* Each case of initial_download_cases is started by the case of the same name here */
BOOST_AUTO_TEST_CASE(suites_have_the_same_cases)
{
    std::set<std::string> started = CaseNames(TESTS_SUITE);
    BOOST_CHECK_EQUAL(started.erase(COMPARE_CASE), 1U);
    const std::set<std::string> cases = CaseNames(CASES_SUITE);
    BOOST_CHECK(!cases.empty());
    BOOST_CHECK_EQUAL_COLLECTIONS(started.begin(), started.end(), cases.begin(), cases.end());
}

BOOST_AUTO_TEST_SUITE_END()

#endif // !WIN32 && !LOW_DIFFICULTY_FOR_DEVELOPMENT
