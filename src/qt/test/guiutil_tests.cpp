// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The autostart file

#include "chainparamsbase.h"
#include "fs.h"
#include "qt/guiutil.h"
#include "qt/test/gui_test_setup.h"
#include "test/test_bitcoin.h"

#include <cstdlib>
#include <iterator>
#include <optional>
#include <string>
#include <utility>

#include <boost/test/unit_test.hpp>

#ifdef Q_OS_LINUX

/** XDG_CONFIG_HOME is a directory of the test. */
struct AutostartSetup : public GuiWalletTestingSetup {
    std::optional<std::string> m_config_home;

    AutostartSetup()
    {
        if (const char* config_home = getenv("XDG_CONFIG_HOME")) m_config_home = config_home;
        BOOST_REQUIRE_EQUAL(setenv("XDG_CONFIG_HOME", (pathTemp / "config").c_str(), 1), 0);
    }
    ~AutostartSetup()
    {
        if (m_config_home) {
            setenv("XDG_CONFIG_HOME", m_config_home->c_str(), 1);
        } else {
            unsetenv("XDG_CONFIG_HOME");
        }
    }

    fs::path File(const std::string& name) const { return pathTemp / "config" / "autostart" / fs::PathFromString(name); }
};

static std::string ReadFile(const fs::path& path)
{
    fs::ifstream file(path);
    return std::string(std::istreambuf_iterator<char>(file), {});
}

BOOST_FIXTURE_TEST_SUITE(guiutil_tests, AutostartSetup)

BOOST_AUTO_TEST_CASE(autostart_file_name)
{
    const std::string program = fs::PathToString(fs::read_symlink("/proc/self/exe"));
    const fs::path main = File("yacoin.desktop"), regtest = File("yacoin-regtest.desktop");

    BOOST_CHECK(!GUIUtil::GetStartOnSystemStartup());
    BOOST_CHECK(GUIUtil::SetStartOnSystemStartup(true));
    BOOST_CHECK(GUIUtil::GetStartOnSystemStartup());
    BOOST_CHECK_EQUAL(ReadFile(main), GUIUtil::AutostartFileContent(program, CBaseChainParams::MAIN));
    BOOST_CHECK(!fs::exists(regtest));

    {
        const ArgGuard regtest_arg("-regtest", "1");
        BOOST_CHECK(!GUIUtil::GetStartOnSystemStartup());
        BOOST_CHECK(GUIUtil::SetStartOnSystemStartup(true));
        BOOST_CHECK(GUIUtil::GetStartOnSystemStartup());
        BOOST_CHECK_EQUAL(ReadFile(regtest), GUIUtil::AutostartFileContent(program, CBaseChainParams::REGTEST));
        BOOST_CHECK(GUIUtil::SetStartOnSystemStartup(false));
        BOOST_CHECK(!GUIUtil::GetStartOnSystemStartup());
        BOOST_CHECK(!fs::exists(regtest));
        BOOST_CHECK(fs::exists(main));
    }

    BOOST_CHECK(GUIUtil::GetStartOnSystemStartup());
    BOOST_CHECK(GUIUtil::SetStartOnSystemStartup(false));
    BOOST_CHECK(!GUIUtil::GetStartOnSystemStartup());
    BOOST_CHECK(!fs::exists(main));
}

BOOST_AUTO_TEST_CASE(autostart_file_content)
{
    BOOST_CHECK_EQUAL(GUIUtil::AutostartFileContent("/opt/yacoin/yacoin-qt", CBaseChainParams::MAIN),
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Yacoin\n"
        "Exec=\"/opt/yacoin/yacoin-qt\" -min -testnet=0 -regtest=0\n"
        "Terminal=false\n"
        "Hidden=false\n");
    BOOST_CHECK_EQUAL(GUIUtil::AutostartFileContent("/opt/yacoin/yacoin-qt", CBaseChainParams::REGTEST),
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Yacoin (regtest)\n"
        "Exec=\"/opt/yacoin/yacoin-qt\" -min -testnet=0 -regtest=1\n"
        "Terminal=false\n"
        "Hidden=false\n");
}

// Each character is written as the Desktop Entry Specification describes for a quoted argument.
BOOST_AUTO_TEST_CASE(exec_with_reserved_characters)
{
    const std::pair<std::string, std::string> characters[] = {
        {" ", " "},
        {"\"", R"(\\")"},
        {"$", R"(\\$)"},
        {"`", R"(\\`)"},
        {"\\", R"(\\\\)"},
        {"%", "%%"},
        {"\n", R"(\n)"},
        {"\t", R"(\t)"},
        {"\r", R"(\r)"},
    };
    for (const auto& [character, written] : characters) {
        const std::string content = GUIUtil::AutostartFileContent("/opt/a" + character + "b/yacoin-qt", CBaseChainParams::MAIN);
        const std::string exec = "\nExec=\"/opt/a" + written + "b/yacoin-qt\" -min -testnet=0 -regtest=0\nTerminal=false\n";
        BOOST_CHECK_MESSAGE(content.find(exec) != std::string::npos, "no" << exec << "in\n"
                                                                          << content);
    }
}

BOOST_AUTO_TEST_SUITE_END()

#endif // Q_OS_LINUX
