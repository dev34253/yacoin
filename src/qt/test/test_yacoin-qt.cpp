// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#define BOOST_TEST_MODULE Yacoin GUI Test Suite

#if defined(HAVE_CONFIG_H)
#include "config/yacoin-config.h"
#endif

#include "init.h"
#include "qt/test/gui_test_setup.h"

#include <cstdio>
#include <cstdlib>

#include <boost/test/unit_test.hpp>

#include <QApplication>

#if defined(QT_STATICPLUGIN)
#include <QtPlugin>
Q_IMPORT_PLUGIN(QOffscreenIntegrationPlugin)
#endif

static void SetSettingsPath(const QString& directory)
{
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory);
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, directory);
}

/** The QApplication every widget needs, on Qt's offscreen platform, for the whole run. A shutdown
 * request still set at the end fails the run. Not in a namespace: Q_INIT_RESOURCE does not work
 * in one. */
struct OffscreenApplication {
    int m_argc = 3;
    char m_name[15] = "test_yacoin-qt";
    char m_option[10] = "-platform";
    char m_platform[10] = "offscreen";
    char* m_argv[4] = {m_name, m_option, m_platform, nullptr};
    QApplication m_app;

    OffscreenApplication() : m_app(m_argc, m_argv)
    {
        Q_INIT_RESOURCE(bitcoin);
        QApplication::setOrganizationName("Yacoin");
        QApplication::setApplicationName("test_yacoin-qt");
        SetSettingsPath("/dev/null");
    }

    ~OffscreenApplication()
    {
        if (ShutdownRequested()) {
            fprintf(stderr, "test_yacoin-qt: a shutdown was requested during the tests; exiting with failure\n");
            // Lets Boost.Test release its log and report sinks before exit() runs the static destructors.
            boost::unit_test::framework::shutdown();
            exit(EXIT_FAILURE);
        }
    }
};

BOOST_GLOBAL_FIXTURE(OffscreenApplication);

SettingsPath::SettingsPath(const QString& directory)
{
    SetSettingsPath(directory);
    m_settings.reset(new QSettings);
}

SettingsPath::~SettingsPath()
{
    SetSettingsPath("/dev/null");
}

GuiWalletTestingSetup::GuiWalletTestingSetup() : m_style(PlatformStyle::instantiate("other"))
{
    BOOST_REQUIRE(m_style);
}

GuiWalletTestingSetup::~GuiWalletTestingSetup()
{
    BOOST_CHECK(!ShutdownRequested());
}

BOOST_FIXTURE_TEST_SUITE(gui_test_setup_tests, GuiWalletTestingSetup)

static void SetAndReadSetting()
{
    BOOST_CHECK(!QSettings().contains("gui_test_setup"));
    QSettings().setValue("gui_test_setup", 7);
    BOOST_CHECK_EQUAL(QSettings().value("gui_test_setup").toInt(), 7);
}

BOOST_AUTO_TEST_CASE(a_setting_is_there_for_the_next_object)
{
    SetAndReadSetting();
}

BOOST_AUTO_TEST_CASE(a_setting_is_gone_for_the_next_case)
{
    SetAndReadSetting();
}

BOOST_AUTO_TEST_SUITE_END()
