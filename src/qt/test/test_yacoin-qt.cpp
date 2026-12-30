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
#include <limits>
#include <string>

#include <boost/test/unit_test.hpp>

#include <QApplication>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QString>
#include <QStringList>
#include <QSysInfo>
#include <QTemporaryDir>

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

/** QSettings keeps its file in a new directory, which goes with the fixture. */
struct SettingsFileSetup {
    QTemporaryDir m_directory;
    SettingsPath m_settings_path{m_directory.path()};
    const QString m_settings_file = m_directory.path() + "/Yacoin/test_yacoin-qt.ini";
    const QString m_lock_file = m_directory.path() + "/test.lock";

    SettingsFileSetup() { BOOST_REQUIRE(m_directory.isValid()); }
};

static std::string ReadFile(const QString& path)
{
    QFile file(path);
    BOOST_REQUIRE(file.open(QIODevice::ReadOnly));
    return file.readAll().toStdString();
}

static void WriteFile(const QString& path, const QByteArray& text)
{
    BOOST_REQUIRE(QDir().mkpath(QFileInfo(path).path()));
    QFile file(path);
    BOOST_REQUIRE(file.open(QIODevice::WriteOnly));
    BOOST_REQUIRE_EQUAL(file.write(text), text.size());
}

/** The text of a lock file whose process does not run: Linux gives no process an id as large as the
 * largest int. */
static QByteArray LockOfEndedProcess(const QString& host)
{
    return QByteArray::number(std::numeric_limits<int>::max()) + "\ntest_yacoin-qt\n" + host.toUtf8() + "\n";
}

BOOST_FIXTURE_TEST_SUITE(settings_file_tests, SettingsFileSetup)

BOOST_AUTO_TEST_CASE(a_setting_is_saved_in_the_file)
{
    QSettings settings;
    settings.setValue("first", 7);
    settings.sync();
    BOOST_CHECK_EQUAL(settings.status(), QSettings::NoError);
    BOOST_CHECK_EQUAL(ReadFile(m_settings_file), "[General]\nfirst=7\n");
    const QStringList files = QDir(m_directory.path() + "/Yacoin").entryList(QDir::Files | QDir::Hidden);
    BOOST_CHECK_EQUAL(files.join(' ').toStdString(), "test_yacoin-qt.ini");
}

BOOST_AUTO_TEST_CASE(a_file_is_read_and_its_settings_are_kept)
{
    WriteFile(m_settings_file, "[General]\nfirst=7\n");
    QSettings settings;
    BOOST_CHECK_EQUAL(settings.value("first").toInt(), 7);
    settings.setValue("second", 8);
    settings.sync();
    BOOST_CHECK_EQUAL(settings.status(), QSettings::NoError);
    BOOST_CHECK_EQUAL(ReadFile(m_settings_file), "[General]\nfirst=7\nsecond=8\n");
}

BOOST_AUTO_TEST_CASE(a_lock_of_an_ended_process_is_taken_over)
{
    const QString host = QSysInfo::machineHostName();
    WriteFile(m_lock_file, LockOfEndedProcess(host));
    QLockFile lock(m_lock_file);
    lock.setStaleLockTime(0);
    BOOST_REQUIRE(lock.tryLock(0));
    BOOST_CHECK_EQUAL(ReadFile(m_lock_file),
        std::to_string(QCoreApplication::applicationPid()) + "\ntest_yacoin-qt\n" + host.toStdString() + "\n");
}

BOOST_AUTO_TEST_CASE(a_lock_of_another_host_is_kept)
{
    const QByteArray text = LockOfEndedProcess(QSysInfo::machineHostName() + "-other");
    WriteFile(m_lock_file, text);
    QLockFile lock(m_lock_file);
    lock.setStaleLockTime(0);
    BOOST_CHECK(!lock.tryLock(0));
    BOOST_CHECK_EQUAL(lock.error(), QLockFile::LockFailedError);
    BOOST_CHECK_EQUAL(ReadFile(m_lock_file), text.toStdString());
}

BOOST_AUTO_TEST_SUITE_END()
