// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_QT_TEST_GUI_TEST_SETUP_H
#define YACOIN_QT_TEST_GUI_TEST_SETUP_H

#include "qt/optionsmodel.h"
#include "qt/platformstyle.h"
#include "wallet/test/wallet_test_fixture.h"

#include <memory>

#include <QSettings>
#include <QString>

class CWallet;
extern CWallet* pwalletMain;

/** Sets the directory of the settings files; the destructor sets /dev/null again. There can be no file
 * below /dev/null, so the settings stay in memory there. */
class SettingsPath
{
public:
    explicit SettingsPath(const QString& directory);
    ~SettingsPath();
    SettingsPath(const SettingsPath&) = delete;
    SettingsPath& operator=(const SettingsPath&) = delete;

private:
    std::unique_ptr<QSettings> m_settings;
};

/**
 * What a dialog needs besides the application: the empty wallet pwalletMain of WalletTestingSetup,
 * the GUI's options and a platform style. A test fills the wallet and then makes its WalletModel,
 * which must not outlive the fixture. What a test or the options set in gArgs is put back. A
 * shutdown request made during a test fails it.
 */
struct GuiWalletTestingSetup : public WalletTestingSetup {
    GuiWalletTestingSetup();
    ~GuiWalletTestingSetup();

    ArgsSnapshot m_args;
    SettingsPath m_settings_path{"/dev/null"};
    OptionsModel m_options;
    std::unique_ptr<const PlatformStyle> m_style;
};

#endif // YACOIN_QT_TEST_GUI_TEST_SETUP_H
