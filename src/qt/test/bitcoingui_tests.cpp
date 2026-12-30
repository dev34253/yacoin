// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The main window's progress dialog

#include "qt/bitcoingui.h"
#include "qt/networkstyle.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"

#include <memory>
#include <vector>

#include <QApplication>
#include <QPointer>
#include <QProgressDialog>

struct MainWindowSetup : public GuiWalletTestingSetup {
    std::unique_ptr<const NetworkStyle> m_network_style{NetworkStyle::instantiate("main")};
    BitcoinGUI m_window{m_style.get(), m_network_style.get()};

    void ShowProgress(int progress)
    {
        BOOST_REQUIRE(QMetaObject::invokeMethod(&m_window, "showProgress", Qt::DirectConnection, Q_ARG(QString, "A title"), Q_ARG(int, progress)));
    }

    std::vector<QProgressDialog*> ProgressDialogs() const
    {
        std::vector<QProgressDialog*> dialogs;
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (QProgressDialog* dialog = qobject_cast<QProgressDialog*>(widget)) dialogs.push_back(dialog);
        }
        return dialogs;
    }
};

BOOST_FIXTURE_TEST_SUITE(bitcoingui_tests, MainWindowSetup)

BOOST_AUTO_TEST_CASE(progress_dialog_closes_at_100)
{
    // The second round starts with a new dialog
    for (int round = 0; round < 2; ++round) {
        ShowProgress(0);
        BOOST_REQUIRE_EQUAL(ProgressDialogs().size(), 1U);
        const QPointer<QProgressDialog> dialog = ProgressDialogs()[0];
        ShowProgress(50);
        BOOST_CHECK_EQUAL(dialog->value(), 50);
        BOOST_CHECK(dialog->isVisible());
        ShowProgress(100);
        BOOST_CHECK(!dialog->isVisible());
        BOOST_CHECK(WaitUntil([&dialog] { return dialog.isNull(); }));
    }
}

// After 100 the main window has no progress dialog until the next 0.
BOOST_AUTO_TEST_CASE(no_progress_dialog_after_100)
{
    ShowProgress(0);
    ShowProgress(100);
    BOOST_REQUIRE_EQUAL(ProgressDialogs().size(), 1U);
    const QPointer<QProgressDialog> dialog = ProgressDialogs()[0];
    const int value = dialog->value();
    ShowProgress(50);
    BOOST_CHECK_EQUAL(dialog->value(), value);
    BOOST_CHECK(!dialog->isVisible());
    BOOST_CHECK(WaitUntil([&dialog] { return dialog.isNull(); }));
    BOOST_CHECK_EQUAL(ProgressDialogs().size(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
