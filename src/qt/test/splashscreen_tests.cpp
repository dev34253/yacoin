// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The splash screen's signals and version line

#include "qt/networkstyle.h"
#include "qt/splashscreen.h"
#include "qt/test/gui_test_setup.h"
#include "ui_interface.h"

#include <cstddef>
#include <memory>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <QApplication>
#include <QFontMetrics>
#include <QPainter>
#include <QPixmap>

/** The number of slots of each signal the splash screen connects to */
static std::vector<size_t> CountSlots()
{
    return {
        uiInterface.InitMessage.num_slots(),
        uiInterface.ShowProgress.num_slots(),
        uiInterface.SetProgressBreakAction.num_slots(),
        uiInterface.LoadWallet.num_slots(),
    };
}

BOOST_FIXTURE_TEST_SUITE(splashscreen_tests, GuiWalletTestingSetup)

// The splash screen disconnects from the signals when it is deleted.
BOOST_AUTO_TEST_CASE(splash_screen_disconnects)
{
    const std::unique_ptr<const NetworkStyle> style(NetworkStyle::instantiate("main"));
    const std::vector<size_t> before = CountSlots();
    std::unique_ptr<SplashScreen> splash(new SplashScreen(0, style.get()));
    const std::vector<size_t> connected = CountSlots();
    splash.reset();
    const std::vector<size_t> after = CountSlots();
    for (size_t i = 0; i < before.size(); ++i) {
        BOOST_CHECK_EQUAL(connected[i], before[i] + 1);
        BOOST_CHECK_EQUAL(after[i], before[i]);
    }
}

BOOST_AUTO_TEST_CASE(version_line_font)
{
    const QString family = QApplication::font().toString();
    const QString text = "A line of text";
    QPixmap pixmap(1, 1);
    QPainter painter(&pixmap);
    painter.setFont(QFont(family, 15));
    const int width = painter.fontMetrics().width(text);
    painter.setFont(QFont(family, 7));

    BOOST_CHECK_EQUAL(SetVersionFont(painter, family, 1, text, width), width);
    BOOST_CHECK_EQUAL(painter.font().pointSize(), 15);

    const int small_width = SetVersionFont(painter, family, 1, text, width - 1);
    BOOST_CHECK_EQUAL(painter.font().pointSize(), 10);
    BOOST_CHECK_EQUAL(small_width, painter.fontMetrics().width(text));
    BOOST_CHECK_LT(small_width, width);

    SetVersionFont(painter, family, 0.8f, text, width);
    BOOST_CHECK_EQUAL(painter.font().pointSize(), 12);
    SetVersionFont(painter, family, 0.8f, text, 0);
    BOOST_CHECK_EQUAL(painter.font().pointSize(), 8);
}

BOOST_AUTO_TEST_SUITE_END()
