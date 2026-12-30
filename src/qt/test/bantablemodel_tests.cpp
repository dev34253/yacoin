// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The table of banned peers

#include "net.h"
#include "netaddress.h"
#include "netbase.h"
#include "qt/bantablemodel.h"
#include "qt/clientmodel.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "test/test_bitcoin.h"
#include "ui_interface.h"
#include "utiltime.h"

#include <QModelIndex>

/** What the table of banned peers needs: a client model and a connection manager */
struct BanTableSetup : public GuiWalletTestingSetup {
    BanTableSetup()
    {
        CConnman::Options options;
        options.uiInterface = &uiInterface;
        connman->Init(options);
    }
};

BOOST_FIXTURE_TEST_SUITE(bantablemodel_tests, BanTableSetup)

BOOST_AUTO_TEST_CASE(expired_ban_leaves_the_table)
{
    const int64_t start = GetTime();
    MockTimeGuard mock_time(start);
    CNetAddr first, second;
    BOOST_REQUIRE(LookupHost("192.0.2.1", first, false));
    BOOST_REQUIRE(LookupHost("192.0.2.2", second, false));
    connman->Ban(first, BanReasonManuallyAdded, 60);
    connman->Ban(second, BanReasonManuallyAdded, 600);

    ClientModel model(&m_options);
    const BanTableModel& table = *model.getBanTableModel();
    BOOST_CHECK_EQUAL(table.rowCount(QModelIndex()), 2);

    mock_time.Set(start + 100);
    banmap_t bans;
    connman->GetBanned(bans);
    BOOST_CHECK_EQUAL(bans.size(), 1U);
    BOOST_CHECK(WaitUntil([&table] { return table.rowCount(QModelIndex()) == 1; }));
    BOOST_CHECK_EQUAL(table.data(table.index(0, BanTableModel::Address, QModelIndex()), Qt::DisplayRole).toString().toStdString(), "192.0.2.2/32");
}

BOOST_AUTO_TEST_SUITE_END()
