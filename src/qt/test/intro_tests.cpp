// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The dialog for choosing a data directory

#include "fs.h"
#include "qt/guiutil.h"
#include "qt/intro.h"
#include "qt/test/gui_test_setup.h"
#include "qt/test/gui_test_util.h"
#include "test/test_bitcoin.h"
#include "util.h"

#include <string>
#include <vector>

#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>

static const std::string CANNOT_CREATE = "Error: Cannot create data directory here.";

/** A link to itself, a path below it and a name of 256 characters cannot be checked, for any user. */
struct IntroSetup : public GuiWalletTestingSetup {
    const fs::path m_link{pathTemp / "link"};
    const fs::path m_below_link{m_link / "directory"};
    const fs::path m_long_name{pathTemp / fs::PathFromString(std::string(256, 'a'))};

    IntroSetup() { fs::create_directory_symlink("link", m_link); }
};

/** The message the dialog shows for a typed directory. OK is off until it is there. */
static std::string MessageFor(Intro& dialog, const fs::path& directory)
{
    QLabel& message = Child<QLabel>(dialog, "errorMessage");
    message.clear();
    Child<QLineEdit>(dialog, "dataDirectory").setText(GUIUtil::boostPathToQString(directory));
    BOOST_CHECK(!Child<QDialogButtonBox>(dialog, "buttonBox").button(QDialogButtonBox::Ok)->isEnabled());
    BOOST_REQUIRE(WaitUntil([&message] { return !message.text().isEmpty(); }));
    return message.text().toStdString();
}

static bool OkEnabled(const Intro& dialog)
{
    return Child<QDialogButtonBox>(dialog, "buttonBox").button(QDialogButtonBox::Ok)->isEnabled();
}

/** A directory that cannot be checked gives the message, and one that exists is accepted after it. */
static void CheckRefused(const fs::path& directory, const fs::path& existing)
{
    const HangGuard guard;
    Intro dialog;
    BOOST_CHECK_EQUAL(MessageFor(dialog, directory), CANNOT_CREATE);
    BOOST_CHECK(!OkEnabled(dialog));
    BOOST_CHECK_EQUAL(MessageFor(dialog, existing).find("Directory already exists."), 0U);
    BOOST_CHECK(OkEnabled(dialog));
}

BOOST_FIXTURE_TEST_SUITE(intro_tests, IntroSetup)

BOOST_AUTO_TEST_CASE(typed_link_to_itself_cannot_be_checked)
{
    CheckRefused(m_link, pathTemp);
}

BOOST_AUTO_TEST_CASE(typed_path_below_a_link_to_itself_cannot_be_checked)
{
    CheckRefused(m_below_link, pathTemp);
}

BOOST_AUTO_TEST_CASE(typed_long_name_cannot_be_checked)
{
    CheckRefused(m_long_name, pathTemp);
}

BOOST_AUTO_TEST_CASE(typed_new_directory_and_file)
{
    const HangGuard guard;
    Intro dialog;
    BOOST_CHECK_EQUAL(MessageFor(dialog, pathTemp / "new" / "directory"), "A new data directory will be created.");
    BOOST_CHECK(OkEnabled(dialog));

    fs::ofstream(pathTemp / "file") << "content";
    BOOST_CHECK_EQUAL(MessageFor(dialog, pathTemp / "file"), "Error: Path already exists, and is not a directory.");
    BOOST_CHECK(!OkEnabled(dialog));
}

BOOST_AUTO_TEST_CASE(saved_directory_that_cannot_be_checked)
{
    const ArgGuard no_datadir("-datadir");
    for (const fs::path& directory : {m_link, m_below_link, m_long_name}) {
        QSettings().setValue("strDataDir", GUIUtil::boostPathToQString(directory));
        const HangGuard guard;
        DialogCloser closer;
        BOOST_CHECK(!Intro::pickDataDirectory());
        BOOST_CHECK_EQUAL(closer.TakeClosed(), "Welcome\n");
        BOOST_CHECK(!gArgs.IsArgSet("-datadir"));
    }
}

BOOST_AUTO_TEST_CASE(saved_directory_that_exists)
{
    const ArgGuard no_datadir("-datadir");
    QSettings().setValue("strDataDir", GUIUtil::boostPathToQString(pathTemp));
    const HangGuard guard;
    DialogCloser closer;
    BOOST_CHECK(Intro::pickDataDirectory());
    BOOST_CHECK_EQUAL(closer.TakeClosed(), "");
    BOOST_CHECK_EQUAL(gArgs.GetArg("-datadir", ""), fs::PathToString(pathTemp));
}

BOOST_AUTO_TEST_SUITE_END()
