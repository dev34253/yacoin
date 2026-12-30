// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef YACOIN_QT_TEST_GUI_TEST_UTIL_H
#define YACOIN_QT_TEST_GUI_TEST_UTIL_H

#include "amount.h"
#include "primitives/transaction.h"
#include "pubkey.h"

#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <QObject>
#include <QString>
#include <QTimer>

class CWallet;

/** The child of the given type and name; the test case ends if there is none. */
template <typename T>
T& Child(const QObject& parent, const char* name)
{
    T* child = parent.findChild<T*>(name);
    BOOST_REQUIRE_MESSAGE(child, "no child " << name);
    return *child;
}

/**
 * Closes each modal dialog that opens while it lives, as its Escape key does, and keeps the title
 * and, of a message box, the text. A test that may open a modal dialog needs one, or it waits for
 * the user.
 */
class DialogCloser
{
public:
    DialogCloser();
    DialogCloser(const DialogCloser&) = delete;
    DialogCloser& operator=(const DialogCloser&) = delete;

    /** The dialogs closed since the last call, each as a line "<title>: <text>"; empty if none */
    std::string TakeClosed();

private:
    void CloseActive();

    QTimer m_timer;
    std::string m_closed;
};

/** Ends the test program with status 1 and prints the case's name when it lives longer than 20 s. */
class HangGuard
{
public:
    HangGuard();
    ~HangGuard();
    HangGuard(const HangGuard&) = delete;
    HangGuard& operator=(const HangGuard&) = delete;

private:
    void Watch();

    const std::string m_case;
    std::mutex m_mutex;
    std::condition_variable m_cond;
    bool m_done{false};
    std::thread m_thread;
};

/**
 * Runs the event loop until the condition holds, for at most 10 s, and returns whether it holds.
 * A HangGuard watches it.
 */
bool WaitUntil(const std::function<bool()>& condition);

/** An address with no key in the wallet, a different one for each n */
CKeyID OtherAddress(unsigned char n);

/** The Base58 text of an address */
QString AddressText(const CKeyID& id);

/** Adds a new key to the wallet and returns its address. */
CKeyID AddKey(CWallet& wallet);

/** Adds a transaction with `count` outputs of `value` to a new key of the wallet, and returns the outputs. */
std::vector<COutPoint> AddCoins(CWallet& wallet, unsigned int count, CAmount value);

#endif // YACOIN_QT_TEST_GUI_TEST_UTIL_H
