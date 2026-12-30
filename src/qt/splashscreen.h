// Copyright (c) 2011-2016 The Bitcoin Core developers
// Copyright (c) 2017-2025 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_SPLASHSCREEN_H
#define BITCOIN_QT_SPLASHSCREEN_H

#include "ui_interface.h"

#include <functional>
#include <vector>

#include <QSplashScreen>

class CWallet;
class NetworkStyle;
class QPainter;

/** Sets the font of the version line, a smaller one for a text wider than max_width, and returns the width of the text in it. */
int SetVersionFont(QPainter& painter, const QString& family, float factor, const QString& text, int max_width);

/** Class for the splashscreen with information of the running client.
 *
 * @note this is intentionally not a QSplashScreen. Bitcoin Core initialization
 * can take a long time, and in that case a progress window that cannot be
 * moved around and minimized has turned out to be frustrating to the user.
 */
class SplashScreen : public QWidget
{
    Q_OBJECT

public:
    explicit SplashScreen(Qt::WindowFlags f, const NetworkStyle *networkStyle);
    ~SplashScreen();

protected:
    void paintEvent(QPaintEvent *event);
    void closeEvent(QCloseEvent *event);

public Q_SLOTS:
    /** Slot to call finish() method as it's not defined as slot */
    void slotFinish(QWidget *mainWin);

    /** Show message and progress */
    void showMessage(const QString &message, int alignment, const QColor &color);

    /** Sets the break action */
    void setBreakAction(const std::function<void(void)> &action);
protected:
    bool eventFilter(QObject * obj, QEvent * ev);

private:
    /** Connect core signals to splash screen */
    void subscribeToCoreSignals();
    /** Disconnect core signals to splash screen */
    void unsubscribeFromCoreSignals();
    /** Connect wallet signals to splash screen */
    void ConnectWallet(CWallet*);

    QPixmap pixmap;
    QString curMessage;
    QColor curColor;
    int curAlignment;

    // Connections to the core signals and to each wallet's ShowProgress, disconnected by unsubscribeFromCoreSignals()
    boost::signals2::connection m_conn_init_message;
    boost::signals2::connection m_conn_show_progress;
    boost::signals2::connection m_conn_set_progress_break_action;
    boost::signals2::connection m_conn_load_wallet;
    std::vector<boost::signals2::connection> m_conn_wallet_show_progress;

    std::function<void(void)> breakAction;
};

#endif // BITCOIN_QT_SPLASHSCREEN_H
