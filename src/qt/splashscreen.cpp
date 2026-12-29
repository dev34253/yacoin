// Copyright (c) 2011-2016 The Bitcoin Core developers
// Copyright (c) 2017-2025 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/yacoin-config.h"
#endif

#include "splashscreen.h"

#include "networkstyle.h"

#include "clientversion.h"
#include "init.h"
#include "util.h"
#include "ui_interface.h"
#include "clientversion.h"

#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#endif

#include <QApplication>
#include <QCloseEvent>
#include <QDesktopWidget>
#include <QPainter>
#include <QRadialGradient>

int SetVersionFont(QPainter& painter, const QString& family, float factor, const QString& text, int max_width)
{
    painter.setFont(QFont(family, int(15 * factor)));
    const int width = painter.fontMetrics().width(text);
    if (width <= max_width) return width;
    painter.setFont(QFont(family, int(10 * factor)));
    return painter.fontMetrics().width(text);
}

SplashScreen::SplashScreen(Qt::WindowFlags f, const NetworkStyle *networkStyle) :
    QWidget(0, f), curAlignment(0)
{
    // set reference point, paddings
    int paddingRight            = 50;
    int paddingTop              = 50;
    int titleVersionVSpace      = 25;
    int titleCopyrightVSpace    = 50;
    int logoVSpace              = 100;

    float fontFactor            = 1.0;
    float devicePixelRatio      = 1.0;
#if QT_VERSION > 0x050100
    devicePixelRatio = ((QGuiApplication*)QCoreApplication::instance())->devicePixelRatio();
#endif

    // define text to place
    QString titleText       = tr(PACKAGE_NAME);
    QString versionText     = QString("Version %1").arg(QString::fromStdString(FormatFullVersion()));
    QString copyrightText   = QString::fromUtf8(CopyrightHolders(strprintf("\xc2\xA9 %u-%u ", 2013, COPYRIGHT_YEAR)).c_str());
    QString titleAddText    = networkStyle->getTitleAddText();

    QString font            = QApplication::font().toString();

    // create a bitmap according to device pixelratio
    QSize splashSize(800*devicePixelRatio,500*devicePixelRatio);
    pixmap = QPixmap(splashSize);

#if QT_VERSION > 0x050100
    // change to HiDPI if it makes sense
    pixmap.setDevicePixelRatio(devicePixelRatio);
#endif

    QPainter pixPaint(&pixmap);
    pixPaint.setPen(QColor(100,100,100));

    // draw a slightly radial gradient
    QRadialGradient gradient(QPoint(0,0), splashSize.width()/devicePixelRatio);
    gradient.setColorAt(0, Qt::white);
    gradient.setColorAt(1, QColor(247,247,247));
    QRect rGradient(QPoint(0,0), splashSize);
    pixPaint.fillRect(rGradient, gradient);

    // draw the yacoin logo, expected size of PNG: 750x275
    QPixmap fullLogo(":/images/splash");
    // Remove the border of the logo
    int borderSize = 1;
    QPixmap clippedLogo = fullLogo.copy(borderSize, borderSize,
                                         fullLogo.width() - 2*borderSize,
                                         fullLogo.height() - 2*borderSize);
    // Optional: scale logo to fit splash screen
    QPixmap scaledLogo = clippedLogo.scaled(pixmap.size() / devicePixelRatio, Qt::KeepAspectRatio, Qt::SmoothTransformation);

    int centerX = pixmap.width() / devicePixelRatio / 2;

    // Center the logo on the splash screen
    QPoint centerPoint(
        (pixmap.width() / devicePixelRatio - scaledLogo.width()) / 2,
        logoVSpace  // Adjust vertical offset
    );

    pixPaint.drawPixmap(centerPoint, scaledLogo);

    // Title text
    pixPaint.setFont(QFont(font, 33*fontFactor));
    QFontMetrics fm = pixPaint.fontMetrics();
    int titleTextWidth = fm.width(titleText);
    if (titleTextWidth > 176) {
        fontFactor = fontFactor * 176 / titleTextWidth;
    }

    pixPaint.setFont(QFont(font, 33*fontFactor));
    fm = pixPaint.fontMetrics();
    titleTextWidth  = fm.width(titleText);
    pixPaint.drawText(centerX - titleTextWidth / 2, paddingTop, titleText);

    // Version text
    const int max_version_width = splashSize.width() / devicePixelRatio - 2 * paddingRight;
    const int versionTextWidth = SetVersionFont(pixPaint, font, fontFactor, versionText, max_version_width);
    pixPaint.drawText(centerX - versionTextWidth / 2, paddingTop + titleVersionVSpace, versionText);

    // Copyright text
    pixPaint.setFont(QFont(font, 15*fontFactor));
    fm = pixPaint.fontMetrics();
    int copyrightWidth = fm.width(copyrightText);
    pixPaint.drawText(centerX - copyrightWidth / 2, paddingTop + titleCopyrightVSpace, copyrightText);

    // draw additional text if special network
    if(!titleAddText.isEmpty()) {
        QFont boldFont = QFont(font, 10*fontFactor);
        boldFont.setWeight(QFont::Bold);
        pixPaint.setFont(boldFont);
        fm = pixPaint.fontMetrics();
        int titleAddTextWidth  = fm.width(titleAddText);
        pixPaint.drawText(centerX - titleAddTextWidth / 2, 15, titleAddText);
    }

    pixPaint.end();

    // Set window title
    setWindowTitle(titleText + " " + titleAddText);

    // Resize window and move to center of desktop, disallow resizing
    QRect r(QPoint(), QSize(pixmap.size().width()/devicePixelRatio,pixmap.size().height()/devicePixelRatio));
    resize(r.size());
    setFixedSize(r.size());
    move(QApplication::desktop()->screenGeometry().center() - r.center());

    subscribeToCoreSignals();
    installEventFilter(this);
}

SplashScreen::~SplashScreen()
{
    unsubscribeFromCoreSignals();
}

bool SplashScreen::eventFilter(QObject * obj, QEvent * ev) {
    if (ev->type() == QEvent::KeyPress) {
        QKeyEvent *keyEvent = static_cast<QKeyEvent *>(ev);
        if(keyEvent->text()[0] == 'q' && breakAction != nullptr) {
            breakAction();
        }
    }
    return QObject::eventFilter(obj, ev);
}

void SplashScreen::slotFinish(QWidget *mainWin)
{
    Q_UNUSED(mainWin);

    /* If the window is minimized, hide() will be ignored. */
    /* Make sure we de-minimize the splashscreen window before hiding */
    if (isMinimized())
        showNormal();
    hide();
    deleteLater(); // No more need for this
}

static void InitMessage(SplashScreen *splash, const std::string &message)
{
    QMetaObject::invokeMethod(splash, "showMessage",
        Qt::QueuedConnection,
        Q_ARG(QString, QString::fromStdString(message)),
        Q_ARG(int, Qt::AlignBottom|Qt::AlignHCenter),
        Q_ARG(QColor, QColor(55,55,55)));
}

static void ShowProgress(SplashScreen *splash, const std::string &title, int nProgress)
{
    InitMessage(splash, title + strprintf("%d", nProgress) + "%");
}

void SplashScreen::setBreakAction(const std::function<void(void)> &action)
{
    breakAction = action;
}

static void SetProgressBreakAction(SplashScreen *splash, const std::function<void(void)> &action)
{
    QMetaObject::invokeMethod(splash, "setBreakAction",
        Qt::QueuedConnection,
        Q_ARG(std::function<void(void)>, action));
}

#ifdef ENABLE_WALLET
void SplashScreen::ConnectWallet(CWallet* wallet)
{
    m_conn_wallet_show_progress.push_back(wallet->ShowProgress.connect([this](const std::string& title, int nProgress) { ShowProgress(this, title, nProgress); }));
}
#endif

void SplashScreen::subscribeToCoreSignals()
{
    // Connect signals to client
    m_conn_init_message = uiInterface.InitMessage.connect([this](const std::string& message) { InitMessage(this, message); });
    m_conn_show_progress = uiInterface.ShowProgress.connect([this](const std::string& title, int nProgress) { ShowProgress(this, title, nProgress); });
    m_conn_set_progress_break_action = uiInterface.SetProgressBreakAction.connect([this](std::function<void(void)> action) { SetProgressBreakAction(this, action); });
#ifdef ENABLE_WALLET
    m_conn_load_wallet = uiInterface.LoadWallet.connect([this](CWallet* wallet) { ConnectWallet(wallet); });
#endif
}

void SplashScreen::unsubscribeFromCoreSignals()
{
    // Disconnect signals from client
    m_conn_init_message.disconnect();
    m_conn_show_progress.disconnect();
    m_conn_set_progress_break_action.disconnect();
#ifdef ENABLE_WALLET
    m_conn_load_wallet.disconnect();
    for (boost::signals2::connection& conn : m_conn_wallet_show_progress) {
        conn.disconnect();
    }
#endif
}

void SplashScreen::showMessage(const QString &message, int alignment, const QColor &color)
{
    curMessage = message;
    curAlignment = alignment;
    curColor = color;
    update();
}

void SplashScreen::paintEvent(QPaintEvent *event)
{
    QPainter painter(this);
    painter.drawPixmap(0, 0, pixmap);
    QRect r = rect().adjusted(5, 5, -5, -5);
    painter.setPen(curColor);
    painter.drawText(r, curAlignment, curMessage);
}

void SplashScreen::closeEvent(QCloseEvent *event)
{
    StartShutdown(); // allows an "emergency" shutdown during startup
    event->ignore();
}
