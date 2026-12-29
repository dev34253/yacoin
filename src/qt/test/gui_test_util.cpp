// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "qt/test/gui_test_util.h"

#include "base58.h"
#include "key.h"
#include "script/standard.h"
#include "sync.h"
#include "test/test_bitcoin.h"
#include "uint256.h"
#include "wallet/wallet.h"

#include <utility>

#include <QApplication>
#include <QDialog>
#include <QMessageBox>

DialogCloser::DialogCloser()
{
    QObject::connect(&m_timer, &QTimer::timeout, [this] { CloseActive(); });
    m_timer.start(1);
}

void DialogCloser::CloseActive()
{
    QDialog* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (!dialog) return;
    m_closed += dialog->windowTitle().toStdString();
    if (const QMessageBox* box = qobject_cast<QMessageBox*>(dialog)) m_closed += ": " + box->text().toStdString();
    m_closed += "\n";
    dialog->reject();
}

std::string DialogCloser::TakeClosed()
{
    return std::exchange(m_closed, {});
}

CKeyID OtherAddress(unsigned char n)
{
    return CKeyID(uint160(std::vector<unsigned char>(20, n)));
}

QString AddressText(const CKeyID& id)
{
    return QString::fromStdString(CBitcoinAddress(id).ToString());
}

CKeyID AddKey(CWallet& wallet)
{
    CKey key;
    key.MakeNewKey(true);
    LOCK(wallet.cs_wallet);
    BOOST_REQUIRE(wallet.AddKeyPubKey(key, key.GetPubKey()));
    return key.GetPubKey().GetID();
}

std::vector<COutPoint> AddCoins(CWallet& wallet, unsigned int count, CAmount value)
{
    CMutableTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(InsecureRand256(), 0)));
    tx.vout.assign(count, CTxOut(value, GetScriptForDestination(AddKey(wallet))));
    const CWalletTx wtx(&wallet, MakeTransactionRef(tx));
    BOOST_REQUIRE(wallet.AddToWallet(wtx));

    std::vector<COutPoint> coins;
    for (unsigned int i = 0; i < count; ++i) {
        coins.push_back(COutPoint(wtx.GetHash(), i));
    }
    return coins;
}
