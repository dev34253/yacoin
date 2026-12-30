// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// CWallet's encryption (encrypt, change the passphrase), its key, script
// and watch-only bookkeeping, and its keypool, on the mock wallet database;
// what an exception during the encryption leaves in a wallet file on disk.

#include "script/standard.h"
#include "support/allocators/secure.h"
#include "wallet/crypter.h"
#include "wallet/walletdb.h"

#include "test/child_test_util.h"
#include "wallet/test/wallet_chain_setup.h"
#include "wallet/test/wallet_test_fixture.h"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <memory>
#include <new>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#ifndef WIN32
#include <unistd.h>
#endif

#include <boost/test/unit_test.hpp>

namespace {

const SecureString PASSPHRASE("first passphrase");

/** A second wallet object that loads strFile of the mock environment, as a restart would */
struct Reloaded {
    CWallet wallet;
    DBErrors result;
    explicit Reloaded(const std::string& strFile)
        : wallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, strFile))),
          result(CWalletDB(wallet.GetDBHandle(), "cr+").LoadWallet(&wallet)) {}
};

/** The index of the oldest external keypool entry (the entry is given back) */
int64_t OldestPoolIndex(CWallet& wallet)
{
    int64_t nIndex;
    CKeyPool keypool;
    wallet.ReserveKeyFromKeyPool(nIndex, keypool, false);
    if (nIndex != -1)
        wallet.ReturnKey(nIndex, false, keypool.vchPubKey);
    return nIndex;
}

/** An encrypted, locked wallet object without a database */
struct LockedWallet {
    CWallet wallet;
    CKey key;
    LockedWallet() : key(NewWalletTestKey())
    {
        BOOST_REQUIRE(wallet.LoadCryptedKey(key.GetPubKey(), std::vector<unsigned char>(48, 0x01)));
        BOOST_REQUIRE(wallet.IsLocked());
    }
};

/** Makes path the current directory while it lives */
struct CurrentPathGuard {
    const fs::path saved;
    explicit CurrentPathGuard(const fs::path& path) : saved(fs::current_path()) { fs::current_path(path); }
    ~CurrentPathGuard() { fs::current_path(saved); }
    CurrentPathGuard(const CurrentPathGuard&) = delete;
    CurrentPathGuard& operator=(const CurrentPathGuard&) = delete;
};

/**
 * The wallet test setup, run in the test's temporary directory: on the mock database
 * environment the rewrite of a wallet file (after encryption, for example) copies the
 * file into the current directory, and fails since the original is not a file there.
 * The copy's cached pages are written out before the directory changes back.
 */
struct EncryptionTestingSetup : public WalletTestingSetup {
    CurrentPathGuard currentPath{pathTemp};
    ~EncryptionTestingSetup() { bitdb.dbenv->txn_checkpoint(0, 0, 0); }
};

/** A wallet that calls m_before_crypted_key, if set, before it stores an encrypted key */
class HookedWallet : public CWallet
{
public:
    std::function<void(const CKeyID&)> m_before_crypted_key;

    using CWallet::CWallet;
    bool AddCryptedKey(const CPubKey& pubkey, const std::vector<unsigned char>& crypted_secret) override
    {
        if (m_before_crypted_key) m_before_crypted_key(pubkey.GetID());
        return CWallet::AddCryptedKey(pubkey, crypted_secret);
    }
};

/** Throws std::bad_alloc from the allocator of locked memory */
void ThrowBadAlloc() { secure_allocator<char>().allocate(LockedPool::ARENA_SIZE + 1); }

#ifndef WIN32
/**
 * A wallet file on disk that a child process creates and encrypts, and that
 * the test opens after the child has ended, with the recovery of a node start.
 */
struct WalletFileSetup : public TestingSetup {
    const std::string m_file{"wallet_on_disk.dat"};
    std::vector<CKey> m_keys; //!< three keys of the wallet, in the order in which EncryptWallet takes them

    WalletFileSetup()
    {
        for (int i = 0; i < 3; ++i) {
            m_keys.push_back(NewWalletTestKey());
        }
        std::sort(m_keys.begin(), m_keys.end(), [](const CKey& a, const CKey& b) { return a.GetPubKey().GetID() < b.GetPubKey().GetID(); });
    }

    ~WalletFileSetup()
    {
        // The environment does not close its error file.
        FILE* error_file = nullptr;
        bitdb.dbenv->get_errfile(&error_file);
        bitdb.Flush(true);
        bitdb.Reset();
        if (error_file != nullptr) fclose(error_file);
    }

    /**
     * Encrypts a new wallet with m_keys, an HD seed and a key pool in a child
     * process. before_crypted_key is called there before an encrypted key is
     * stored, with whether the wallet got the key after the encryption began.
     */
    ChildResult EncryptInChild(const std::function<void(const CKeyID&, bool)>& before_crypted_key)
    {
        return RunInChild([&] {
            ArgGuard keypool("-keypool", "2");
            HookedWallet wallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, m_file)));
            bool first_run = false;
            if (wallet.LoadWallet(first_run) != DB_LOAD_OK) return 10;
            {
                LOCK(wallet.cs_wallet);
                for (const CKey& key : m_keys) {
                    if (!wallet.AddKeyPubKey(key, key.GetPubKey())) return 11;
                }
                if (!wallet.SetHDMasterKey(wallet.GenerateNewHDMasterKey())) return 12;
            }
            if (!wallet.TopUpKeyPool()) return 13;
            std::set<CKeyID> old_keys;
            wallet.GetKeys(old_keys);
            wallet.m_before_crypted_key = [&](const CKeyID& id) { before_crypted_key(id, old_keys.count(id) == 0); };
            return wallet.EncryptWallet(PASSPHRASE) ? 0 : 1;
        },
            pathTemp / "stderr.txt", 60);
    }

    std::unique_ptr<CWallet> OpenWallet()
    {
        std::string warning;
        std::string error;
        BOOST_REQUIRE_MESSAGE(CDB::VerifyEnvironment(m_file, GetDataDir(), error), error);
        BOOST_REQUIRE_MESSAGE(CDB::VerifyDatabaseFile(m_file, GetDataDir(), warning, error, nullptr), error);
        std::unique_ptr<CWallet> wallet(new CWallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, m_file))));
        bool first_run = false;
        BOOST_REQUIRE_EQUAL(wallet->LoadWallet(first_run), DB_LOAD_OK);
        return wallet;
    }

    void CheckKeys(const CWallet& wallet)
    {
        for (const CKey& key : m_keys) {
            CKey stored;
            BOOST_CHECK(wallet.GetKey(key.GetPubKey().GetID(), stored));
            BOOST_CHECK(stored == key);
        }
    }

    static void CheckEndedByAssertion(const ChildResult& child)
    {
        BOOST_CHECK_EQUAL(child.status, "abort");
        BOOST_CHECK_MESSAGE(child.err.find("Assertion") != std::string::npos && child.err.find("wallet.cpp") != std::string::npos, child.err);
    }

    /** fail throws at the second of m_keys: the process ends, and the file holds the wallet as it was. */
    void CheckExceptionBeforeCommit(const std::function<void()>& fail)
    {
        std::set<CKeyID> stored;
        CheckEndedByAssertion(EncryptInChild([&](const CKeyID& id, bool) {
            if (id == m_keys[1].GetPubKey().GetID()) {
                // One key is encrypted already, and one is not yet.
                if (stored.count(m_keys[0].GetPubKey().GetID()) == 0 || stored.count(m_keys[2].GetPubKey().GetID()) != 0) _exit(20);
                fail();
            }
            stored.insert(id);
        }));

        const std::unique_ptr<CWallet> wallet = OpenWallet();
        BOOST_CHECK(!wallet->IsCrypted());
        BOOST_CHECK(wallet->mapMasterKeys.empty());
        CheckKeys(*wallet);
        BOOST_CHECK(wallet->HaveKey(wallet->GetHDChain().masterKeyID));
    }

    /** std::bad_alloc at the nth new key: the process ends, and the file holds the encrypted wallet with its keys. */
    void CheckExceptionAfterCommit(int nth)
    {
        int new_keys = 0;
        CheckEndedByAssertion(EncryptInChild([&](const CKeyID&, bool is_new) {
            if (is_new && ++new_keys == nth) ThrowBadAlloc();
        }));

        const std::unique_ptr<CWallet> wallet = OpenWallet();
        BOOST_CHECK(wallet->IsCrypted());
        BOOST_CHECK(wallet->IsLocked());
        BOOST_CHECK_EQUAL(wallet->mapMasterKeys.size(), 1U);
        BOOST_CHECK(wallet->Unlock(PASSPHRASE));
        CheckKeys(*wallet);
        CKey seed;
        BOOST_CHECK(wallet->GetKey(wallet->GetHDChain().masterKeyID, seed));
    }
};
#endif // WIN32

} // namespace

BOOST_FIXTURE_TEST_SUITE(wallet_encryption_tests, EncryptionTestingSetup)

BOOST_AUTO_TEST_CASE(encrypt_wallet)
{
    ArgGuard keypool("-keypool", "2");
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_encrypt.dat");
    const CKey key = NewWalletTestKey();
    AddWalletTestKey(*wallet, key);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->SetHDMasterKey(wallet->GenerateNewHDMasterKey()));
    }
    BOOST_REQUIRE(wallet->TopUpKeyPool());
    const CKeyID oldMaster = wallet->GetHDChain().masterKeyID;
    const int64_t nOldestBefore = OldestPoolIndex(*wallet);
    BOOST_REQUIRE_EQUAL(nOldestBefore, 1);
    int nStatusChanged = 0;
    boost::signals2::scoped_connection connection(
        wallet->NotifyStatusChanged.connect([&nStatusChanged](CCryptoKeyStore*) { nStatusChanged++; }));

    // The wallet ends up encrypted and locked, with its keys, a new HD seed and a new keypool
    BOOST_CHECK(wallet->EncryptWallet(PASSPHRASE));
    BOOST_CHECK(wallet->IsCrypted());
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(nStatusChanged > 0);
    BOOST_CHECK_EQUAL(wallet->mapMasterKeys.size(), 1U);
    BOOST_CHECK(wallet->mapMasterKeys.begin()->second.nDeriveIterations >= 25000U);
    BOOST_CHECK(wallet->HaveKey(key.GetPubKey().GetID()));
    BOOST_CHECK(wallet->HaveKey(oldMaster));
    BOOST_CHECK(wallet->GetHDChain().masterKeyID != oldMaster);
    BOOST_CHECK(wallet->HaveKey(wallet->GetHDChain().masterKeyID));
    BOOST_CHECK(wallet->GetVersion() >= FEATURE_WALLETCRYPT);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetKeyPoolSize(), 2U);
    }
    CKey keyOut;
    BOOST_CHECK(!wallet->GetKey(key.GetPubKey().GetID(), keyOut));

    // An encrypted wallet is not encrypted again
    BOOST_CHECK(!wallet->EncryptWallet(SecureString("second passphrase")));
    BOOST_CHECK_EQUAL(wallet->mapMasterKeys.size(), 1U);

    // Only the passphrase unlocks it; the keys come back as they were
    BOOST_CHECK(!wallet->Unlock(SecureString("wrong passphrase")));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(wallet->Unlock(PASSPHRASE));
    BOOST_CHECK(wallet->GetKey(key.GetPubKey().GetID(), keyOut));
    BOOST_CHECK(keyOut == key);
    BOOST_CHECK(OldestPoolIndex(*wallet) > nOldestBefore + 1);

    // The database holds the master key and the encrypted keys
    Reloaded reloaded("wallet_encrypt.dat");
    BOOST_CHECK_EQUAL(reloaded.result, DB_LOAD_OK);
    BOOST_CHECK(reloaded.wallet.IsCrypted());
    BOOST_CHECK_EQUAL(reloaded.wallet.mapMasterKeys.size(), 1U);
    BOOST_CHECK(reloaded.wallet.Unlock(PASSPHRASE));
    BOOST_CHECK(reloaded.wallet.GetKey(key.GetPubKey().GetID(), keyOut));
    BOOST_CHECK(keyOut == key);
}

BOOST_AUTO_TEST_CASE(encrypt_wallet_without_database)
{
    // Without a database the transaction cannot begin: EncryptWallet fails after keeping
    // the new master key in memory, and the keys stay unencrypted.
    CWallet wallet;
    const CKey key = NewWalletTestKey();
    AddWalletTestKey(wallet, key);
    BOOST_CHECK(!wallet.EncryptWallet(PASSPHRASE));
    BOOST_CHECK(!wallet.IsCrypted());
    BOOST_CHECK_EQUAL(wallet.mapMasterKeys.size(), 1U);
    CKey keyOut;
    BOOST_CHECK(wallet.GetKey(key.GetPubKey().GetID(), keyOut));
}

#ifndef WIN32
BOOST_FIXTURE_TEST_CASE(bad_alloc_while_keys_are_encrypted, WalletFileSetup)
{
    CheckExceptionBeforeCommit(ThrowBadAlloc);
}

BOOST_FIXTURE_TEST_CASE(other_exception_while_keys_are_encrypted, WalletFileSetup)
{
    CheckExceptionBeforeCommit([] { throw std::runtime_error("test"); });
}

BOOST_FIXTURE_TEST_CASE(bad_alloc_for_new_seed_of_encrypted_wallet, WalletFileSetup)
{
    CheckExceptionAfterCommit(1);
}

BOOST_FIXTURE_TEST_CASE(bad_alloc_for_new_pool_key_of_encrypted_wallet, WalletFileSetup)
{
    CheckExceptionAfterCommit(2);
}
#endif // WIN32

BOOST_AUTO_TEST_CASE(exception_while_key_is_added)
{
    ArgGuard keypool("-keypool", "1");
    const std::string strFile = "wallet_key_exception.dat";
    // Without a database; a key stored through this handle is in no file.
    CWalletDBWrapper no_file;
    CWalletDB no_database(no_file);
    HookedWallet wallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, strFile)));
    bool first_run = false;
    BOOST_REQUIRE_EQUAL(wallet.LoadWallet(first_run), DB_LOAD_OK);
    AddWalletTestKey(wallet, NewWalletTestKey());
    BOOST_REQUIRE(wallet.EncryptWallet(PASSPHRASE));
    BOOST_REQUIRE(wallet.Unlock(PASSPHRASE));

    // The exception reaches the caller, and the key is not added
    const CKey refused = NewWalletTestKey();
    wallet.m_before_crypted_key = [](const CKeyID&) { ThrowBadAlloc(); };
    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK_THROW(wallet.AddKeyPubKeyWithDB(no_database, refused, refused.GetPubKey()), std::bad_alloc);
    }
    BOOST_CHECK(!wallet.HaveKey(refused.GetPubKey().GetID()));

    // The next key goes to the wallet's own database
    wallet.m_before_crypted_key = nullptr;
    const CKey next = NewWalletTestKey();
    AddWalletTestKey(wallet, next);
    Reloaded reloaded(strFile);
    BOOST_CHECK_EQUAL(reloaded.result, DB_LOAD_OK);
    BOOST_CHECK(reloaded.wallet.Unlock(PASSPHRASE));
    CKey stored;
    BOOST_CHECK(reloaded.wallet.GetKey(next.GetPubKey().GetID(), stored));
    BOOST_CHECK(stored == next);
}

BOOST_AUTO_TEST_CASE(change_wallet_passphrase)
{
    ArgGuard keypool("-keypool", "1");
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_passphrase.dat");
    const CKey key = NewWalletTestKey();
    AddWalletTestKey(*wallet, key);

    // A wallet that is not encrypted has no passphrase to change
    BOOST_CHECK(!wallet->ChangeWalletPassphrase(PASSPHRASE, SecureString("new")));

    BOOST_REQUIRE(wallet->EncryptWallet(PASSPHRASE));
    const CMasterKey before = wallet->mapMasterKeys.begin()->second;

    // A wrong old passphrase changes nothing
    BOOST_CHECK(!wallet->ChangeWalletPassphrase(SecureString("wrong"), SecureString("new")));
    BOOST_CHECK(wallet->mapMasterKeys.begin()->second.vchCryptedKey == before.vchCryptedKey);
    BOOST_CHECK(wallet->IsLocked());

    // The right one: the new passphrase unlocks, the old one does not, and a locked wallet
    // stays locked
    const SecureString second("second passphrase");
    BOOST_CHECK(wallet->ChangeWalletPassphrase(PASSPHRASE, second));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(wallet->mapMasterKeys.begin()->second.vchSalt == before.vchSalt);
    BOOST_CHECK(wallet->mapMasterKeys.begin()->second.nDeriveIterations >= 25000U);
    BOOST_CHECK(!wallet->Unlock(PASSPHRASE));
    BOOST_CHECK(wallet->Unlock(second));

    // An unlocked wallet stays unlocked
    const SecureString third("third passphrase");
    BOOST_CHECK(wallet->ChangeWalletPassphrase(second, third));
    BOOST_CHECK(!wallet->IsLocked());
    CKey keyOut;
    BOOST_CHECK(wallet->GetKey(key.GetPubKey().GetID(), keyOut));
    BOOST_CHECK(keyOut == key);

    // The database holds the master key under the last passphrase
    Reloaded reloaded("wallet_passphrase.dat");
    BOOST_CHECK(!reloaded.wallet.Unlock(second));
    BOOST_CHECK(reloaded.wallet.Unlock(third));
}

BOOST_AUTO_TEST_CASE(crypted_keys_and_scripts)
{
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_crypted_keys.dat");
    const CKey key = NewWalletTestKey();

    // An encrypted key is refused by a wallet that holds a plain key, and stored by one that
    // holds none, which is then encrypted
    {
        CWallet plain;
        AddWalletTestKey(plain, NewWalletTestKey());
        BOOST_CHECK(!plain.AddCryptedKey(key.GetPubKey(), std::vector<unsigned char>(48, 0x01)));
    }
    BOOST_CHECK(wallet->AddCryptedKey(key.GetPubKey(), std::vector<unsigned char>(48, 0x01)));
    BOOST_CHECK(wallet->IsCrypted());
    BOOST_CHECK(wallet->HaveKey(key.GetPubKey().GetID()));
    Reloaded reloaded("wallet_crypted_keys.dat");
    BOOST_CHECK(reloaded.wallet.IsCrypted());
    BOOST_CHECK(reloaded.wallet.HaveKey(key.GetPubKey().GetID()));

    // A redeem script above the size limit is accepted when loaded, but not kept
    CScript oversized;
    oversized.insert(oversized.end(), MAX_SCRIPT_ELEMENT_SIZE + 1, OP_NOP);
    BOOST_CHECK(wallet->LoadCScript(oversized));
    BOOST_CHECK(!wallet->HaveCScript(CScriptID(oversized)));
    const CScript redeem = GetScriptForMultisig(1, {key.GetPubKey()});
    BOOST_CHECK(wallet->LoadCScript(redeem));
    BOOST_CHECK(wallet->HaveCScript(CScriptID(redeem)));
}

BOOST_AUTO_TEST_CASE(redeem_script_size)
{
    // A redeem script of 520 bytes is taken, one of 521 bytes is not
    CScript largest;
    largest.insert(largest.end(), MAX_SCRIPT_ELEMENT_SIZE, OP_NOP);
    CScript oversized = largest;
    oversized << OP_NOP;
    CBasicKeyStore keystore;
    BOOST_CHECK(keystore.AddCScript(largest));
    BOOST_CHECK(keystore.HaveCScript(CScriptID(largest)));
    BOOST_CHECK(!keystore.AddCScript(oversized));
    BOOST_CHECK(!keystore.HaveCScript(CScriptID(oversized)));

    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_redeem_script_size.dat");
    BOOST_CHECK(wallet->AddCScript(largest));
    BOOST_CHECK(wallet->HaveCScript(CScriptID(largest)));
    BOOST_CHECK(!wallet->AddCScript(oversized));
    BOOST_CHECK(!wallet->HaveCScript(CScriptID(oversized)));
    BOOST_CHECK(CDB(wallet->GetDBHandle(), "r+").Exists(std::make_pair(std::string("cscript"), Hash160(largest))));
    BOOST_CHECK(!CDB(wallet->GetDBHandle(), "r+").Exists(std::make_pair(std::string("cscript"), Hash160(oversized))));
    Reloaded reloaded("wallet_redeem_script_size.dat");
    BOOST_CHECK_EQUAL(reloaded.result, DB_LOAD_OK);
    BOOST_CHECK(reloaded.wallet.HaveCScript(CScriptID(largest)));
    BOOST_CHECK(!reloaded.wallet.HaveCScript(CScriptID(oversized)));
}

BOOST_AUTO_TEST_CASE(watch_only_scripts)
{
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_watch_only.dat");
    const CKey key = NewWalletTestKey();
    AddWalletTestKey(*wallet, key);
    std::vector<bool> notified;
    boost::signals2::scoped_connection connection(
        wallet->NotifyWatchonlyChanged.connect([&notified](bool fHaveWatchOnly) { notified.push_back(fHaveWatchOnly); }));

    // The script of a key the wallet holds is not watched
    BOOST_CHECK(!wallet->AddWatchOnly(GetScriptForDestination(key.GetPubKey().GetID()), 1));

    // Removing a script succeeds whether or not it is watched, and notifies when no script
    // is watched any more
    const CKey other = NewWalletTestKey();
    const CScript watched = GetScriptForDestination(other.GetPubKey().GetID());
    const CScript watchedRaw = GetScriptForRawPubKey(other.GetPubKey());
    LOCK(wallet->cs_wallet);
    BOOST_CHECK(wallet->RemoveWatchOnly(watched));
    BOOST_CHECK(wallet->AddWatchOnly(watched, 1));
    BOOST_CHECK(wallet->AddWatchOnly(watchedRaw, 1));
    BOOST_CHECK(wallet->RemoveWatchOnly(watched));
    BOOST_CHECK(wallet->HaveWatchOnly());
    BOOST_CHECK(notified == std::vector<bool>({false, true, true}));

    // Adding the key removes the watch-only scripts of its address and its public key
    BOOST_CHECK(wallet->AddWatchOnly(watched, 1));
    BOOST_CHECK(wallet->AddKeyPubKey(other, other.GetPubKey()));
    BOOST_CHECK(!wallet->HaveWatchOnly(watched));
    BOOST_CHECK(!wallet->HaveWatchOnly(watchedRaw));
    BOOST_CHECK(!wallet->HaveWatchOnly());
    BOOST_CHECK(notified == std::vector<bool>({false, true, true, true, false}));

    // Without a database the record cannot be erased: the script is removed in memory and
    // RemoveWatchOnly fails
    CWallet noDatabase;
    LOCK(noDatabase.cs_wallet);
    BOOST_CHECK(noDatabase.AddWatchOnly(watched, 1));
    BOOST_CHECK(!noDatabase.RemoveWatchOnly(watched));
    BOOST_CHECK(!noDatabase.HaveWatchOnly(watched));
}

BOOST_AUTO_TEST_CASE(wallet_versions)
{
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_versions.dat");
    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE_EQUAL(wallet->GetVersion(), FEATURE_BASE);

    // An explicit upgrade past the maximum goes all the way to the latest version
    BOOST_CHECK(wallet->SetMaxVersion(FEATURE_WALLETCRYPT));
    BOOST_CHECK(wallet->SetMinVersion(FEATURE_COMPRPUBKEY, nullptr, true));
    BOOST_CHECK_EQUAL(wallet->GetVersion(), FEATURE_LATEST);
    BOOST_CHECK(wallet->CanSupportFeature(FEATURE_LATEST));

    // The maximum cannot go below the current version; a lower minimum changes nothing
    BOOST_CHECK(!wallet->SetMaxVersion(FEATURE_BASE));
    BOOST_CHECK(wallet->SetMinVersion(FEATURE_WALLETCRYPT));
    BOOST_CHECK_EQUAL(wallet->GetVersion(), FEATURE_LATEST);
}

BOOST_AUTO_TEST_CASE(keypool_of_locked_wallet)
{
    LockedWallet locked;
    CWallet& wallet = locked.wallet;
    MockTimeGuard mockTime(1600000000);

    // Nothing can be taken from or added to an empty keypool while locked
    CPubKey pubkey;
    BOOST_CHECK(!wallet.GetKeyFromPool(pubkey));
    BOOST_CHECK(!wallet.NewKeyPool());
    std::shared_ptr<CReserveScript> script;
    wallet.GetScriptForMining(script);
    BOOST_CHECK(!script);
    // The oldest key time of an empty keypool is the current time
    BOOST_CHECK_EQUAL(wallet.GetOldestKeyPoolTime(), 1600000000);
}

BOOST_AUTO_TEST_CASE(keypool_entries_that_do_not_match)
{
    ArgGuard keypoolSize("-keypool", "1");
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_keypool_entries.dat");
    const CKey held = NewWalletTestKey();
    AddWalletTestKey(*wallet, held);
    int64_t nIndex;
    CKeyPool keypool;
    LOCK(wallet->cs_wallet);

    // An entry that is not in the database
    wallet->LoadKeyPool(10, CKeyPool(held.GetPubKey(), false));
    BOOST_CHECK_THROW(wallet->GetOldestKeyPoolTime(), std::runtime_error);
    BOOST_CHECK_THROW(wallet->ReserveKeyFromKeyPool(nIndex, keypool, false), std::runtime_error);

    // An entry for a key the wallet does not hold
    const CKey unknown = NewWalletTestKey();
    BOOST_REQUIRE(CWalletDB(wallet->GetDBHandle()).WritePool(11, CKeyPool(unknown.GetPubKey(), false)));
    wallet->LoadKeyPool(11, CKeyPool(unknown.GetPubKey(), false));
    BOOST_CHECK_THROW(wallet->ReserveKeyFromKeyPool(nIndex, keypool, false), std::runtime_error);

    // An internal entry in the external keypool
    BOOST_REQUIRE(CWalletDB(wallet->GetDBHandle()).WritePool(12, CKeyPool(held.GetPubKey(), true)));
    wallet->LoadKeyPool(12, CKeyPool(held.GetPubKey(), false));
    BOOST_CHECK_THROW(wallet->ReserveKeyFromKeyPool(nIndex, keypool, false), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(used_keypool_key_in_locked_wallet)
{
    // A transaction paying a keypool key marks the keys up to it as used; a locked wallet
    // cannot top the keypool up again and keeps the transaction.
    ArgGuard keypool("-keypool", "3");
    std::unique_ptr<CWallet> wallet = NewMockWallet("wallet_used_keypool.dat");
    AddWalletTestKey(*wallet, NewWalletTestKey());
    BOOST_REQUIRE(wallet->EncryptWallet(PASSPHRASE));
    BOOST_REQUIRE(wallet->Unlock(PASSPHRASE));
    int64_t nIndex;
    CKeyPool entry;
    wallet->ReserveKeyFromKeyPool(nIndex, entry, false);
    BOOST_REQUIRE(nIndex != -1);
    wallet->ReturnKey(nIndex, false, entry.vchPubKey);
    BOOST_REQUIRE(wallet->Lock());
    unsigned int nPoolSize;
    {
        LOCK(wallet->cs_wallet);
        nPoolSize = wallet->GetKeyPoolSize();
    }

    CTransaction tx;
    tx.vin.push_back(CTxIn(COutPoint(InsecureRand256(), 0)));
    tx.vout.push_back(CTxOut(COIN, GetScriptForDestination(entry.vchPubKey.GetID())));
    wallet->TransactionAddedToMempool(MakeTransactionRef(tx));
    BOOST_CHECK(wallet->GetWalletTx(tx.GetHash()) != nullptr);
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(wallet->GetKeyPoolSize(), nPoolSize - 1);
    BOOST_CHECK(wallet->IsLocked());
}

BOOST_AUTO_TEST_CASE(send_money_refusals)
{
    // A locked wallet, and a wallet unlocked for minting only, refuse to send
    {
        LockedWallet locked;
        CWalletTx wtx;
        BOOST_CHECK_EQUAL(locked.wallet.SendMoney(CScript() << OP_TRUE, COIN, wtx),
                          "Error: Wallet locked, unable to create transaction  ");
    }
    CWallet wallet;
    AddWalletTestKey(wallet, NewWalletTestKey());
    CWalletTx wtx;
    {
        ValueGuard<bool> mintOnly(fWalletUnlockMintOnly, true);
        BOOST_CHECK_EQUAL(wallet.SendMoney(CScript() << OP_TRUE, COIN, wtx),
                          "Error: Wallet unlocked for block minting only, unable to create transaction.");
    }

    // The amount is checked against the balance before anything else
    const CTxDestination dest = NewWalletTestKey().GetPubKey().GetID();
    BOOST_CHECK_EQUAL(wallet.SendMoneyToDestination(dest, 0, wtx), "Invalid amount");
    BOOST_CHECK_EQUAL(wallet.SendMoneyToDestination(dest, COIN, wtx), "Insufficient funds");
    BOOST_CHECK(wtx.tx->IsNull());
}

BOOST_AUTO_TEST_CASE(load_wallet_needing_rewrite)
{
    // An encrypted wallet of file version 40000 needs a rewrite, which LoadWallet reports
    // after trying it (the rewrite itself does not succeed on the mock database).
    const std::string strFile = "wallet_needs_rewrite.dat";
    {
        CWalletDBWrapper dbw(&bitdb, strFile);
        CWalletDB walletdb(dbw, "cr+");
        BOOST_REQUIRE(walletdb.WriteVersion(40000));
        BOOST_REQUIRE(walletdb.WriteCryptedKey(NewWalletTestKey().GetPubKey(), std::vector<unsigned char>(48, 0x01), CKeyMetadata(1)));
    }
    CWallet wallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, strFile)));
    bool fFirstRun = true;
    BOOST_CHECK_EQUAL(wallet.LoadWallet(fFirstRun), DB_NEED_REWRITE);
    BOOST_CHECK(wallet.IsCrypted());
    BOOST_CHECK(!fFirstRun);
}

BOOST_AUTO_TEST_CASE(key_generation_failures)
{
    // A locked wallet cannot store a new key
    {
        LockedWallet locked;
        LOCK(locked.wallet.cs_wallet);
        CWalletDB walletdb(locked.wallet.GetDBHandle());
        BOOST_CHECK_THROW(locked.wallet.GenerateNewKey(walletdb), std::runtime_error);
        BOOST_CHECK_THROW(locked.wallet.GenerateNewHDMasterKey(), std::runtime_error);
    }

    // An HD chain whose master key the wallet does not hold derives no key
    CWallet wallet;
    CHDChain chain;
    chain.masterKeyID = NewWalletTestKey().GetPubKey().GetID();
    BOOST_REQUIRE(wallet.SetHDChain(chain, true));
    LOCK(wallet.cs_wallet);
    CWalletDB walletdb(wallet.GetDBHandle());
    BOOST_CHECK_THROW(wallet.GenerateNewKey(walletdb), std::runtime_error);
}

BOOST_AUTO_TEST_SUITE_END()
