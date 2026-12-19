// Copyright (c) 2026 The Yacoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// HasPre101BlockIndex: a data directory with blk0001.dat, no blocks/ and a
// txleveldb/ database is checked by the first blockindex record of that
// database. The tests write the data directory themselves: the block file
// holds the regtest genesis block, the records are built field by field.

#include "chainparams.h"
#include "dbwrapper.h"
#include "fs.h"
#include "serialize.h"
#include "streams.h"
#include "txdb.h"
#include "uint256.h"

#include "test/test_bitcoin.h"

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <leveldb/db.h>

namespace
{

enum class Layout { PROOF_OF_WORK,
    PROOF_OF_STAKE,
    VERSION_7 };

const Layout LAYOUTS[] = {Layout::PROOF_OF_WORK, Layout::PROOF_OF_STAKE, Layout::VERSION_7};

const char* LayoutName(Layout layout)
{
    switch (layout) {
    case Layout::PROOF_OF_WORK:
        return "proof of work";
    case Layout::PROOF_OF_STAKE:
        return "proof of stake";
    case Layout::VERSION_7:
        return "version 7";
    }
    return "";
}

typedef std::vector<char> Bytes;

/** A blockindex value with the regtest genesis block's header fields, ending
 *  after blockHash, or after nStatus with with_status. */
Bytes BlockIndexValue(Layout layout, bool with_status)
{
    const CBlock& genesis = Params().GenesisBlock();
    const uint256 hash = Params().GetConsensus().hashGenesisBlock;
    const bool stake = layout == Layout::PROOF_OF_STAKE;
    const int32_t version = layout == Layout::VERSION_7 ? 7 : genesis.nVersion;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << int32_t{1000000};           // the leading version field
    ss << uint256();                  // hashNext
    ss << uint32_t{1} << uint32_t{8}; // nFile, nDataPos
    ss << int32_t{0};                 // nHeight
    ss << int64_t{0} << int64_t{0};   // nMint, nMoneySupply
    ss << uint32_t{stake ? 1u : 0u};  // nFlags
    ss << uint64_t{0};                // nStakeModifier
    if (stake) {
        ss << COutPoint(genesis.hashMerkleRoot, 0) << uint32_t(genesis.nTime) << hash;
    }
    ss << version << genesis.hashPrevBlock << genesis.hashMerkleRoot;
    if (version >= 7) {
        ss << int64_t(genesis.nTime);
    } else {
        ss << uint32_t(genesis.nTime);
    }
    ss << genesis.nBits << genesis.nNonce << hash;
    if (with_status) ss << uint32_t{8}; // nStatus
    Bytes value(ss.begin(), ss.end());
    size_t size = 188;
    if (layout == Layout::PROOF_OF_STAKE) size = 260;
    if (layout == Layout::VERSION_7) size = 192;
    BOOST_REQUIRE_EQUAL(value.size(), size + (with_status ? 4 : 0));
    return value;
}

template <typename K>
Bytes Key(const K& key)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << key;
    return Bytes(ss.begin(), ss.end());
}

Bytes BlockIndexKey(const uint256& hash) { return Key(std::make_pair(std::string("blockindex"), hash)); }

bool ByteLess(char x, char y) { return (unsigned char)x < (unsigned char)y; }

/** Whether key a comes before key b in LevelDB's order (bytes compared unsigned). */
bool SortsBefore(const Bytes& a, const Bytes& b)
{
    return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(), ByteLess);
}

typedef std::map<Bytes, Bytes> Records;

/** The records of the database that come before every blockindex record:
 *  the database version and one transaction record. */
Records OtherRecords()
{
    Records records;
    CDataStream version(SER_DISK, CLIENT_VERSION);
    version << int32_t{70507};
    records[Key(std::string("version"))] = Bytes(version.begin(), version.end());
    CDataStream tx(SER_DISK, CLIENT_VERSION);
    tx << int32_t{1000000} << uint32_t{1} << uint32_t{8} << uint32_t{89}; // version, position
    WriteCompactSize(tx, 1);
    tx << uint32_t{0xffffffff} << uint32_t{0} << uint32_t{0}; // one unspent output
    records[Key(std::make_pair(std::string("tx"), Params().GenesisBlock().hashMerkleRoot))] = Bytes(tx.begin(), tx.end());
    return records;
}

void WriteRecords(const fs::path& path, const Records& records)
{
    CDBWrapper db(path, 1 << 20, false, false);
    for (const auto& record : records) {
        Bytes key = record.first;
        Bytes value = record.second;
        db.Write(CFlatData(key), CFlatData(value));
    }
}

/** Every record of the database at path, read with LevelDB itself. */
Records ReadRecords(const fs::path& path)
{
    leveldb::Options options;
    leveldb::DB* raw = nullptr;
    BOOST_REQUIRE(leveldb::DB::Open(options, fs::PathToString(path), &raw).ok());
    std::unique_ptr<leveldb::DB> db(raw);
    std::unique_ptr<leveldb::Iterator> it(db->NewIterator(leveldb::ReadOptions()));
    Records records;
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        records[Bytes(it->key().data(), it->key().data() + it->key().size())] =
            Bytes(it->value().data(), it->value().data() + it->value().size());
    }
    return records;
}

/** The paths of everything under dir, relative to it. */
std::set<std::string> Entries(const fs::path& dir)
{
    std::set<std::string> entries;
    if (!fs::exists(dir)) return entries;
    for (fs::recursive_directory_iterator it(dir), end; it != end; ++it) {
        entries.insert(fs::PathToString(fs::relative(it->path(), dir)));
    }
    return entries;
}

/** The entries of a data directory outside txleveldb/ (txleveldb itself included). */
std::set<std::string> EntriesOutsideIndex(const fs::path& dir)
{
    std::set<std::string> entries;
    for (fs::recursive_directory_iterator it(dir), end; it != end; ++it) {
        entries.insert(fs::PathToString(fs::relative(it->path(), dir)));
        if (it.depth() == 0 && it->path().filename() == "txleveldb") it.disable_recursion_pending();
    }
    return entries;
}

struct DataDir {
    fs::path path;
    explicit DataDir(bool block_file = true) : path(TestTempPath("pre101_blockindex"))
    {
        fs::create_directories(path);
        if (block_file) {
            const CBlock& genesis = Params().GenesisBlock();
            CAutoFile out(fsbridge::fopen(path / "blk0001.dat", "wb"), SER_DISK, CLIENT_VERSION);
            out << FLATDATA(Params().MessageStart()) << uint32_t(::GetSerializeSize(genesis, SER_DISK, CLIENT_VERSION)) << genesis;
        }
    }
    ~DataDir() { fs::remove_all(path); }
    fs::path Index() const { return path / "txleveldb"; }
};

/** Writes two blockindex records, the first in LevelDB's order with first_value,
 *  the other with second_value, and checks that order. */
void WriteTwoRecords(const fs::path& path, const Bytes& first_value, const Bytes& second_value)
{
    const uint256 a = Params().GetConsensus().hashGenesisBlock;
    const uint256 b = Params().GenesisBlock().hashMerkleRoot;
    CDBWrapper db(path, 1 << 20, false, false);
    auto first_hash = [&db]() {
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        it->Seek(std::make_pair(std::string("blockindex"), uint256()));
        std::pair<std::string, uint256> key;
        BOOST_REQUIRE(it->Valid() && it->GetKey(key));
        BOOST_REQUIRE_EQUAL(key.first, "blockindex");
        return key.second;
    };
    Bytes placeholder(1, 0);
    db.Write(std::make_pair(std::string("blockindex"), a), CFlatData(placeholder));
    db.Write(std::make_pair(std::string("blockindex"), b), CFlatData(placeholder));
    const uint256 first = first_hash();
    const uint256 second = first == a ? b : a;
    Bytes value1 = first_value, value2 = second_value;
    db.Write(std::make_pair(std::string("blockindex"), first), CFlatData(value1));
    db.Write(std::make_pair(std::string("blockindex"), second), CFlatData(value2));
    BOOST_REQUIRE(first_hash() == first);
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    it->Seek(std::make_pair(std::string("blockindex"), uint256()));
    BOOST_REQUIRE_EQUAL(it->GetValueSize(), first_value.size());
}

struct Pre101Setup : public BasicTestingSetup {
    Pre101Setup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pre101_blockindex_tests, Pre101Setup)

BOOST_AUTO_TEST_CASE(record_without_status_refused)
{
    for (Layout layout : LAYOUTS) {
        BOOST_TEST_MESSAGE(LayoutName(layout));
        DataDir dir;
        Records records = OtherRecords();
        records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = BlockIndexValue(layout, false);
        WriteRecords(dir.Index(), records);
        const std::set<std::string> before = EntriesOutsideIndex(dir.path);

        BOOST_CHECK_MESSAGE(HasPre101BlockIndex(dir.path), LayoutName(layout));

        BOOST_CHECK(!fs::exists(dir.path / "blocks"));
        BOOST_CHECK(!fs::exists(dir.Index() / "LOG"));
        BOOST_CHECK(EntriesOutsideIndex(dir.path) == before);
        BOOST_CHECK(ReadRecords(dir.Index()) == records);
    }
}

BOOST_AUTO_TEST_CASE(record_with_status_not_refused)
{
    for (Layout layout : LAYOUTS) {
        DataDir dir;
        Records records = OtherRecords();
        records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = BlockIndexValue(layout, true);
        WriteRecords(dir.Index(), records);
        const std::set<std::string> before = EntriesOutsideIndex(dir.path);

        BOOST_CHECK_MESSAGE(!HasPre101BlockIndex(dir.path), LayoutName(layout));

        BOOST_CHECK(!fs::exists(dir.path / "blocks"));
        BOOST_CHECK(EntriesOutsideIndex(dir.path) == before);
        BOOST_CHECK(ReadRecords(dir.Index()) == records);
    }
}

// Left to the upgrade.
BOOST_AUTO_TEST_CASE(record_of_neither_layout_not_refused)
{
    for (Layout layout : LAYOUTS) {
        Bytes cut = BlockIndexValue(layout, false);
        cut.pop_back(); // ends inside blockHash
        Bytes longer = BlockIndexValue(layout, true);
        longer.push_back(0); // a byte after nStatus
        for (const Bytes& value : {cut, longer}) {
            DataDir dir;
            Records records = OtherRecords();
            records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = value;
            WriteRecords(dir.Index(), records);

            BOOST_CHECK_MESSAGE(!HasPre101BlockIndex(dir.path), LayoutName(layout) << ", " << value.size() << " bytes");
            BOOST_CHECK(!fs::exists(dir.path / "blocks"));
        }
    }
}

BOOST_AUTO_TEST_CASE(no_blockindex_record_not_refused)
{
    DataDir dir;
    Records records = OtherRecords();
    // A key of another type that sorts after the blockindex keys, with the value of a blockindex record.
    const Bytes key = Key(std::make_pair(std::string("hashBestChain"), Params().GetConsensus().hashGenesisBlock));
    BOOST_REQUIRE(SortsBefore(BlockIndexKey(uint256S("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")), key));
    records[key] = BlockIndexValue(Layout::PROOF_OF_WORK, false);
    WriteRecords(dir.Index(), records);

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));
    BOOST_CHECK(!fs::exists(dir.path / "blocks"));

    // Only the records that sort before the blockindex keys.
    DataDir before_only;
    WriteRecords(before_only.Index(), OtherRecords());

    BOOST_CHECK(!HasPre101BlockIndex(before_only.path));
    BOOST_CHECK(!fs::exists(before_only.path / "blocks"));
}

BOOST_AUTO_TEST_CASE(no_txleveldb_not_refused)
{
    DataDir dir;
    const std::set<std::string> before = Entries(dir.path);

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));

    BOOST_CHECK(!fs::exists(dir.Index()));
    BOOST_CHECK(Entries(dir.path) == before);
}

BOOST_AUTO_TEST_CASE(empty_txleveldb_not_refused)
{
    DataDir dir;
    fs::create_directories(dir.Index());

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));

    BOOST_CHECK(fs::is_empty(dir.Index()));
    BOOST_CHECK(!fs::exists(dir.path / "blocks"));
}

BOOST_AUTO_TEST_CASE(no_block_file_not_refused)
{
    DataDir dir(false);
    Records records = OtherRecords();
    records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = BlockIndexValue(Layout::PROOF_OF_WORK, false);
    WriteRecords(dir.Index(), records);
    const std::set<std::string> before = Entries(dir.path);

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));

    // Not opened: an open would replay the database's log into a table and write a new manifest.
    BOOST_CHECK(Entries(dir.path) == before);
}

BOOST_AUTO_TEST_CASE(blocks_directory_present_not_refused)
{
    DataDir dir;
    fs::create_directories(dir.path / "blocks");
    Records records = OtherRecords();
    records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = BlockIndexValue(Layout::PROOF_OF_WORK, false);
    WriteRecords(dir.Index(), records);
    const std::set<std::string> before = Entries(dir.path);

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));

    BOOST_CHECK(Entries(dir.path) == before);
}

BOOST_AUTO_TEST_CASE(only_first_record_is_checked)
{
    DataDir dir;
    WriteRecords(dir.Index(), OtherRecords());
    WriteTwoRecords(dir.Index(), BlockIndexValue(Layout::PROOF_OF_WORK, true), BlockIndexValue(Layout::PROOF_OF_WORK, false));

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));
}

BOOST_AUTO_TEST_CASE(first_record_decides_refusal)
{
    DataDir dir;
    WriteRecords(dir.Index(), OtherRecords());
    WriteTwoRecords(dir.Index(), BlockIndexValue(Layout::PROOF_OF_WORK, false), BlockIndexValue(Layout::PROOF_OF_WORK, true));

    BOOST_CHECK(HasPre101BlockIndex(dir.path));
}

// Left to the upgrade.
BOOST_AUTO_TEST_CASE(unopenable_txleveldb_not_refused)
{
    DataDir dir;
    Records records = OtherRecords();
    records[BlockIndexKey(Params().GetConsensus().hashGenesisBlock)] = BlockIndexValue(Layout::PROOF_OF_WORK, false);
    WriteRecords(dir.Index(), records);
    {
        CAutoFile current(fsbridge::fopen(dir.Index() / "CURRENT", "wb"), SER_DISK, CLIENT_VERSION);
        const std::string missing = "MANIFEST-999999\n";
        current.write(missing.data(), missing.size());
    }

    BOOST_CHECK(!HasPre101BlockIndex(dir.path));
    BOOST_CHECK(!fs::exists(dir.path / "blocks"));
}

BOOST_AUTO_TEST_SUITE_END()
