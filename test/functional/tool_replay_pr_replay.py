#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the replay of contrib/replay/replay-pr.py on a regtest chain.

The runs use the fixtures of tool_replay_pr.py: a local server that answers
as the GitHub API does, a local git remote and a fake container command.
replay_pr_driver.py runs the build backend with the test's yacoind in place
of the build; the command's own replay.py runs the replay on the host,
and the fake container command runs the node on the host, with the
container's paths mapped to the mounted ones.

The reference folder is made from a chain of at least a few dozen blocks
with wallet payments: a copy of its block files, the digest of the node's
data directory, and a replay of the same block files as master's report.

A container that first writes copies of the reference digest's report
files into every directory it can write: when it then exits 0 without
running the node, failure; when it then runs the node, success with the
command's own report; when it removes the last block from the node's block
files and runs the node, failure.

A replay identical to both sets success, appends the program to the list
of replayed programs, and the list then offers it as a candidate. The
report has the CPU limit of the node's container and the number of hash
threads the node logged, by default and as configured. With
the tip's block replaced by another valid block of the same height in the
block files the replay differs from both: failure, nothing appended; with
only master's report of another chain it differs from that one: failure.
A block whose previous block is not in the block files makes the replay
incomplete: failure, with the replay's tip and the node's exit in the
report. A replay ended by a signal leaves no report: no status, and the
container is removed. A reading of the free space below the floor once
the node runs stops the replay: no status, the container removed, no node
left, nothing appended. A byte of a listed block file of the reference
folder changed during the replay refuses the run before the comparisons:
no status, nothing appended.
"""

import json
import os
import re
import subprocess
import sys

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import NFACTOR_AT_HARDFORK, assert_equal, assert_greater_than, p2p_port, rpc_port
from tool_replay_pr import IMAGE_ID, ToolReplayPrTest, sha256


def records(data):
    """(offset, end) of each record of block file data."""
    out, pos = [], 0
    while pos + 8 <= len(data) and data[pos:pos + 4] == data[:4]:
        end = pos + 8 + int.from_bytes(data[pos + 4:pos + 8], "little")
        out.append((pos, end))
        pos = end
    return out


class ToolReplayPrReplayTest(ToolReplayPrTest):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.block_fork_1_0 = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        BitcoinTestFramework.setup_network(self)

    def run_test(self):
        self.fixtures()
        src = self.config["environment"]["SRCDIR"]
        sys.path.insert(0, os.path.join(src, "contrib", "replay"))
        from replaylib import programs
        self.programs = programs
        self.binary = os.path.abspath(self.options.bitcoind)
        try:
            self.make_chain()
            self.test_planted_without_the_node()
            self.test_planted_with_the_node()
            self.test_planted_with_a_block_removed()
            self.test_identical()
            self.test_node_settings()
            self.test_replaced_tip()
            self.test_master_differs()
            self.test_block_not_taken()
            self.test_signal()
            self.test_free_space_below_the_floor()
            self.test_reference_changed()
        finally:
            self.api.stop()
            self.other.stop()

    def replay_script(self, *args):
        p = subprocess.run([sys.executable, "-I", os.path.join(self.harness, "replay.py")] + list(args),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.log.debug("replay.py %s: %d\n%s%s" % (args[0], p.returncode, p.stdout, p.stderr))
        assert_equal(p.returncode, 0)

    def report_files(self, directory):
        files = {}
        for name in ("report.json", "heights.tsv.gz", "failures.tsv"):
            with open(os.path.join(directory, name), "rb") as f:
                files[name] = f.read()
        return files

    def make_chain(self):
        """The chain, the reference folder made from it and the two changed
        block files."""
        node = self.nodes[0]
        self.log.info("Build a chain with wallet payments")
        self.mine_with_mocktime(node, 30)
        addresses = [node.getnewaddress() for _ in range(3)]
        for _ in range(4):
            for i, address in enumerate(addresses):
                node.sendtoaddress(address, 1 + i)
            self.mine_with_mocktime(node, 3)
        assert_equal(node.getmempoolinfo()["size"], 0)
        self.tip_height, tip = node.getblockcount(), node.getbestblockhash()
        assert_greater_than(self.tip_height, 40)
        tip_raw = bytes.fromhex(node.getblock(tip, False))
        self.node_args = [a for a in node.args if a.startswith("-testactivationheight=")]
        assert_equal(len(self.node_args), 2)
        self.node_args += ["-epochinterval=10", "-nFactorAtHardfork=%d" % NFACTOR_AT_HARDFORK,
                           "-mocktime=%d" % node.mocktime]
        self.stop_node(0)

        self.log.info("The reference folder: the block files, the node's digest and a replay as master's report")
        blocks = node.chain_path("blocks")
        files = {}
        for name in sorted(os.listdir(blocks)):
            if name.startswith("blk"):
                with open(os.path.join(blocks, name), "rb") as f:
                    files["blocks/" + name] = f.read()
        self.last_file = "blocks/" + sorted(n for n in os.listdir(blocks) if n.startswith("blk"))[-1]
        work = os.path.join(self.options.tmpdir, "reference-work")
        self.replay_script("digest", node.chain_path(), os.path.join(work, "digest"))
        self.replay_script("run", "--regtest", "--port", str(p2p_port(1)), "--rpcport", str(rpc_port(1)), self.binary,
                           blocks, os.path.join(work, "master"), "--", *self.node_args)
        for name, data in self.report_files(os.path.join(work, "digest")).items():
            files["digest/" + name] = data
        for name, data in self.report_files(os.path.join(work, "master")).items():
            files["master/" + name] = data
        files["expected-failures"] = b""
        self.reference = os.path.join(self.tmp, "reference")
        for rel, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.reference, rel)), exist_ok=True)
            with open(os.path.join(self.reference, rel), "wb") as f:
                f.write(data)
        self.sums = "".join("%s  %s\n" % (sha256(data), rel) for rel, data in sorted(files.items())).encode()
        with open(os.path.join(self.reference, "SHA256SUMS"), "wb") as f:
            f.write(self.sums)

        self.log.info("Two blocks above the tip, then another valid block in place of the tip")
        self.start_node(0)
        above = self.mine_with_mocktime(node, 2)
        not_taken = bytes.fromhex(node.getblock(above[1], False))
        node.invalidateblock(tip)
        self.set_mocktime(self.mocktime + 60)
        sibling = node.generatetoaddress(1, node.getnewaddress())[0]
        assert_equal(node.getblockcount(), self.tip_height)
        assert sibling != tip
        sibling_raw = bytes.fromhex(node.getblock(sibling, False))
        self.stop_node(0)

        data = files[self.last_file]
        last_start, last_end = records(data)[-1]
        assert_equal(data[last_start + 8:last_end], tip_raw)
        # The tip's block replaced by another valid block of the same height.
        self.replaced = (data[:last_start + 4] + len(sibling_raw).to_bytes(4, "little") + sibling_raw
                         + data[last_end:])
        # A block whose previous block is not in the block files, after the last record.
        self.not_taken = data[:last_end] + data[:4] + len(not_taken).to_bytes(4, "little") + not_taken + data[last_end:]

    def replay_case(self, name, **blocks):
        """A case through the build backend with the test's yacoind in place
        of the build, replayed on regtest by the fake container command."""
        self.new_case(name)
        self.stub = {"backend": "replay", "program": self.binary, "image": IMAGE_ID,
                     "options": ["--regtest", "--port", str(p2p_port(1)), "--rpcport", str(rpc_port(1))],
                     "node_args": self.node_args}
        self.control["replay"] = "run"
        if blocks:
            self.change_reference(blocks)

    def replay_record(self, r):
        """The build record's replay, and the fake's calls: the replay call
        first and the removal of the container last."""
        calls = self.runtime_calls_made()
        assert_equal((calls[0]["step"], calls[-1]["step"]), ("replay", "rm"))
        assert_equal(calls[-1]["argv"], ["rm", "-f", calls[0]["opts"]["--name"][0]])
        return r.report["build"]["replay"], calls

    def plant(self, then):
        """The fake container first writes copies of the reference digest's
        report files, then goes on as then says."""
        self.control["plant"] = {"from": os.path.join(self.case, "reference", "digest"), "then": then}

    def test_planted_without_the_node(self):
        self.replay_case("copies of the digest's report files written, the node not run: failure")
        self.plant("exit")
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert_equal(r.report["outcome"], "incomplete-build")
        rec, calls = self.replay_record(r)
        assert_equal([c["step"] for c in calls], ["replay", "planted", "rm"])
        assert_equal((rec["status"], rec["node_exit_status"]), ("incomplete", 0))
        assert "no \"Reindexing finished\" in debug.log" in rec["incomplete_reasons"], rec["incomplete_reasons"]
        assert not os.path.exists(self.list_path())

    def test_planted_with_the_node(self):
        self.replay_case("copies of the digest's report files written, then the node run: success")
        self.plant("run")
        r = self.run(0)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        rec, calls = self.replay_record(r)
        assert_equal([c["step"] for c in calls], ["replay", "planted", "rm"])
        run_dir = r.report["build"]["program"]["path"][:-len("/yacoind")]
        out = os.path.join(run_dir, "replay", "out")
        with open(os.path.join(self.case, "reference", "digest", "report.json"), "rb") as f:
            planted = f.read()
        assert_equal(calls[1]["dirs"][0], os.path.join(out, "datadir"))
        assert_equal(rec["report"], os.path.join(out, "report.json"))
        # The run's directory, renamed after the run.
        out = os.path.join(self.the_run_dir(), "replay", "out")
        for sub in ("", "out", os.path.join("replay", "out")):
            with open(os.path.join(out, "datadir", sub, "report.json"), "rb") as f:
                assert_equal(f.read(), planted)
        with open(os.path.join(out, "report.json"), "rb") as f:
            data = f.read()
        assert data != planted
        assert_equal(json.loads(data.decode())["binary"], {"path": os.path.join(run_dir, "yacoind"),
                                                           "sha256": r.report["build"]["program"]["sha256"]})
        assert_equal(r.report["programs"]["append"], "appended")

    def test_planted_with_a_block_removed(self):
        self.replay_case("copies of the digest's report files written, the last block removed from the node's "
                         "block files, then the node run: failure")
        self.plant("drop-last-block")
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert_equal(r.report["outcome"], "different")
        rec, _ = self.replay_record(r)
        assert_equal((rec["status"], rec["tip"]["height"]), ("complete", self.tip_height - 1))
        assert_equal([c["exit_status"] for c in rec["comparisons"]], [1, 1])
        assert not os.path.exists(self.list_path())

    def list_path(self):
        return os.path.join(self.case, "state", "programs", self.config["reference_sums_sha256"], "list.jsonl")

    def test_identical(self):
        self.replay_case("identical to the reference digest and to master's report: success, the program listed")
        r = self.run(0)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert_equal(r.report["outcome"], "identical")
        assert_equal(r.report["result"], {"outcome": "identical", "kind": "full replay", "compared_with": None,
                                          "detail": "the replay is identical to the reference digest and to "
                                                    "master's report", "commit": self.head})
        rec, calls = self.replay_record(r)
        assert_equal(len(calls), 2)
        run_dir = r.report["build"]["program"]["path"][:-len("/yacoind")]
        ref = os.path.join(self.case, "reference")
        assert_equal(calls[0]["opts"]["-v"], [os.path.join(run_dir, "replay", "out", "datadir") + ":/datadir",
                                              os.path.join(run_dir, "yacoind") + ":/yacoind:ro"])
        assert_equal(calls[0]["opts"]["--stop-signal"], ["SIGKILL"])
        assert_equal(calls[0]["command"][:5], ["/yacoind", "-datadir=/datadir", "-conf=/datadir/yacoin.conf",
                                               "-daemon=0", "-regtest"])
        step = r.report["build"]["steps"][-1]
        assert_equal((step["step"], step["exit_status"]), ("replay", 0))
        assert_equal(step["argv"][:8], ["nice", "-n", "19", sys.executable, "-I",
                                        os.path.join(self.harness, "replay.py"), "run", "--node-container"])
        assert_equal(json.loads(step["argv"][8]), [self.runtime] + calls[0]["argv"][:-len(calls[0]["command"])])
        assert_equal(step["argv"][9:15], ["--regtest", "--port", str(p2p_port(1)), "--rpcport", str(rpc_port(1)),
                                          os.path.join(run_dir, "yacoind")])
        assert_equal((rec["status"], rec["tip"]["height"], rec["node_exit_status"]), ("complete", self.tip_height, 0))
        out = os.path.join(run_dir, "replay", "out")
        assert_equal(rec["report"], os.path.join(out, "report.json"))
        self.assert_node_settings(r, rec, calls, 4, 4)
        for comparison, with_ in zip(rec["comparisons"], ("digest", "master")):
            assert_equal(comparison["with"], with_)
            assert_equal((comparison["exit_status"], comparison["output"]), (0, "identical\n"))
            assert_equal(comparison["argv"][1:], ["-I", os.path.join(self.harness, "replay.py"), "compare",
                                                  "--expected-failures", os.path.join(ref, "expected-failures"),
                                                  os.path.join(ref, with_), out])
        assert_equal(r.report["programs"]["append"], "appended")
        with open(self.binary, "rb") as f:
            self.assert_listed(f.read(), run_dir)
        entries = self.programs.candidates(os.path.join(self.case, "state"), self.config["reference_sums_sha256"])
        with open(self.list_path()) as f:
            assert_equal(entries, [json.loads(line) for line in f])
        assert_equal(len(entries), 1)

    def assert_node_settings(self, r, rec, calls, cpus, threads):
        """The node's container has the CPU limit cpus and the node's last
        option is -hashcalcthreads=threads; the configuration in the report
        has both; the replay's record has cpus and, as the replay's own
        report, the number of hash threads the node logged."""
        assert_equal(calls[0]["opts"]["--cpus"], [str(cpus)])
        assert_equal(calls[0]["command"][-len(self.node_args) - 1:],
                     self.node_args + ["-hashcalcthreads=%d" % threads])
        assert_equal((r.report["config"]["node_cpus"], r.report["config"]["node_hash_threads"]), (cpus, threads))
        out = os.path.join(self.the_run_dir(), "replay", "out")
        with open(os.path.join(out, "datadir", "regtest", "debug.log")) as f:
            logged = re.findall(r" Using (\d+) threads for hash calculation\n", f.read())
        assert_equal(len(logged), 1)
        with open(os.path.join(out, "report.json")) as f:
            assert_equal(json.load(f)["hash_threads"], int(logged[0]))
        assert_equal((rec["node_cpus"], rec["node_hash_threads"]), (cpus, int(logged[0])))
        assert_equal(int(logged[0]), min(threads, os.sysconf("SC_NPROCESSORS_ONLN")))

    def test_node_settings(self):
        self.replay_case("node_cpus and node_hash_threads set: identical, both in the report")
        threads = min(2, os.cpu_count())
        self.config.update(node_cpus=1, node_hash_threads=threads)
        self.write_config()
        r = self.run(0)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        rec, calls = self.replay_record(r)
        self.assert_node_settings(r, rec, calls, 1, threads)

    def test_replaced_tip(self):
        self.replay_case("the tip's block replaced by another valid block of the same height: failure",
                         **{self.last_file: self.replaced})
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert_equal(r.report["outcome"], "different")
        rec, calls = self.replay_record(r)
        assert_equal(len(calls), 2)
        assert_equal((rec["status"], rec["tip"]["height"]), ("complete", self.tip_height))
        assert_equal([c["exit_status"] for c in rec["comparisons"]], [1, 1])
        for c in rec["comparisons"]:
            assert c["output"].startswith("first difference at height %d: " % self.tip_height), c["output"]
        assert "first difference at height %d" % self.tip_height in r.out
        assert not os.path.exists(self.list_path())
        assert_equal(r.report["programs"], {"candidates": 0})
        self.other_chain = self.report_files(os.path.join(self.the_run_dir(), "replay", "out"))

    def test_master_differs(self):
        self.replay_case("only master's report differs (a report of another chain): failure",
                         **{"master/" + name: data for name, data in self.other_chain.items()})
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert_equal(r.report["outcome"], "different")
        rec, _ = self.replay_record(r)
        assert_equal([(c["with"], c["exit_status"]) for c in rec["comparisons"]], [("digest", 0), ("master", 1)])
        assert not os.path.exists(self.list_path())

    def test_block_not_taken(self):
        self.replay_case("a block whose previous block is not in the block files: incomplete, failure",
                         **{self.last_file: self.not_taken})
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert_equal(r.report["outcome"], "incomplete-build")
        rec, calls = self.replay_record(r)
        assert_equal(len(calls), 2)
        assert_equal(r.report["build"]["steps"][-1]["exit_status"], 1)
        assert_equal((rec["status"], rec["tip"]["height"], rec["node_exit_status"], rec["node_exit_signal"]),
                     ("incomplete", self.tip_height, 0, None))
        assert_equal(rec["incomplete_reasons"], ["1 blocks of the block files are not in the block index"])
        assert_equal([c["exit_status"] for c in rec["comparisons"]], [1, 1])
        assert "incomplete at tip %d" % self.tip_height in r.report["result"]["detail"]
        assert not os.path.exists(self.list_path())

    def test_signal(self):
        self.replay_case("the replay ended by a signal: no report, no status")
        self.control["replay"] = "signal"
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "incomplete-other")
        assert "exit status 143 and no report" in r.report["result"]["detail"]
        rec, calls = self.replay_record(r)
        assert_equal(rec, {"report": None, "comparisons": [], "node_cpus": 4, "node_hash_threads": None})
        assert_equal([c["step"] for c in calls], ["replay", "rm"])
        assert not os.path.exists(os.path.join(self.the_run_dir(), "replay", "out", "report.json"))
        assert not os.path.exists(self.list_path())

    def test_free_space_below_the_floor(self):
        self.replay_case("the free space below the floor once the node runs: stopped, no status")
        marker = os.path.join(self.case, "node-running")
        self.control["node_marker"] = marker
        self.stub["watch"] = {"interval": 0.1, "low_after": marker}
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert_equal((r.report["outcome"], r.report["status"]["result"]), ("incomplete-other", "none"))
        floor = self.config["free_space_floor_gb"] * 10 ** 9
        assert_equal(r.report["result"]["detail"], "stopped: free space below the floor: 0 bytes, the floor %d bytes"
                     % floor)
        step = r.report["build"]["steps"][-1]
        assert_equal((step["step"], step["exit_status"]), ("replay", -9))
        watch = step["free_space"]
        assert_equal((watch["floor_bytes"], watch["interval_seconds"], watch["lowest_bytes"]), (floor, 0.1, 0))
        assert_greater_than(watch["readings"], 1)
        assert_equal((watch["stopped"]["bytes"], watch["stopped"]["processes_left"]), (0, []))
        rec, calls = self.replay_record(r)
        assert_equal(rec, {"report": None, "comparisons": [], "node_cpus": 4, "node_hash_threads": None})
        assert_equal(watch["stopped"]["rm_exit_statuses"], [0] * (len(calls) - 2))
        assert_equal([c["argv"] for c in calls[1:]], [["rm", "-f", calls[0]["opts"]["--name"][0]]] * (len(calls) - 1))
        # The node the fake container command ran has ended (or waits to be reaped).
        with open(marker) as f:
            stat = "/proc/%s/stat" % f.read()
        if os.path.exists(stat):
            with open(stat) as f:
                assert_equal(f.read().rsplit(")", 1)[1].split()[0], "Z")
        assert not os.path.exists(self.list_path())

    def test_reference_changed(self):
        self.replay_case("a byte of a listed block file of the reference folder changed during the replay: refused, "
                         "no status")
        self.control["change_reference"] = os.path.join(self.case, "reference", self.last_file)
        r = self.run(2)
        reason = "after the replay: reference: %s does not match SHA256SUMS" % self.last_file
        self.refused(r, reason)
        assert_equal(r.report["reason"], reason)
        assert_equal(r.report["step"], "build and replay")
        rec, calls = self.replay_record(r)
        assert_equal(rec["status"], "complete")
        assert_equal(rec["comparisons"], [])
        assert_equal([c["step"] for c in calls], ["replay", "rm"])
        assert not os.path.exists(self.list_path())


if __name__ == '__main__':
    ToolReplayPrReplayTest().main()
