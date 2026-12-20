#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test contrib/replay/replay-pr.py end to end, without a node.

A local HTTP server answers as the GitHub API does and records every
request; a second one records what reaches it as a redirect target or a
proxy. A local bare repository is the git remote, with the pull request
heads under refs/pull/<n>/head. The runs go through replay_pr_driver.py,
which puts a stub in place of the build-and-replay step, and a few through
replay-pr.py itself.

An identical result sets the status success with the kind and the commit,
a different or build-incomplete result sets failure "not identical", any
other result sets nothing, also when the step raises. Each refusal
(configuration, run slots, free space, the reference folder, the pull
request, CI, an earlier replay failure, a moved head, redirects, server
errors and fetch failures beyond the retries) sets nothing and, where it
comes before the build-and-replay step, does not call the stub. The
report holds the derived inputs and the product-tree files, and the token
is in no output and no file of the state folder.
"""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

REPO = "dev34253/yacoin"
TOKEN = "test-token-7d41e2c9"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.serve("GET")

    def do_POST(self):
        self.serve("POST")

    def serve(self, method):
        api = self.server.api
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        with api.lock:
            api.requests.append({"method": method, "path": url.path, "query": url.query, "body": body,
                                 "target": self.path, "auth": self.headers.get("Authorization")})
            answers = api.routes.get((method, url.path)) or [(404, {"message": "Not Found"})]
            answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if not isinstance(answer, tuple):
            answer = (200, answer)
        status, data, delay, headers = answer + (0, {})[len(answer) - 2:]
        if delay:
            time.sleep(delay)
        data = json.dumps(data).encode()
        try:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, *args):
        pass


class FakeServer:
    def __init__(self):
        self.lock = threading.Lock()
        self.routes = {}
        self.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.api = self
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def reset(self):
        with self.lock:
            self.routes = {}
            self.requests = []

    def answer(self, method, path, *answers):
        self.routes[(method, "/repos/%s/%s" % (REPO, path))] = list(answers)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def pull_answer(head, base, state="open", base_ref="master", base_repo=REPO, head_repo=REPO):
    return {"number": 7, "state": state, "merged": state == "closed",
            "base": {"ref": base_ref, "sha": base, "repo": {"full_name": base_repo}},
            "head": {"ref": "branch", "sha": head, "repo": None if head_repo is None else {"full_name": head_repo}}}


def check_run(run_id=101, status="completed", conclusion="success"):
    return {"id": run_id, "status": status, "conclusion": conclusion, "completed_at": "2026-01-01T00:00:00Z",
            "head_sha": "0" * 40, "app": {"slug": "github-actions"}, "details_url": "https://example.invalid/job"}


def check_runs(*runs):
    return {"total_count": len(runs), "check_runs": list(runs)}


def combined(*statuses):
    return {"state": "pending", "sha": "0" * 40, "total_count": len(statuses), "statuses": list(statuses)}


def replay_status(state, status_id, description="d"):
    return {"context": "replay", "state": state, "id": status_id, "description": description,
            "created_at": "2026-01-01T00:00:00Z"}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Run:
    def __init__(self, code, out, err, requests, calls, report, sleeps):
        self.code, self.out, self.err, self.requests, self.calls, self.report = code, out, err, requests, calls, report
        self.sleeps = sleeps

    def posts(self):
        return [r for r in self.requests if r["method"] == "POST"]


class ToolReplayPrTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0
        self.setup_clean_chain = True

    def setup_network(self):
        pass

    def run_test(self):
        src = self.config["environment"]["SRCDIR"]
        self.driver = os.path.join(src, "test", "functional", "replay_pr_driver.py")
        self.entry = os.path.join(src, "contrib", "replay", "replay-pr.py")
        self.tmp = os.path.join(self.options.tmpdir, "replay-pr")
        os.makedirs(self.tmp)
        self.api = FakeServer()
        self.other = FakeServer()
        try:
            self.make_remote()
            self.make_reference()
            self.n = 0
            self.test_results()
            self.test_ci()
            self.test_pull_request()
            self.test_head_moved_and_earlier_failure()
            self.test_guards()
            self.test_reference()
            self.test_programs_list()
            self.test_configuration()
            self.test_server_errors()
            self.test_status_post()
            self.test_product_tree()
            self.test_redirect_and_proxy()
            self.test_entry_point()
        finally:
            self.api.stop()
            self.other.stop()

    # Fixtures

    def git(self, *args, cwd=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
                   GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid",
                   GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
        return subprocess.run(["git"] + list(args), cwd=cwd, env=env, check=True, stdout=subprocess.PIPE,
                              universal_newlines=True).stdout.strip()

    def commit(self, work, files, message):
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(work, rel)), exist_ok=True)
            with open(os.path.join(work, rel), "w") as f:
                f.write(text)
        self.git("add", "-A", cwd=work)
        self.git("commit", "-q", "-m", message, cwd=work)
        return self.git("rev-parse", "HEAD", cwd=work)

    def make_remote(self):
        work = os.path.join(self.tmp, "work")
        self.git("init", "-q", "-b", "master", work)
        self.base = self.commit(work, {"src/main.cpp": "int main() {}\n", "src/test/main_tests.cpp": "// tests\n",
                                       "depends/README.md": "depends\n", "depends/packages/zlib.mk": "zlib\n",
                                       "doc/notes.md": "notes\n"}, "base")
        self.git("checkout", "-q", "-b", "product", cwd=work)
        self.head = self.commit(work, {"src/main.cpp": "int main() { return 0; }\n",
                                       "src/test/main_tests.cpp": "// more tests\n", "depends/README.md": "more\n",
                                       "doc/notes.md": "more notes\n"}, "product change")
        self.moved = self.commit(work, {"src/main.cpp": "int main() { return 1; }\n"}, "moved head")
        self.git("checkout", "-q", "-b", "tests", self.base, cwd=work)
        self.tests_head = self.commit(work, {"src/test/main_tests.cpp": "// other tests\n"}, "tests only")
        self.git("checkout", "-q", "master", cwd=work)
        self.master = self.commit(work, {"src/init.cpp": "// init\n"}, "master moves on")
        self.remote = os.path.join(self.tmp, "remote.git")
        self.git("clone", "-q", "--bare", work, self.remote)
        self.git("--git-dir", self.remote, "update-ref", "refs/pull/7/head", self.head)
        self.git("--git-dir", self.remote, "update-ref", "refs/pull/8/head", self.tests_head)

    def make_reference(self):
        self.reference = os.path.join(self.tmp, "reference")
        files = {"chain/blk00000.dat": b"block file", "digest/report.json": b"{}\n", "known-differences.txt": b""}
        for rel, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.reference, rel)), exist_ok=True)
            with open(os.path.join(self.reference, rel), "wb") as f:
                f.write(data)
        self.sums = "".join("%s  %s\n" % (sha256(data), rel) for rel, data in sorted(files.items())).encode()
        with open(os.path.join(self.reference, "SHA256SUMS"), "wb") as f:
            f.write(self.sums)

    def new_case(self, name, number=7, head=None, **config):
        """A fresh case directory (configuration, token, state folder, a
        copy of the reference folder) and the API answers of a pull request
        that passes every check."""
        self.n += 1
        self.log.info("Case %d: %s" % (self.n, name))
        case = os.path.join(self.tmp, "case%02d" % self.n)
        self.case = case
        os.makedirs(os.path.join(case, "state"), mode=0o700)
        os.makedirs(os.path.join(case, "xdg", "yacoin-replay"))
        os.chmod(os.path.join(case, "xdg", "yacoin-replay"), 0o700)
        shutil.copytree(self.reference, os.path.join(case, "reference"))
        self.write(os.path.join(case, "token"), TOKEN + "\n", 0o600)
        os.makedirs(os.path.join(case, "bin"))
        self.runtime = os.path.join(case, "bin", "runtime")
        self.write(self.runtime, "#!/bin/sh\nexit 125\n", 0o700)
        self.config = {"reference_dir": os.path.join(case, "reference"), "reference_sums_sha256": sha256(self.sums),
                       "state_dir": os.path.join(case, "state"), "free_space_floor_gb": 1,
                       "token_file": os.path.join(case, "token"), "api_url": self.api.url, "git_remote": self.remote,
                       "container_runtime": "docker", "container_command": [self.runtime]}
        self.config.update(config)
        self.write_config()
        self.stub = {"outcome": "identical", "kind": "full replay", "detail": ""}
        self.number = number
        self.pr_head = head or (self.head if number == 7 else self.tests_head)
        self.api.reset()
        self.other.reset()
        h = self.pr_head
        self.api.answer("GET", "pulls/%d" % number, pull_answer(h, self.base))
        self.api.answer("GET", "commits/%s/check-runs" % h, check_runs(check_run()))
        self.api.answer("GET", "commits/%s/status" % h, combined())
        self.api.answer("POST", "statuses/%s" % h, (201, {"id": 900, "state": "success"}))
        self.api.answer("GET", "commits/%s/statuses" % h, [])
        return case

    def write(self, path, text, mode):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def write_config(self, text=None, mode=0o600):
        path = os.path.join(self.case, "xdg", "yacoin-replay", "config.json")
        self.write(path, json.dumps(self.config) if text is None else text, mode)
        return path

    def run(self, expect, entry=False, env=None, first_line_only=False, term_at=None,
            term_signal=signal.SIGTERM):
        calls = os.path.join(self.case, "calls.json")
        if entry:
            cmd = [sys.executable, "-I", self.entry, str(self.number)]
        else:
            stub = os.path.join(self.case, "stub.json")
            with open(stub, "w") as f:
                json.dump(self.stub, f)
            cmd = [sys.executable, "-I", self.driver, os.path.join(self.case, "xdg", "yacoin-replay", "config.json"),
                   stub, calls, str(self.number)]
        run_env = dict(os.environ if env is None else env)
        run_env["XDG_CONFIG_HOME"] = os.path.join(self.case, "xdg")
        if term_at:
            # term_signal once the file term_at exists.
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                                  env=run_env) as proc:
                deadline = time.time() + 60
                while not os.path.exists(term_at) and proc.poll() is None and time.time() < deadline:
                    time.sleep(0.05)
                proc.send_signal(term_signal)
                out, err = proc.communicate(timeout=60)
            p = subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        elif first_line_only:
            # The reader closes standard output after the first line.
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                                  env=run_env) as proc:
                out = proc.stdout.readline()
                proc.stdout.close()
                err = proc.stderr.read()
            p = subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        else:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                               env=run_env)
        self.log.debug("exit %d\n%s%s" % (p.returncode, p.stdout, p.stderr))
        reports = []
        runs = os.path.join(self.case, "state", "runs")
        if os.path.isdir(runs):
            reports = [os.path.join(runs, d, "report.json") for d in os.listdir(runs) if ".done" not in d]
        assert len(reports) <= 1, reports
        report = None
        if reports:
            with open(reports[0]) as f:
                report = json.load(f)
        called = None
        if os.path.exists(calls):
            with open(calls) as f:
                called = json.load(f)
            os.remove(calls)
        self.assert_no_token(p.stdout + p.stderr)
        assert_equal(p.returncode, expect)
        if report is not None:
            assert_equal(report["exit_status"], expect)
            os.rename(os.path.dirname(reports[0]), os.path.dirname(reports[0]) + ".done%d" % self.n)
        sleeps = None
        if os.path.exists(calls + ".sleeps"):
            with open(calls + ".sleeps") as f:
                sleeps = json.load(f)
            os.remove(calls + ".sleeps")
        return Run(p.returncode, p.stdout, p.stderr, list(self.api.requests), called, report, sleeps)

    def replay_refs(self):
        git_dir = os.path.join(self.case, "state", "git")
        if not os.path.isdir(git_dir):
            return None
        return self.git("--git-dir", git_dir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/replay/")

    def assert_no_token(self, output):
        assert TOKEN not in output
        for root, _, files in os.walk(os.path.join(self.case, "state")):
            for name in files:
                with open(os.path.join(root, name), "rb") as f:
                    assert TOKEN.encode() not in f.read(), os.path.join(root, name)

    def paths(self, run):
        return ["%s %s" % (r["method"], r["path"].replace("/repos/%s/" % REPO, "")) for r in run.requests]

    def refused(self, run, reason, stub_called=False):
        assert reason in run.err, (reason, run.err)
        assert_equal(run.posts(), [])
        assert_equal(run.calls is not None, stub_called)
        if run.report is not None:
            assert_equal(run.report["outcome"], "refused")
            assert reason in run.report["reason"], (reason, run.report["reason"])

    def status_posted(self, run, state, description):
        posts = run.posts()
        assert_equal(len(posts), 1)
        assert_equal(posts[0]["path"], "/repos/%s/statuses/%s" % (REPO, self.pr_head))
        assert_equal(json.loads(posts[0]["body"]), {"state": state, "context": "replay", "description": description})
        assert_equal(posts[0]["auth"], "Bearer " + TOKEN)

    # Cases

    def test_results(self):
        self.new_case("identical: status success with the kind and the commit")
        r = self.run(0)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert_equal(self.paths(r), ["GET pulls/7", "GET commits/%s/check-runs" % self.head,
                                     "GET commits/%s/status" % self.head, "GET pulls/7",
                                     "GET commits/%s/status" % self.head, "POST statuses/%s" % self.head,
                                     "GET commits/%s/statuses" % self.head])
        check = [q for q in r.requests if q["path"].endswith("/check-runs")][0]
        assert_equal(sorted(check["query"].split("&")), ["check_name=all-jobs-passed", "filter=latest",
                                                         "per_page=100"])
        status = [q for q in r.requests if q["path"].endswith("/status")][0]
        assert_equal(status["query"], "per_page=100")
        rep = r.report
        assert_equal(rep["outcome"], "identical")
        assert_equal(rep["number"], 7)
        assert_equal(rep["pull"]["head"], self.head)
        assert_equal(rep["pull"]["base_sha"], self.base)
        assert_equal(rep["check_runs"], [{"id": 101, "status": "completed", "conclusion": "success",
                                          "completed_at": "2026-01-01T00:00:00Z"}])
        assert_equal(rep["git"], {"remote": self.remote, "master": self.master, "head": self.head,
                                  "merge_base": self.base})
        assert_equal(rep["product_tree"], ["src/main.cpp"])
        assert_equal(rep["reference"], {"files": 3})
        assert_equal(rep["result"], {"outcome": "identical", "kind": "full replay", "compared_with": None,
                                     "detail": "", "commit": self.head})
        assert_equal(rep["status"], {"state": "success", "description": "full replay of %s: identical" % self.head[:8],
                                     "result": "set"})
        assert_equal(rep["slot"], 1)
        assert_equal(rep["recheck"]["head"], self.head)
        assert_equal(rep["config"]["token_file"], self.config["token_file"])
        assert "token" not in rep["config"]
        assert_equal(len(rep["command"]["sha256"]), 64)
        assert_equal(rep["command"]["path"], os.path.realpath(os.path.join(os.path.dirname(self.entry))))
        assert rep["command"]["commit"] is None or len(rep["command"]["commit"]) == 40
        assert rep["start_time"] <= rep["end_time"]
        assert_greater_than(rep["free_space"]["bytes"], rep["free_space"]["floor_bytes"])
        assert_equal(rep["free_space"]["floor_bytes"], 10 ** 9)
        assert_equal(r.calls["head"], self.head)
        assert_equal(r.calls["base"], self.base)
        assert_equal(r.calls["master"], self.master)
        assert_equal(r.calls["number"], 7)
        assert_equal(sorted(r.calls["reference"]), ["chain/blk00000.dat", "digest/report.json",
                                                    "known-differences.txt"])
        assert_equal(r.calls["git_dir"], os.path.join(self.case, "state", "git"))
        assert r.calls["run_dir"].startswith(os.path.join(self.case, "state", "runs") + os.sep)
        assert "identical" in r.out
        run_id = os.path.basename(r.calls["run_dir"])
        assert_equal(r.calls["head_ref"], "refs/replay/%s/head" % run_id)
        assert_equal(r.calls["pins"], "refs/replay/%s/head %s\nrefs/replay/%s/master %s"
                     % (run_id, self.head, run_id, self.master))
        assert_equal(rep["pins"], "removed")
        assert_equal(self.replay_refs(), "")

        self.new_case("the head's pin moved during the run: the pins not removed")
        self.stub["move_pin"] = True
        r = self.run(0)
        assert_equal(r.report["pins"], "not removed")
        assert "not removed" in r.err
        run_id = os.path.basename(r.calls["run_dir"])
        assert_equal(self.replay_refs(), "refs/replay/%s/head %s" % (run_id, self.master))

        self.new_case("slots/git.lock held at the end: the pins not removed after 60 attempts")
        self.stub["hold_lock"] = True
        r = self.run(0)
        assert_equal(r.report["pins"], "not removed")
        assert_equal(r.sleeps, [1] * 60)
        assert_equal(len(self.replay_refs().splitlines()), 2)

        self.new_case("a pin deleted during the run: the other one removed")
        self.stub["drop_pin"] = True
        r = self.run(0)
        assert_equal(r.report["pins"], "removed")
        assert_equal(self.replay_refs(), "")

        self.new_case("the pins cannot be created: refused, the clean-up finds none")
        git_dir = os.path.join(self.case, "state", "git")
        self.git("init", "-q", "--bare", git_dir)
        self.git("--git-dir", git_dir, "fetch", "-q", self.remote, "master:refs/replay")
        r = self.run(2)
        self.refused(r, "update-ref")
        assert_equal(r.report["pins"], "removed")

        self.new_case("SIGTERM during the clean-up is ignored")
        marker = os.path.join(self.case, "clean-up-started")
        self.stub["slow_clean_up"] = marker
        r = self.run(0, term_at=marker)
        assert_equal(r.report["outcome"], "identical")
        assert_equal(r.report["pins"], "removed")
        assert_equal(self.replay_refs(), "")

        self.new_case("a source tree left by the step is removed at the end")
        self.stub["make_src"] = True
        r = self.run(0)
        assert not os.path.lexists(os.path.join(r.calls["run_dir"] + ".done%d" % self.n, "src"))

        self.new_case("a result naming another commit: no status")
        self.stub["commit"] = self.base
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "incomplete-other")
        assert "another commit" in r.report["result"]["detail"]
        assert_equal(r.report["result"]["commit"], None)

        self.new_case("an error after the build-and-replay step: the pins removed")
        self.stub["error_after"] = True
        r = self.run(4)
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "error")
        assert_equal(r.report["pins"], "removed")
        assert_equal(self.replay_refs(), "")

        for name, status in (("SIGTERM", 143), ("SIGHUP", 129)):
            self.new_case("%s during the build-and-replay step: interrupted, the pins removed" % name)
            marker = os.path.join(self.case, "stub-started")
            self.stub = {"sleep": 60, "marker": marker}
            r = self.run(status, term_at=marker, term_signal=getattr(signal, name))
            assert_equal(r.posts(), [])
            assert_equal(r.report["outcome"], "interrupted")
            assert_equal(r.report["reason"], "signal %d" % getattr(signal, name))
            assert_equal(r.report["pins"], "removed")
            assert_equal(self.replay_refs(), "")

        self.new_case("identical by a program comparison")
        self.stub["compared_with"] = self.base
        r = self.run(0)
        self.status_posted(r, "success", "full replay replaced by a program comparison with %s: identical"
                           % self.base[:8])

        self.new_case("different: status failure, the difference printed")
        self.stub = {"outcome": "different", "kind": "full replay", "detail": "first difference at height 5: chain"}
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")
        assert "first difference at height 5: chain" in r.out
        assert_equal(r.report["outcome"], "different")
        assert_equal(r.report["status"]["result"], "set")

        self.new_case("incomplete because of the build: status failure")
        self.stub = {"outcome": "incomplete-build", "kind": "full replay", "detail": "the build failed"}
        r = self.run(1)
        self.status_posted(r, "failure", "not identical")

        self.new_case("incomplete for another cause: no status")
        self.stub = {"outcome": "incomplete-other", "kind": "full replay", "detail": "the disk is full"}
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert "the disk is full" in r.out
        assert_equal(r.report["status"]["result"], "none")
        assert_equal(r.report["outcome"], "incomplete-other")

        self.new_case("a result that is not valid: no status")
        self.stub = {"outcome": "identical", "kind": "snapshot replay"}
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "incomplete-other")

        self.new_case("the build-and-replay step raises: no status")
        self.stub = {"raise": True}
        r = self.run(1)
        assert_equal(r.posts(), [])
        assert "ended with RuntimeError" in r.out
        assert_equal(r.report["outcome"], "incomplete-other")
        assert_equal(r.report["status"]["result"], "none")

        self.new_case("standard output closed after the first line")
        self.api.answer("GET", "pulls/7", pull_answer(self.head, self.base),
                        (200, pull_answer(self.head, self.base), 0.5))
        r = self.run(0, first_line_only=True)
        assert_equal(r.out, "identical\n")
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert_equal(self.paths(r)[-1], "GET commits/%s/statuses" % self.head)
        assert_equal(r.report["outcome"], "identical")
        assert_equal(r.report["status"]["result"], "set")
        assert "Error" not in r.err, r.err

    def test_ci(self):
        for name, runs, reason in (
                ("CI red", check_runs(check_run(conclusion="failure")), "failure"),
                ("CI pending", check_runs(check_run(status="in_progress", conclusion=None)), "in_progress"),
                ("no all-jobs-passed check run", check_runs(), "no all-jobs-passed"),
                ("two check suites, one failed", check_runs(check_run(101), check_run(102, conclusion="failure")),
                 "failure")):
            self.new_case(name)
            self.api.answer("GET", "commits/%s/check-runs" % self.head, runs)
            r = self.run(2)
            self.refused(r, reason)
            assert_equal(r.report["step"], "github")

    def test_pull_request(self):
        for name, answer, reason in (
                ("pull request closed", pull_answer(self.head, self.base, state="closed"), "closed"),
                ("base not master", pull_answer(self.head, self.base, base_ref="release"), "release"),
                ("head from another repository", pull_answer(self.head, self.base, head_repo="someone/yacoin"),
                 "someone/yacoin"),
                ("base in another repository", pull_answer(self.head, self.base, base_repo="someone/yacoin"),
                 "someone/yacoin"),
                ("head repository deleted", pull_answer(self.head, self.base, head_repo=None), "head.repo"),
                ("moved permanently", (301, {"message": "Moved Permanently"}, 0, {"Location": "/x"}), "301"),
                ("no such pull request", (404, {"message": "Not Found"}), "404")):
            self.new_case(name)
            self.api.answer("GET", "pulls/7", answer)
            r = self.run(2)
            self.refused(r, reason)
            assert_equal(self.paths(r), ["GET pulls/7"])

    def test_head_moved_and_earlier_failure(self):
        self.new_case("head moved during the run")
        self.api.answer("GET", "pulls/7", pull_answer(self.head, self.base), pull_answer(self.moved, self.base))
        r = self.run(2)
        self.refused(r, "head moved", stub_called=True)
        assert_equal(r.report["pull"]["head"], self.head)
        assert_equal(r.report["recheck"]["head"], self.moved)
        assert_equal(r.report["pins"], "removed")
        assert_equal(self.replay_refs(), "")

        self.new_case("pull request closed during the run")
        self.api.answer("GET", "pulls/7", pull_answer(self.head, self.base),
                        pull_answer(self.head, self.base, state="closed"))
        r = self.run(2)
        self.refused(r, "closed", stub_called=True)

        self.new_case("head moved before the fetch")
        self.api.answer("GET", "pulls/7", pull_answer(self.moved, self.base))
        self.pr_head = self.moved
        self.api.answer("GET", "commits/%s/check-runs" % self.moved, check_runs(check_run()))
        self.api.answer("GET", "commits/%s/status" % self.moved, combined())
        r = self.run(2)
        self.refused(r, "head moved")

        for state in ("failure", "error"):
            self.new_case("replay already %s on the head" % state)
            self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status(state, 50)))
            r = self.run(2)
            self.refused(r, "cleared only by hand")

        self.new_case("replay failure set during the run")
        self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status("pending", 50)),
                        combined(replay_status("failure", 60)))
        r = self.run(2)
        self.refused(r, "cleared only by hand", stub_called=True)

        self.new_case("an earlier success or pending replay status does not block")
        self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status("success", 50),
                                                                         {"context": "other", "state": "failure",
                                                                          "id": 51, "description": "x"}))
        self.run(0)

        self.new_case("replay failure set on the head after the success")
        self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status("pending", 50)))
        self.api.answer("GET", "commits/%s/statuses" % self.head,
                        [replay_status("failure", 950), replay_status("success", 900), replay_status("pending", 50)])
        r = self.run(3)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert "a failure was set on this head during the run" in r.err

        self.new_case("an older failure in the list does not count")
        self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status("pending", 50)))
        self.api.answer("GET", "commits/%s/statuses" % self.head,
                        [replay_status("success", 900), replay_status("pending", 50), replay_status("failure", 40)])
        self.run(0)

    def test_guards(self):
        self.new_case("free space below the floor", free_space_floor_gb=1000000)
        r = self.run(2)
        self.refused(r, "below the floor")
        assert_equal(r.requests, [])

        self.new_case("two runs going")
        slots = os.path.join(self.case, "state", "slots")
        os.makedirs(slots)
        holder = [sys.executable, "-I", "-c", "import fcntl, sys\nfs = [open(p, 'a') for p in sys.argv[1:]]\n"
                  "[fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB) for f in fs]\nprint('held', flush=True)\n"
                  "sys.stdin.read()\n"]
        both = subprocess.Popen(holder + [os.path.join(slots, "1.lock"), os.path.join(slots, "2.lock")],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)
        assert_equal(both.stdout.readline(), "held\n")
        r = self.run(2)
        self.refused(r, "two runs")
        assert_equal(r.requests, [])
        both.stdin.close()
        both.wait()
        both.stdout.close()

        self.new_case("one run going: the second slot")
        slots = os.path.join(self.case, "state", "slots")
        os.makedirs(slots)
        one = subprocess.Popen(holder + [os.path.join(slots, "1.lock")], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, universal_newlines=True)
        assert_equal(one.stdout.readline(), "held\n")
        r = self.run(0)
        assert_equal(r.report["slot"], 2)
        one.stdin.close()
        one.wait()
        one.stdout.close()

    def test_reference(self):
        def check(name, change, reason):
            self.new_case(name)
            change(os.path.join(self.case, "reference"))
            r = self.run(2)
            self.refused(r, reason)
            assert_equal(r.report["step"], "reference")
            return r

        def edit(rel, data):
            def change(ref):
                with open(os.path.join(ref, rel), "wb") as f:
                    f.write(data)
            return change

        check("a listed file changed", edit("chain/blk00000.dat", b"block filE"), "chain/blk00000.dat")
        check("an unlisted file added", edit("chain/blk00001.dat", b"x"), "chain/blk00001.dat")
        check("a listed file missing", lambda ref: os.remove(os.path.join(ref, "digest", "report.json")),
              "digest/report.json")
        changed = self.sums.replace(b"known-differences.txt", b"chain/blk00000.dat", 1)
        check("SHA256SUMS changed", edit("SHA256SUMS", changed), sha256(changed))
        lines = self.sums.splitlines(True)
        reordered = b"".join(reversed(lines))
        check("SHA256SUMS lines reordered", edit("SHA256SUMS", reordered), sha256(reordered))

    def programs_dir(self, sums=None):
        d = os.path.join(self.case, "state", "programs", sums or self.config["reference_sums_sha256"])
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(d), 0o700)
        return d

    def add_program(self, commit, data, kind="full replay", result="identical", sums=None):
        """Adds data as the replayed program of commit to the list."""
        d = self.programs_dir(sums)
        sha = sha256(data)
        with open(os.path.join(d, sha), "wb") as f:
            f.write(data)
        os.chmod(os.path.join(d, sha), 0o400)
        with open(os.path.join(d, "list.jsonl"), "a") as f:
            f.write(json.dumps({"sha256": sha, "commit": commit, "kind": kind, "result": result,
                                "report": "/runs/x/report.json"}) + "\n")
        os.chmod(os.path.join(d, "list.jsonl"), 0o600)
        return sha

    def test_programs_list(self):
        def check(name, change, reason):
            self.new_case(name)
            self.add_program(self.base, b"a replayed program")
            change(self.programs_dir())
            r = self.run(2)
            self.refused(r, reason)
            assert_equal(r.report["step"], "programs")
            assert_equal(r.report["pins"], "removed")
            assert_equal(self.replay_refs(), "")

        def append(text):
            def change(d):
                with open(os.path.join(d, "list.jsonl"), "a") as f:
                    f.write(text)
            return change

        check("a malformed line in the list of replayed programs", append("{\n"), "line 2 is not JSON")
        check("a list entry with a key missing", append(json.dumps({"sha256": "0" * 64}) + "\n"), "line 2")
        def grow(d):
            path = os.path.join(d, sha256(b"a replayed program"))
            os.chmod(path, 0o600)
            with open(path, "ab") as f:
                f.write(b"x")

        check("a candidate's program file with another SHA-256", grow, "does not have")
        check("the list writable by group", lambda d: os.chmod(os.path.join(d, "list.jsonl"), 0o660),
              "writable by group or others")

        self.new_case("a list entry that is not a candidate: its file is not read")
        self.add_program(self.base, b"another program", result="different")
        os.remove(os.path.join(self.programs_dir(), sha256(b"another program")))
        r = self.run(0)
        assert_equal(r.report["step"], "status")

    def test_configuration(self):
        def check(name, reason, change=None, text=None, mode=0o600, entry=True):
            self.new_case(name)
            if change:
                change()
            self.write_config(text, mode)
            r = self.run(2, entry=entry)
            assert reason in r.err, (reason, r.err)
            assert_equal(r.requests, [])
            assert_equal(r.report, None)
            assert_equal(r.calls, None)

        def config_change(**kw):
            def change():
                for k, v in kw.items():
                    if v is None:
                        del self.config[k]
                    else:
                        self.config[k] = v
            return change

        self.new_case("no configuration file")
        os.remove(self.write_config())
        r = self.run(2, entry=True)
        assert "config.json" in r.err
        assert_equal(r.requests, [])
        assert_equal(r.report, None)
        check("not JSON", "JSON", text="{")
        check("a key missing", "state_dir", change=config_change(state_dir=None))
        check("an unknown key", "extra", change=config_change(extra=1))
        check("a container runtime not known", "container_runtime", change=config_change(container_runtime="rkt"))
        check("a relative container command", "container_command", change=config_change(container_command=["docker"]))
        check("an empty container command", "container_command", change=config_change(container_command=[]))

        def colon_state():
            os.makedirs(os.path.join(self.case, "st:ate"), mode=0o700)
            self.config["state_dir"] = os.path.join(self.case, "st:ate")
        check("a state folder with a colon", "state_dir", change=colon_state)
        check("a wrong type", "free_space_floor_gb", change=config_change(free_space_floor_gb="1"))
        check("a relative path", "reference_dir", change=config_change(reference_dir="reference"))
        check("configuration writable by others", "writable by group or others", mode=0o666)
        check("token file readable by others", "token_file",
              change=lambda: os.chmod(os.path.join(self.case, "token"), 0o644))
        check("token with a carriage return", "token_file",
              change=lambda: self.write(os.path.join(self.case, "token"), TOKEN + "\r\n", 0o600))
        check("token with a space", "token_file",
              change=lambda: self.write(os.path.join(self.case, "token"), TOKEN + " x\n", 0o600))
        check("the driver refuses a non-loopback API", "loopback",
              change=config_change(api_url="https://api.github.com"), entry=False)

    def test_server_errors(self):
        self.new_case("one 502, then success")
        self.api.answer("GET", "pulls/7", (502, {}), pull_answer(self.head, self.base))
        r = self.run(0)
        assert_equal(self.paths(r)[:3], ["GET pulls/7", "GET pulls/7", "GET commits/%s/check-runs" % self.head])
        assert_equal(r.sleeps, [5])

        self.new_case("a timeout, then success")
        self.api.answer("GET", "commits/%s/check-runs" % self.head, (200, check_runs(check_run()), 3),
                        check_runs(check_run()))
        r = self.run(0)
        assert_equal(self.paths(r)[1:3], ["GET commits/%s/check-runs" % self.head] * 2)

        self.new_case("server errors beyond the retries")
        self.api.answer("GET", "commits/%s/check-runs" % self.head, (502, {}))
        r = self.run(2)
        self.refused(r, "502")
        assert_equal(self.paths(r), ["GET pulls/7"] + ["GET commits/%s/check-runs" % self.head] * 3)
        assert_equal(r.sleeps, [5, 15])

        self.new_case("a 404 is not retried")
        self.api.answer("GET", "commits/%s/status" % self.head, (404, {"message": "Not Found"}))
        r = self.run(2)
        self.refused(r, "404")
        assert_equal(len([q for q in r.requests if q["path"].endswith("/status")]), 1)

    def test_status_post(self):
        description = "full replay of %s: identical" % self.head[:8]
        self.new_case("status POST: one 502, then success")
        self.api.answer("POST", "statuses/%s" % self.head, (502, {}), (201, {"id": 900}))
        r = self.run(0)
        assert_equal(len(r.posts()), 2)
        assert_equal(r.report["status"]["result"], "set")

        self.new_case("status POST fails, not set")
        self.api.answer("POST", "statuses/%s" % self.head, (502, {}))
        r = self.run(3)
        assert_equal(len(r.posts()), 3)
        assert_equal(r.report["status"]["result"], "not set")
        assert "not set" in r.err

        self.new_case("status POST fails, the status read shows it set")
        self.api.answer("POST", "statuses/%s" % self.head, (502, {}))
        self.api.answer("GET", "commits/%s/status" % self.head, combined(), combined(),
                        combined(replay_status("success", 901, description)))
        r = self.run(0)
        assert_equal(r.report["status"]["result"], "confirmed")

        self.new_case("status POST fails and the status read fails")
        self.api.answer("POST", "statuses/%s" % self.head, (502, {}))
        self.api.answer("GET", "commits/%s/status" % self.head, combined(), combined(), (502, {}))
        r = self.run(3)
        assert_equal(r.report["status"]["result"], "unknown")

        self.new_case("status POST fails, the status read shows only the earlier identical status")
        self.api.answer("GET", "commits/%s/status" % self.head, combined(replay_status("success", 50, description)))
        self.api.answer("POST", "statuses/%s" % self.head, (502, {}))
        r = self.run(3)
        assert_equal(len(r.posts()), 3)
        assert_equal(r.report["status"]["result"], "not set")

    def test_product_tree(self):
        self.new_case("git fetch fails: retried, then refused", git_remote=os.path.join(self.tmp, "missing.git"))
        r = self.run(2)
        self.refused(r, "no fetch after 3 attempts")
        assert_equal(r.sleeps, [5, 15])
        assert_equal(r.report["step"], "git")
        assert "pins" not in r.report

        self.new_case("product tree: tests only", number=8)
        r = self.run(0)
        assert_equal(r.report["product_tree"], [])
        assert_equal(r.report["git"]["merge_base"], self.base)

        self.new_case("no merge base")
        work = os.path.join(self.tmp, "work")
        self.git("checkout", "-q", "--orphan", "unrelated", cwd=work)
        unrelated = self.commit(work, {"src/other.cpp": "// other\n"}, "unrelated")
        self.git("checkout", "-q", "-f", "master", cwd=work)
        self.git("--git-dir", self.remote, "fetch", "-q", work, "unrelated:unrelated")
        self.git("--git-dir", self.remote, "update-ref", "refs/pull/9/head", unrelated)
        self.number = 9
        self.pr_head = unrelated
        self.api.answer("GET", "pulls/9", pull_answer(unrelated, self.base))
        self.api.answer("GET", "commits/%s/check-runs" % unrelated, check_runs(check_run()))
        self.api.answer("GET", "commits/%s/status" % unrelated, combined())
        self.api.answer("POST", "statuses/%s" % unrelated, (201, {"id": 900}))
        self.api.answer("GET", "commits/%s/statuses" % unrelated, [])
        r = self.run(0)
        assert_equal(r.report["git"]["merge_base"], None)
        assert_equal(r.report["product_tree"], None)
        assert_equal(r.calls["base"], None)

    def test_redirect_and_proxy(self):
        self.new_case("a redirect is not followed")
        self.api.answer("GET", "pulls/7", (302, {}, 0, {"Location": self.other.url + "/repos/%s/pulls/7" % REPO}))
        r = self.run(2)
        self.refused(r, "302")
        assert_equal(self.other.requests, [])

        self.new_case("proxies of the environment are not used")
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("no_proxy", "http_proxy", "https_proxy")}
        env.update(http_proxy=self.other.url, https_proxy=self.other.url, HTTP_PROXY=self.other.url,
                   HTTPS_PROXY=self.other.url)
        r = self.run(0, env=env)
        assert_equal(self.other.requests, [])
        assert_equal(len(r.posts()), 1)

    def test_entry_point(self):
        self.new_case("the command itself: build and replay not implemented")
        r = self.run(1, entry=True)
        assert "not implemented" in r.out
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "incomplete-other")
        assert_equal(r.report["status"]["result"], "none")

        self.new_case("the command itself refuses CI red")
        self.api.answer("GET", "commits/%s/check-runs" % self.head, check_runs(check_run(conclusion="failure")))
        r = self.run(2, entry=True)
        self.refused(r, "failure")

        self.new_case("the command itself: usage")
        self.number = "07"
        r = self.run(2, entry=True)
        assert_equal(r.requests, [])
        assert_equal(r.report, None)


if __name__ == '__main__':
    ToolReplayPrTest().main()
