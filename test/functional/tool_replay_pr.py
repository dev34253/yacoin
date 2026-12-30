#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test contrib/replay/replay-pr.py end to end, without a node.

A local HTTP server answers as the GitHub API does and records every
request; a second one records what reaches it as a redirect target or a
proxy. A local bare repository is the git remote, with the pull request
heads under refs/pull/<n>/head. The runs go through replay_pr_driver.py,
which puts a stub in place of the build-and-replay step or runs the build
backend, and a few through replay-pr.py itself. The build backend runs a
fake container command written by the test: it records its arguments,
answers the image build with an image ID, writes a planted synthetic
program at the make step, or fails a chosen step.

An identical result sets the status success with the kind and the commit
and, when it is not a program comparison, appends the run's program to the
list of replayed programs (also when the run is refused afterwards),
a different or build-incomplete result sets failure "not identical", any
other result sets nothing, also when the step raises. Each refusal
(configuration, run slots, free space, the reference folder and its
layout, the pull
request, CI, an earlier replay failure, a moved head, redirects, server
errors and fetch failures beyond the retries, and at the start an entry of
the state folder, apart from the contents of runs/, that group or others
can write or that another account owns) sets nothing and, where it
comes before the build-and-replay step, does not call the stub. The
report holds the derived inputs and the product-tree files, and the token
is in no output and no file of the state folder. Started under umask 002,
a run with the stub and one with the build backend leave nothing in the
state folder that group or others can write.

With the build backend, the head's program equal to a listed program apart
from the build-info regions sets success with that program's commit and
leaves the list unchanged; a program that is no build of the head or a
failed step sets nothing; a candidate file changed during the build
refuses. With no equal program (a byte outside the regions, no candidate)
the command replays the program with its own replay.py on the host and
the node in a container of the image: the fake container command fails
to run the node, so no report is written, no status is set and the
container is removed; a signal during the replay removes it too. The
configuration's node_cpus is the CPU limit of the node's container only,
and its node_hash_threads, by default the value of node_cpus, the node's
-hashcalcthreads. SIGHUP or
SIGINT to the command's process group during the make step ends the step
and removes its container; with the command started with SIGHUP ignored,
SIGHUP to the process group ends neither the command nor the step.
replay-pr.py itself replays on the main chain. A reference entry missing, a stored report of an
incomplete run or a malformed expected-failures file refuses before the
build.
"""

import hashlib
import json
import os
import shutil
import signal
import struct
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
DATE = "2026-01-01 00:00:00 -0500"
IMAGE_ID = "sha256:" + "ab" * 32
# The node's command line in the replay container of replay-pr.py with the
# default configuration.
MAIN_NODE = ["/yacoind", "-datadir=/datadir", "-conf=/datadir/yacoin.conf", "-daemon=0", "-reindex",
             "-replayvalidation=report", "-connect=0", "-listen=0", "-dnsseed=0", "-discover=0", "-upnp=0",
             "-listenonion=0", "-server=0", "-disablewallet", "-printtoconsole=0", "-port=17788", "-rpcport=17789",
             "-hashcalcthreads=4"]
TOOLS = ["gcc (Debian 14.2.0-19) 14.2.0", "g++ (Debian 14.2.0-19) 14.2.0", "GNU ld (GNU Binutils for Debian) 2.44"]

# The fake container command: records its arguments, the step and the
# checkout's HEAD in CALLS (JSON lines) and acts as the control file says.
# A replay container (its name ends in -replay) records its options and
# whether RUN/src still exists and keeps its process ID in
# CALLS.<name>.pid while it runs, as the leader of its process group; rm -f
# <name> ends that process group with SIGKILL and removes the file. With "plant": {"from": DIR, "then":
# ...} it first writes copies of the report files in DIR into every
# directory it can write (each read-write mount and its container root)
# and into out/ and replay/out/ below each; "then": "exit" exits 0 at
# once, "drop-last-block" removes the last record of the last block file
# of the mounted data directory, and any other value goes on. With
# "replay": "run" it runs the command on the host, read-write mounts mapped
# to their sources and read-only ones to copies in its container root
# (also its working directory and HOME), passes SIGTERM on and exits with
# the command's exit status (128 + N for signal N), and with "node_marker":
# PATH it writes the command's process ID to PATH once it runs and, after
# the command has ended, waits until it is killed, at most 30 seconds;
# with "replay": "signal"
# it sends its parent SIGTERM and exits 143 on the SIGTERM passed on; with
# "replay_marker" it creates the marker and waits; otherwise it exits 125
# without running anything. With "change_reference": PATH it first changes
# the last byte of the file PATH. With "marker": PATH the make step creates
# PATH and waits until PATH.go exists, at most 60 seconds; it then handles
# SIGHUP and SIGINT, also when started with them ignored, as "docker run"
# does: it records "caught" and exits 2.
FAKE_RUNTIME = """#!%(python)s -I
import json, os, shutil, signal, subprocess, sys, time
CALLS, CONTROL = %(calls)r, %(control)r
argv = sys.argv[1:]
with open(CONTROL) as f:
    control = json.load(f)


def record(**kw):
    with open(CALLS, "a") as f:
        f.write(json.dumps(dict(argv=argv, **kw)) + "\\n")


if argv[0] == "build":
    record(step="image")
    if control.get("fail") == "image":
        print("image build failed")
        sys.exit(1)
    with open(argv[argv.index("--iidfile") + 1], "w") as f:
        f.write(control.get("iid", %(iid)r) + "\\n")
    sys.exit(0)
if argv[0] == "rm":
    record(step="rm")
    pid_file = CALLS + "." + argv[-1] + ".pid"
    try:
        with open(pid_file) as f:
            os.killpg(int(f.read()), signal.SIGKILL)
    except (OSError, ValueError):
        pass
    try:
        os.remove(pid_file)
    except OSError:
        pass
    sys.exit(0)
i, opts = 1, {}
while argv[i].startswith("-"):
    if argv[i] == "--rm":
        i += 1
        continue
    opts.setdefault(argv[i], []).append(argv[i + 1])
    i += 2
image, nice, command = argv[i], argv[i + 1:i + 3], argv[i + 3:]
if opts["--name"][0].endswith("-replay"):
    name = opts["--name"][0]
    mounts = [v.split(":") for v in opts["-v"]]
    writable = [m[0] for m in mounts if len(m) == 2]
    run_dir = writable[0][:writable[0].rindex(os.sep + "replay")]
    record(step="replay", opts=opts, image=image, nice=nice, command=command,
           src_left=os.path.lexists(os.path.join(run_dir, "src")))
    pid_file = CALLS + "." + name + ".pid"
    if os.getpgid(0) != os.getpid():
        os.setpgid(0, 0)
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))
    try:
        root = os.path.join(os.path.dirname(CALLS), "root-" + name)
        os.makedirs(root, exist_ok=True)
        plant = control.get("plant")
        if plant:
            for d in writable + [root]:
                for sub in ("", "out", os.path.join("replay", "out")):
                    os.makedirs(os.path.join(d, sub), exist_ok=True)
                    for n in ("report.json", "heights.tsv.gz", "failures.tsv"):
                        shutil.copyfile(os.path.join(plant["from"], n), os.path.join(d, sub, n))
            record(step="planted", dirs=writable + [root])
            if plant["then"] == "exit":
                sys.exit(0)
            if plant["then"] == "drop-last-block":
                datadir = [m[0] for m in mounts if m[1] == "/datadir"][0]
                blocks = os.path.join(datadir, "regtest" if "-regtest" in command else "", "blocks")
                last = os.path.join(blocks, sorted(n for n in os.listdir(blocks) if n.startswith("blk"))[-1])
                with open(last, "rb") as f:
                    data = f.read()
                pos = start = 0
                while pos + 8 <= len(data) and data[pos:pos + 4] == data[:4]:
                    start, pos = pos, pos + 8 + int.from_bytes(data[pos + 4:pos + 8], "little")
                with open(last, "r+b") as f:
                    f.truncate(start)
        maps = []
        for m in mounts:
            if len(m) == 2:
                maps.append((m[1], m[0]))
            else:
                copy = os.path.join(root, m[1].lstrip("/"))
                if os.path.isdir(m[0]):
                    shutil.copytree(m[0], copy)
                else:
                    shutil.copy2(m[0], copy)
                maps.append((m[1], copy))

        def host(arg):
            opt, eq, value = arg.partition("=") if arg.startswith("-") else ("", "", arg)
            for path, mapped in maps:
                if value == path or value.startswith(path + "/"):
                    return opt + eq + mapped + value[len(path):]
            return arg

        if control.get("change_reference"):
            with open(control["change_reference"], "r+b") as f:
                data = f.read()
                f.seek(len(data) - 1)
                f.write(bytes([data[-1] ^ 1]))
        if control.get("replay_marker"):
            open(control["replay_marker"], "w").close()
            time.sleep(60)
        if control.get("replay") == "run":
            p = subprocess.Popen([host(a) for a in command], cwd=root, env=dict(os.environ, HOME=root))
            signal.signal(signal.SIGTERM, lambda *a: p.send_signal(signal.SIGTERM))
            if control.get("node_marker"):
                with open(control["node_marker"] + ".tmp", "w") as f:
                    f.write(str(p.pid))
                os.rename(control["node_marker"] + ".tmp", control["node_marker"])
            code = p.wait()
            if control.get("node_marker"):
                time.sleep(30)
            sys.exit(code if code >= 0 else 128 - code)
        if control.get("replay") == "signal":
            signal.signal(signal.SIGTERM, lambda *a: sys.exit(128 + signal.SIGTERM))
            os.kill(os.getppid(), signal.SIGTERM)
            time.sleep(60)
            sys.exit(2)
        print("no replay")
        sys.exit(125)
    finally:
        try:
            os.remove(pid_file)
        except OSError:
            pass
src = opts["-v"][0][:-len(":/src")]
step = ("versions" if command[0] == "sh" else "depends-download" if "download-one" in command else
        "depends" if command[:3] == ["make", "-C", "depends"] else "autogen" if command[0] == "./autogen.sh" else
        "configure" if command[0] == "./configure" else "make")
with open(os.path.join(src, ".git", "HEAD")) as f:
    head = f.read().strip()
record(step=step, opts=opts, image=image, nice=nice, command=command, head=head)
if control.get("fail") == step:
    print(step + " failed")
    sys.exit(2)
if step == "versions":
    print("\\n".join(%(tools)r))
elif step == "depends":
    d = os.path.join(src, "depends", "work", "read-only")
    os.makedirs(d)
    open(os.path.join(d, "file"), "w").close()
    os.chmod(d, 0o555)
elif step == "make":
    if control.get("marker"):
        def caught(signum, frame):
            record(step="caught", signal=signum)
            sys.exit(2)

        for s in (signal.SIGHUP, signal.SIGINT):
            signal.signal(s, caught)
        open(control["marker"], "w").close()
        end = time.time() + 60
        while not os.path.exists(control["marker"] + ".go") and time.time() < end:
            time.sleep(0.05)
    if control.get("touch"):
        os.chmod(control["touch"], 0o600)
        with open(control["touch"], "ab") as f:
            f.write(b"x")
    if control.get("dir_link"):
        shutil.rmtree(os.path.join(src, "src"))
        os.symlink(control["dir_link"], os.path.join(src, "src"))
    os.makedirs(os.path.join(src, "src"), exist_ok=True)
    if control.get("link"):
        os.symlink(control["program"], os.path.join(src, "config.log"))
    else:
        with open(os.path.join(src, "config.log"), "w") as f:
            f.write("configure log\\n")
    dest = os.path.join(src, "src", "yacoind")
    if control.get("link_inside"):
        shutil.copyfile(control["program"], dest + "-real")
        os.symlink("yacoind-real", dest)
    elif control.get("link"):
        os.symlink(control["program"], dest)
    elif control.get("program"):
        shutil.copyfile(control["program"], dest)
"""


def program(commit, date=DATE, build_id=b"\x11" * 20, text=b"program text", suffix=b"-leveldb"):
    """A synthetic ELF64 program built from commit: a header, a GNU
    build-ID note, a text section with one version and one date string, the
    section-name table and the section table."""
    names = b"\0.note.gnu.build-id\0.text\0.shstrtab\0"
    note = struct.pack("<III", 4, 20, 3) + b"GNU\0" + build_id
    body = text + b"\0YAC-v1.11.0.0-" + commit[:12].encode() + suffix + b"\0" + date.encode() + b"\0"
    out = bytearray(64) + note + body + names
    out += b"\0" * (-len(out) % 8)
    shoff = len(out)
    for name, kind, off, size in ((0, 0, 0, 0), (1, 7, 64, len(note)), (20, 1, 64 + len(note), len(body)),
                                  (26, 3, 64 + len(note) + len(body), len(names))):
        out += struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, off, size, 0, 0, 1, 0)
    out[0:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9, 3, 0x3e, 1, 0, 0, shoff, 0,
                            64, 0, 0, 64, 4, 3)
    return bytes(out)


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

    def fixtures(self):
        """The paths, the two local servers and the git remote."""
        src = self.config["environment"]["SRCDIR"]
        self.driver = os.path.join(src, "test", "functional", "replay_pr_driver.py")
        self.entry = os.path.join(src, "contrib", "replay", "replay-pr.py")
        self.harness = os.path.realpath(os.path.join(src, "contrib", "replay"))
        self.tmp = os.path.join(self.options.tmpdir, "replay-pr")
        os.makedirs(self.tmp)
        # What the cases put into a state folder is not writable by group or
        # others, as what the command creates there.
        os.umask(0o022)
        self.api = FakeServer()
        self.other = FakeServer()
        self.make_remote()
        self.n = 0

    def run_test(self):
        self.fixtures()
        try:
            self.make_reference()
            self.test_results()
            self.test_umask()
            self.test_state_folder()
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
            self.test_build()
            self.test_node_settings()
            self.test_replay_interrupted()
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
                                       "doc/notes.md": "notes\n",
                                       "ci/containers/Dockerfile.debian.13": "FROM debian\n"}, "base")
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
        master = {"format": 1, "kind": "run", "status": "complete", "binary": {"path": "/yacoind", "sha256": "e6" * 32},
                  "failures": 0, "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T01:00:00Z"}
        files = {"blocks/blk00000.dat": b"block file", "digest/report.json": b'{"kind": "digest", "status": "complete"}',
                 "digest/heights.tsv.gz": b"heights", "master/report.json": json.dumps(master).encode(),
                 "master/heights.tsv.gz": b"heights", "expected-failures": b""}
        self.master_origin = {"binary": master["binary"], "commit": None, "start_time": master["start_time"],
                              "end_time": master["end_time"]}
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
        self.runtime_calls = os.path.join(case, "runtime-calls.jsonl")
        self.control_path = os.path.join(case, "runtime-control.json")
        self.control = {}
        self.write(self.runtime, FAKE_RUNTIME % {"python": sys.executable, "calls": self.runtime_calls,
                                                 "control": self.control_path, "iid": IMAGE_ID, "tools": TOOLS}, 0o700)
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
            term_signal=signal.SIGTERM, umask=None, group=False, ignore=()):
        calls = os.path.join(self.case, "calls.json")
        with open(self.control_path, "w") as f:
            json.dump(self.control, f)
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
            # term_signal once the file term_at exists, with group to the
            # process group of the command, which it leads; then the file
            # term_at.go. The command starts with the signals of ignore
            # ignored and the other stop signals at their default action.
            def start_signals():
                for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                    signal.signal(s, signal.SIG_IGN if s in ignore else signal.SIG_DFL)

            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                                  env=run_env, start_new_session=True, preexec_fn=start_signals) as proc:
                deadline = time.time() + 60
                while not os.path.exists(term_at) and proc.poll() is None and time.time() < deadline:
                    time.sleep(0.05)
                if group:
                    os.killpg(proc.pid, term_signal)
                else:
                    proc.send_signal(term_signal)
                open(term_at + ".go", "w").close()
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
                               env=run_env, preexec_fn=None if umask is None else lambda: os.umask(umask))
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
            # Ctrl-C ends the command by the signal; its report has no exit status.
            assert_equal(report["exit_status"], None if expect < 0 else expect)
            os.rename(os.path.dirname(reports[0]), os.path.dirname(reports[0]) + ".done%d" % self.n)
        sleeps = None
        if os.path.exists(calls + ".sleeps"):
            with open(calls + ".sleeps") as f:
                sleeps = json.load(f)
            os.remove(calls + ".sleeps")
        return Run(p.returncode, p.stdout, p.stderr, list(self.api.requests), called, report, sleeps)

    def runtime_calls_made(self):
        if not os.path.exists(self.runtime_calls):
            return []
        with open(self.runtime_calls) as f:
            calls = [json.loads(line) for line in f]
        os.remove(self.runtime_calls)
        return calls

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
        assert_equal(rep["reference"], {"files": 6, "master": self.master_origin})
        assert_equal(rep["result"], {"outcome": "identical", "kind": "full replay", "compared_with": None,
                                     "detail": "", "commit": self.head})
        assert_equal(rep["status"], {"state": "success", "description": "full replay of %s: identical" % self.head[:8],
                                     "result": "set"})
        assert_equal(rep["slot"], 1)
        assert_equal(rep["recheck"]["head"], self.head)
        assert_equal(rep["config"]["token_file"], self.config["token_file"])
        assert "token" not in rep["config"]
        assert_equal((rep["config"]["node_cpus"], rep["config"]["node_hash_threads"]), (4, 4))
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
        assert_equal(sorted(r.calls["reference"]), ["blocks/blk00000.dat", "digest/heights.tsv.gz",
                                                    "digest/report.json", "expected-failures",
                                                    "master/heights.tsv.gz", "master/report.json"])
        assert_equal(r.calls["git_dir"], os.path.join(self.case, "state", "git"))
        assert r.calls["run_dir"].startswith(os.path.join(self.case, "state", "runs") + os.sep)
        assert "identical" in r.out
        run_id = os.path.basename(r.calls["run_dir"])
        assert_equal(r.calls["head_ref"], "refs/replay/%s/head" % run_id)
        assert_equal(r.calls["pins"], "refs/replay/%s/head %s\nrefs/replay/%s/master %s"
                     % (run_id, self.head, run_id, self.master))
        assert_equal(rep["pins"], "removed")
        assert_equal(self.replay_refs(), "")
        assert_equal(rep["programs"], {"candidates": 0, "append": "not appended: no program"})

        self.new_case("identical with the run's program: the program appended to the list")
        program_path = os.path.join(self.case, "planted-yacoind")
        with open(program_path, "wb") as f:
            f.write(program(self.head))
        self.stub["program"] = program_path
        r = self.run(0)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert_equal(r.report["programs"]["append"], "appended")
        self.assert_listed(program(self.head), r.calls["run_dir"])

        self.new_case("identical, then the head moved: refused, the program stays listed")
        with open(program_path, "wb") as f:
            f.write(program(self.head))
        self.stub["program"] = program_path
        self.api.answer("GET", "pulls/7", pull_answer(self.head, self.base), pull_answer(self.moved, self.base))
        r = self.run(2)
        self.refused(r, "head moved", stub_called=True)
        assert_equal(r.report["programs"]["append"], "appended")
        self.assert_listed(program(self.head), r.calls["run_dir"])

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

    def writable_by_others(self):
        """(path relative to the state folder, mode) of its first entry,
        the folder included, that group or others can write, or None."""
        state = os.path.join(self.case, "state")
        for root, dirs, files in os.walk(state):
            dirs.sort()
            for path in [root] + [os.path.join(root, n) for n in sorted(dirs + files)]:
                mode = os.lstat(path).st_mode
                if mode & 0o022:
                    return os.path.relpath(path, state), oct(mode & 0o7777)
        return None

    def test_umask(self):
        self.new_case("started under umask 002: nothing in the state folder writable by group or others")
        program_path = os.path.join(self.case, "planted-yacoind")
        with open(program_path, "wb") as f:
            f.write(program(self.head))
        self.stub["program"] = program_path
        r = self.run(0, umask=0o002)
        self.status_posted(r, "success", "full replay of %s: identical" % self.head[:8])
        assert_equal(r.report["programs"]["append"], "appended")
        for rel in ("slots/1.lock", "slots/git.lock", "slots/programs.lock", "git/HEAD", "programs"):
            assert os.path.lexists(os.path.join(self.case, "state", rel)), rel
        assert_equal(self.writable_by_others(), None)

        self.build_case("the build backend started under umask 002: nothing in the state folder writable by group or "
                        "others")
        self.add_program(self.base, program(self.base, date="2026-02-03 04:05:06 -0500", build_id=b"\x99" * 20))
        r = self.run(0, umask=0o002)
        assert_equal(r.report["outcome"], "identical")
        run_dir = self.the_run_dir()
        for rel in ("build/image-id", "build/make.log", "build/config.log", "yacoind"):
            assert os.path.lexists(os.path.join(run_dir, rel)), rel
        assert_equal(self.writable_by_others(), None)

    def test_state_folder(self):
        cases = [("runs", 0o775, "writable by group or others"), ("git/refs", 0o775, "writable by group or others"),
                 ("slots", 0o770, "writable by group or others"), ("slots", None, "owned by another account")]
        for rel, mode, reason in cases:
            name = "%s %s: refused at the start" % (rel, reason)
            if mode is None and os.geteuid() != 0:
                self.log.info("Skipped: %s (needs root to make a folder owned by another account)" % name)
                continue
            self.new_case(name)
            self.run(0)
            runs = os.path.join(self.case, "state", "runs")
            before = sorted(os.listdir(runs))
            path = os.path.join(self.case, "state", rel)
            if mode is None:
                os.chown(path, 65534, 65534)
            else:
                os.chmod(path, mode)
            sent = len(self.api.requests)
            r = self.run(2)
            r.requests = r.requests[sent:]
            self.refused(r, "state folder: %s is %s" % (rel, reason))
            assert_equal(r.requests, [])
            assert_equal(r.report, None)
            assert_equal(sorted(os.listdir(runs)), before)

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

        check("a listed file changed", edit("blocks/blk00000.dat", b"block filE"), "blocks/blk00000.dat")
        check("an unlisted file added", edit("blocks/blk00001.dat", b"x"), "blocks/blk00001.dat")
        check("a listed file missing", lambda ref: os.remove(os.path.join(ref, "digest", "report.json")),
              "digest/report.json")
        changed = self.sums.replace(b"expected-failures", b"blocks/blk00000.dat", 1)
        check("SHA256SUMS changed", edit("SHA256SUMS", changed), sha256(changed))
        lines = self.sums.splitlines(True)
        reordered = b"".join(reversed(lines))
        check("SHA256SUMS lines reordered", edit("SHA256SUMS", reordered), sha256(reordered))

        def layout_case(name, rel, data, reason):
            """A build case whose reference folder has rel removed (data None)
            or replaced, with its SHA256SUMS made again: refused before the
            build."""
            self.build_case(name)
            self.change_reference({rel: data})
            r = self.run(2)
            self.refused(r, reason)
            assert_equal(r.report["step"], "reference")
            assert_equal(self.runtime_calls_made(), [])

        layout_case("master's stored report missing: refused before the build", "master/report.json", None,
                    "master/report.json is not listed")
        layout_case("master's stored report of an incomplete run: refused", "master/report.json",
                    b'{"kind": "run", "status": "incomplete"}', "master/report.json is not the report of a complete run")
        layout_case("master's stored report without failures.tsv, 1 failure in the report: refused",
                    "master/report.json", b'{"kind": "run", "status": "complete", "failures": 1}',
                    "reference: master/failures.tsv is missing, the report has 1 failures")
        layout_case("a malformed expected-failures file: refused before the build", "expected-failures",
                    b"one two three\n", "expected-failures")

    def change_reference(self, files):
        """Writes files ({path: bytes, or None to remove}) into the case's
        reference folder and makes its SHA256SUMS and the configured
        SHA-256 again."""
        ref = os.path.join(self.case, "reference")
        for rel, data in files.items():
            if data is None:
                os.remove(os.path.join(ref, rel))
                continue
            os.makedirs(os.path.dirname(os.path.join(ref, rel)), exist_ok=True)
            with open(os.path.join(ref, rel), "wb") as f:
                f.write(data)
        sums = []
        for root, _, names in os.walk(ref):
            for name in names:
                full = os.path.join(root, name)
                if full != os.path.join(ref, "SHA256SUMS"):
                    with open(full, "rb") as f:
                        sums.append("%s  %s\n" % (sha256(f.read()), os.path.relpath(full, ref)))
        sums = "".join(sorted(sums, key=lambda line: line[66:])).encode()
        with open(os.path.join(ref, "SHA256SUMS"), "wb") as f:
            f.write(sums)
        self.config["reference_sums_sha256"] = sha256(sums)
        self.write_config()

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

    def assert_listed(self, data, run_dir):
        """The list holds exactly the identical full replay of data by this
        case's head, with its program file."""
        sha = sha256(data)
        d = os.path.join(self.case, "state", "programs", self.config["reference_sums_sha256"])
        with open(os.path.join(d, "list.jsonl")) as f:
            assert_equal([json.loads(line) for line in f], [{
                "sha256": sha, "commit": self.pr_head, "kind": "full replay", "result": "identical",
                "report": os.path.join(run_dir, "report.json")}])
        with open(os.path.join(d, sha), "rb") as f:
            assert_equal(f.read(), data)
        assert_equal(os.stat(os.path.join(d, sha)).st_mode & 0o777, 0o400)
        for p in (os.path.dirname(d), d):
            assert_equal(os.stat(p).st_mode & 0o777, 0o700)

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

        self.new_case("the list writable by group: refused at the start")
        self.add_program(self.base, b"a replayed program")
        os.chmod(os.path.join(self.programs_dir(), "list.jsonl"), 0o660)
        r = self.run(2)
        self.refused(r, "state folder: programs/%s/list.jsonl is writable by group or others"
                     % self.config["reference_sums_sha256"])
        assert_equal(r.requests, [])
        assert_equal(r.report, None)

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
        for key, value in (("node_cpus", os.cpu_count() + 1), ("node_hash_threads", 0)):
            check("%s out of its range" % key, "%s must be an integer from 1 to %d, the number of this machine's CPUs"
                  % (key, os.cpu_count()), change=config_change(**{key: value}))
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

    def build_case(self, name, head_program=None, **config):
        """A case through the build backend; the fake's make step writes
        head_program (by default a program built from the head)."""
        self.new_case(name, **config)
        self.stub = {"backend": "build"}
        path = os.path.join(self.case, "planted-yacoind")
        with open(path, "wb") as f:
            f.write(program(self.head) if head_program is None else head_program)
        self.control["program"] = path
        return path

    def the_run_dir(self):
        runs = os.path.join(self.case, "state", "runs")
        dirs = os.listdir(runs)
        assert_equal(len(dirs), 1)
        return os.path.join(runs, dirs[0])

    def assert_replay_failed(self, r, run_dir, cpus="4"):
        """The command's own replay.py ran on the host, its node's container
        command, with cpus as its CPU limit, failed, no report was written,
        and the container was removed; the build's containers had 4."""
        self.assert_no_status(r, "exit status 3 and no report")
        step = r.report["build"]["steps"][-1]
        assert_equal((step["step"], step["exit_status"]), ("replay", 3))
        assert_equal(step["argv"][:8], ["nice", "-n", "19", sys.executable, "-I",
                                        os.path.join(self.harness, "replay.py"), "run", "--node-container"])
        assert_equal(r.report["build"]["replay"], {"report": None, "comparisons": [], "node_cpus": int(cpus),
                                                   "node_hash_threads": None})
        calls = self.runtime_calls_made()
        assert_equal([c["step"] for c in calls[-2:]], ["replay", "rm"])
        assert_equal([c["opts"]["--cpus"] for c in calls[1:-2]], [["4"]] * 6)
        replay = calls[-2]
        name = "yacoin-replay-%s-replay" % os.path.basename(run_dir)
        assert_equal(calls[-1]["argv"], ["rm", "-f", name])
        assert_equal(json.loads(step["argv"][8]), [self.runtime] + replay["argv"][:-len(replay["command"])])
        assert_equal(replay["argv"][:6], ["run", "--rm", "--pull", "never", "--name", name])
        assert_equal(replay["opts"]["-v"], [os.path.join(run_dir, "replay", "out", "datadir") + ":/datadir",
                                            os.path.join(run_dir, "yacoind") + ":/yacoind:ro"])
        assert_equal(replay["opts"]["--network"], ["none"])
        assert_equal(replay["opts"]["--cpus"], [cpus])
        assert_equal(replay["opts"]["--stop-signal"], ["SIGKILL"])
        assert_equal(replay["image"], IMAGE_ID)
        assert_equal(replay["nice"], ["-n", "19"])
        assert_equal(replay["src_left"], False)
        assert not os.path.exists(os.path.join(run_dir, "replay", "out", "report.json"))
        return replay

    def assert_no_status(self, r, code_detail):
        assert_equal(r.posts(), [])
        assert_equal(r.report["status"]["result"], "none")
        assert_equal(r.report["outcome"], "incomplete-other")
        assert code_detail in r.report["result"]["detail"], r.report["result"]["detail"]
        assert code_detail in r.out
        assert not os.path.lexists(os.path.join(self.the_run_dir(), "src"))
        assert_equal(self.replay_refs(), "")

    def test_build(self):
        candidate = program(self.base, date="2026-02-03 04:05:06 -0500", build_id=b"\x99" * 20)
        uid = "%d:%d" % (os.getuid(), os.getgid())
        steps = ["image", "versions", "depends-download", "depends", "autogen", "configure", "make"]
        for runtime, user in (("docker", ("--user", [uid])), ("podman", ("--userns", ["keep-id"]))):
            planted = self.build_case("build with %s: equal to a listed program apart from the regions" % runtime,
                                      container_runtime=runtime)
            sha = self.add_program(self.base, candidate)
            with open(os.path.join(self.programs_dir(), "list.jsonl"), "rb") as f:
                listed = f.read()
            r = self.run(0)
            with open(os.path.join(self.programs_dir(), "list.jsonl"), "rb") as f:
                assert_equal(f.read(), listed)
            assert "append" not in r.report["programs"]
            self.status_posted(r, "success", "full replay replaced by a program comparison with %s: identical"
                               % self.base[:8])
            b = r.report["build"]
            assert_equal(b["runtime"], runtime)
            assert_equal(b["image"], {"tag": "yacoin-replay-build:debian.13-" + sha256(b"FROM debian\n")[:12],
                                      "id": IMAGE_ID, "dockerfile_sha256": sha256(b"FROM debian\n")})
            assert_equal(b["toolchain"], {"gcc": TOOLS[0], "g++": TOOLS[1], "ld": TOOLS[2]})
            with open(planted, "rb") as f:
                head_program = f.read()
            assert_equal((b["program"]["sha256"], b["program"]["size"]), (sha256(head_program), len(head_program)))
            assert_equal(b["program"]["version"], "v1.11.0.0-" + self.head[:12])
            assert_equal(b["program"]["date"], DATE)
            assert_equal(b["comparisons"], [{"commit": self.base, "sha256": sha, "verdict": "equal",
                                             "differing_bytes": 0, "reason": None}])
            assert_equal([st["step"] for st in b["steps"]], steps)
            assert_equal([st["exit_status"] for st in b["steps"]], [0] * 7)
            assert_equal(b["source_removed"], True)
            assert_equal(r.report["result"]["commit"], self.head)
            run_dir = self.the_run_dir()
            with open(os.path.join(run_dir, "yacoind"), "rb") as f:
                assert_equal(f.read(), head_program)
            for name in steps:
                assert os.path.isfile(os.path.join(run_dir, "build", name + ".log")), name
            assert_equal(b["config_log"], os.path.join(run_dir.rsplit(".done", 1)[0], "build", "config.log"))
            with open(os.path.join(run_dir, "build", "config.log")) as f:
                assert_equal(f.read(), "configure log\n")
            assert not os.path.lexists(os.path.join(run_dir, "src"))
            assert_equal(self.replay_refs(), "")
            calls = self.runtime_calls_made()
            assert_equal([c["step"] for c in calls], steps)
            assert_equal(calls[0]["argv"][-3:], ["-t", b["image"]["tag"], os.path.join(run_dir.rsplit(".done", 1)[0],
                                                                                      "src", "ci", "containers")])
            for c in calls[1:]:
                o = c["opts"]
                assert_equal(c["head"], self.head)
                assert_equal(c["image"], IMAGE_ID)
                assert_equal(c["nice"], ["-n", "19"])
                assert_equal(o["--entrypoint"], ["nice"])
                assert_equal(o["--pull"], ["never"])
                assert_equal(o["--cpus"], ["4"])
                assert_equal(o["--security-opt"], ["no-new-privileges"])
                assert_equal(o[user[0]], user[1])
                assert_equal(o["-v"], [os.path.join(run_dir.rsplit(".done", 1)[0], "src") + ":/src"])
                assert_equal(o["-w"], ["/src"])
                assert_equal(o.get("--network"), None if c["step"] == "depends-download" else ["none"])
                assert_equal(o["-e"], ["HOME=/tmp"] + (["CONFIG_SITE=/src/depends/x86_64-pc-linux-gnu/share/config.site"]
                                                       if c["step"] == "configure" else []))

        self.build_case("one byte outside the regions: the replay, which ends without a report: no status")
        self.add_program(self.base, candidate[:100] + bytes([candidate[100] ^ 1]) + candidate[101:])
        r = self.run(1)
        self.assert_replay_failed(r, r.report["build"]["program"]["path"][:-len("/yacoind")])
        assert_equal([(c["verdict"], c["differing_bytes"]) for c in r.report["build"]["comparisons"]],
                     [("different", 1)])

        self.build_case("no list: the replay, which ends without a report: no status")
        r = self.run(1)
        replay = self.assert_replay_failed(r, r.report["build"]["program"]["path"][:-len("/yacoind")])
        assert_equal(r.report["build"]["comparisons"], [])
        assert_equal(r.report["result"]["commit"], self.head)
        assert_equal(replay["command"], MAIN_NODE)
        assert_equal([st["step"] for st in r.report["build"]["steps"]], steps + ["replay"])

        self.build_case("equal only to a listed program whose replay was not identical: not used")
        self.add_program(self.base, candidate, result="different")
        r = self.run(1)
        self.assert_replay_failed(r, r.report["build"]["program"]["path"][:-len("/yacoind")])
        assert_equal(r.report["build"]["comparisons"], [])

        self.build_case("the candidate's own program built for the head: no build of the head", head_program=candidate)
        self.add_program(self.base, candidate)
        r = self.run(1)
        self.assert_no_status(r, "no build of %s" % self.head[:12])

        self.build_case("a dirty build: no build of the head", head_program=program(self.head, suffix=b"-dirty-leveldb"))
        self.add_program(self.base, candidate)
        r = self.run(1)
        self.assert_no_status(r, "-dirty")

        for step in ("image", "depends-download", "depends", "make"):
            self.build_case("the %s step fails: no status" % step)
            self.add_program(self.base, candidate)
            self.control["fail"] = step
            r = self.run(1)
            self.assert_no_status(r, "the %s step failed" % step)
            assert_equal(r.report["build"]["steps"][-1]["step"], step)
            assert_equal(r.report["build"]["steps"][-1]["exit_status"], 1 if step == "image" else 2)
            calls = self.runtime_calls_made()
            assert_equal(calls[-1]["step"], step)
            with open(os.path.join(self.the_run_dir(), "build", step + ".log")) as f:
                assert_equal(f.read(), step + " failed\n" if step != "image" else "image build failed\n")

        self.build_case("the image build writes no image ID: no container runs")
        self.control["iid"] = "not-an-id"
        r = self.run(1)
        self.assert_no_status(r, "no image ID")
        assert_equal([c["step"] for c in self.runtime_calls_made()], ["image"])

        self.build_case("the image ID with a character after it: no container runs")
        self.control["iid"] = IMAGE_ID + "x"
        r = self.run(1)
        self.assert_no_status(r, "no image ID")
        assert_equal([c["step"] for c in self.runtime_calls_made()], ["image"])

        self.build_case("make leaves no yacoind")
        del self.control["program"]
        r = self.run(1)
        self.assert_no_status(r, "no regular file src/yacoind")

        planted = self.build_case("yacoind and config.log are symlinks: not copied")
        self.control["link"] = True
        r = self.run(1)
        self.assert_no_status(r, "no regular file src/yacoind")
        assert not os.path.lexists(os.path.join(self.the_run_dir(), "yacoind"))
        assert not os.path.lexists(os.path.join(self.the_run_dir(), "build", "config.log"))
        assert_equal(r.report["build"]["config_log"], None)

        self.build_case("yacoind is a symlink to a file in the source tree")
        self.control["link_inside"] = True
        r = self.run(1)
        self.assert_no_status(r, "no regular file src/yacoind")

        planted = self.build_case("yacoind in a directory outside the source tree")
        outside = os.path.join(self.case, "outside")
        os.makedirs(outside)
        shutil.copyfile(planted, os.path.join(outside, "yacoind"))
        self.control["dir_link"] = outside
        r = self.run(1)
        self.assert_no_status(r, "no regular file src/yacoind")
        assert os.path.exists(os.path.join(outside, "yacoind"))

        self.build_case("a candidate file changed during the build: refused")
        sha = self.add_program(self.base, candidate)
        self.control["touch"] = os.path.join(self.programs_dir(), sha)
        r = self.run(2)
        self.refused(r, "does not have", stub_called=False)
        assert not os.path.lexists(os.path.join(self.the_run_dir(), "src"))
        assert_equal(self.replay_refs(), "")

        # SIGINT is Ctrl-C, which the terminal sends to the process group.
        for name, status, group in (("SIGTERM", 143, False), ("SIGHUP", 129, True), ("SIGINT", -signal.SIGINT, True)):
            self.build_case("%s%s during the make step: the step ended, the container removed"
                            % (name, " to the process group" if group else ""))
            self.add_program(self.base, candidate)
            marker = os.path.join(self.case, "make-started")
            self.control["marker"] = marker
            r = self.run(status, term_at=marker, term_signal=getattr(signal, name), group=group)
            assert_equal(r.posts(), [])
            assert_equal(r.report["outcome"], "interrupted")
            assert_equal(r.report["reason"], "signal %d" % getattr(signal, name) if status > 0 else None)
            calls = self.runtime_calls_made()
            # The signal does not reach the container command.
            assert_equal([c["step"] for c in calls], steps + ["rm"] * (len(calls) - len(steps)))
            assert_greater_than(len(calls), len(steps))
            run_id = os.path.basename(self.the_run_dir()).rsplit(".done", 1)[0]
            assert_equal(calls[-1]["argv"], ["rm", "-f", "yacoin-replay-%s-make" % run_id])
            assert_equal(r.report["pins"], "removed")
            assert_equal(self.replay_refs(), "")
            assert not os.path.lexists(os.path.join(self.the_run_dir(), "src"))

        self.build_case("SIGHUP to the process group during the make step, the command started with SIGHUP ignored: "
                        "the run goes on")
        self.add_program(self.base, candidate)
        marker = os.path.join(self.case, "make-started")
        self.control["marker"] = marker
        r = self.run(0, term_at=marker, term_signal=signal.SIGHUP, group=True, ignore=[signal.SIGHUP])
        self.status_posted(r, "success", "full replay replaced by a program comparison with %s: identical"
                           % self.base[:8])
        assert_equal([c["step"] for c in self.runtime_calls_made()], steps)

    def test_node_settings(self):
        two = min(2, os.cpu_count())
        for runtime, config, cpus, threads in (
                ("docker", {"node_cpus": 1, "node_hash_threads": two}, "1", two),
                ("podman", {"node_cpus": 1, "node_hash_threads": two}, "1", two),
                ("docker", {"node_cpus": 1}, "1", 1),
                ("podman", {"node_hash_threads": two}, "4", two)):
            self.build_case("the node's container with %s and %s" % (runtime, config), container_runtime=runtime,
                            **config)
            r = self.run(1)
            replay = self.assert_replay_failed(r, r.report["build"]["program"]["path"][:-len("/yacoind")], cpus=cpus)
            assert_equal(replay["command"], MAIN_NODE[:-1] + ["-hashcalcthreads=%d" % threads])
            assert_equal((r.report["config"]["node_cpus"], r.report["config"]["node_hash_threads"]),
                         (int(cpus), threads))

    def test_replay_interrupted(self):
        self.build_case("SIGTERM during the replay step: the container removed, the replay's directory kept")
        marker = os.path.join(self.case, "replay-started")
        self.control["replay_marker"] = marker
        r = self.run(143, term_at=marker)
        assert_equal(r.posts(), [])
        assert_equal(r.report["outcome"], "interrupted")
        calls = self.runtime_calls_made()
        run_id = os.path.basename(self.the_run_dir()).rsplit(".done", 1)[0]
        # The replay call, then the removals: until no process names the
        # container, and once more a second later.
        steps = [c["step"] for c in calls]
        removals = len(steps) - steps.index("replay") - 1
        assert_greater_than(removals, 1)
        assert_equal(steps[-removals - 1:], ["replay"] + ["rm"] * removals)
        assert_equal(calls[-1]["argv"], ["rm", "-f", "yacoin-replay-%s-replay" % run_id])
        assert_equal(r.report["pins"], "removed")
        assert_equal(self.replay_refs(), "")
        assert not os.path.lexists(os.path.join(self.the_run_dir(), "src"))
        assert os.path.isdir(os.path.join(self.the_run_dir(), "replay"))
        assert_equal([n for n in os.listdir(self.case) if n.endswith(".pid")], [])

    def test_entry_point(self):
        self.build_case("the command itself builds and compares")
        self.add_program(self.base, program(self.base, date="2026-02-03 04:05:06 -0500"))
        r = self.run(0, entry=True)
        self.status_posted(r, "success", "full replay replaced by a program comparison with %s: identical"
                           % self.base[:8])
        assert_equal([c["step"] for c in self.runtime_calls_made()][:2], ["image", "versions"])

        self.build_case("the command itself replays on the main chain")
        r = self.run(1, entry=True)
        assert_equal(r.posts(), [])
        assert_equal(self.runtime_calls_made()[-2]["command"], MAIN_NODE)
        step = r.report["build"]["steps"][-1]["argv"]
        assert_equal(step[9:], [os.path.join(r.report["build"]["program"]["path"]),
                                os.path.join(self.case, "reference", "blocks"),
                                os.path.join(os.path.dirname(r.report["build"]["program"]["path"]), "replay", "out"),
                                "--", "-hashcalcthreads=4"])

        self.build_case("the command itself: SIGTERM during the make step")
        marker = os.path.join(self.case, "make-started")
        self.control["marker"] = marker
        r = self.run(143, entry=True, term_at=marker)
        assert_equal(r.report["outcome"], "interrupted")
        assert_equal(self.runtime_calls_made()[-1]["step"], "rm")
        assert_equal(self.replay_refs(), "")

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
