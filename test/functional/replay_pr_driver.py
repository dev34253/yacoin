#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Runs contrib/replay/replay-pr.py's main function with a stub in place of
the build-and-replay step, or with its build backend, for
tool_replay_pr.py and tool_replay_pr_replay.py.

  replay_pr_driver.py CONFIG STUB_JSON CALLS_FILE NUMBER

CONFIG is a configuration file of replay-pr.py; its api_url must be an
http:// loopback address, otherwise the driver exits with status 2 before
it sends anything. STUB_JSON holds the result the stub returns (outcome,
kind, compared_with, detail, and commit, the request's head when it is
not given), {"backend": "build"} for the build backend of replay-pr.py in
place of the stub, {"backend": "replay", "program": PATH, "image": ID} for
the build backend with PATH in place of the build, replayed with its node
in a container of the image ID, or {"raise": true} for a stub that raises. With the build
backend, "options" and "node_args" (lists) go to replay.py run, before the
program and after --, and with "watch": {"interval": N, "low_after": GLOB}
the replay step reads the free space every N seconds, 0 bytes once a path
matches GLOB and 2**62 bytes before. With
"program": PATH the stub keeps PATH as the run's program, as the build
backend keeps its build; with "sleep": N
and "marker": PATH the stub creates PATH and then sleeps N seconds; with
"error_after": true the status rule raises after the stub returned; with
"move_pin": true it moves the head's pin to master; with "hold_lock":
true it holds slots/git.lock until the driver ends; with "make_src": true
it leaves RUN/src with a read-only directory; with "drop_pin": true it
deletes the head's pin; with "slow_clean_up": PATH the clean-up at the
end creates PATH and waits two seconds before it starts. The
stub writes the request it gets and the refs under refs/replay/ of the
git mirror to CALLS_FILE as JSON. The retry waits are skipped and written
to CALLS_FILE.sleeps as a JSON list; the request timeout is one second.
SIGTERM and SIGHUP are handled as by replay-pr.py.
"""

import fcntl
import glob
import hashlib
import json
import os
import shutil
import sys
import time

SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
sys.path.insert(0, os.path.join(SRC, "contrib", "replay"))

from replaylib import build, pr, prconfig  # noqa: E402


def given_program(program, image):
    """The build backend's Build with program in place of the build."""
    class GivenProgram(build.Build):
        def go(self):
            self.rec.update(runtime=self.r.config.container_runtime, command=self.r.config.container_command, steps=[])
            os.mkdir(self.logs)
            kept = os.path.join(self.r.run_dir, "yacoind")
            shutil.copyfile(program, kept)
            os.chmod(kept, 0o500)
            with open(kept, "rb") as f:
                data = f.read()
            self.rec["program"] = {"path": kept, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            return self.replay(image)
    return GivenProgram


class Stub:
    def __init__(self, result, calls):
        self.result = result
        self.calls = calls

    def run(self, request):
        pins = pr.git(request.git_dir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/replay/").stdout
        with open(self.calls, "w") as f:
            json.dump({"number": request.number, "head": request.head, "base": request.base,
                       "master": request.master, "git_dir": request.git_dir, "run_dir": request.run_dir,
                       "reference": request.reference, "head_ref": request.head_ref, "pins": pins.strip()}, f)
        if self.result.get("program"):
            kept = os.path.join(request.run_dir, "yacoind")
            shutil.copyfile(self.result["program"], kept)
            with open(kept, "rb") as f:
                request.record["program"] = {"path": kept, "sha256": hashlib.sha256(f.read()).hexdigest()}
        if self.result.get("marker"):
            open(self.result["marker"], "w").close()
            time.sleep(self.result["sleep"])
        if self.result.get("move_pin"):
            pr.git(request.git_dir, "update-ref", request.head_ref, request.master)
        if self.result.get("hold_lock"):
            self.lock = open(os.path.join(request.config.state_dir, "slots", "git.lock"), "a")
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if self.result.get("drop_pin"):
            pr.git(request.git_dir, "update-ref", "-d", request.head_ref)
        if self.result.get("slow_clean_up"):
            clean_up = pr.Run.clean_up

            def slow(run):
                open(self.result["slow_clean_up"], "w").close()
                time.sleep(2)
                clean_up(run)
            pr.Run.clean_up = slow
        if self.result.get("make_src"):
            os.makedirs(os.path.join(request.run_dir, "src", "read-only"))
            open(os.path.join(request.run_dir, "src", "read-only", "file"), "w").close()
            os.chmod(os.path.join(request.run_dir, "src", "read-only"), 0o555)
        if self.result.get("raise"):
            raise RuntimeError("stub")
        if self.result.get("error_after"):
            def status_for(result, head):
                raise ZeroDivisionError
            pr.status_for = status_for
        return pr.Result(self.result.get("outcome"), self.result.get("kind"), self.result.get("compared_with"),
                         self.result.get("detail", ""), self.result.get("commit", request.head))


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    config_path, stub_path, calls, number = argv
    try:
        config = prconfig.load(config_path)
    except prconfig.ConfigError as e:
        print("driver: %s" % e, file=sys.stderr)
        return 2
    if not prconfig.is_loopback_http(config.api_url):
        print("driver: api_url must be an http:// loopback address", file=sys.stderr)
        return 2
    with open(stub_path) as f:
        result = json.load(f)
    sleeps = []
    pr.handle_signals()
    if result.get("backend") == "replay":
        build.Build = given_program(result["program"], result["image"])
    if result.get("backend") in ("build", "replay"):
        watch = {}
        if "watch" in result:
            low_after = result["watch"]["low_after"]
            watch = {"interval": result["watch"]["interval"],
                     "free_space": lambda path: 0 if glob.glob(low_after) else 2 ** 62}
        backend = build.Backend(result.get("options", ()), result.get("node_args", ()), **watch)
    else:
        backend = Stub(result, calls)
    code = pr.main(pr.parse_args([number]), backend, config, sleep=sleeps.append, timeout=1)
    with open(calls + ".sleeps", "w") as f:
        json.dump(sleeps, f)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
