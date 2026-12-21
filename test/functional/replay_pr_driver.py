#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Runs contrib/replay/replay-pr.py's main function with a stub in place of
the build-and-replay step, for tool_replay_pr.py.

  replay_pr_driver.py CONFIG STUB_JSON CALLS_FILE NUMBER

CONFIG is a configuration file of replay-pr.py; its api_url must be an
http:// loopback address, otherwise the driver exits with status 2 before
it sends anything. STUB_JSON holds the result the stub returns (outcome,
kind, compared_with, detail), or {"raise": true} for a stub that raises;
the stub writes the request it gets to CALLS_FILE as JSON. The retry
waits are skipped and written to CALLS_FILE.sleeps as a JSON list; the
request timeout is one second.
"""

import json
import os
import sys

SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
sys.path.insert(0, os.path.join(SRC, "contrib", "replay"))

from replaylib import pr, prconfig  # noqa: E402


class Stub:
    def __init__(self, result, calls):
        self.result = result
        self.calls = calls

    def run(self, request):
        with open(self.calls, "w") as f:
            json.dump({"number": request.number, "head": request.head, "base": request.base,
                       "master": request.master, "git_dir": request.git_dir, "run_dir": request.run_dir,
                       "reference": request.reference}, f)
        if self.result.get("raise"):
            raise RuntimeError("stub")
        return pr.Result(self.result.get("outcome"), self.result.get("kind"), self.result.get("compared_with"),
                         self.result.get("detail", ""))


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
    code = pr.main(pr.parse_args([number]), Stub(result, calls), config, sleep=sleeps.append, timeout=1)
    with open(calls + ".sleeps", "w") as f:
        json.dump(sleeps, f)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
