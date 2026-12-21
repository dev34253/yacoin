#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Replays a pull request of dev34253/yacoin from its number and sets its
replay status.

  replay-pr.py NUMBER

The configuration is $XDG_CONFIG_HOME/yacoin-replay/config.json
(~/.config/yacoin-replay/config.json without an absolute XDG_CONFIG_HOME).
Exit status: 0 identical and the status success set; 1 another result;
2 refused; 3 the status not set, unknown, or a failure set on the head
during the run; 4 an error. See README.md in this directory.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from replaylib import build, pr, prconfig  # noqa: E402


def main(argv):
    number = pr.parse_args(argv)
    pr.handle_signals()
    try:
        config = prconfig.load(prconfig.default_path())
    except prconfig.ConfigError as e:
        pr.log(str(e))
        return 2
    return pr.main(number, build.Backend(), config)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
