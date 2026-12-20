"""Tests of the configuration and the run slots of the pull request replay
command (contrib/replay/replaylib/prconfig.py), with a test token.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import replay_testutil  # noqa: F401  (puts contrib/replay on the path)
from replaylib import prconfig

TOKEN = "test-token-5f3a9c"

class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="replay-pr-test.")
        os.chmod(self.tmp, 0o700)
        self.addCleanup(shutil.rmtree, self.tmp)

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def write(self, rel, data, mode=0o600):
        full = self.path(rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        if os.path.exists(full):
            os.chmod(full, 0o600)
        with open(full, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(full, mode)
        return full


class ConfigTest(TempDirTest):
    def setUp(self):
        super().setUp()
        os.makedirs(self.path("reference"))
        os.makedirs(self.path("state"))
        os.chmod(self.path("state"), 0o700)
        os.makedirs(self.path("xdg", "yacoin-replay"))
        os.chmod(self.path("xdg", "yacoin-replay"), 0o700)
        self.write("token", TOKEN + "\n")
        self.values = {
            "reference_dir": self.path("reference"),
            "reference_sums_sha256": "c3" * 32,
            "state_dir": self.path("state"),
            "free_space_floor_gb": 10,
            "token_file": self.path("token"),
        }

    def load(self, values=None, text=None, mode=0o600):
        if text is None:
            text = json.dumps(self.values if values is None else values)
        path = self.write(os.path.join("xdg", "yacoin-replay", "config.json"), text, mode)
        return prconfig.load(path)

    def refused(self, values=None, text=None, mode=0o600, want=None):
        with self.assertRaises(prconfig.ConfigError) as cm:
            self.load(values, text, mode)
        if want:
            self.assertIn(want, str(cm.exception))
        self.assertNotIn(TOKEN, str(cm.exception))
        return str(cm.exception)

    def changed(self, **kw):
        values = dict(self.values)
        values.update(kw)
        return values

    def test_valid_and_defaults(self):
        c = self.load()
        self.assertEqual(c.reference_dir, self.path("reference"))
        self.assertEqual(c.free_space_floor_gb, 10)
        self.assertEqual(c.api_url, "https://api.github.com")
        self.assertEqual(c.git_remote, "https://github.com/dev34253/yacoin.git")
        self.assertEqual(c.token, TOKEN)
        self.assertNotIn(TOKEN, repr(c))
        self.assertNotIn(TOKEN, str(c))

    def test_file_errors(self):
        with self.assertRaises(prconfig.ConfigError):
            prconfig.load(self.path("xdg", "yacoin-replay", "missing.json"))
        self.refused(text="{not json", want="JSON")
        self.refused(text="[]", want="object")
        self.refused(mode=0o620, want="writable by group or others")
        self.refused(mode=0o602, want="writable by group or others")
        self.load(mode=0o644)
        os.chmod(self.path("xdg", "yacoin-replay"), 0o770)
        self.refused(want="writable by group or others")

    def test_keys(self):
        for key in self.values:
            values = dict(self.values)
            del values[key]
            self.refused(values, want=key)
        self.refused(self.changed(extra=1), want="extra")
        self.refused(self.changed(container_runtime="docker"), want="container_runtime")

    def test_types_and_ranges(self):
        for key, bad in (("reference_dir", 1), ("reference_dir", None), ("state_dir", ["/x"]),
                         ("reference_sums_sha256", "C3" * 32), ("reference_sums_sha256", "c3" * 31),
                         ("free_space_floor_gb", "10"), ("free_space_floor_gb", 10.0), ("free_space_floor_gb", True),
                         ("free_space_floor_gb", 0), ("free_space_floor_gb", 1000001), ("token_file", 5),
                         ("api_url", None), ("git_remote", 3)):
            self.refused(self.changed(**{key: bad}), want=key)
        self.assertEqual(self.load(self.changed(free_space_floor_gb=1)).free_space_floor_gb, 1)
        self.assertEqual(self.load(self.changed(free_space_floor_gb=1000000)).free_space_floor_gb, 1000000)

    def test_paths(self):
        self.refused(self.changed(reference_dir="reference"), want="reference_dir")
        self.refused(self.changed(state_dir="state"), want="state_dir")
        self.refused(self.changed(token_file="token"), want="token_file")
        self.refused(self.changed(reference_dir=self.path("missing")), want="reference_dir")
        self.refused(self.changed(state_dir=self.path("token")), want="state_dir")
        os.chmod(self.path("state"), 0o770)
        self.refused(want="state_dir")
        os.chmod(self.path("state"), 0o755)
        self.load()

    def test_token_file(self):
        for mode in (0o640, 0o604, 0o610, 0o601):
            os.chmod(self.path("token"), mode)
            self.refused(want="token_file")
        os.chmod(self.path("token"), 0o400)
        self.load()
        for data in (TOKEN + "\r\n", TOKEN + " x\n", " " + TOKEN, "", "\n", TOKEN + "\n\n", "x" * 256,
                     TOKEN + "é", TOKEN + "\nsecond\n", TOKEN + "\t"):
            self.write("token", data)
            self.refused(want="token_file")
        self.write("token", "x" * 255)
        self.assertEqual(self.load().token, "x" * 255)
        self.write("token", TOKEN)
        self.assertEqual(self.load().token, TOKEN)
        os.makedirs(self.path("tokendir"))
        self.refused(self.changed(token_file=self.path("tokendir")), want="token_file")

    def test_api_url(self):
        for good in ("https://api.github.com", "http://127.0.0.1:8080", "http://127.1.2.3", "http://[::1]:9000"):
            self.assertEqual(self.load(self.changed(api_url=good)).api_url, good)
        for bad in ("https://api.github.com/", "https://example.com", "http://api.github.com", "http://localhost:80",
                    "http://10.0.0.1:80", "http://127.0.0.1:80/path", "http://user@127.0.0.1:80",
                    "http://127.0.0.1:80?x=1", "http://127.0.0.1:80#f", "ftp://127.0.0.1", "http://127.0.0.1:x",
                    "https://127.0.0.1:443"):
            self.refused(self.changed(api_url=bad), want="api_url")

    def test_loopback_rule(self):
        self.assertTrue(prconfig.is_loopback_http("http://127.0.0.1:1"))
        self.assertTrue(prconfig.is_loopback_http("http://[::1]:1"))
        for url in ("http://localhost:1", "http://10.0.0.1:1", "http://example.com", "https://127.0.0.1:1",
                    "http://0.0.0.0:1", "https://api.github.com"):
            self.assertFalse(prconfig.is_loopback_http(url), url)

    def test_git_remote(self):
        for good in ("https://github.com/dev34253/yacoin.git", "https://git.example:8443/y.git", "/srv/git/yacoin.git"):
            self.assertEqual(self.load(self.changed(git_remote=good)).git_remote, good)
        for bad in ("http://github.com/dev34253/yacoin.git", "git@github.com:dev34253/yacoin.git",
                    "https://user@github.com/dev34253/yacoin.git", "https://u:p@github.com/y.git",
                    "https://github.com/y.git?x=1", "https://github.com/y.git#f", "relative/path", "https://",
                    "ssh://github.com/y.git"):
            self.refused(self.changed(git_remote=bad), want="git_remote")

    def test_default_path(self):
        self.assertEqual(prconfig.default_path({"XDG_CONFIG_HOME": "/cfg", "HOME": "/home/u"}),
                         "/cfg/yacoin-replay/config.json")
        self.assertEqual(prconfig.default_path({"XDG_CONFIG_HOME": "rel", "HOME": "/home/u"}),
                         "/home/u/.config/yacoin-replay/config.json")
        self.assertEqual(prconfig.default_path({"HOME": "/home/u"}), "/home/u/.config/yacoin-replay/config.json")


LOCK_CHILD = """
import fcntl, sys
f = open(sys.argv[1], "a")
fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
print("held", flush=True)
sys.stdin.read()
"""


class SlotTest(TempDirTest):
    def test_two_slots(self):
        n1, f1 = prconfig.take_slot(self.tmp)
        n2, f2 = prconfig.take_slot(self.tmp)
        self.assertEqual((n1, n2), (1, 2))
        with self.assertRaises(prconfig.Refused) as cm:
            prconfig.take_slot(self.tmp)
        self.assertIn("two runs", str(cm.exception))
        f1.close()
        n3, f3 = prconfig.take_slot(self.tmp)
        self.assertEqual(n3, 1)
        f2.close()
        f3.close()

    def test_freed_when_holder_exits(self):
        os.makedirs(self.path("slots"))
        children = []
        for n in (1, 2):
            p = subprocess.Popen([sys.executable, "-I", "-c", LOCK_CHILD, self.path("slots", "%d.lock" % n)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(p.stdout.readline(), "held\n")
            children.append(p)
        with self.assertRaises(prconfig.Refused):
            prconfig.take_slot(self.tmp)
        children[1].kill()
        children[1].wait()
        n, f = prconfig.take_slot(self.tmp)
        self.assertEqual(n, 2)
        f.close()
        children[0].stdin.close()
        children[0].wait()
        children[0].stdout.close()
        children[1].stdin.close()
        children[1].stdout.close()


if __name__ == "__main__":
    unittest.main()
