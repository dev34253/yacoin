"""Tests of the modules of contrib/replay/replay-pr.py: the configuration,
the SHA256SUMS check and the layout of the reference folder, the run slots,
the check of the owner, file type and permissions of the state folder and
its entries (replaylib/prconfig.py), the GitHub client and the checks of
its answers (replaylib/github.py), the status rule, the product-tree
pathspec, the umask of the command, what it creates under umask 002 and
its refusal of a state folder that fails the check (replaylib/pr.py), and
the container commands, the replay's report and the outcome rule of the
replay (replaylib/build.py).

The answers are synthetic: made-up commit ids, run ids and a test token.

Run: python3 -I -m unittest discover -s contrib/devtools/test
"""

import collections
import errno
import fcntl
import hashlib
import http.client
import io
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
import urllib.error

import replay_testutil  # noqa: F401  (puts contrib/replay on the path)
from replaylib import build, github, pr, prconfig, programs

TOKEN = "test-token-5f3a9c"
HEAD = "a1" * 20
OTHER = "b2" * 20
REPO = "dev34253/yacoin"

# The product-tree command, copied literally.
PRODUCT_TREE_COMMAND = r"""
git diff --stat <replayed> <head> -- src ':(exclude)src/test' ':(exclude)src/wallet/test' ':(exclude)src/bench' \
    ':(exclude)src/qt/test' ':(exclude)src/Makefile.test.include' \
    configure.ac Makefile.am autogen.sh share/genbuild.sh build-aux depends ':(exclude,glob)depends/*.md'
"""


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
        self.runtime = self.write("bin/runtime", "#!/bin/sh\n", 0o700)
        self.values = {
            "reference_dir": self.path("reference"),
            "reference_sums_sha256": "c3" * 32,
            "state_dir": self.path("state"),
            "free_space_floor_gb": 10,
            "token_file": self.path("token"),
            "container_runtime": "docker",
            "container_command": [self.runtime],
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
        self.assertEqual(c.node_cpus, 4)
        self.assertIsNone(c.node_hash_threads)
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

    def test_types_and_ranges(self):
        for key, bad in (("reference_dir", 1), ("reference_dir", None), ("state_dir", ["/x"]),
                         ("reference_sums_sha256", "C3" * 32), ("reference_sums_sha256", "c3" * 31),
                         ("free_space_floor_gb", "10"), ("free_space_floor_gb", 10.0), ("free_space_floor_gb", True),
                         ("free_space_floor_gb", 0), ("free_space_floor_gb", 1000001), ("token_file", 5),
                         ("api_url", None), ("git_remote", 3), ("container_runtime", None),
                         ("container_runtime", 1), ("container_command", None), ("container_command", self.runtime)):
            self.refused(self.changed(**{key: bad}), want=key)
        self.assertEqual(self.load(self.changed(free_space_floor_gb=1)).free_space_floor_gb, 1)
        self.assertEqual(self.load(self.changed(free_space_floor_gb=1000000)).free_space_floor_gb, 1000000)

    def test_node_settings(self):
        with unittest.mock.patch("os.cpu_count", return_value=16) as cpu_count:
            for key, default, other, other_default in (("node_cpus", 4, "node_hash_threads", None),
                                                       ("node_hash_threads", None, "node_cpus", 4)):
                for bad in (0, -1, 17, True, 4.0, "4", None, [4]):
                    with self.subTest(key=key, value=bad):
                        self.refused(self.changed(**{key: bad}), want="config.json: %s must be an integer from 1 to "
                                     "16, the number of this machine's CPUs" % key)
                for good in (1, 16):
                    with self.subTest(key=key, value=good):
                        c = self.load(self.changed(**{key: good}))
                        self.assertEqual((getattr(c, key), getattr(c, other)), (good, other_default))
                # The bound is on values given, not on the default.
                cpu_count.return_value = 2
                self.assertEqual(getattr(self.load(), key), default)
                cpu_count.return_value = None
                self.assertEqual(getattr(self.load(), key), default)
                self.assertEqual(getattr(self.load(self.changed(**{key: 1})), key), 1)
                self.refused(self.changed(**{key: 2}), want="%s must be an integer from 1 to 1," % key)
                cpu_count.return_value = 16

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
        for name in ("st:ate", "st,ate"):
            os.makedirs(self.path(name), mode=0o700)
            self.refused(self.changed(state_dir=self.path(name)), want="state_dir")
        for name in ("refer:ence", "refer,ence"):
            os.makedirs(self.path(name))
            self.refused(self.changed(reference_dir=self.path(name)), want="reference_dir")

    def test_container(self):
        for runtime in ("docker", "podman"):
            self.assertEqual(self.load(self.changed(container_runtime=runtime)).container_runtime, runtime)
        for bad in ("Docker", "", "rkt", " podman"):
            self.refused(self.changed(container_runtime=bad), want="container_runtime")
        command = [self.runtime, "--log-level", "error"]
        self.assertEqual(self.load(self.changed(container_command=command)).container_command, command)
        plain = self.write("bin/plain", "#!/bin/sh\n", 0o600)
        os.makedirs(self.path("bin", "dir"))
        for bad in ([], [""], [self.runtime, ""], [self.runtime, 1], [None], ["runtime"], ["bin/runtime"],
                    [plain], [self.path("bin", "dir")], [self.path("bin", "missing")], {"0": self.runtime}):
            self.refused(self.changed(container_command=bad), want="container_command")
        # A relative path that names an executable file from the current directory.
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            self.refused(self.changed(container_command=["bin/runtime"]), want="container_command")
        finally:
            os.chdir(cwd)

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


def sha(data):
    return hashlib.sha256(data).hexdigest()


# A reference folder's layout with synthetic content.
LAYOUT_FILES = {
    "blocks/blk00000.dat": b"block file",
    "digest/report.json": json.dumps({"format": 1, "kind": "digest", "status": "complete"}).encode(),
    "digest/heights.tsv.gz": b"heights",
    "master/report.json": json.dumps({"format": 1, "kind": "run", "status": "complete", "failures": 0,
                                      "binary": {"path": "/yacoind", "sha256": "e6" * 32},
                                      "start_time": "2026-01-01T00:00:00Z",
                                      "end_time": "2026-01-01T01:00:00Z"}).encode(),
    "master/heights.tsv.gz": b"heights",
    "expected-failures": b"",
}


class SumsTest(TempDirTest):
    def test_parse(self):
        a, b = "ab" * 32, "cd" * 32
        self.assertEqual(prconfig.parse_sums(("%s  a.dat\n%s *sub/b.dat\n" % (a, b)).encode()),
                         {"a.dat": a, "sub/b.dat": b})
        self.assertEqual(prconfig.parse_sums(b""), {})
        self.assertEqual(prconfig.parse_sums(("%s  a b.dat" % a).encode()), {"a b.dat": a})
        for bad in ("%s a.dat\n" % a, "%s  \n" % a, "%s\ta.dat\n" % a, "%s  a.dat\n" % a.upper(),
                    "%s  a.dat\n" % a[:63], "\\%s  a\\nb\n" % a, "%s  a.dat\n%s  a.dat\n" % (a, b),
                    "%s  /etc/passwd\n" % a, "%s  ../x\n" % a, "%s  sub/../a.dat\n" % a, "%s  ./a.dat\n" % a,
                    "%s  sub//a.dat\n" % a, "%s  sub/\n" % a, "\n", "%s  a.dat\n\n" % a, "# comment\n"):
            with self.assertRaises(prconfig.Refused, msg=bad):
                prconfig.parse_sums(bad.encode())
        with self.assertRaises(prconfig.Refused):
            prconfig.parse_sums(b"\xff" * 70)

    def reference(self):
        ref = self.path("ref")
        files = dict(LAYOUT_FILES, **{"a.dat": b"alpha", "sub/b.dat": b"beta"})
        for rel, data in files.items():
            self.write(os.path.join("ref", rel), data, 0o644)
        sums = "".join("%s  %s\n" % (sha(data), rel) for rel, data in sorted(files.items())).encode()
        self.write(os.path.join("ref", "SHA256SUMS"), sums, 0o644)
        return ref, sha(sums)

    def test_reference(self):
        ref, sums_sha = self.reference()
        self.assertEqual(prconfig.check_reference(ref, sums_sha),
                         dict({rel: sha(data) for rel, data in LAYOUT_FILES.items()},
                              **{"a.dat": sha(b"alpha"), "sub/b.dat": sha(b"beta")}))

        def refused(want):
            with self.assertRaises(prconfig.Refused) as cm:
                prconfig.check_reference(ref, sums_sha)
            self.assertIn(want, str(cm.exception))

        with self.assertRaises(prconfig.Refused) as cm:
            prconfig.check_reference(ref, "0" * 64)
        self.assertIn(sums_sha, str(cm.exception))
        self.write("ref/a.dat", b"alphA", 0o644)
        refused("a.dat")
        self.write("ref/a.dat", b"alpha", 0o644)
        self.write("ref/sub/extra.dat", b"x", 0o644)
        refused("sub/extra.dat")
        os.remove(self.path("ref", "sub", "extra.dat"))
        os.symlink("a.dat", self.path("ref", "link.dat"))
        refused("link.dat")
        os.remove(self.path("ref", "link.dat"))
        os.remove(self.path("ref", "sub", "b.dat"))
        refused("sub/b.dat")
        os.rmdir(self.path("ref", "sub"))
        os.remove(self.path("ref", "SHA256SUMS"))
        refused("SHA256SUMS")

    @unittest.skipIf(os.geteuid() == 0, "root reads a directory without read permission")
    def test_unreadable_directory(self):
        ref, sums_sha = self.reference()
        os.chmod(self.path("ref", "sub"), 0)
        self.addCleanup(os.chmod, self.path("ref", "sub"), 0o755)
        with self.assertRaises(prconfig.Refused) as cm:
            prconfig.check_reference(ref, sums_sha)
        self.assertIn("reference: cannot read sub", str(cm.exception))


class LayoutTest(TempDirTest):
    def make(self, files):
        """The reference folder with files and their SHA256SUMS; its SHA-256."""
        ref = self.path("ref")
        if os.path.exists(ref):
            shutil.rmtree(ref)
        for rel, data in files.items():
            self.write(os.path.join("ref", rel), data, 0o644)
        sums = "".join("%s  %s\n" % (sha(data), rel) for rel, data in sorted(files.items())).encode()
        self.write(os.path.join("ref", "SHA256SUMS"), sums, 0o644)
        return sha(sums)

    def refused(self, files, want):
        sums = self.make(files)
        with self.assertRaises(prconfig.Refused) as cm:
            prconfig.check_reference(self.path("ref"), sums)
        self.assertIn(want, str(cm.exception))

    def test_complete(self):
        sums = self.make(LAYOUT_FILES)
        self.assertEqual(sorted(prconfig.check_reference(self.path("ref"), sums)), sorted(LAYOUT_FILES))
        self.assertEqual(prconfig.stored_origin(self.path("ref")), {
            "binary": {"path": "/yacoind", "sha256": "e6" * 32}, "commit": None,
            "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T01:00:00Z"})
        with_commit = dict(json.loads(LAYOUT_FILES["master/report.json"]), commit=HEAD)
        self.make(dict(LAYOUT_FILES, **{"master/report.json": json.dumps(with_commit).encode()}))
        self.assertEqual(prconfig.stored_origin(self.path("ref"))["commit"], HEAD)
        sums = self.make(dict(LAYOUT_FILES, **{"blocks/blk00001.dat": b"more", "expected-failures":
                                               ("# a comment\n%s script %s 0\n" % ("c3" * 32, "d4" * 32)).encode()}))
        prconfig.check_reference(self.path("ref"), sums)

    def test_entry_missing(self):
        for rel in prconfig.LAYOUT:
            self.refused({k: v for k, v in LAYOUT_FILES.items() if k != rel}, rel)
        self.assertEqual(sorted(prconfig.LAYOUT), sorted(LAYOUT_FILES))
        files = {k: v for k, v in LAYOUT_FILES.items() if not k.startswith("blocks/")}
        self.refused(dict(files, blocks=b"a file"), "blocks/blk00000.dat")
        self.refused(dict(files, **{"blocks/blk00001.dat": b"block file"}), "blocks/blk00000.dat")

    def test_stored_reports(self):
        digest, master = json.loads(LAYOUT_FILES["digest/report.json"]), json.loads(LAYOUT_FILES["master/report.json"])
        for rel, data in (("digest/report.json", b"{"), ("digest/report.json", b"[]"),
                          ("digest/report.json", json.dumps(dict(digest, kind="run")).encode()),
                          ("digest/report.json", json.dumps(dict(digest, status="incomplete")).encode()),
                          ("master/report.json", json.dumps(dict(master, kind="digest")).encode()),
                          ("master/report.json", json.dumps(dict(master, status="incomplete")).encode()),
                          ("master/report.json", json.dumps({k: v for k, v in master.items() if k != "status"}).encode())):
            self.refused(dict(LAYOUT_FILES, **{rel: data}), rel)

    def test_stored_failures(self):
        """The rows of failures.tsv against the report's number of failures;
        a missing file has none."""
        header = b"height\tblock\tcheck\ttx\tinput\tmain\terror\n"
        row = ("1\t%s\tscript\t%s\t0\t1\ttest-error\n" % ("c3" * 32, "d4" * 32)).encode()
        master = json.loads(LAYOUT_FILES["master/report.json"])

        def files(failures, **tsv):
            rep = {k: v for k, v in dict(master, failures=failures).items() if v is not None}
            return dict(LAYOUT_FILES, **{"master/report.json": json.dumps(rep).encode()},
                        **{"%s/failures.tsv" % name: data for name, data in tsv.items()})

        for good in (files(0), files(0, digest=header, master=header), files(1, master=header + row)):
            prconfig.check_reference(self.path("ref"), self.make(good))
        for bad, want in (
                (files(0, digest=header + row), "digest/failures.tsv has 1 rows, a digest has no failures"),
                (files(2, master=header + row), "master/failures.tsv has 1 rows, the report 2 failures"),
                (files(0, master=header + row), "master/failures.tsv has 1 rows, the report 0 failures"),
                (files(2), "master/failures.tsv is missing, the report has 2 failures"),
                (files(None), "master/report.json: the report of a run has no number of failures"),
                (files(0, master=b"x\n"), "master/failures.tsv: unknown header")):
            with self.subTest(want=want):
                with self.assertRaises(prconfig.Refused) as cm:
                    prconfig.check_reference(self.path("ref"), self.make(bad))
                self.assertEqual(str(cm.exception), "reference: " + want)

    def test_expected_failures(self):
        for data in (b"%s script\n" % (b"c3" * 32), b"not-a-hash script - -\n", b"\xff\xfe\n"):
            self.refused(dict(LAYOUT_FILES, **{"expected-failures": data}), "expected-failures")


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


class FakeResponse(io.BytesIO):
    def __init__(self, body, status=200):
        super().__init__(json.dumps(body).encode() if not isinstance(body, bytes) else body)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class FakeOpener:
    """Answers each open() with the next item: an exception to raise, an
    HTTP status (an HTTPError for 3xx-5xx) or a body."""

    def __init__(self, *items):
        self.items = list(items)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append((req, timeout))
        item = self.items.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, int):
            raise urllib.error.HTTPError(req.full_url, item, "status %d" % item, {}, io.BytesIO(b"{}"))
        return FakeResponse(item)


class ClientTest(unittest.TestCase):
    def client(self, *items):
        self.sleeps = []
        self.opener = FakeOpener(*items)
        return github.Client("http://127.0.0.1:1", TOKEN, opener=self.opener, sleep=self.sleeps.append, timeout=7)

    def unavailable(self, client, attempts):
        with self.assertRaises(github.Unavailable) as cm:
            client.request("GET", "/x")
        self.assertNotIn(TOKEN, str(cm.exception))
        self.assertEqual(len(self.opener.requests), attempts)
        return str(cm.exception)

    def test_success_and_headers(self):
        c = self.client({"a": 1})
        self.assertEqual(c.request("GET", "/repos/x"), {"a": 1})
        req, timeout = self.opener.requests[0]
        self.assertEqual(req.full_url, "http://127.0.0.1:1/repos/x")
        self.assertEqual(req.get_header("Authorization"), "Bearer " + TOKEN)
        self.assertEqual(timeout, 7)
        self.assertEqual(self.sleeps, [])

    def test_post(self):
        c = self.client({"id": 5})
        self.assertEqual(c.request("POST", "/s", {"state": "success"}), {"id": 5})
        req = self.opener.requests[0][0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(json.loads(req.data.decode()), {"state": "success"})

    def test_retried(self):
        for err in (502, 500, 503, socket.timeout("timed out"), urllib.error.URLError(ConnectionRefusedError(111, "x")),
                    ConnectionResetError(104, "reset"), http.client.IncompleteRead(b"x"), http.client.RemoteDisconnected("x")):
            c = self.client(err, err, {"ok": True})
            self.assertEqual(c.request("GET", "/x"), {"ok": True}, err)
            self.assertEqual(len(self.opener.requests), 3)
            self.assertEqual(self.sleeps, list(github.WAITS))
        self.assertEqual(github.ATTEMPTS, 3)
        self.assertEqual(github.WAITS, (5, 15))

    def test_bound(self):
        c = self.client(502, 502, 502, {"never": 1})
        self.assertIn("502", self.unavailable(c, 3))
        self.assertEqual(self.sleeps, [5, 15])
        c = self.client(socket.timeout("t"), socket.timeout("t"), socket.timeout("t"))
        self.unavailable(c, 3)

    def test_not_retried(self):
        for status in (404, 403, 429, 401, 301, 302, 304):
            c = self.client(status, {"never": 1})
            with self.assertRaises(prconfig.Refused) as cm:
                c.request("GET", "/x")
            self.assertNotIsInstance(cm.exception, github.Unavailable)
            self.assertIn(str(status), str(cm.exception))
            self.assertEqual(len(self.opener.requests), 1)
            self.assertEqual(self.sleeps, [])
        c = self.client(b"not json", {"never": 1})
        with self.assertRaises(prconfig.Refused):
            c.request("GET", "/x")
        self.assertEqual(len(self.opener.requests), 1)

    def test_other_exception_not_retried(self):
        c = github.Client("http://127.0.0.1:1", TOKEN, opener=FakeOpener(ValueError("Invalid header value " + TOKEN)),
                          sleep=lambda s: None)
        with self.assertRaises(ValueError):
            c.request("GET", "/x")
        self.assertEqual(len(c.opener.requests), 1)

    def test_real_opener(self):
        proxy = "http://127.0.0.1:9"
        with unittest.mock.patch.dict(os.environ, {"http_proxy": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy,
                                                   "HTTPS_PROXY": proxy}):
            opener = github.make_opener()
        names = [type(h).__name__ for h in opener.handlers]
        self.assertNotIn("HTTPRedirectHandler", names)
        proxies = [h for h in opener.handlers if type(h).__name__ == "ProxyHandler"]
        self.assertEqual([h.proxies for h in proxies if h.proxies], [])


def pull_answer(**kw):
    answer = {"state": "open", "merged": False,
              "base": {"ref": "master", "sha": OTHER, "repo": {"full_name": REPO}},
              "head": {"ref": "branch", "sha": HEAD, "repo": {"full_name": REPO}}}
    for path, value in kw.items():
        obj = answer
        keys = path.split("__")
        for k in keys[:-1]:
            obj = obj[k]
        obj[keys[-1]] = value
    return answer


def run_entry(run_id=1, status="completed", conclusion="success", app="github-actions"):
    return {"id": run_id, "status": status, "conclusion": conclusion, "completed_at": "2026-01-01T00:00:00Z",
            "head_sha": HEAD, "app": {"slug": app}, "details_url": "https://example.invalid/run"}


class AnswerTest(unittest.TestCase):
    def test_pull(self):
        p = github.check_pull(pull_answer(), 7)
        self.assertEqual(p["head"], HEAD)
        self.assertEqual(p["base_sha"], OTHER)
        for kw, want in (({"state": "closed"}, "closed"), ({"base__ref": "dev"}, "dev"),
                         ({"base__repo__full_name": "other/yacoin"}, "other/yacoin"),
                         ({"head__repo__full_name": "fork/yacoin"}, "fork/yacoin"),
                         ({"head__repo": None}, "head.repo"), ({"head__sha": HEAD.upper()}, "head.sha"),
                         ({"head__sha": HEAD[:39]}, "head.sha"), ({"state": 5}, "state"), ({"base": []}, "base")):
            with self.assertRaises(prconfig.Refused, msg=kw) as cm:
                github.check_pull(pull_answer(**kw), 7)
            self.assertIn(want, str(cm.exception))
        with self.assertRaises(prconfig.Refused):
            github.check_pull([], 7)

    def test_check_runs(self):
        def answer(*runs, total=None):
            return {"total_count": len(runs) if total is None else total, "check_runs": list(runs)}

        self.assertEqual([r["id"] for r in github.check_runs(answer(run_entry()))], [1])
        self.assertEqual([r["id"] for r in github.check_runs(answer(run_entry(1), run_entry(2, app="other",
                                                                                   conclusion="failure")))], [1])
        for bad, want in ((answer(), "no all-jobs-passed"), (answer(run_entry(app="other")), "no all-jobs-passed"),
                          (answer(run_entry(conclusion="failure")), "failure"),
                          (answer(run_entry(status="in_progress", conclusion=None)), "in_progress"),
                          (answer(run_entry(1), run_entry(2, conclusion="failure")), "failure"),
                          (answer(run_entry(), total=2), "total_count"), ({"check_runs": []}, "total_count"),
                          (answer(run_entry(conclusion=7)), "conclusion")):
            with self.assertRaises(prconfig.Refused, msg=want) as cm:
                github.check_runs(bad)
            self.assertIn(want, str(cm.exception))

    def test_latest_replay(self):
        def answer(*statuses, total=None):
            return {"state": "pending", "sha": HEAD, "total_count": len(statuses) if total is None else total,
                    "statuses": list(statuses)}

        def status(state, sid=10, context="replay"):
            return {"context": context, "state": state, "id": sid, "description": "d",
                    "created_at": "2026-01-01T00:00:00Z"}

        self.assertIsNone(github.latest_replay(answer()))
        self.assertIsNone(github.latest_replay(answer(status("failure", context="other"))))
        self.assertEqual(github.latest_replay(answer(status("success", 11))), {"state": "success", "id": 11,
                                                                               "description": "d"})
        with self.assertRaises(prconfig.Refused):
            github.latest_replay(answer(status("success"), total=2))
        with self.assertRaises(prconfig.Refused):
            github.latest_replay({"statuses": []})
        for state in ("failure", "error"):
            self.assertTrue(github.blocks(github.latest_replay(answer(status(state)))))
        for state in ("success", "pending"):
            self.assertFalse(github.blocks(github.latest_replay(answer(status(state)))))
        self.assertFalse(github.blocks(None))

    def test_newer_failure(self):
        def status(state, sid, context="replay"):
            return {"context": context, "state": state, "id": sid}

        self.assertFalse(github.newer_failure([status("success", 30), status("failure", 10)], 10))
        self.assertTrue(github.newer_failure([status("success", 30), status("failure", 20)], 10))
        self.assertTrue(github.newer_failure([status("error", 20)], None))
        self.assertFalse(github.newer_failure([status("failure", 20, "other")], None))
        self.assertFalse(github.newer_failure([status("pending", 20)], 10))
        with self.assertRaises(prconfig.Refused):
            github.newer_failure({"x": 1}, None)


class StatusRuleTest(unittest.TestCase):
    def test_table(self):
        R = pr.Result
        self.assertEqual(pr.status_for(R("identical", "full replay", None, "", HEAD), HEAD),
                         ("success", "full replay of %s: identical" % HEAD[:8]))
        self.assertEqual(pr.status_for(R("identical", "full replay", OTHER, "", HEAD), HEAD),
                         ("success", "full replay replaced by a program comparison with %s: identical" % OTHER[:8]))
        for outcome in ("different", "incomplete-build"):
            self.assertEqual(pr.status_for(R(outcome, "full replay", None, "x", HEAD), HEAD),
                             ("failure", "not identical"))
        self.assertIsNone(pr.status_for(R("incomplete-other", "full replay", None, "x", HEAD), HEAD))
        self.assertIsNone(pr.status_for(R("incomplete-other", None, None, "x", None), HEAD))
        self.assertEqual(pr.OUTCOMES, ("identical", "different", "incomplete-build", "incomplete-other"))
        self.assertEqual(pr.KINDS, ("full replay",))
        for outcome in pr.OUTCOMES:
            for compared in (None, OTHER):
                st = pr.status_for(R(outcome, "full replay", compared, "", HEAD), HEAD)
                if st:
                    self.assertLessEqual(len(st[1]), 140)

    def test_invalid(self):
        R = pr.Result
        self.assertIsNone(pr.invalid(R("identical", "full replay", None, "", HEAD), HEAD))
        self.assertIsNone(pr.invalid(R("incomplete-other", None, None, "", None), HEAD))
        self.assertIsNone(pr.invalid(R("incomplete-other", None, None, "", HEAD), HEAD))
        for bad in (R("same", "full replay", None, "", HEAD), R("identical", "snapshot replay", None, "", HEAD),
                    R("identical", None, None, "", HEAD), R("identical", "full replay", OTHER[:8], "", HEAD),
                    R("identical", "full replay", OTHER.upper(), "", HEAD), R("different", "full replay", None, 5, HEAD),
                    R("identical", "full replay", None, "", OTHER), R("identical", "full replay", None, "", None),
                    R("different", "full replay", None, "", None), R("incomplete-build", "full replay", None, "", OTHER),
                    R("incomplete-other", None, None, "", OTHER), "identical"):
            self.assertTrue(pr.invalid(bad, HEAD), bad)
            if isinstance(bad, pr.Result):
                self.assertIsNone(pr.status_for(bad, HEAD))

    def test_backend_failures(self):
        class Raises:
            def run(self, request):
                raise RuntimeError("x")

        class Wrong:
            def run(self, request):
                return pr.Result("identical", "full replay", None, "", OTHER)

        class Refuses:
            def run(self, request):
                raise prconfig.Refused("the list changed")

        request = pr.Request(*[None] * len(pr.Request._fields))._replace(number=7, head=HEAD)
        for backend, why in ((Raises(), "ended with RuntimeError"), (Wrong(), "another commit")):
            run = pr.Run.__new__(pr.Run)
            run.backend, run.rep = backend, {}
            with open(os.devnull, "w") as devnull:
                old, sys.stdout = sys.stdout, devnull
                try:
                    r = run.build_and_replay(request)
                finally:
                    sys.stdout = old
            self.assertEqual((r.outcome, r.commit), ("incomplete-other", None))
            self.assertIn(why, r.detail)
            self.assertIsNone(pr.status_for(r, HEAD))
        run = pr.Run.__new__(pr.Run)
        run.backend, run.rep = Refuses(), {}
        with self.assertRaises(prconfig.Refused):
            run.build_and_replay(request)



class AppendStepTest(TempDirTest):
    def run_with(self, result, program=True):
        """pr.Run.append of result after a build that kept a synthetic program."""
        for d in ("slots", "runs/r1"):
            os.makedirs(self.path(d), exist_ok=True)
        data = b"a program"
        self.write("runs/r1/yacoind", data, 0o500)
        run = pr.Run.__new__(pr.Run)
        run.config = collections.namedtuple("C", "state_dir reference_sums_sha256")(self.tmp, "c3" * 32)
        run.report_path = self.path("runs", "r1", "report.json")
        run.rep = {"build": {"program": {"path": self.path("runs", "r1", "yacoind"), "sha256": sha(data)}}
                   if program else {}, "programs": {"candidates": 0}}
        err = io.StringIO()
        with unittest.mock.patch("sys.stderr", err):
            run.append(result, HEAD)
        self.list = self.path("programs", "c3" * 32, "list.jsonl")
        return run.rep["programs"].get("append"), err.getvalue()

    def test_appended(self):
        R = pr.Result
        done, _ = self.run_with(R("identical", "full replay", None, "", HEAD))
        self.assertEqual(done, "appended")
        with open(self.list) as f:
            self.assertEqual(json.loads(f.read()), {"sha256": sha(b"a program"), "commit": HEAD, "kind": "full replay",
                                                    "result": "identical", "report": self.path("runs", "r1",
                                                                                               "report.json")})

    def test_not_a_replay(self):
        R = pr.Result
        for result in (R("identical", "full replay", OTHER, "", HEAD), R("different", "full replay", None, "x", HEAD),
                       R("incomplete-build", "full replay", None, "x", HEAD), R("incomplete-other", None, None, "x", None)):
            self.assertEqual(self.run_with(result), (None, ""))
            self.assertFalse(os.path.exists(self.list))

    def test_failures_recorded(self):
        R = pr.Result
        identical = R("identical", "full replay", None, "", HEAD)
        done, err = self.run_with(identical, program=False)
        self.assertEqual(done, "not appended: no program")
        self.assertIn("not appended: no program", err)
        for exc, want in ((prconfig.Refused("the list changed"), "not appended: the list changed"),
                          (PermissionError(13, "denied"), "not appended: PermissionError"),
                          (RuntimeError("x"), "not appended: RuntimeError")):
            with unittest.mock.patch("replaylib.programs.append", side_effect=exc):
                done, err = self.run_with(identical)
            self.assertEqual(done, want)
            self.assertIn(want, err)


class ContainerArgvTest(unittest.TestCase):
    def test_table(self):
        config = collections.namedtuple("C", "container_runtime container_command node_cpus node_hash_threads")
        gid = os.getuid() + 4242
        uid = "%d:%d" % (os.getuid(), gid)
        src, image = "/s/runs/r1/src", "sha256:" + "ab" * 32
        steps = {name: (network, env, command) for name, network, env, command in build.STEPS}
        self.assertEqual(list(steps), ["versions", "depends-download", "depends", "autogen", "configure", "make"])
        site = "CONFIG_SITE=/src/depends/x86_64-pc-linux-gnu/share/config.site"
        depends = ["make", "-C", "depends", "HOST=x86_64-pc-linux-gnu", "NO_QT=1"]
        for runtime, command, user in (("docker", ["/usr/bin/docker"], ["--user", uid]),
                                       ("podman", ["/usr/bin/podman", "--log-level", "error"], ["--userns", "keep-id"])):
            c = config(runtime, command, 4, None)
            own = config(runtime, command, 2, 3)
            for name, network, env, cmd in (
                    ("versions", ["--network", "none"], [],
                     ["sh", "-c", "gcc --version | head -n 1; g++ --version | head -n 1; ld --version | head -n 1"]),
                    ("depends-download", [], [], depends + ["download-one"]),
                    ("depends", ["--network", "none"], [], depends),
                    ("autogen", ["--network", "none"], [], ["./autogen.sh"]),
                    ("configure", ["--network", "none"], ["-e", site],
                     ["./configure", "--prefix=/", "--disable-tests", "CFLAGS=-pipe -O2", "CXXFLAGS=-pipe -O2"]),
                    ("make", ["--network", "none"], [], ["make", "-j4"])):
                with unittest.mock.patch("os.getgid", return_value=gid):
                    argv = build.run_argv(c, "n-" + name, image, [src + ":/src"], *steps[name])
                    self.assertEqual(build.run_argv(own, "n-" + name, image, [src + ":/src"], *steps[name]), argv)
                self.assertEqual(argv, command + ["run", "--rm", "--pull", "never", "--name", "n-" + name] + network
                                 + ["--cpus", "4", "--security-opt", "no-new-privileges"] + user + ["-e", "HOME=/tmp"]
                                 + env
                                 + ["-v", src + ":/src", "-w", "/src", "--entrypoint", "nice", image, "-n", "19"] + cmd)
            self.assertEqual(build.image_argv(c, src, "t:1", "/s/runs/r1/build/image-id"),
                             command + ["build", "--iidfile", "/s/runs/r1/build/image-id", "-f",
                                        src + "/ci/containers/Dockerfile.debian.13", "-t", "t:1", src + "/ci/containers"])
            self.assertEqual(build.rm_argv(c, "n-make"), command + ["rm", "-f", "n-make"])
            node = command + ["run", "--rm", "--pull", "never", "--name", "n-replay", "--network", "none", "--cpus",
                              "4", "--security-opt", "no-new-privileges"] + user + ["-e", "HOME=/tmp",
                              "-v", "/s/runs/r1/replay/out/datadir:/datadir", "-v", "/s/runs/r1/yacoind:/yacoind:ro",
                              "--stop-signal", "SIGKILL", "--entrypoint", "nice", image, "-n", "19"]
            harness = ["nice", "-n", "19", sys.executable, "-I", os.path.join(build.HARNESS, "replay.py"), "run",
                       "--node-container", json.dumps(node)]
            with unittest.mock.patch("os.getgid", return_value=gid):
                self.assertEqual(build.node_container_argv(c, "n-replay", image, "/s/runs/r1"), node)
                self.assertEqual(build.replay_argv(c, "n-replay", image, "/s/runs/r1", "/ref/blocks"),
                                 harness + ["/s/runs/r1/yacoind", "/ref/blocks", "/s/runs/r1/replay/out"])
                self.assertEqual(build.replay_argv(c, "n-replay", image, "/s/runs/r1", "/ref/blocks",
                                                   ["--regtest", "--port", "1"], ["-par=1", "-x=2"]),
                                 harness + ["--regtest", "--port", "1", "/s/runs/r1/yacoind", "/ref/blocks",
                                            "/s/runs/r1/replay/out", "--", "-par=1", "-x=2"])
                # node_cpus and node_hash_threads, each alone changing its own part only.
                own_node = list(node)
                own_node[own_node.index("--cpus") + 1] = "2"
                tail = ["/s/runs/r1/yacoind", "/ref/blocks", "/s/runs/r1/replay/out"]
                for cfg, node_want, args, args_want in (
                        (own, own_node, [], ["--", "-hashcalcthreads=3"]),
                        (own, own_node, ["-par=1"], ["--", "-par=1", "-hashcalcthreads=3"]),
                        (own._replace(node_hash_threads=None), own_node, [], []),
                        (own._replace(node_cpus=4), node, [], ["--", "-hashcalcthreads=3"])):
                    self.assertEqual(build.node_container_argv(cfg, "n-replay", image, "/s/runs/r1"), node_want)
                    self.assertEqual(
                        build.replay_argv(cfg, "n-replay", image, "/s/runs/r1", "/ref/blocks", (), args),
                        harness[:-1] + [json.dumps(node_want)] + tail + args_want)
            # The report directory is in no mount source.
            sources = [node[i + 1].split(":")[0] for i, w in enumerate(node) if w == "-v"]
            self.assertEqual(len(sources), 2)
            for source in sources:
                self.assertFalse(("/s/runs/r1/replay/out" + os.sep).startswith(source + os.sep), source)
        self.assertEqual(build.HARNESS, os.path.realpath(os.path.join(os.path.dirname(build.__file__), "..")))
        self.assertTrue(os.path.isfile(os.path.join(build.HARNESS, "replay.py")))


IDENTICAL = (0, "identical\n")
DIFFERS = (1, "first difference at height 5: hash (A a, B b)\ntip: A 9 a, B 9 b\nsections that differ: chain\n")


class OutcomeTest(unittest.TestCase):
    def test_table(self):
        status_only = (1, "status: A complete, B incomplete\n")
        traceback = (1, "Traceback (most recent call last):\n  File \"replay.py\", line 1\nValueError: x\n")
        for code, status, digest, master, want in (
                (0, "complete", IDENTICAL, IDENTICAL, "identical"),
                (0, "complete", DIFFERS, IDENTICAL, "different"),
                (0, "complete", IDENTICAL, DIFFERS, "different"),
                (0, "complete", DIFFERS, DIFFERS, "different"),
                (0, "complete", (1, "sections that differ: coins\n"), IDENTICAL, "different"),
                (1, "incomplete", status_only, status_only, "incomplete-build"),
                (0, "incomplete", status_only, status_only, "incomplete-other"),
                (0, "incomplete", IDENTICAL, IDENTICAL, "incomplete-other"),
                (1, "complete", IDENTICAL, IDENTICAL, "incomplete-other"),
                (1, "complete", DIFFERS, DIFFERS, "incomplete-other"),
                (0, "x", IDENTICAL, IDENTICAL, "incomplete-other"),
                (1, "x", status_only, status_only, "incomplete-other"),
                (3, None, None, None, "incomplete-other"),
                (2, "complete", IDENTICAL, IDENTICAL, "incomplete-other"),
                (143, "complete", IDENTICAL, IDENTICAL, "incomplete-other"),
                (125, None, None, None, "incomplete-other"),
                (-9, None, None, None, "incomplete-other"),
                (0, None, IDENTICAL, IDENTICAL, "incomplete-other"),
                (0, "complete", (2, "replay: cannot read x\n"), IDENTICAL, "incomplete-other"),
                (0, "complete", IDENTICAL, (3, ""), "incomplete-other"),
                (0, "complete", (0, "identical"), IDENTICAL, "incomplete-other"),
                (0, "complete", (0, "identical\nidentical\n"), IDENTICAL, "incomplete-other"),
                (0, "complete", (0, ""), IDENTICAL, "incomplete-other"),
                (0, "complete", traceback, IDENTICAL, "incomplete-other"),
                (1, "incomplete", status_only, traceback, "incomplete-other"),
                (0, "complete", (1, ""), IDENTICAL, "incomplete-other"),
                (0, "complete", (-9, "first difference at height 5: x\n"), IDENTICAL, "incomplete-other"),
                (0, "complete", (3, "first difference at height 5: x\n"), IDENTICAL, "incomplete-other"),
                (0, "complete", (1, "status: A complete, B incomplete"), IDENTICAL, "incomplete-other"),
                (0, "complete", (1, "first difference at height 5: x\nidentical\n"), IDENTICAL, "incomplete-other")):
            comparisons = {k: v for k, v in (("digest", digest), ("master", master)) if v is not None}
            self.assertEqual(build.outcome(code, status, comparisons), want, (code, status, digest, master))

    def test_both_comparisons_needed(self):
        self.assertEqual(build.outcome(0, "complete", {}), "incomplete-other")
        self.assertEqual(build.outcome(0, "complete", {"digest": IDENTICAL}), "incomplete-other")
        self.assertEqual(build.outcome(0, "complete", {"master": IDENTICAL}), "incomplete-other")
        self.assertEqual(build.outcome(0, "complete", {"digest": IDENTICAL, "other": IDENTICAL}), "incomplete-other")
        self.assertEqual(build.outcome(0, "complete", {"digest": IDENTICAL, "master": IDENTICAL}), "identical")

    def test_status(self):
        R = pr.Result
        for result, want in (("identical", ("success", "full replay of %s: identical" % HEAD[:8])),
                             ("different", ("failure", "not identical")),
                             ("incomplete-build", ("failure", "not identical"))):
            self.assertEqual(build.outcome(*{"identical": (0, "complete", {"digest": IDENTICAL, "master": IDENTICAL}),
                                             "different": (0, "complete", {"digest": DIFFERS, "master": DIFFERS}),
                                             "incomplete-build": (1, "incomplete", {"digest": DIFFERS,
                                                                                    "master": DIFFERS})}[result]),
                             result)
            self.assertEqual(pr.status_for(R(result, "full replay", None, "", HEAD), HEAD), want)


class ReferenceDirTest(TempDirTest):
    def reference(self):
        """The reference folder ref/ with the layout's files and its
        SHA256SUMS, made again for each call; the SHA-256 of SHA256SUMS."""
        if os.path.exists(self.path("ref")):
            shutil.rmtree(self.path("ref"))
        for rel, data in LAYOUT_FILES.items():
            self.write(os.path.join("ref", rel), data, 0o644)
        sums = "".join("%s  %s\n" % (sha(data), rel) for rel, data in sorted(LAYOUT_FILES.items())).encode()
        self.write(os.path.join("ref", "SHA256SUMS"), sums, 0o644)
        return sha(sums)


class ReplayStepTest(ReferenceDirTest):
    """Build.replay with the replay step and the comparisons stubbed, on a
    reference folder made by the test."""

    def replay(self, run, code, status, change=None):
        """The result of Build.replay when the stubbed replay step ends with
        code and writes a report of status (none for None) and then applies
        change to the reference folder; the number of comparisons."""
        run_dir = self.path(run)
        os.makedirs(run_dir)
        config = collections.namedtuple("C", "container_runtime container_command reference_dir reference_sums_sha256 "
                                        "node_cpus node_hash_threads")(
            "docker", ["/usr/bin/docker"], self.path("ref"), self.reference(), 2, 3)
        request = collections.namedtuple("R", "run_dir config head record")(run_dir, config, HEAD, {"steps": []})
        b = build.Build(request)
        os.makedirs(b.logs)

        def step(name, argv, container, check=True, watch=False):
            if status is not None:
                for name, data in (("report.json", json.dumps({"status": status, "hash_threads": 5})),
                                   ("heights.tsv.gz", "h"), ("failures.tsv", "f")):
                    self.write(os.path.join(run, "replay", "out", name), data)
            if change:
                change(self.path("ref"))
            return code, None

        with unittest.mock.patch.object(b, "step", side_effect=step), \
                unittest.mock.patch.object(b, "remove_container") as rm, \
                unittest.mock.patch.object(b, "compare", side_effect=lambda ref, out: {
                    "with": ref, "argv": [], "exit_status": 0, "output": "identical\n"}) as compare:
            try:
                result = b.replay("sha256:" + "ab" * 32)
            finally:
                rm.assert_called_once_with("yacoin-replay-%s-replay" % run)
                self.compared = compare.call_count
                self.rec = request.record["replay"]
        return result, compare.call_count

    def test_exit_status_and_report_status(self):
        for run, code, status, outcome, comparisons, detail in (
                ("r1", 0, "complete", "identical", 2,
                 "the replay is identical to the reference digest and to master's report"),
                ("r2", 0, "incomplete", "incomplete-other", 0,
                 "the replay ended with exit status 0 and a report of status incomplete"),
                ("r3", 1, "complete", "incomplete-other", 0,
                 "the replay ended with exit status 1 and a report of status complete"),
                ("r4", 3, None, "incomplete-other", 0, None)):
            with self.subTest(code=code, status=status):
                result, called = self.replay(run, code, status)
                self.assertEqual((result.outcome, called), (outcome, comparisons))
                # The number the node logged, not the one it was given.
                self.assertEqual((self.rec["node_cpus"], self.rec["node_hash_threads"]), (2, 5 if status else None))
                if detail is None:
                    self.assertTrue(result.detail.startswith("the replay ended with exit status 3 and no report"),
                                    result.detail)
                else:
                    self.assertEqual(result.detail, detail)

    def test_reference_checked_again(self):
        def flip(rel):
            def change(ref):
                with open(os.path.join(ref, rel), "r+b") as f:
                    data = f.read()
                    f.seek(len(data) - 1)
                    f.write(bytes([data[-1] ^ 1]))
            return change

        def remove(rel):
            return lambda ref: os.remove(os.path.join(ref, rel))

        def add(rel):
            return lambda ref: open(os.path.join(ref, rel), "wb").close()

        n = 0
        for code, status, change, reason in (
                (0, "complete", flip("blocks/blk00000.dat"), "blocks/blk00000.dat does not match SHA256SUMS"),
                (0, "complete", remove("digest/heights.tsv.gz"), "digest/heights.tsv.gz is missing"),
                (0, "complete", add("blocks/blk00001.dat"), "blocks/blk00001.dat is not listed in SHA256SUMS"),
                (0, "complete", flip("SHA256SUMS"), "SHA256SUMS has SHA-256 "),
                (1, "incomplete", flip("blocks/blk00000.dat"), "blocks/blk00000.dat does not match SHA256SUMS")):
            n += 1
            with self.subTest(code=code, reason=reason):
                with self.assertRaises(prconfig.Refused) as cm:
                    self.replay("c%d" % n, code, status, change)
                self.assertTrue(str(cm.exception).startswith("after the replay: reference: " + reason),
                                str(cm.exception))
                self.assertEqual(self.compared, 0)

    def test_reference_not_checked_without_comparisons(self):
        def change(ref):
            os.remove(os.path.join(ref, "blocks", "blk00000.dat"))

        for run, code, status in (("n1", 3, None), ("n2", 0, "incomplete"), ("n3", 1, "complete")):
            with self.subTest(code=code, status=status), \
                    unittest.mock.patch.object(prconfig, "check_reference") as check:
                result, called = self.replay(run, code, status, change)
                self.assertEqual((result.outcome, called), ("incomplete-other", 0))
                check.assert_not_called()


# The stand-in of replay.py in WatchTest: writes the report files into
# argv[1] (report.json last), then sleeps argv[2] seconds; argv[3] is the
# container's name, as in replay.py's command line.
CHILD = """import json, os, sys, time
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
for name, data in (("heights.tsv.gz", "h"), ("failures.tsv", "f"), ("report.json", json.dumps({"status": "complete"}))):
    with open(os.path.join(out, name), "w") as f:
        f.write(data)
time.sleep(float(sys.argv[2]))
"""
FLOOR = 10 ** 9


class WatchTest(ReferenceDirTest):
    """Build.replay with a Python child in place of replay.py, a fake
    reading of the free space and the container removal spied; the
    comparisons are stubbed."""

    def setUp(self):
        super().setUp()
        # Unique on the host: the removal looks for the name in every process.
        self.run_name = os.path.basename(self.tmp) + "-w"
        self.run_dir = self.path(self.run_name)
        os.makedirs(self.run_dir)
        self.name = "yacoin-replay-%s-replay" % self.run_name
        self.report = os.path.join(self.run_dir, "replay", "out", "report.json")
        self.events, self.paths, self.helpers = [], [], []
        self.addCleanup(self.end_helpers)

    def end_helpers(self):
        for h in self.helpers:
            if h.poll() is None:
                h.kill()
                h.wait()

    def helper(self):
        """A process whose command line holds the container's name."""
        h = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)", self.name])
        self.helpers.append(h)
        return h

    def replay(self, readings, interval=0.05, seconds=30.0, rm=None):
        """The result of Build.replay and the replay step's entry; readings
        is a function of the reading's number (from 1) giving the bytes free
        or raising."""
        config = collections.namedtuple("C", "container_runtime container_command reference_dir reference_sums_sha256 "
                                        "state_dir free_space_floor_gb node_cpus node_hash_threads")(
            "docker", ["/usr/bin/docker"], self.path("ref"), self.reference(), self.path("state"), FLOOR // 10 ** 9,
            2, 3)
        request = collections.namedtuple("R", "run_dir config head record")(self.run_dir, config, HEAD, {"steps": []})

        def free_space(path):
            self.paths.append(path)
            return readings(len(self.paths))

        b = build.Build(request, interval=interval, free_space=free_space)
        os.makedirs(b.logs)

        def remove(name):
            self.events.append(("rm", name))
            if rm:
                rm(len([e for e in self.events if e[0] == "rm"]))
            return 0

        real_sleep, real_naming = time.sleep, build.naming

        def sleep(seconds):
            if seconds >= 1:
                self.events.append(("sleep", seconds))
            else:
                real_sleep(seconds)

        def naming(name):
            found = real_naming(name)
            self.events.append(("scan", found))
            return found

        argv = [sys.executable, "-I", "-c", CHILD, os.path.join(self.run_dir, "replay", "out"), str(seconds), self.name]
        self.start = time.monotonic()
        with unittest.mock.patch.object(build, "replay_argv", return_value=argv), \
                unittest.mock.patch.object(b, "remove_container", side_effect=remove), \
                unittest.mock.patch.object(build.time, "sleep", side_effect=sleep), \
                unittest.mock.patch.object(build, "naming", side_effect=naming), \
                unittest.mock.patch.object(b, "compare", side_effect=lambda ref, out: {
                    "with": ref, "argv": [], "exit_status": 0, "output": "identical\n"}) as compare:
            try:
                result = b.replay("sha256:" + "ab" * 32)
            finally:
                self.seconds = time.monotonic() - self.start
                self.compared = compare.call_count
                self.rec = request.record
        return result, request.record["steps"][-1]

    def assert_stopped(self, result, entry, detail):
        self.assertEqual((result.outcome, result.kind, result.commit), ("incomplete-other", None, HEAD))
        self.assertEqual(result.detail, detail)
        self.assertEqual(self.compared, 0)
        self.assertEqual(self.rec["replay"], {"report": None, "comparisons": [], "node_cpus": 2,
                                              "node_hash_threads": None})
        self.assertEqual(entry["exit_status"], -9)
        self.assertLess(self.seconds, 20)
        self.assertEqual(build.naming(self.name), [])
        self.assertEqual(self.events[-1], ("rm", self.name))

    def test_at_or_above_the_floor(self):
        for free in (FLOOR, 2 * FLOOR):
            with self.subTest(free=free):
                self.paths = []
                shutil.rmtree(self.run_dir)
                os.makedirs(self.run_dir)
                result, entry = self.replay(lambda n: free, seconds=0.5)
                self.assertEqual(result.outcome, "identical")
                self.assertEqual(self.compared, 2)
                self.assertEqual(entry["exit_status"], 0)
                self.assertGreaterEqual(entry["free_space"]["readings"], 3)
                self.assertEqual(entry["free_space"], {"floor_bytes": FLOOR, "interval_seconds": 0.05,
                                                       "readings": len(self.paths), "lowest_bytes": free,
                                                       "stopped": None})
                self.assertEqual(set(self.paths), {self.path("state")})

    def test_below_the_floor(self):
        for k in (1, 3):
            with self.subTest(k=k):
                self.paths, self.events = [], []
                shutil.rmtree(self.run_dir)
                os.makedirs(self.run_dir)
                result, entry = self.replay(lambda n: 2 * FLOOR if n < k else FLOOR - 1)
                self.assert_stopped(result, entry, "stopped: free space below the floor: %d bytes, the floor %d bytes"
                                    % (FLOOR - 1, FLOOR))
                stopped = entry["free_space"].pop("stopped")
                self.assertEqual(entry["free_space"], {"floor_bytes": FLOOR, "interval_seconds": 0.05, "readings": k,
                                                       "lowest_bytes": FLOOR - 1})
                self.assertEqual((stopped["bytes"], stopped["processes_left"], stopped["rm_exit_statuses"]),
                                 (FLOOR - 1, [], [0, 0]))
                self.assertLess(stopped["seconds"], 20)

    def test_report_written_then_stopped(self):
        result, entry = self.replay(lambda n: FLOOR - 1 if os.path.exists(self.report) else FLOOR)
        self.assertTrue(os.path.exists(self.report))
        self.assert_stopped(result, entry, "stopped: free space below the floor: %d bytes, the floor %d bytes"
                            % (FLOOR - 1, FLOOR))

    def test_reading_after_the_end(self):
        result, entry = self.replay(lambda n: FLOOR if n == 1 else FLOOR - 1, interval=30, seconds=0)
        self.assertEqual((result.outcome, self.compared, entry["exit_status"]), ("incomplete-other", 0, 0))
        self.assertTrue(result.detail.startswith("stopped: free space below the floor: "), result.detail)
        self.assertEqual(entry["free_space"]["readings"], 2)
        self.assertEqual(self.rec["replay"], {"report": None, "comparisons": [], "node_cpus": 2,
                                              "node_hash_threads": None})

    def test_reading_fails(self):
        def readings(n):
            raise OSError(errno.EIO, os.strerror(errno.EIO))

        result, entry = self.replay(readings)
        self.assert_stopped(result, entry, "stopped: the free space cannot be read: " + os.strerror(errno.EIO))
        self.assertEqual((entry["free_space"]["stopped"]["bytes"], entry["free_space"]["readings"]), (None, 0))

    def test_removed_until_no_process_names_the_container(self):
        h = self.helper()

        def rm(n):
            if n == 2:
                h.kill()
                h.wait()

        result, entry = self.replay(lambda n: FLOOR - 1, rm=rm)
        self.assert_stopped(result, entry, "stopped: free space below the floor: %d bytes, the floor %d bytes"
                            % (FLOOR - 1, FLOOR))
        self.assertEqual(entry["free_space"]["stopped"]["processes_left"], [])
        self.assertEqual(entry["free_space"]["stopped"]["rm_exit_statuses"], [0, 0, 0])
        scans = [i for i, e in enumerate(self.events) if e[0] == "scan"]
        self.assertEqual(self.events[scans[0]], ("scan", [h.pid]))
        self.assertEqual(self.events[scans[-1]], ("scan", []))
        # The last scan finds none: a second later one last rm -f.
        self.assertEqual(self.events[scans[-1] + 1:scans[-1] + 3], [("sleep", 1), ("rm", self.name)])

    def test_processes_left(self):
        h = self.helper()
        with unittest.mock.patch.object(build, "STOP_SECONDS", 0):
            result, entry = self.replay(lambda n: FLOOR - 1)
        self.assertEqual(entry["free_space"]["stopped"]["processes_left"], [h.pid])
        self.assertEqual(result.detail, "stopped: free space below the floor: %d bytes, the floor %d bytes; processes "
                         "still naming the container: [%d]" % (FLOOR - 1, FLOOR, h.pid))

    def test_exception_during_the_step(self):
        h = self.helper()

        def readings(n):
            if n == 2:
                raise SystemExit(143)
            return FLOOR

        def rm(n):
            if n == 2:
                h.kill()
                h.wait()

        with self.assertRaises(SystemExit):
            self.replay(readings, rm=rm)
        entry = self.rec["steps"][-1]
        self.assertEqual(entry["exit_status"], None)
        self.assertLess(self.seconds, 20)
        self.assertEqual(build.naming(self.name), [])
        self.assertEqual(entry["stop"], {"rm_exit_statuses": [0, 0, 0], "processes_left": []})
        scans = [i for i, e in enumerate(self.events) if e[0] == "scan"]
        self.assertEqual(self.events[scans[-1] + 1:], [("sleep", 1), ("rm", self.name)])

    def test_step_without_watch(self):
        config = collections.namedtuple("C", "state_dir free_space_floor_gb")(self.path("state"), 1)
        request = collections.namedtuple("R", "run_dir config record")(self.run_dir, config, {"steps": []})
        b = build.Build(request, free_space=unittest.mock.Mock(side_effect=AssertionError))
        os.makedirs(b.logs)
        self.assertEqual(b.step("versions", [sys.executable, "-I", "-c", "pass"]), (0, None))
        self.assertNotIn("free_space", request.record["steps"][0])

    def test_defaults(self):
        self.assertGreater(build.WATCH_INTERVAL, 0)
        self.assertLessEqual(build.WATCH_INTERVAL, 5)
        backend = build.Backend()
        self.assertEqual((backend.interval, backend.free_space), (build.WATCH_INTERVAL, build.free_space))
        usage = collections.namedtuple("U", "total used free")(3, 2, 1234)
        with unittest.mock.patch.object(build.shutil, "disk_usage", return_value=usage) as disk_usage:
            self.assertEqual(build.free_space("/some/state"), 1234)
        disk_usage.assert_called_once_with("/some/state")
        fake = unittest.mock.Mock()
        with unittest.mock.patch.object(build, "Build") as b:
            build.Backend(["--regtest"], ["-x"], interval=0.5, free_space=fake).run("request")
        b.assert_called_once_with("request", ["--regtest"], ["-x"], 0.5, fake)


class RemoveContainerTest(TempDirTest):
    def test_exit_status(self):
        """Build.remove_container's result: the exit status of rm -f, None
        when the command cannot run or does not end in time."""
        command = self.write("runtime", "#!/bin/sh\n[ \"$1 $2 $3\" = \"rm -f name\" ] || exit 9\n"
                             "[ -e %s ] && sleep 5\nexit 7\n" % self.path("slow"), 0o700)
        b = build.Build.__new__(build.Build)
        for argv, slow, want in (([command], False, 7), ([self.path("missing")], False, None), ([command], True, None)):
            with self.subTest(argv=argv, slow=slow):
                if slow:
                    self.write("slow", "")
                b.r = collections.namedtuple("R", "config")(
                    collections.namedtuple("C", "container_command")(argv))
                with unittest.mock.patch.object(build, "RM_TIMEOUT", 0.5):
                    self.assertEqual(b.remove_container("name"), want)


class ReplayReportTest(TempDirTest):
    def report(self):
        """Build.replay_report of the replay directory replay/ under the temporary directory."""
        b = build.Build.__new__(build.Build)
        return b.replay_report(self.path("replay"))

    def files(self, directory):
        self.write(os.path.join(directory, "report.json"), json.dumps({"status": "complete"}))
        self.write(os.path.join(directory, "heights.tsv.gz"), b"heights")
        self.write(os.path.join(directory, "failures.tsv"), b"failures")

    def test_valid(self):
        os.makedirs(self.path("replay"))
        self.assertIsNone(self.report())
        self.files("replay/out")
        self.assertEqual(self.report(), {"status": "complete"})

    def test_out_not_a_directory(self):
        self.files("elsewhere")
        os.makedirs(self.path("replay"))
        os.symlink(self.path("elsewhere"), self.path("replay", "out"))
        self.assertIsNone(self.report())
        os.remove(self.path("replay", "out"))
        self.write("replay/out", b"a file")
        self.assertIsNone(self.report())

    def test_replay_directory_through_a_symlink(self):
        self.files("real/out")
        os.symlink(self.path("real"), self.path("replay"))
        self.assertEqual(self.report(), {"status": "complete"})
        os.makedirs(self.path("inner"))
        shutil.rmtree(self.path("real", "out"))
        self.files("inner/out")
        os.symlink(self.path("inner", "out"), self.path("real", "out"))
        self.assertIsNone(self.report())

    def test_report_files(self):
        self.files("replay/out")
        os.remove(self.path("replay", "out", "report.json"))
        self.write("elsewhere.json", json.dumps({"status": "complete"}))
        os.symlink(self.path("elsewhere.json"), self.path("replay", "out", "report.json"))
        self.assertIsNone(self.report())
        os.remove(self.path("replay", "out", "report.json"))
        for name in ("heights.tsv.gz", "failures.tsv"):
            self.files("replay/out")
            self.assertEqual(self.report(), {"status": "complete"})
            os.remove(self.path("replay", "out", name))
            self.assertIsNone(self.report())
        self.files("replay/out")
        for data in ("[]", "{", '"complete"'):
            self.write("replay/out/report.json", data)
            self.assertIsNone(self.report())
        self.write("replay/out/report.json", "{}")
        self.assertEqual(self.report(), {})


def start_signals(ignored=()):
    """A preexec_fn: the stop signals ignored or at their default action."""
    def setup():
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN if s in ignored else signal.SIG_DFL)
    return setup


class SignalTest(unittest.TestCase):
    CODE = ("import os, signal, sys, time\nsys.path.insert(0, sys.argv[1])\nfrom replaylib import pr\n"
            "pr.handle_signals()\ntry:\n    for name in sys.argv[2:]:\n"
            "        os.kill(os.getpid(), getattr(signal, name))\n"
            "        print('after ' + name, flush=True)\n    time.sleep(5)\n"
            "finally:\n    os.kill(os.getpid(), signal.SIGTERM)\n    os.kill(os.getpid(), signal.SIGHUP)\n"
            "    print('cleanup ran', flush=True)\n")

    def signals(self, ignored, *names):
        """(exit status, output) of the command's handlers when it is started
        with ignored and gets the signals names."""
        p = subprocess.run([sys.executable, "-I", "-c", self.CODE, replay_testutil.REPLAY_DIR] + list(names),
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=30,
                           preexec_fn=start_signals(ignored))
        return p.returncode, p.stdout

    def test_term_and_hup(self):
        self.assertEqual(self.signals((), "SIGTERM"), (143, "cleanup ran\n"))
        self.assertEqual(self.signals((), "SIGHUP"), (129, "cleanup ran\n"))

    def test_ignored_signal_stays_ignored(self):
        self.assertEqual(self.signals([signal.SIGHUP], "SIGHUP", "SIGTERM"), (143, "after SIGHUP\ncleanup ran\n"))
        self.assertEqual(self.signals([signal.SIGTERM], "SIGTERM", "SIGHUP"), (129, "after SIGTERM\ncleanup ran\n"))


# In place of git, the container command and replay.py: appends its session
# ID to the file %(sids)r and exits 0.
SID_PROGRAM = """#!%(python)s -I
import os
with open(%(sids)r, "a") as f:
    f.write("%%d\\n" %% os.getsid(0))
"""

# Runs Build.step (argv[1]: contrib/replay, argv[2]: the log directory) with
# a program that catches SIGHUP and exits 2 on it, creates argv[2]/started
# and exits 0 once argv[2]/go exists.
STEP_CHILD = """import collections, sys
sys.path.insert(0, sys.argv[1])
from replaylib import build
b = build.Build(collections.namedtuple("R", "run_dir record")(sys.argv[2], {"steps": []}))
b.logs = sys.argv[2]
print(b.step("make", [sys.executable, "-I", "-c", '''import os, signal, sys, time
signal.signal(signal.SIGHUP, lambda *a: sys.exit(2))
open(os.path.join(sys.argv[1], "started"), "w").close()
end = time.time() + 30
while not os.path.exists(os.path.join(sys.argv[1], "go")) and time.time() < end:
    time.sleep(0.05)
''', sys.argv[2]]))
"""

# Starts a program that locks the file argv[1], writes its process ID into
# the file argv[2] and sleeps, and waits for it.
CHILD_OF_STEP = """import subprocess, sys
subprocess.call([sys.executable, "-I", "-c", '''import fcntl, os, sys, time
lock = open(sys.argv[1], "w")
fcntl.flock(lock, fcntl.LOCK_EX)
with open(sys.argv[2] + ".tmp", "w") as f:
    f.write(str(os.getpid()))
os.rename(sys.argv[2] + ".tmp", sys.argv[2])
time.sleep(60)
'''] + sys.argv[1:])
"""


class SessionTest(ReferenceDirTest):
    """The programs the command starts run in sessions of their own."""

    def test_every_program_in_another_session(self):
        sids = self.path("sids")
        text = SID_PROGRAM % {"python": sys.executable, "sids": sids}
        program = self.write("bin/git", text, 0o700)
        self.write("harness/replay.py", text)
        config = collections.namedtuple("C", "container_command reference_dir free_space_floor_gb state_dir")(
            [program], self.path("ref"), 0, self.tmp)
        b = build.Build(collections.namedtuple("R", "run_dir config record")(self.tmp, config, {"steps": []}))
        b.logs = self.tmp
        with unittest.mock.patch.dict(os.environ, PATH=self.path("bin")), \
                unittest.mock.patch.object(build, "HARNESS", self.path("harness")):
            for name, start in (("step", lambda: b.step("make", [program])),
                                ("replay", lambda: b.step("replay", [program], watch=True)),
                                ("comparison", lambda: b.compare("digest", self.tmp)),
                                ("removal", lambda: b.remove_container("name")),
                                ("git of the checkout", lambda: b.git("init")),
                                ("git of the mirror", lambda: pr.git(self.tmp, "init")),
                                ("git of the command", pr.command_identity)):
                with self.subTest(name=name):
                    start()
                    with open(sids) as f:
                        got = f.read().split()
                    os.remove(sids)
                    self.assertEqual(len(got), 2 if start is pr.command_identity else 1)
                    self.assertNotIn(str(os.getsid(0)), got)

    def test_hang_up_of_the_process_group_does_not_reach_a_step(self):
        p = subprocess.Popen([sys.executable, "-I", "-c", STEP_CHILD, replay_testutil.REPLAY_DIR, self.tmp],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                             start_new_session=True, preexec_fn=start_signals([signal.SIGHUP]))
        try:
            deadline = time.monotonic() + 30
            while not os.path.exists(self.path("started")) and p.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            os.killpg(p.pid, signal.SIGHUP)
        finally:
            self.write("go", "")
            out, err = p.communicate(timeout=60)
        self.assertEqual((p.returncode, out), (0, "(0, None)\n"), err)

    def test_stop_ends_the_processes_of_a_step(self):
        lock, started = self.path("lock"), self.path("started")
        config = collections.namedtuple("C", "free_space_floor_gb state_dir")(1, self.tmp)
        b = build.Build(collections.namedtuple("R", "run_dir config record")(self.tmp, config, {"steps": []}),
                        interval=0.05, free_space=lambda path: 0 if os.path.exists(started) else 2 ** 62)
        b.logs = self.tmp
        code, stopped = b.step("make", [sys.executable, "-I", "-c", CHILD_OF_STEP, lock, started],
                               check=False, watch=True)
        self.assertEqual((code, stopped["bytes"]), (-signal.SIGKILL, 0))
        # The child held the lock until it ended.
        deadline = time.monotonic() + 10
        with open(lock) as f:
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > deadline:
                        with open(started) as pid:
                            os.kill(int(pid.read()), signal.SIGKILL)
                        self.fail("the step's child is still running")
                    time.sleep(0.05)


class RemoveTreeTest(TempDirTest):
    def test_read_only_directories(self):
        self.write("tree/a/file", b"x")
        self.write("tree/a/b/c/file", b"y", 0o400)
        os.symlink(self.path("outside"), self.path("tree", "a", "link"))
        self.write("outside/kept", b"z")
        mode = os.stat(self.path("outside")).st_mode
        self.write("tree/none/x/file", b"w")
        self.write("tree/read/x/file", b"v")
        for d, bits in (("tree/a/b/c", 0o555), ("tree/a/b", 0o555), ("tree/a", 0o555), ("tree/none", 0),
                        ("tree/read", 0o400)):
            os.chmod(self.path(d), bits)
        pr.remove_tree(self.path("tree"))
        self.assertFalse(os.path.lexists(self.path("tree")))
        self.assertTrue(os.path.exists(self.path("outside", "kept")))
        self.assertEqual(os.stat(self.path("outside")).st_mode, mode)

    @unittest.skipIf(os.geteuid() == 0, "root reads and removes a directory without permissions")
    def test_access_stays_denied(self):
        self.write("tree/closed/file", b"x")
        os.chmod(self.path("tree", "closed"), 0)
        self.addCleanup(os.chmod, self.path("tree", "closed"), 0o700)
        with unittest.mock.patch("os.chmod"):
            with self.assertRaises(PermissionError):
                pr.remove_tree(self.path("tree"))


def current_umask():
    mask = os.umask(0o077)
    os.umask(mask)
    return mask


def writable_by_others(top):
    """(path relative to top, mode) of the first entry under top, top
    included, that group or others can write, or None."""
    for root, dirs, files in os.walk(top):
        dirs.sort()
        for path in [root] + [os.path.join(root, n) for n in sorted(dirs + files)]:
            mode = os.lstat(path).st_mode
            if mode & 0o022:
                return os.path.relpath(path, top), oct(mode & 0o7777)
    return None


class MainTest(TempDirTest):
    """pr.main on the state folder STATE, with the caller's umask and
    signal handlers restored afterwards."""

    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, current_umask())
        for s in (signal.SIGTERM, signal.SIGHUP):
            self.addCleanup(signal.signal, s, signal.getsignal(s))
        self.state = self.path("state")
        os.mkdir(self.state, 0o700)
        values = dict(path=self.path("config.json"), reference_dir=self.path("reference"),
                      reference_sums_sha256="c3" * 32, state_dir=self.state, free_space_floor_gb=1,
                      token_file=self.path("token"), container_runtime="docker", container_command=["/bin/true"],
                      api_url="http://127.0.0.1:1", git_remote=self.path("remote.git"), node_cpus=4,
                      node_hash_threads=None, token=TOKEN)
        self.config = prconfig.Config(**values)

    def main(self, backend=None):
        err = io.StringIO()
        with unittest.mock.patch("sys.stderr", err):
            code = pr.main(7, backend, self.config, sleep=lambda s: None, timeout=1)
        return code, err.getvalue()


class UmaskTest(MainTest):
    def test_during_and_after(self):
        seen = []

        def start(run):
            seen.append(current_umask())
            raise PermissionError(13, "denied")

        with unittest.mock.patch.object(pr.Run, "start", start):
            for caller, during in ((0o002, 0o022), (0o000, 0o022), (0o027, 0o027), (0o077, 0o077)):
                os.umask(caller)
                code, err = self.main()
                self.assertEqual((code, oct(seen[-1]), oct(current_umask())), (2, oct(during), oct(caller)))
                self.assertIn("cannot write the report", err)

    def test_restored_after_a_signal(self):
        def go(run):
            raise SystemExit(143)

        os.umask(0o002)
        with unittest.mock.patch.object(pr.Run, "go", go):
            with self.assertRaises(SystemExit):
                self.main()
        self.assertEqual(oct(current_umask()), oct(0o002))

    def test_created_under_umask_002(self):
        """What the command creates in a new state folder: the run slot, the
        run directory and its report, the git mirror and the list of
        replayed programs."""
        data = b"a program"
        program = self.write("program", data)

        def go(run):
            state = run.config.state_dir
            run.rep["slot"], slot = prconfig.take_slot(state)
            slot.close()
            pr.git(run.git_dir, "init", "-q", "--bare", run.git_dir)
            return 0 if programs.append(state, "c3" * 32, program, {
                "sha256": sha(data), "commit": HEAD, "kind": "full replay", "result": "identical",
                "report": run.report_path}) == "appended" else 1

        os.umask(0o002)
        with unittest.mock.patch.object(pr.Run, "go", go):
            code, err = self.main()
        self.assertEqual(code, 0, err)
        runs = os.listdir(self.path("state", "runs"))
        self.assertEqual(len(runs), 1)
        for rel in ("slots/1.lock", "slots/programs.lock", "git/HEAD", "git/refs/heads",
                    "programs/%s/list.jsonl" % ("c3" * 32), "runs/%s/report.json" % runs[0]):
            self.assertTrue(os.path.lexists(self.path("state", rel)), rel)
        self.assertIsNone(writable_by_others(self.state))
        self.assertEqual(oct(current_umask()), oct(0o002))


class StateFolderTest(TempDirTest):
    """The check of the state folder STATE on a tree as runs leave it:
    directories 0700 and 0755, files 0600 and 0644, a git mirror."""

    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0o022))
        self.state = self.path("state")
        os.mkdir(self.state, 0o700)

    def tree(self):
        for rel, mode in (("slots", 0o700), ("runs", 0o755), ("runs/r1", 0o755), ("programs", 0o700),
                          ("programs/" + "c3" * 32, 0o700)):
            os.mkdir(os.path.join(self.state, rel), mode)
        for rel, mode in (("slots/1.lock", 0o644), ("slots/git.lock", 0o600), ("runs/r1/report.json", 0o644),
                          ("programs/%s/list.jsonl" % ("c3" * 32), 0o600)):
            self.write(os.path.join("state", rel), "", mode)
        git_dir = os.path.join(self.state, "git")
        pr.git(git_dir, "init", "-q", "--bare", git_dir)

    def refused(self, rel, why, state=None):
        """The check of state (STATE by default) refuses the entry rel, or
        the folder itself for ".", with why."""
        state = state or self.state
        with self.assertRaises(prconfig.Refused) as cm:
            prconfig.check_state_dir(state)
        what = "the state folder " + state if rel == "." else "state folder: " + rel
        self.assertEqual(str(cm.exception), "%s %s" % (what, why))

    def test_accepted(self):
        prconfig.check_state_dir(self.state)
        self.tree()
        prconfig.check_state_dir(self.state)
        # What lies below runs/ is not checked.
        os.chmod(self.path("state", "runs", "r1", "report.json"), 0o666)
        os.chmod(self.path("state", "runs", "r1"), 0o777)
        prconfig.check_state_dir(self.state)

    def test_writable_by_group_or_others(self):
        self.tree()
        for rel, mode in (("slots", 0o770), ("runs", 0o757), ("git", 0o775), ("git/refs", 0o775),
                          ("programs", 0o770), ("slots/1.lock", 0o666), (".", 0o720)):
            with self.subTest(rel=rel):
                path = os.path.join(self.state, rel)
                kept = os.stat(path).st_mode & 0o7777
                os.chmod(path, mode)
                self.refused(rel, "is writable by group or others")
                os.chmod(path, kept)
        prconfig.check_state_dir(self.state)

    def test_not_a_regular_file_or_directory(self):
        self.tree()
        os.mkdir(self.path("elsewhere"), 0o700)
        os.rename(self.path("state", "slots"), self.path("elsewhere", "slots"))
        os.symlink(self.path("elsewhere", "slots"), self.path("state", "slots"))
        self.refused("slots", "is not a regular file or directory")
        os.unlink(self.path("state", "slots"))
        os.mkfifo(self.path("state", "pipe"), 0o600)
        self.refused("pipe", "is not a regular file or directory")
        os.unlink(self.path("state", "pipe"))
        os.symlink(self.state, self.path("link"))
        self.refused(".", "is not a regular file or directory", state=self.path("link"))

    def test_owned_by_another_account(self):
        self.tree()
        with unittest.mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            self.refused(".", "is owned by another account")
        if os.geteuid() != 0:
            self.skipTest("needs root to make a folder owned by another account")
        os.chown(self.path("state", "programs"), 65534, 65534)
        self.refused("programs", "is owned by another account")

    def test_entry_gone_during_the_check(self):
        self.tree()
        os.chmod(self.path("state", "slots"), 0o770)
        real_lstat, real_listdir = os.lstat, os.listdir

        def lstat(path, *args, **kwargs):
            if path == os.path.join(self.state, "slots"):
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
            return real_lstat(path, *args, **kwargs)

        with unittest.mock.patch("os.lstat", lstat):
            prconfig.check_state_dir(self.state)
        os.chmod(self.path("state", "slots"), 0o700)
        os.chmod(self.path("state", "git", "refs"), 0o775)

        def listdir(path):
            if path == os.path.join(self.state, "git"):
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
            return real_listdir(path)

        with unittest.mock.patch("os.listdir", listdir):
            prconfig.check_state_dir(self.state)

    def test_folder_that_cannot_be_listed(self):
        self.tree()
        real_listdir = os.listdir

        def listdir(path):
            if path == os.path.join(self.state, "git", "refs"):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_listdir(path)

        with unittest.mock.patch("os.listdir", listdir):
            self.refused("git/refs", "cannot be listed: Permission denied")

    def test_entry_that_cannot_be_read(self):
        self.tree()
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            if path == os.path.join(self.state, "git", "refs"):
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_lstat(path, *args, **kwargs)

        with unittest.mock.patch("os.lstat", lstat):
            self.refused("git/refs", "cannot be read: Permission denied")


class StateFolderAtStartTest(MainTest):
    def test_refused_before_the_run(self):
        os.mkdir(self.path("state", "runs"))
        os.chmod(self.path("state", "runs"), 0o775)
        backend = unittest.mock.Mock(side_effect=AssertionError("backend called"))
        client = unittest.mock.Mock(side_effect=AssertionError("client made"))
        os.umask(0o027)
        with unittest.mock.patch("replaylib.github.Client", client):
            code, err = self.main(backend)
        self.assertEqual(code, 2)
        self.assertEqual(err, "replay-pr: refused: state folder: runs is writable by group or others\n")
        self.assertEqual(os.listdir(self.path("state", "runs")), [])
        self.assertEqual((backend.mock_calls, client.mock_calls), ([], []))
        self.assertEqual(oct(current_umask()), oct(0o027))


class PathspecTest(unittest.TestCase):
    def test_literal(self):
        words = shlex.split(PRODUCT_TREE_COMMAND.replace("\\\n", " "))
        self.assertEqual(words[:5], ["git", "diff", "--stat", "<replayed>", "<head>"])
        self.assertEqual(words[5], "--")
        self.assertEqual(pr.PRODUCT_PATHSPEC, words[6:])


class ArgsTest(unittest.TestCase):
    def test_number(self):
        self.assertEqual(pr.parse_args(["187"]), 187)
        self.assertEqual(pr.parse_args(["9999999"]), 9999999)
        for bad in ([], ["0"], ["-1"], ["+5"], ["07"], ["1e3"], ["10000000"], ["1", "2"], ["--x", "1"], ["abc"]):
            with self.assertRaises(SystemExit, msg=bad) as cm:
                with open(os.devnull, "w") as devnull:
                    old, sys.stderr = sys.stderr, devnull
                    try:
                        pr.parse_args(bad)
                    finally:
                        sys.stderr = old
            self.assertEqual(cm.exception.code, 2)


class IdentityTest(TempDirTest):
    def test_digest(self):
        self.write("cmd/a.py", b"one")
        self.write("cmd/lib/b.py", b"two")
        self.write("cmd/lib/__pycache__/b.pyc", b"cache")
        d1 = pr.files_digest(self.path("cmd"))
        self.write("cmd/lib/__pycache__/b.pyc", b"other cache")
        self.assertEqual(pr.files_digest(self.path("cmd")), d1)
        os.rename(self.path("cmd", "lib", "b.py"), self.path("cmd", "lib", "c.py"))
        d2 = pr.files_digest(self.path("cmd"))
        self.assertNotEqual(d2, d1)
        self.write("cmd/lib/c.py", b"twO")
        self.assertNotEqual(pr.files_digest(self.path("cmd")), d2)
        self.assertEqual(len(d1), 64)


if __name__ == "__main__":
    unittest.main()
