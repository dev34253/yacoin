"""The configuration of replay-pr.py and its checks of the machine: the state
folder, the run slots and the reference folder against its SHA256SUMS and
its layout."""

import collections
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import urllib.parse

from .compare import ExpectedFailuresError, load_expected
from .report import ReportError, load_failures
from .runner import file_sha256

DEFAULT_API_URL = "https://api.github.com"
DEFAULT_GIT_REMOTE = "https://github.com/dev34253/yacoin.git"
SLOTS = 2
REQUIRED = ("reference_dir", "reference_sums_sha256", "state_dir", "free_space_floor_gb", "token_file",
            "container_runtime", "container_command")
RUNTIMES = ("docker", "podman")
NODE_NUMBERS = ("node_cpus", "node_hash_threads")
# The defaults; None for node_hash_threads stands for the value of node_cpus.
OPTIONAL = {"api_url": DEFAULT_API_URL, "git_remote": DEFAULT_GIT_REMOTE, "node_cpus": 4, "node_hash_threads": None}
SUMS_LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")
# The files of the reference folder that the replay and the comparisons read.
LAYOUT = ("blocks/blk00000.dat", "digest/report.json", "digest/heights.tsv.gz", "master/report.json",
          "master/heights.tsv.gz", "expected-failures")


class ConfigError(Exception):
    pass


class Refused(Exception):
    pass


class Config(collections.namedtuple("Config", ("path",) + REQUIRED + tuple(OPTIONAL) + ("token",))):
    def __repr__(self):
        return "Config(%s)" % self.path

    __str__ = __repr__


def default_path(environ=None):
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_CONFIG_HOME", "")
    if not os.path.isabs(base):
        base = os.path.join(environ.get("HOME") or os.path.expanduser("~"), ".config")
    return os.path.join(base, "yacoin-replay", "config.json")


def _url(url, schemes):
    u = urllib.parse.urlsplit(url)
    u.port
    return u.scheme in schemes and "@" not in u.netloc and "?" not in url and "#" not in url and u


def is_loopback_http(url):
    """Whether url is http:// to a loopback IP address, with a port at most."""
    try:
        u = _url(url, ("http",))
        return bool(u) and ipaddress.ip_address(u.hostname or "").is_loopback and not u.path
    except ValueError:
        return False


def _remote(url):
    try:
        u = _url(url, ("https",))
        return url.startswith("/") or bool(u) and bool(u.hostname) and len(u.path) > 1
    except ValueError:
        return False


def _shared(path, bits=0o022):
    return os.stat(path).st_mode & bits


CHECKS = (
    ("reference_dir", lambda v: os.path.isabs(v) and os.path.isdir(v) and not set(":,") & set(v),
     "an absolute path of a directory without ':' or ','"),
    ("state_dir", lambda v: os.path.isabs(v) and os.path.isdir(v) and not _shared(v) and not set(":,") & set(v),
     "an absolute path of a directory not writable by group or others, without ':' or ','"),
    ("reference_sums_sha256", lambda v: re.fullmatch("[0-9a-f]{64}", v), "64 lowercase hex digits"),
    ("token_file", lambda v: os.path.isabs(v) and os.path.isfile(v) and not _shared(v, 0o077),
     "an absolute path of a file without permissions for group or others"),
    ("api_url", lambda v: v == DEFAULT_API_URL or is_loopback_http(v),
     DEFAULT_API_URL + " or http:// with a loopback IP address"),
    ("git_remote", _remote, "an https:// URL without user, query or fragment, or an absolute path"),
    ("container_runtime", lambda v: v in RUNTIMES, " or ".join(RUNTIMES)))


def _command(v):
    return (isinstance(v, list) and v and all(isinstance(w, str) and w for w in v) and os.path.isabs(v[0])
            and os.path.isfile(v[0]) and os.access(v[0], os.X_OK))


def load(path):
    """The configuration in the JSON file path; raises ConfigError."""
    def fail(msg):
        raise ConfigError("%s: %s" % (path, msg))

    try:
        if _shared(path) or _shared(os.path.dirname(path)):
            fail("the file or its directory is writable by group or others")
        with open(path) as f:
            values = json.load(f)
    except OSError as e:
        fail("cannot read: %s" % e.strerror)
    except ValueError:
        fail("not JSON")
    if not isinstance(values, dict):
        fail("not a JSON object")
    for key in sorted(set(values) - set(REQUIRED) - set(OPTIONAL)) + [k for k in REQUIRED if k not in values]:
        fail("%s key %s" % ("missing" if key in REQUIRED else "unknown", key))
    out = dict(OPTIONAL, **values)
    for key, check, what in CHECKS:
        if not isinstance(out[key], str) or not check(out[key]):
            fail("%s must be %s" % (key, what))
    if not _command(out["container_command"]):
        fail("container_command must be a list of non-empty strings whose first is the absolute path of an "
             "executable file")
    if type(out["free_space_floor_gb"]) is not int or not 1 <= out["free_space_floor_gb"] <= 1000000:
        fail("free_space_floor_gb must be an integer from 1 to 1000000")
    cpus = os.cpu_count() or 1
    for key in NODE_NUMBERS:
        if key in values and (type(values[key]) is not int or not 1 <= values[key] <= cpus):
            fail("%s must be an integer from 1 to %d, the number of this machine's CPUs" % (key, cpus))
    if out["node_hash_threads"] is None:
        out["node_hash_threads"] = out["node_cpus"]
    try:
        with open(out["token_file"], "rb") as f:
            token = f.read()
    except OSError as e:
        fail("token_file: cannot read: %s" % e.strerror)
    token = token[:-1] if token.endswith(b"\n") else token
    if not re.fullmatch(rb"[\x21-\x7e]{1,255}", token):
        fail("token_file must hold one token of 1 to 255 visible ASCII characters")
    return Config(path=path, token=token.decode(), **out)


def parse_sums(data):
    """{path: sha256} of the lines of a SHA256SUMS file; raises Refused."""
    try:
        lines = data.decode().split("\n")
    except UnicodeDecodeError:
        raise Refused("SHA256SUMS is not UTF-8")
    out = {}
    for n, line in enumerate(lines[:-1] if lines[-1] == "" else lines, 1):
        m = SUMS_LINE.fullmatch(line)
        if not m:
            raise Refused("SHA256SUMS line %d is malformed" % n)
        path = m.group(2)
        if os.path.isabs(path) or os.path.normpath(path) != path or ".." in path.split("/") or path in out:
            raise Refused("SHA256SUMS line %d: %s is not a plain relative path listed once" % (n, path))
        out[path] = m.group(1)
    return out


def check_reference(reference_dir, sums_sha256):
    """The verified {path: sha256} of the reference folder; raises Refused."""
    try:
        with open(os.path.join(reference_dir, "SHA256SUMS"), "rb") as f:
            data = f.read()
    except OSError as e:
        raise Refused("reference: cannot read SHA256SUMS: %s" % e.strerror)
    got = hashlib.sha256(data).hexdigest()
    if got != sums_sha256:
        raise Refused("reference: SHA256SUMS has SHA-256 %s, not the configured %s" % (got, sums_sha256))
    listed = parse_sums(data)
    for rel in LAYOUT:
        if rel not in listed:
            raise Refused("reference: %s is not listed in SHA256SUMS" % rel)

    def unreadable(e):
        raise Refused("reference: cannot read %s: %s" % (os.path.relpath(e.filename, reference_dir), e.strerror))

    for root, dirs, files in os.walk(reference_dir, onerror=unreadable):
        for name in dirs + files:
            rel = os.path.relpath(os.path.join(root, name), reference_dir)
            mode = os.lstat(os.path.join(root, name)).st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise Refused("reference: %s is not a regular file or directory" % rel)
            if stat.S_ISREG(mode) and rel != "SHA256SUMS" and rel not in listed:
                raise Refused("reference: %s is not listed in SHA256SUMS" % rel)
    for rel, digest in sorted(listed.items()):
        full = os.path.join(reference_dir, rel)
        if not os.path.lexists(full) or not stat.S_ISREG(os.lstat(full).st_mode):
            raise Refused("reference: %s is missing" % rel)
        if file_sha256(full) != digest:
            raise Refused("reference: %s does not match SHA256SUMS" % rel)
    for rel, kind in (("digest/report.json", "digest"), ("master/report.json", "run")):
        rep = stored_report(reference_dir, rel, kind)
        try:
            load_failures(os.path.dirname(os.path.join(reference_dir, rel)), rep)
        except ReportError as e:
            raise Refused("reference: %s" % str(e).replace(os.path.join(reference_dir, ""), ""))
    try:
        load_expected(os.path.join(reference_dir, "expected-failures"))
    except (ExpectedFailuresError, ValueError) as e:
        raise Refused("reference: expected-failures: %s" % e)
    return listed


def stored_report(reference_dir, rel, kind):
    """The report at rel in the reference folder; raises Refused unless it
    is a complete report of the kind."""
    try:
        with open(os.path.join(reference_dir, rel)) as f:
            rep = json.load(f)
    except (OSError, ValueError):
        rep = None
    if not isinstance(rep, dict) or (rep.get("kind"), rep.get("status")) != (kind, "complete"):
        raise Refused("reference: %s is not the report of a complete %s" % (rel, kind))
    return rep


def stored_origin(reference_dir):
    """What master's stored report names about its origin."""
    rep = stored_report(reference_dir, "master/report.json", "run")
    return {k: rep.get(k) for k in ("binary", "commit", "start_time", "end_time")}


def check_state_dir(state_dir):
    """Raises Refused unless the state folder and every entry below it,
    apart from what lies below runs/, is a directory or regular file of
    this account that group and others cannot write. Entries gone during
    the check are left out."""
    uid, pending = os.geteuid(), ["."]
    while pending:
        rel = pending.pop()
        path = os.path.join(state_dir, rel) if rel != "." else state_dir
        what = "the state folder %s" % state_dir if rel == "." else "state folder: " + rel
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            raise Refused("%s cannot be read: %s" % (what, e.strerror))
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            raise Refused("%s is not a regular file or directory" % what)
        if st.st_uid != uid:
            raise Refused("%s is owned by another account" % what)
        if st.st_mode & 0o022:
            raise Refused("%s is writable by group or others" % what)
        if stat.S_ISDIR(st.st_mode) and rel != "runs":
            try:
                names = os.listdir(path)
            except FileNotFoundError:
                continue
            except OSError as e:
                raise Refused("%s cannot be listed: %s" % (what, e.strerror))
            pending += [os.path.normpath(os.path.join(rel, n)) for n in sorted(names, reverse=True)]


def take_slot(state_dir):
    """(slot number, open lock file); the slot is held until the file is
    closed or the process ends."""
    os.makedirs(os.path.join(state_dir, "slots"), exist_ok=True)
    for n in range(1, SLOTS + 1):
        f = open(os.path.join(state_dir, "slots", "%d.lock" % n), "a")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return n, f
        except BlockingIOError:
            f.close()
    raise Refused("two runs are going: both run slots are taken")
