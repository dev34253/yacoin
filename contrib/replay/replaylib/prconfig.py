"""The configuration of the pull request replay command and its run
slots."""

import collections
import fcntl
import ipaddress
import json
import os
import re
import urllib.parse

DEFAULT_API_URL = "https://api.github.com"
DEFAULT_GIT_REMOTE = "https://github.com/dev34253/yacoin.git"
SLOTS = 2
REQUIRED = ("reference_dir", "reference_sums_sha256", "state_dir", "free_space_floor_gb", "token_file")
OPTIONAL = {"api_url": DEFAULT_API_URL, "git_remote": DEFAULT_GIT_REMOTE}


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
    ("reference_dir", lambda v: os.path.isabs(v) and os.path.isdir(v), "an absolute path of a directory"),
    ("state_dir", lambda v: os.path.isabs(v) and os.path.isdir(v) and not _shared(v),
     "an absolute path of a directory not writable by group or others"),
    ("reference_sums_sha256", lambda v: re.fullmatch("[0-9a-f]{64}", v), "64 lowercase hex digits"),
    ("token_file", lambda v: os.path.isabs(v) and os.path.isfile(v) and not _shared(v, 0o077),
     "an absolute path of a file without permissions for group or others"),
    ("api_url", lambda v: v == DEFAULT_API_URL or is_loopback_http(v),
     DEFAULT_API_URL + " or http:// with a loopback IP address"),
    ("git_remote", _remote, "an https:// URL without user, query or fragment, or an absolute path"))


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
    if type(out["free_space_floor_gb"]) is not int or not 1 <= out["free_space_floor_gb"] <= 1000000:
        fail("free_space_floor_gb must be an integer from 1 to 1000000")
    try:
        with open(out["token_file"], "rb") as f:
            token = f.read()
    except OSError as e:
        fail("token_file: cannot read: %s" % e.strerror)
    token = token[:-1] if token.endswith(b"\n") else token
    if not re.fullmatch(rb"[\x21-\x7e]{1,255}", token):
        fail("token_file must hold one token of 1 to 255 visible ASCII characters")
    return Config(path=path, token=token.decode(), **out)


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
