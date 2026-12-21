"""The run of replay-pr.py for one pull request: the guards, the inputs
from GitHub and from a git mirror in the state folder, the product-tree
difference, the build-and-replay step behind an interface, the re-check,
the status rule and the run's report."""

import argparse
import collections
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback

from . import github, prconfig
from .prconfig import Refused
from .report import utc_now
from .runner import file_sha256

PRODUCT_PATHSPEC = ["src", ":(exclude)src/test", ":(exclude)src/wallet/test", ":(exclude)src/bench",
                    ":(exclude)src/qt/test", ":(exclude)src/Makefile.test.include",
                    "configure.ac", "Makefile.am", "autogen.sh", "share/genbuild.sh", "build-aux", "depends",
                    ":(exclude,glob)depends/*.md"]
OUTCOMES = ("identical", "different", "incomplete-build", "incomplete-other")
KINDS = ("full replay",)
GIT_TIMEOUT = 600

# What the build-and-replay step gets: the pull request number, the head,
# the merge base with master (None without one), master, the git mirror,
# the run's directory, the configuration, the reference folder's verified
# {path: sha256} and a log function.
Request = collections.namedtuple("Request", "number head base master git_dir run_dir config reference log")
# What it returns: the outcome (OUTCOMES), the kind of replay (KINDS), the
# commit whose replayed program the head's program equals (None for a
# replay of the head) and a text that is printed and kept in the report.
Result = collections.namedtuple("Result", "outcome kind compared_with detail")


class Unimplemented:
    def run(self, request):
        return Result("incomplete-other", None, None, "build and replay are not implemented")


def log(msg):
    print("replay-pr: %s" % msg, file=sys.stderr, flush=True)


def say(text):
    """Prints text; once standard output is closed, it goes to /dev/null."""
    try:
        print(text, flush=True)
    except OSError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass


def invalid(result):
    """Why result is not a valid Result, or None."""
    if not isinstance(result, Result):
        return "not a Result"
    if result.outcome not in OUTCOMES:
        return "unknown outcome"
    if result.outcome != "incomplete-other" and result.kind not in KINDS:
        return "unknown kind"
    if result.compared_with is not None and not (isinstance(result.compared_with, str)
                                                 and github.SHA.fullmatch(result.compared_with)):
        return "compared_with is not a commit id"
    if not isinstance(result.detail, str):
        return "detail is not text"
    return None


def status_for(result, head):
    """(state, description) of the replay status for result, or None."""
    if invalid(result) or result.outcome == "incomplete-other":
        return None
    if result.outcome != "identical":
        return ("failure", "not identical")
    if result.compared_with:
        return ("success", "%s replaced by a program comparison with %s: identical"
                % (result.kind, result.compared_with[:8]))
    return ("success", "%s of %s: identical" % (result.kind, head[:8]))


def parse_args(argv):
    p = argparse.ArgumentParser(prog="replay-pr.py", description="Replays a pull request of %s and sets its "
                                "replay status. See README.md in contrib/replay." % github.REPOSITORY)
    p.add_argument("number", help="the pull request's number")
    args = p.parse_args(argv)
    if not re.fullmatch("[1-9][0-9]{0,6}", args.number):
        p.error("NUMBER must be a number from 1 to 9999999")
    return int(args.number)


def files_digest(directory):
    """SHA-256 over the relative path and content of every file under
    directory, without __pycache__."""
    h = hashlib.sha256()
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            full = os.path.join(root, name)
            h.update(("%s\0%s\n" % (os.path.relpath(full, directory), file_sha256(full))).encode())
    return h.hexdigest()


def command_identity():
    here = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def git(*args):
        try:
            p = subprocess.run(["git", "-C", here] + list(args), env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        return p.stdout if p.returncode == 0 else None

    commit, status = git("rev-parse", "HEAD"), git("status", "--porcelain", "--", ".")
    return {"path": here, "commit": commit.strip() if commit else None,
            "clean": None if status is None else status == "", "sha256": files_digest(here)}


def git(git_dir, *args, ok=(0,)):
    """git on the mirror, without the user's or the system's configuration."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "XDG_CONFIG_HOME"}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, HOME=git_dir, GIT_TERMINAL_PROMPT="0")
    p = subprocess.run(["git", "--git-dir", git_dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false"] + list(args),
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                       timeout=GIT_TIMEOUT)
    if p.returncode not in ok:
        raise Refused("git %s: exit status %d: %s" % (args[0], p.returncode, (p.stderr.strip().splitlines() or [""])[-1]))
    return p


class Run:
    def __init__(self, number, backend, config, sleep, timeout):
        self.number, self.backend, self.config, self.sleep = number, backend, config, sleep
        self.client = github.Client(config.api_url, config.token, sleep=sleep, timeout=timeout)
        self.git_dir = os.path.join(config.state_dir, "git")
        self.rep = {"format": 1, "number": number, "start_time": utc_now(), "end_time": None, "step": "start",
                    "config": {k: v for k, v in config._asdict().items() if k != "token"},
                    "outcome": None, "reason": None, "status": None, "exit_status": None}

    def start(self):
        runs = os.path.join(self.config.state_dir, "runs")
        os.makedirs(runs, exist_ok=True)
        self.run_dir = os.path.join(runs, "%s-%d-%d" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), self.number,
                                                        os.getpid()))
        os.mkdir(self.run_dir)
        self.report_path = os.path.join(self.run_dir, "report.json")
        self.rep["command"] = command_identity()
        self.save()

    def save(self):
        with open(self.report_path + ".tmp", "w") as f:
            json.dump(self.rep, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(self.report_path + ".tmp", self.report_path)

    def step(self, name):
        self.rep["step"] = name

    def go(self):
        rep, c, n = self.rep, self.config, self.number
        self.step("slot")
        rep["slot"], self.slot = prconfig.take_slot(c.state_dir)
        self.step("free space")
        free, floor = shutil.disk_usage(c.state_dir).free, c.free_space_floor_gb * 10 ** 9
        rep["free_space"] = {"bytes": free, "floor_bytes": floor}
        if free < floor:
            raise Refused("the free space of the state folder, %d bytes, is below the floor of %d bytes" % (free, floor))
        self.step("github")
        rep["pull"] = self.client.pull(n)
        head = rep["pull"]["head"]
        rep["check_runs"] = self.client.check_runs(head)
        before = rep["replay_status"] = self.check_replay_status(head)
        self.step("git")
        master, base = self.git_inputs(head)
        self.step("reference")
        reference = prconfig.check_reference(c.reference_dir, c.reference_sums_sha256)
        rep["reference"] = {"files": len(reference)}
        self.step("build and replay")
        result = self.build_and_replay(Request(n, head, base, master, self.git_dir, self.run_dir, c, reference, log))
        self.step("re-check")
        rep["recheck"] = self.client.pull(n)
        if rep["recheck"]["head"] != head:
            raise Refused("the head moved from %s to %s during the run" % (head, rep["recheck"]["head"]))
        self.check_replay_status(head)
        self.step("status")
        return self.set_status(result, head, before)

    def check_replay_status(self, head):
        latest = self.client.latest_replay(head)
        if github.blocks(latest):
            raise Refused("the replay status of %s is %s; a failure on a head is cleared only by hand"
                          % (head, latest["state"]))
        return latest

    def git_inputs(self, head):
        """(master, merge base) after fetching master and the pull request's
        head into the mirror; the product-tree files go into the report."""
        c, n, rep = self.config, self.number, self.rep
        with open(os.path.join(c.state_dir, "slots", "git.lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not os.path.isdir(self.git_dir):
                git(self.git_dir, "init", "-q", "--bare", self.git_dir)
            for attempt in range(github.ATTEMPTS):
                if attempt:
                    self.sleep(github.WAITS[attempt - 1])
                try:
                    git(self.git_dir, "fetch", "-q", "--no-tags", c.git_remote,
                        "+refs/heads/master:refs/remotes/origin/master", "+refs/pull/%d/head:refs/pull/%d/head" % (n, n))
                    break
                except (Refused, subprocess.TimeoutExpired) as e:
                    why = e
            else:
                raise Refused("no fetch after %d attempts: %s" % (github.ATTEMPTS, why))
            master, fetched = (git(self.git_dir, "rev-parse", "--verify", ref + "^{commit}").stdout.strip()
                               for ref in ("refs/remotes/origin/master", "refs/pull/%d/head" % n))
            rep["git"] = {"remote": c.git_remote, "master": master, "head": fetched, "merge_base": None}
            if fetched != head:
                raise Refused("the head moved: GitHub names %s, the fetched pull request %s" % (head, fetched))
            p = git(self.git_dir, "merge-base", master, head, ok=(0, 1))
            base = rep["git"]["merge_base"] = p.stdout.strip() if p.returncode == 0 else None
            rep["product_tree"] = None if base is None else [f for f in git(
                self.git_dir, "diff", "-z", "--name-only", "%s...%s" % (master, head), "--", *PRODUCT_PATHSPEC
            ).stdout.split("\0") if f]
        return master, base

    def build_and_replay(self, request):
        try:
            result = self.backend.run(request)
        except Exception as e:
            result = Result("incomplete-other", None, None, "the build-and-replay step ended with %s" % type(e).__name__)
        why = invalid(result)
        if why:
            result = Result("incomplete-other", None, None, "the build-and-replay step's result is not valid: " + why)
        self.rep["result"] = dict(result._asdict())
        self.rep["outcome"] = result.outcome
        say(result.outcome + (": " + result.detail if result.detail else ""))
        return result

    def set_status(self, result, head, before):
        code = 0 if result.outcome == "identical" else 1
        st = status_for(result, head)
        if st is None:
            self.rep["status"] = {"state": None, "description": None, "result": "none"}
            say("status: none")
            return code
        state, description = st
        self.rep["status"] = {"state": state, "description": description, "result": "posting"}
        try:
            self.client.post_status(head, state, description)
            self.rep["status"]["result"] = "set"
        except Refused as e:
            log(str(e))
            try:
                latest = self.client.latest_replay(head)
                confirmed = (latest is not None and (latest["state"], latest["description"]) == (state, description)
                             and latest["id"] != (before or {}).get("id"))
                self.rep["status"]["result"] = "confirmed" if confirmed else "not set"
            except Refused:
                self.rep["status"]["result"] = "unknown"
            if self.rep["status"]["result"] != "confirmed":
                self.rep["reason"] = "the status %s %s was %s" % (state, description, self.rep["status"]["result"])
                log(self.rep["reason"])
                return 3
        if state == "success":
            try:
                newer = self.client.newer_failure(head, (before or {}).get("id"))
            except Refused as e:
                log(str(e))
                newer = None
            if newer is not False:
                self.rep["reason"] = ("a failure was set on this head during the run" if newer else
                                      "whether a failure was set on this head during the run is unknown")
                log(self.rep["reason"])
                code = 3
        say("status: %s, %s" % (state, description))
        return code


def main(number, backend, config, *, sleep=time.sleep, timeout=github.TIMEOUT):
    """Runs the pull request number with backend as the build-and-replay
    step; returns the exit status."""
    run = Run(number, backend, config, sleep, timeout)
    try:
        run.start()
    except OSError as e:
        log("cannot write the report under %s: %s" % (config.state_dir, e.strerror))
        return 2
    log("report: %s" % run.report_path)
    code = None
    try:
        code = run.go()
    except Refused as e:
        run.rep.update(outcome="refused", reason=str(e))
        log("refused: %s" % e)
        code = 2
    except Exception as e:
        run.rep.update(outcome="error", error={"class": type(e).__name__, "frames": [
            [f.filename, f.lineno, f.name] for f in traceback.extract_tb(e.__traceback__)]})
        log("error at %s: %s" % (run.rep["step"], type(e).__name__))
        code = 4
    finally:
        if code is None:
            run.rep["outcome"] = "interrupted"
        run.rep.update(end_time=utc_now(), exit_status=code)
        try:
            run.save()
        except OSError as e:
            log("cannot write the report: %s" % e.strerror)
    return code
