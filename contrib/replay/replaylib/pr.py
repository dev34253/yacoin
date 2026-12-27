"""The run of replay-pr.py for one pull request: the guards, the inputs
from GitHub and from a git mirror in the state folder, the product-tree
difference, the build-and-replay step behind an interface, the append to
the replayed-programs list, the re-check, the status rule and the run's
report."""

import argparse
import collections
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback

from . import github, prconfig, programs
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
UNPIN_ATTEMPTS = 60

# What the build-and-replay step gets: the pull request number, the head,
# the merge base with master (None without one), master, the git mirror,
# the run's directory, the configuration, the reference folder's verified
# {path: sha256} and a log function; then the ref pinning the head, the
# report's "build" dict and the candidates of the replayed-programs list.
Request = collections.namedtuple("Request", "number head base master git_dir run_dir config reference log head_ref "
                                 "record candidates")
# What it returns: the outcome (OUTCOMES), the kind of replay (KINDS), the
# commit whose replayed program the head's program equals (None for a
# replay of the head) and a text that is printed and kept in the report;
# then the commit built (None only with incomplete-other).
Result = collections.namedtuple("Result", "outcome kind compared_with detail commit")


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


def handle_signals():
    """SIGTERM and SIGHUP end the command as SystemExit(128 + the signal),
    so its clean-up runs; a second one during it is ignored. A signal the
    command was started with ignored (SIGHUP under nohup) stays ignored."""
    def handler(signum, frame):
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    for s in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(s) is not signal.SIG_IGN:
            signal.signal(s, handler)


def remove_tree(path):
    """Removes the directory tree path, also files in read-only
    directories and directories it cannot read or enter; a path still
    denied after one retry raises."""
    retried = set()

    def retry(func, p, exc):
        if not isinstance(exc[1], PermissionError) or p in retried:
            raise exc[1]
        retried.add(p)
        os.chmod(os.path.dirname(p), stat.S_IRWXU)
        if func in (os.unlink, os.rmdir):
            return func(p)
        os.chmod(p, stat.S_IRWXU)
        shutil.rmtree(p, onerror=retry)

    shutil.rmtree(path, onerror=retry)


def invalid(result, head):
    """Why result is not a valid Result for the head, or None."""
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
    if result.commit != head and (result.commit is not None or result.outcome != "incomplete-other"):
        return "it names another commit than the head"
    return None


def status_for(result, head):
    """(state, description) of the replay status for result, or None."""
    if invalid(result, head) or result.outcome == "incomplete-other":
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
                               start_new_session=True,
                               stderr=subprocess.DEVNULL, universal_newlines=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
        return p.stdout if p.returncode == 0 else None

    commit, status = git("rev-parse", "HEAD"), git("status", "--porcelain", "--", ".")
    return {"path": here, "commit": commit.strip() if commit else None,
            "clean": None if status is None else status == "", "sha256": files_digest(here)}


def git_env(home):
    """The environment of git without the user's or the system's
    configuration."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "XDG_CONFIG_HOME"}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, HOME=home, GIT_TERMINAL_PROMPT="0")
    return env


def git(git_dir, *args, ok=(0,), input=None):
    """git on the mirror, without the user's or the system's configuration."""
    p = subprocess.run(["git", "--git-dir", git_dir, "-c", "gc.auto=0", "-c", "maintenance.auto=false"] + list(args),
                       env=git_env(git_dir), input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                       start_new_session=True,
                       timeout=GIT_TIMEOUT)
    if p.returncode not in ok:
        raise Refused("git %s: exit status %d: %s" % (args[0], p.returncode, (p.stderr.strip().splitlines() or [""])[-1]))
    return p


class Run:
    def __init__(self, number, backend, config, sleep, timeout):
        self.number, self.backend, self.config, self.sleep = number, backend, config, sleep
        self.client = github.Client(config.api_url, config.token, sleep=sleep, timeout=timeout)
        self.git_dir = os.path.join(config.state_dir, "git")
        self.run_dir, self.pins = None, None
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
        self.step("programs")
        candidates = programs.candidates(c.state_dir, c.reference_sums_sha256)
        rep["programs"] = {"candidates": len(candidates)}
        self.step("reference")
        reference = prconfig.check_reference(c.reference_dir, c.reference_sums_sha256)
        rep["reference"] = {"files": len(reference), "master": prconfig.stored_origin(c.reference_dir)}
        self.step("build and replay")
        rep["build"] = {}
        result = self.build_and_replay(Request(n, head, base, master, self.git_dir, self.run_dir, c, reference, log,
                                               self.head_ref, rep["build"], candidates))
        self.step("list")
        self.append(result, head)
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
            self.head_ref = "refs/replay/%s/head" % os.path.basename(self.run_dir)
            self.pins = {self.head_ref: head, self.head_ref[:-4] + "master": master}
            git(self.git_dir, "update-ref", "--stdin",
                input="".join("create %s %s\n" % p for p in sorted(self.pins.items())))
            p = git(self.git_dir, "merge-base", master, head, ok=(0, 1))
            base = rep["git"]["merge_base"] = p.stdout.strip() if p.returncode == 0 else None
            rep["product_tree"] = None if base is None else [f for f in git(
                self.git_dir, "diff", "-z", "--name-only", "%s...%s" % (master, head), "--", *PRODUCT_PATHSPEC
            ).stdout.split("\0") if f]
        return master, base

    def build_and_replay(self, request):
        try:
            result = self.backend.run(request)
        except Refused:
            raise
        except Exception as e:
            result = Result("incomplete-other", None, None, "the build-and-replay step ended with %s" % type(e).__name__,
                            None)
        why = invalid(result, request.head)
        if why:
            result = Result("incomplete-other", None, None, "the build-and-replay step's result is not valid: " + why,
                            None)
        self.rep["result"] = dict(result._asdict())
        self.rep["outcome"] = result.outcome
        say(result.outcome + (": " + result.detail if result.detail else ""))
        return result

    def append(self, result, head):
        """Appends the head's program to the replayed-programs list after an
        identical replay; a failure is recorded and logged only."""
        if result.outcome != "identical" or result.compared_with is not None:
            return
        program, c = self.rep["build"].get("program"), self.config
        try:
            if not program:
                raise Refused("no program")
            done = programs.append(c.state_dir, c.reference_sums_sha256, program["path"], {
                "sha256": program["sha256"], "commit": head, "kind": result.kind, "result": result.outcome,
                "report": self.report_path})
        except Exception as e:
            done = "not appended: %s" % (e if isinstance(e, Refused) else type(e).__name__)
            log(done)
        self.rep["programs"]["append"] = done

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

    def clean_up(self):
        """Removes the run's source tree and the pins."""
        src = self.run_dir and os.path.join(self.run_dir, "src")
        try:
            if src and os.path.lexists(src):
                remove_tree(src)
        except OSError as e:
            log("cannot remove %s: %s" % (src, e.strerror))
        if not self.pins:
            return
        self.rep["pins"] = "not removed"
        try:
            with open(os.path.join(self.config.state_dir, "slots", "git.lock"), "a") as lock:
                for attempt in range(UNPIN_ATTEMPTS):
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        self.sleep(1)
                else:
                    raise Refused("slots/git.lock is held")
                pinned = git(self.git_dir, "for-each-ref", "--format=%(refname) %(objectname)",
                             os.path.dirname(self.head_ref) + "/").stdout.split("\n")
                git(self.git_dir, "update-ref", "--stdin", input="".join(
                    "delete %s %s\n" % p for p in sorted(self.pins.items()) if "%s %s" % p in pinned))
                if not git(self.git_dir, "for-each-ref", os.path.dirname(self.head_ref) + "/").stdout:
                    self.rep["pins"] = "removed"
        except (Refused, OSError, subprocess.SubprocessError) as e:
            log("removing the pins: %s" % type(e).__name__)
        if self.rep["pins"] != "removed":
            log("the pins under %s/ are not removed" % os.path.dirname(self.head_ref))


def main(number, backend, config, *, sleep=time.sleep, timeout=github.TIMEOUT):
    """Runs the pull request number with backend as the build-and-replay
    step, with group and other write added to the umask; returns the exit
    status. The caller's umask is restored at the end."""
    old = os.umask(0o077)
    os.umask(old | 0o022)
    try:
        return run_main(number, backend, config, sleep, timeout)
    finally:
        os.umask(old)


def run_main(number, backend, config, sleep, timeout):
    try:
        prconfig.check_state_dir(config.state_dir)
    except Refused as e:
        log("refused: %s" % e)
        return 2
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
    except SystemExit as e:
        code = e.code
        run.rep.update(outcome="interrupted", reason="signal %d" % (code - 128))
        log("interrupted at %s: signal %d" % (run.rep["step"], code - 128))
        raise
    finally:
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)
        if code is None:
            run.rep["outcome"] = "interrupted"
        run.clean_up()
        run.rep.update(end_time=utc_now(), exit_status=code)
        try:
            run.save()
        except OSError as e:
            log("cannot write the report: %s" % e.strerror)
    return code
