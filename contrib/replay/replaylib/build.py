"""The build-and-replay step of replay-pr.py: builds the head's yacoind in
a container from the head's own ci/containers/Dockerfile.debian.13 and
compares it with the replayed programs; without an equal one, replays it
with this directory's replay.py on the host, the node in a container of
the same image, while it reads the free space of the state folder, checks
the reference folder again and compares the replay with the reference
folder's digest and master's report. Every program it starts runs in a
session of its own: a signal to the command's process group does not reach
it."""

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

from . import pr, prconfig, programs
from .runner import CONTAINER_BINARY, CONTAINER_DATADIR, file_sha256

DOCKERFILE = os.path.join("ci", "containers", "Dockerfile.debian.13")
HOST = "x86_64-pc-linux-gnu"
DEPENDS = ["make", "-C", "depends", "HOST=" + HOST, "NO_QT=1"]
# The steps after the image build: name, network, environment, command.
STEPS = (
    ("versions", False, (), ["sh", "-c", "gcc --version | head -n 1; g++ --version | head -n 1; ld --version | head -n 1"]),
    ("depends-download", True, (), DEPENDS + ["download-one"]),
    ("depends", False, (), DEPENDS),
    ("autogen", False, (), ["./autogen.sh"]),
    ("configure", False, ("CONFIG_SITE=/src/depends/%s/share/config.site" % HOST,),
     ["./configure", "--prefix=/", "--disable-tests", "CFLAGS=-pipe -O2", "CXXFLAGS=-pipe -O2"]),
    ("make", False, (), ["make", "-j4"]))
IMAGE_ID = re.compile("(sha256:)?[0-9a-f]{64}")
RM_TIMEOUT = 60
# Seconds between two readings of the free space during the replay step,
# and the most seconds a stop removes the container while a process names it.
WATCH_INTERVAL = 5
STOP_SECONDS = 60
# The command's own replay.py, which replays and compares.
HARNESS = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPORT_FILES = ("report.json", "heights.tsv.gz", "failures.tsv")
# The beginnings of the lines that replay.py compare prints for a difference.
DIFFERENCE_LINES = ("first difference at height ", "status: ", "tip: ", "sections that differ: ")
# The exit statuses of replay.py run with the status of its report.
AGREE = ((0, "complete"), (1, "incomplete"))


class StepFailed(Exception):
    pass


def run_argv(config, name, image, volumes, network, env, command, workdir="/src", options=(), cpus=4):
    """The container command running command in the image under nice -n 19
    with the volumes (host:container[:ro]), the further run options and the
    CPU limit cpus."""
    argv = list(config.container_command) + ["run", "--rm", "--pull", "never", "--name", name]
    argv += [] if network else ["--network", "none"]
    argv += ["--cpus", str(cpus), "--security-opt", "no-new-privileges"]
    argv += (["--user", "%d:%d" % (os.getuid(), os.getgid())] if config.container_runtime == "docker"
             else ["--userns", "keep-id"])
    argv += [w for e in ("HOME=/tmp",) + tuple(env) for w in ("-e", e)]
    argv += [w for v in volumes for w in ("-v", v)] + (["-w", workdir] if workdir else []) + list(options)
    return argv + ["--entrypoint", "nice", image, "-n", "19"] + command


def node_container_argv(config, name, image, run_dir):
    """The container command, up to the node's command line, in which
    replay.py runs the node: run_dir/replay/out/datadir read-write and
    run_dir/yacoind read-only, the configuration's node_cpus as its CPU
    limit, stopped from outside with SIGKILL."""
    volumes = [os.path.join(run_dir, "replay", "out", "datadir") + ":" + CONTAINER_DATADIR,
               os.path.join(run_dir, "yacoind") + ":" + CONTAINER_BINARY + ":ro"]
    return run_argv(config, name, image, volumes, False, (), [], workdir=None, options=("--stop-signal", "SIGKILL"),
                    cpus=config.node_cpus)


def replay_argv(config, name, image, run_dir, blocks, options=(), node_args=()):
    """The command replaying run_dir/yacoind on the block files blocks into
    run_dir/replay/out with the command's own replay.py on the host under
    nice -n 19, the node in the container name of the image, with
    node_args and the configuration's node_hash_threads, if set."""
    if config.node_hash_threads is not None:
        node_args = list(node_args) + ["-hashcalcthreads=%d" % config.node_hash_threads]
    return (["nice", "-n", "19", sys.executable, "-I", os.path.join(HARNESS, "replay.py"), "run", "--node-container",
             json.dumps(node_container_argv(config, name, image, run_dir))] + list(options)
            + [os.path.join(run_dir, "yacoind"), blocks, os.path.join(run_dir, "replay", "out")]
            + (["--"] + list(node_args) if node_args else []))


def compared(code, output):
    """identical, different or None (no result) for a comparison that
    ended with exit status code and printed output."""
    if code == 0 and output == "identical\n":
        return "identical"
    if code == 1 and output.endswith("\n") and all(line.startswith(DIFFERENCE_LINES) for line in output.splitlines()):
        return "different"
    return None


def outcome(code, status, comparisons):
    """The outcome of a replay that ended with exit status code and wrote
    a report of status (None without one), compared with the reference
    as {"digest" and "master": (exit status, output)}; exit status 0 needs
    a complete report and 1 an incomplete one."""
    results = [compared(*c) for c in comparisons.values()]
    if (code, status) not in AGREE or sorted(comparisons) != ["digest", "master"] or None in results:
        return "incomplete-other"
    if code == 0 and results == ["identical", "identical"]:
        return "identical"
    return "different" if code == 0 else "incomplete-build"


def image_argv(config, src, tag, iidfile):
    return list(config.container_command) + ["build", "--iidfile", iidfile, "-f", os.path.join(src, DOCKERFILE), "-t",
                                             tag, os.path.dirname(os.path.join(src, DOCKERFILE))]


def rm_argv(config, name):
    return list(config.container_command) + ["rm", "-f", name]


def naming(name):
    """The IDs of the processes whose command line holds name."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc") if os.path.isdir("/proc") else ()):
        try:
            with open(os.path.join("/proc", pid, "cmdline"), "rb") as f:
                if name.encode() in f.read():
                    found.append(int(pid))
        except OSError:
            pass
    return found


def free_space(path):
    return shutil.disk_usage(path).free


class Backend:
    """The build-and-replay step; options and node_args go to replay.py run
    (before the program, and after --); during the replay step free_space
    (a function of the state folder) is read every interval seconds."""
    def __init__(self, options=(), node_args=(), interval=WATCH_INTERVAL, free_space=free_space):
        self.options, self.node_args = list(options), list(node_args)
        self.interval, self.free_space = interval, free_space

    def run(self, request):
        build = Build(request, self.options, self.node_args, self.interval, self.free_space)
        try:
            return build.go()
        finally:
            build.remove_source()


class Build:
    def __init__(self, request, options=(), node_args=(), interval=WATCH_INTERVAL, free_space=free_space):
        self.r, self.rec = request, request.record
        self.options, self.node_args = options, node_args
        self.interval, self.free_space = interval, free_space
        self.src = os.path.join(request.run_dir, "src")
        self.logs = os.path.join(request.run_dir, "build")

    def fail(self, detail, commit):
        return pr.Result("incomplete-other", None, None, detail, commit)

    def go(self):
        r, c = self.r, self.r.config
        self.rec.update(runtime=c.container_runtime, command=c.container_command, steps=[])
        os.mkdir(self.logs)
        try:
            self.checkout()
        except StepFailed as e:
            return self.fail(str(e), None)
        try:
            image = self.image()
            for name, network, env, command in STEPS:
                container = "yacoin-replay-%s-%s" % (os.path.basename(r.run_dir), name)
                self.step(name, run_argv(c, container, image, [self.src + ":/src"], network, env, command), container)
            with open(os.path.join(self.logs, "versions.log")) as f:
                tools = (f.read().splitlines() + [None] * 3)[:3]
            self.rec["toolchain"] = dict(zip(("gcc", "g++", "ld"), tools))
            data = self.keep()
        except StepFailed as e:
            return self.fail(str(e), r.head)
        try:
            rp = programs.regions(data, r.head)
            self.rec["program"].update(version=rp.version_text, date=rp.date_text,
                                       offsets={"build_id": rp.build_id, "version": rp.version, "date": rp.date})
            chosen, self.rec["comparisons"] = programs.choose(
                data, r.head, r.candidates, lambda e: programs.read(c.state_dir, c.reference_sums_sha256, e))
        except programs.NotComparable as e:
            return self.fail("the built program is no build of %s: %s" % (r.head[:12], e), r.head)
        if chosen:
            return pr.Result("identical", "full replay", chosen["commit"], "the program equals the replayed program of "
                             "%s apart from the build-info regions" % chosen["commit"][:12], r.head)
        self.remove_source()
        return self.replay(image)

    def replay(self, image):
        """Replays RUN/yacoind, the node in a container, while it reads the
        free space, checks the reference folder again and compares the replay
        with the reference digest and master's report; a failed check raises
        Refused."""
        r, c = self.r, self.r.config
        out = os.path.join(r.run_dir, "replay")
        os.mkdir(out, 0o700)
        name = "yacoin-replay-%s-replay" % os.path.basename(r.run_dir)
        rec = self.rec["replay"] = {"report": None, "comparisons": [], "node_cpus": c.node_cpus,
                                    "node_hash_threads": None}
        try:
            code, stopped = self.step("replay", replay_argv(c, name, image, r.run_dir, os.path.join(
                c.reference_dir, "blocks"), self.options, self.node_args), name, check=False, watch=True)
        except StepFailed as e:
            return self.fail(str(e), r.head)
        self.remove_container(name)
        if stopped:
            left = stopped["processes_left"]
            return self.fail("stopped: %s%s" % (stopped["reason"], "; processes still naming the container: %s" % left
                                                if left else ""), r.head)
        rep = self.replay_report(out)
        if code in (0, 1) and rep is not None:
            rec.update(report=os.path.join(out, "out", "report.json"), status=rep.get("status"),
                       incomplete_reasons=rep.get("incomplete_reasons"), tip=rep.get("tip"),
                       node_exit_status=rep.get("exit_status"), node_exit_signal=rep.get("exit_signal"),
                       node_hash_threads=rep.get("hash_threads"))
        if (code, rec.get("status")) in AGREE:
            try:
                prconfig.check_reference(c.reference_dir, c.reference_sums_sha256)
            except prconfig.Refused as e:
                raise prconfig.Refused("after the replay: %s" % e)
            for ref in ("digest", "master"):
                rec["comparisons"].append(self.compare(ref, os.path.dirname(rec["report"])))
        result = outcome(code, rec.get("status"), {x["with"]: (x["exit_status"], x["output"]) for x in rec["comparisons"]})
        return pr.Result(result, None if result == "incomplete-other" else "full replay", None,
                         self.replay_detail(result, code), r.head)

    def replay_report(self, replay_dir):
        """The replay's report.json, or None unless out in replay_dir is a
        directory (not a symbolic link), its report files are regular files
        and report.json is a JSON object."""
        out = os.path.join(replay_dir, "out")
        if not os.path.lexists(out) or not stat.S_ISDIR(os.lstat(out).st_mode):
            return None
        for name in REPORT_FILES:
            path = os.path.join(out, name)
            if not os.path.lexists(path) or not stat.S_ISREG(os.lstat(path).st_mode):
                return None
        try:
            with open(os.path.join(out, "report.json")) as f:
                rep = json.load(f)
        except (OSError, ValueError):
            return None
        return rep if isinstance(rep, dict) else None

    def compare(self, ref, out):
        """replay.py compare of the reference folder's ref with the replay."""
        c = self.r.config
        argv = [sys.executable, "-I", os.path.join(HARNESS, "replay.py"), "compare", "--expected-failures",
                os.path.join(c.reference_dir, "expected-failures"), os.path.join(c.reference_dir, ref), out]
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           start_new_session=True,
                           universal_newlines=True)
        return {"with": ref, "argv": argv, "exit_status": p.returncode, "output": p.stdout}

    def replay_detail(self, result, code):
        """The text of the replay's result."""
        rec = self.rec["replay"]
        if result == "identical":
            return "the replay is identical to the reference digest and to master's report"
        if result == "incomplete-build":
            return "the replay is incomplete at tip %s (the node's exit status %s, signal %s): %s" % (
                (rec["tip"] or {}).get("height"), rec["node_exit_status"], rec["node_exit_signal"],
                "; ".join(rec["incomplete_reasons"] or []))
        if result == "different":
            return "the replay differs: " + "; ".join("%s: %s" % (x["with"], x["output"].splitlines()[0])
                                                      for x in rec["comparisons"] if x["exit_status"])
        if rec["report"] is None:
            return "the replay ended with exit status %d and no report; its log is %s" % (
                code, os.path.join(self.logs, "replay.log"))
        if not rec["comparisons"]:
            return "the replay ended with exit status %d and a report of status %s" % (code, rec["status"])
        return "a comparison was refused or printed no result: " + "; ".join(
            "%s: exit status %d" % (x["with"], x["exit_status"]) for x in rec["comparisons"])

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.src] + list(args), env=pr.git_env(self.src), stdout=subprocess.PIPE,
                           start_new_session=True,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=pr.GIT_TIMEOUT)
        if p.returncode:
            raise StepFailed("the checkout failed: git %s: exit status %d" % (args[0], p.returncode))

    def checkout(self):
        """A clone of the pinned head without tags, which git in the container reads."""
        os.mkdir(self.src)
        self.git("init", "-q")
        self.git("fetch", "-q", "--no-tags", self.r.git_dir, self.r.head_ref)
        self.git("checkout", "-q", "--detach", self.r.head)

    def step(self, name, argv, container=None, check=True, watch=False):
        """Runs argv; with watch, reads the free space of the state folder at
        the start, every interval seconds and at the end, and stops the step
        at a reading below the floor or a failed reading. Returns the exit
        status and the record of such a stop (None without one)."""
        entry = {"step": name, "argv": argv, "log": os.path.join(self.logs, name + ".log"), "exit_status": None}
        self.rec["steps"].append(entry)
        if watch:
            entry["free_space"] = {"floor_bytes": self.r.config.free_space_floor_gb * 10 ** 9,
                                   "interval_seconds": self.interval, "readings": 0, "lowest_bytes": None,
                                   "stopped": None}
        start, p = time.time(), None
        try:
            with open(entry["log"], "wb") as log:
                p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            while not (watch and self.below_floor(entry["free_space"], start)) and p.poll() is None:
                try:
                    p.wait(self.interval if watch else None)
                except subprocess.TimeoutExpired:
                    pass
            if watch and entry["free_space"]["stopped"]:
                self.stop(p, container, entry["free_space"]["stopped"])
        except BaseException as e:
            self.stop(p, container, entry.setdefault("stop", {}))
            if p is None and isinstance(e, OSError):
                raise StepFailed("the %s step cannot run the container command: %s" % (name, e.strerror))
            raise
        finally:
            entry["seconds"] = round(time.time() - start)
        entry["exit_status"] = p.returncode
        if p.returncode and check:
            raise StepFailed("the %s step failed with exit status %d; its log is %s" % (name, p.returncode, entry["log"]))
        return p.returncode, entry.get("free_space", {}).get("stopped")

    def below_floor(self, watch, start):
        """Reads the free space into watch; whether it is below the floor or
        cannot be read."""
        try:
            free = self.free_space(self.r.config.state_dir)
        except OSError as e:
            watch["stopped"] = {"seconds": round(time.time() - start), "bytes": None,
                                "reason": "the free space cannot be read: %s" % e.strerror}
            return True
        watch["readings"] += 1
        watch["lowest_bytes"] = min(free, free if watch["lowest_bytes"] is None else watch["lowest_bytes"])
        if free < watch["floor_bytes"]:
            watch["stopped"] = {"seconds": round(time.time() - start), "bytes": free,
                                "reason": "free space below the floor: %d bytes, the floor %d bytes"
                                % (free, watch["floor_bytes"])}
        return watch["stopped"] is not None

    def stop(self, p, container, record):
        """Kills p's process group and reaps p, then removes the container until no process
        names it (for at most STOP_SECONDS) and once more a second later;
        records the exit statuses of rm -f and the processes still naming it."""
        if p is not None:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)  # step() starts p as its leader
            p.wait()
        record.update(rm_exit_statuses=[], processes_left=[])
        deadline = time.monotonic() + STOP_SECONDS
        while container:
            record["rm_exit_statuses"].append(self.remove_container(container))
            record["processes_left"] = naming(container)
            if not record["processes_left"]:
                time.sleep(1)
                record["rm_exit_statuses"].append(self.remove_container(container))
            if not record["processes_left"] or time.monotonic() > deadline:
                break
            time.sleep(1)

    def remove_container(self, name):
        """Removes the container name, whether or not it is still there; the
        exit status of rm -f, None when it did not run or did not end."""
        try:
            return subprocess.run(rm_argv(self.r.config, name), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  start_new_session=True,
                                  stderr=subprocess.DEVNULL, timeout=RM_TIMEOUT).returncode
        except (OSError, subprocess.SubprocessError):
            return None

    def image(self):
        try:
            dockerfile = file_sha256(os.path.join(self.src, DOCKERFILE))
        except OSError:
            raise StepFailed("the image step failed: the head has no %s" % DOCKERFILE)
        tag = "yacoin-replay-build:debian.13-" + dockerfile[:12]
        iidfile = os.path.join(self.logs, "image-id")
        self.step("image", image_argv(self.r.config, self.src, tag, iidfile))
        try:
            with open(iidfile) as f:
                image = f.read()
        except (OSError, ValueError):
            image = ""
        image = image[:-1] if image.endswith("\n") else image
        if not IMAGE_ID.fullmatch(image):
            raise StepFailed("the image step failed: the image build wrote no image ID")
        self.rec["image"] = {"tag": tag, "id": image, "dockerfile_sha256": dockerfile}
        return image

    def inside(self, rel):
        """Whether rel in the source tree is a regular file in it."""
        path = os.path.join(self.src, rel)
        return (os.path.lexists(path) and stat.S_ISREG(os.lstat(path).st_mode)
                and os.path.realpath(path).startswith(os.path.realpath(self.src) + os.sep))

    def keep(self):
        """Copies yacoind and config.log out of the source tree; the content of yacoind."""
        self.rec["config_log"] = os.path.join(self.logs, "config.log") if self.inside("config.log") else None
        if self.rec["config_log"]:
            shutil.copyfile(os.path.join(self.src, "config.log"), self.rec["config_log"])
        if not self.inside(os.path.join("src", "yacoind")):
            raise StepFailed("make left no regular file src/yacoind")
        kept = os.path.join(self.r.run_dir, "yacoind")
        shutil.copyfile(os.path.join(self.src, "src", "yacoind"), kept)
        os.chmod(kept, 0o500)
        with open(kept, "rb") as f:
            data = f.read()
        self.rec["program"] = {"path": kept, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        return data

    def remove_source(self):
        try:
            if os.path.lexists(self.src):
                pr.remove_tree(self.src)
        except OSError as e:
            pr.log("cannot remove %s: %s" % (self.src, e.strerror))
        self.rec["source_removed"] = not os.path.lexists(self.src)
