"""The build-and-replay step of replay-pr.py: builds the head's yacoind in
a container from the head's own ci/containers/Dockerfile.debian.13 and
compares it with the replayed programs."""

import hashlib
import os
import re
import shutil
import stat
import subprocess
import time

from . import pr, programs
from .runner import file_sha256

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


class StepFailed(Exception):
    pass


def run_argv(config, name, image, src, network, env, command):
    """The container command running command in the image under nice -n 19, src at /src."""
    argv = list(config.container_command) + ["run", "--rm", "--pull", "never", "--name", name]
    argv += ([] if network else ["--network", "none"]) + ["--cpus", "4", "--security-opt", "no-new-privileges"]
    argv += (["--user", "%d:%d" % (os.getuid(), os.getgid())] if config.container_runtime == "docker"
             else ["--userns", "keep-id"])
    argv += [w for e in ("HOME=/tmp",) + tuple(env) for w in ("-e", e)]
    return argv + ["-v", src + ":/src", "-w", "/src", "--entrypoint", "nice", image, "-n", "19"] + command


def image_argv(config, src, tag, iidfile):
    return list(config.container_command) + ["build", "--iidfile", iidfile, "-f", os.path.join(src, DOCKERFILE), "-t",
                                             tag, os.path.dirname(os.path.join(src, DOCKERFILE))]


def rm_argv(config, name):
    return list(config.container_command) + ["rm", "-f", name]


class Backend:
    def run(self, request):
        build = Build(request)
        try:
            return build.go()
        finally:
            build.remove_source()


class Build:
    def __init__(self, request):
        self.r, self.rec = request, request.record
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
                self.step(name, run_argv(c, container, image, self.src, network, env, command), container)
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
        return self.fail("a full replay is needed; the replay is not implemented", r.head)

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.src] + list(args), env=pr.git_env(self.src), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=pr.GIT_TIMEOUT)
        if p.returncode:
            raise StepFailed("the checkout failed: git %s: exit status %d" % (args[0], p.returncode))

    def checkout(self):
        """A clone of the pinned head without tags, which git in the container reads."""
        os.mkdir(self.src)
        self.git("init", "-q")
        self.git("fetch", "-q", "--no-tags", self.r.git_dir, self.r.head_ref)
        self.git("checkout", "-q", "--detach", self.r.head)

    def step(self, name, argv, container=None):
        entry = {"step": name, "argv": argv, "log": os.path.join(self.logs, name + ".log"), "exit_status": None}
        self.rec["steps"].append(entry)
        start = time.time()
        try:
            with open(entry["log"], "wb") as log:
                p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        except OSError as e:
            raise StepFailed("the %s step cannot run the container command: %s" % (name, e.strerror))
        except BaseException:
            if container:
                try:
                    subprocess.run(rm_argv(self.r.config, container), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=RM_TIMEOUT)
                except (OSError, subprocess.SubprocessError):
                    pass
            raise
        finally:
            entry["seconds"] = round(time.time() - start)
        entry["exit_status"] = p.returncode
        if p.returncode:
            raise StepFailed("the %s step failed with exit status %d; its log is %s" % (name, p.returncode, entry["log"]))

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
