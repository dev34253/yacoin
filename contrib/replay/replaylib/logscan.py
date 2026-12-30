"""The scan of a node's debug.log: the mode line and the failure lines of -replayvalidation,
the number of hash threads ("Using N threads for hash calculation"),
the markers of the reindex ("Reindexing finished") and of the end of the
start-up ("Done loading"), the files of -loadblock the node imported
("Importing blocks file") or could not open, and the first block the node
marked invalid before "Done loading" ("InvalidChainFound: invalid
block="). The log is read in chunks, never whole."""

import codecs
import collections
import errno
import os
import re
import stat

Failure = collections.namedtuple("Failure", "height block check tx input error")
InvalidBlock = collections.namedtuple("InvalidBlock", "height hash")

FAILURE_RE = re.compile(r"replayvalidation: failure height=(\d+) block=([0-9a-f]{64}) "
                        r"check=(\S+) tx=(\S+) input=(\S+) error=(.*)$")
MODE_REPORT = "replayvalidation: mode report"
HASH_THREADS_RE = re.compile(r"(?:^| )Using ([1-9][0-9]{0,5}) threads for hash calculation$")
REINDEX_FINISHED = "Reindexing finished"
IMPORTING_RE = re.compile(r"Importing blocks file (.*)\.\.\.$")
NOT_OPENED_RE = re.compile(r"Warning: Could not open blocks file (.*)$")
DONE_LOADING = "Done loading"
INVALID_BLOCK = "InvalidChainFound: invalid block="
INVALID_BLOCK_RE = re.compile(r"InvalidChainFound: invalid block=([0-9a-f]{64})\s+height=(\d+)(?=\s|$)")
CHUNK = 1 << 20


class LogScanner:
    """Takes the log text in pieces of any size (feed) and collects the
    failures and markers of its complete lines; finish() takes a last line
    without a newline. hash_threads: the number of the first well-formed
    "Using N threads for hash calculation" line, or None. invalid_block: the
    InvalidBlock of the first well-formed "InvalidChainFound: invalid
    block=" line before "Done loading", or None."""

    def __init__(self):
        self.failures = []
        self.unread_failures = 0  # failure lines that do not have the expected form
        self.mode_report = False
        self.hash_threads = None
        self.reindex_finished = False
        self.done_loading = False
        self.imported = []
        self.not_opened = []
        self.invalid_block = None
        self._partial = ""

    def feed(self, text):
        text = self._partial + text
        lines = text.split("\n")
        self._partial = lines.pop()
        for line in lines:
            self._line(line)

    def finish(self):
        if self._partial:
            self._line(self._partial)
            self._partial = ""

    def _line(self, line):
        line = line.rstrip("\r")
        if "replayvalidation: failure" in line:
            m = FAILURE_RE.search(line)
            if m:
                self.failures.append(Failure(int(m.group(1)), *m.group(2, 3, 4, 5, 6)))
            else:
                self.unread_failures += 1
        elif line.endswith(MODE_REPORT):
            self.mode_report = True
        elif "threads for hash calculation" in line:
            m = HASH_THREADS_RE.search(line)
            if m and self.hash_threads is None:
                self.hash_threads = int(m.group(1))
        elif INVALID_BLOCK in line:
            if self.invalid_block is None and not self.done_loading:
                m = INVALID_BLOCK_RE.search(line)
                if m:
                    self.invalid_block = InvalidBlock(int(m.group(2)), m.group(1))
        elif line.endswith(REINDEX_FINISHED):
            self.reindex_finished = True
        elif line.endswith(DONE_LOADING):
            self.done_loading = True
        elif "blocks file " in line:
            m = IMPORTING_RE.search(line)
            if m:
                self.imported.append(m.group(1))
            m = NOT_OPENED_RE.search(line)
            if m:
                self.not_opened.append(m.group(1))


# The errors of a path below a node's data directory that the node can
# cause: a symbolic link, a file in place of a directory, no permission.
NODE_ERRNOS = (errno.ELOOP, errno.ENOTDIR, errno.EACCES)


class NotRegularFile(OSError):
    """The path is not a regular file."""


def open_below(root, rel):
    """The regular file rel below the existing directory root, opened for
    reading, or None when it does not exist. Each component of rel is opened
    without following a symbolic link, and the open does not wait on a FIFO;
    raises OSError when a component is a symbolic link (ELOOP or ENOTDIR)
    and NotRegularFile when the file is not a regular file."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        *dirs, name = rel.split(os.sep)
        for d in dirs:
            fd, parent = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd), fd
            os.close(parent)
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        return None
    finally:
        os.close(fd)
    if not stat.S_ISREG(os.fstat(f).st_mode):
        os.close(f)
        raise NotRegularFile("not a regular file: %s" % rel)
    return os.fdopen(f, "rb")


class LogFollower:
    """Reads what was appended to a log file since the last poll(). With
    root, the log is opened with open_below from root, and a log that
    open_below refuses is not read."""

    def __init__(self, path, root=None):
        self.path, self.root = path, root
        self.scanner = LogScanner()
        self._file = None
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def _open(self):
        """The open log, None while it does not exist, False when refused
        (NotRegularFile or an error of NODE_ERRNOS); other errors raise."""
        if self.root is None:
            return open(self.path, "rb") if os.path.exists(self.path) else None
        try:
            return open_below(self.root, os.path.relpath(self.path, self.root))
        except NotRegularFile:
            return False
        except OSError as e:
            if e.errno in NODE_ERRNOS:
                return False
            raise

    def poll(self):
        if self._file is None:
            self._file = self._open()
        if not self._file:
            return
        while True:
            data = self._file.read(CHUNK)
            if not data:
                return
            self.scanner.feed(self._decoder.decode(data))

    def finish(self):
        self.poll()
        self.scanner.feed(self._decoder.decode(b"", final=True))
        self.scanner.finish()
        self.close()

    def close(self):
        """Closes the log without reading it."""
        if self._file:
            self._file.close()
        self._file = None


def scan_file(path):
    """The LogScanner of a whole log file."""
    follower = LogFollower(path)
    follower.finish()
    return follower.scanner


def mark_main_chain(failures, rows):
    """(failure, on main chain) pairs; rows are the main chain's height
    rows (digest.Row), genesis first."""
    return [(f, f.height < len(rows) and rows[f.height].hash == f.block) for f in failures]


def counts(failures):
    """(number of failures, number of distinct blocks)."""
    return len(failures), len({f.block for f in failures})
