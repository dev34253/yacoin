"""The report files of a run or a digest, in one output directory:
  report.json     the report (see README.md)
  heights.tsv.gz  per height: block hash, mint, money supply, chain-record
                  digest, undo digest
  failures.tsv    the failure lines of -replayvalidation, with whether the
                  block is on the main chain
"""

import collections
import datetime
import gzip
import io
import json
import os

from .digest import Row
from .logscan import Failure

HEIGHTS_HEADER = "height\thash\tmint\tmoneysupply\tchain\tundo\n"
FAILURES_HEADER = "height\tblock\tcheck\ttx\tinput\tmain\terror\n"

Loaded = collections.namedtuple("Loaded", "path report rows failures")


class ReportError(Exception):
    pass


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write(out, rep, rows, marked_failures):
    """Writes heights.tsv.gz, failures.tsv and, last, report.json into out;
    marked_failures are (failure, on main chain) pairs."""
    # mtime 0 and no file name: the same rows give the same bytes.
    with open(os.path.join(out, "heights.tsv.gz"), "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            gz.write(HEIGHTS_HEADER.encode())
            for start in range(0, len(rows), 10000):
                gz.write("".join("%d\t%s\t%d\t%d\t%s\t%s\n" % r for r in rows[start:start + 10000]).encode())
    with open(os.path.join(out, "failures.tsv"), "w") as f:
        f.write(FAILURES_HEADER)
        for fl, main in marked_failures:
            f.write("%d\t%s\t%s\t%s\t%s\t%d\t%s\n" % (fl.height, fl.block, fl.check, fl.tx, fl.input, main, fl.error))
    path = os.path.join(out, "report.json")
    with open(path + ".tmp", "w") as f:
        json.dump(rep, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


def load(path):
    """The report in directory path (or of the report.json at path)."""
    if os.path.isdir(path):
        out = path
    elif os.path.basename(path) == "report.json":
        out = os.path.dirname(path) or "."
    else:
        raise ReportError("not a report directory or report.json: %s" % path)
    json_path = os.path.join(out, "report.json")
    try:
        with open(json_path) as f:
            rep = json.load(f)
    except (OSError, ValueError) as e:
        raise ReportError("cannot read %s: %s" % (json_path, e))
    rows = {}
    heights = os.path.join(out, "heights.tsv.gz")
    try:
        with gzip.open(heights, "rt") as f:
            if f.readline() != HEIGHTS_HEADER:
                raise ReportError("%s: unknown header" % heights)
            for line in f:
                h, block, mint, supply, chain_digest, undo = line.rstrip("\n").split("\t")
                rows[int(h)] = Row(int(h), block, int(mint), int(supply), chain_digest, undo)
    except (OSError, ValueError, EOFError) as e:
        raise ReportError("cannot read %s: %s" % (heights, e))
    return Loaded(out, rep, rows, load_failures(out, rep))


def load_failures(out, rep):
    """The failures of the report rep in directory out, none without a
    failures.tsv; raises ReportError unless they are as many as the report
    of a run says, and none for a digest."""
    path = os.path.join(out, "failures.tsv")
    exists = os.path.exists(path)
    failures = read_failures(path) if exists else []
    digest = rep.get("kind") == "digest"
    number = 0 if digest else rep.get("failures")
    if type(number) is not int:
        raise ReportError("%s: the report of a run has no number of failures" % os.path.join(out, "report.json"))
    if len(failures) != number:
        want = "a digest has no failures" if digest else "the report %d failures" % number
        raise ReportError("%s has %d rows, %s" % (path, len(failures), want) if exists else
                          "%s is missing, the report has %d failures" % (path, number))
    return failures


def read_failures(path, data=None):
    """The failures (logscan.Failure) of a failures.tsv file; with data, of
    these bytes, read from path."""
    failures = []
    try:
        with (open(path) if data is None else io.TextIOWrapper(io.BytesIO(data))) as f:
            if f.readline() != FAILURES_HEADER:
                raise ReportError("%s: unknown header" % path)
            for line in f:
                h, block, check, tx, inp, _main, error = line.rstrip("\n").split("\t", 6)
                failures.append(Failure(int(h), block, check, tx, inp, error))
    except (OSError, ValueError) as e:
        raise ReportError("cannot read %s: %s" % (path, e))
    return failures
