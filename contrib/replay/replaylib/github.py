"""The GitHub API client of replay-pr.py and the checks of its answers. A
wrong shape or value refuses; a message names the request and the field,
never the token."""

import http.client
import json
import re
import time
import urllib.error
import urllib.request

from .prconfig import Refused

REPOSITORY = "dev34253/yacoin"
ATTEMPTS = 3
WAITS = (5, 15)
TIMEOUT = 30
SHA = re.compile("[0-9a-f]{40}")
BLOCKING = ("failure", "error")


class Unavailable(Refused):
    """No answer after the attempts."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def make_opener():
    """An opener that follows no redirect and takes no proxy from the environment."""
    return urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


class Client:
    def __init__(self, api_url, token, opener=None, sleep=time.sleep, timeout=TIMEOUT):
        self.api_url, self.token, self.sleep, self.timeout = api_url, token, sleep, timeout
        self.opener = opener or make_opener()

    def request(self, method, path, body=None):
        """The JSON answer; retries a 5xx, a timeout and a connection error,
        nothing else."""
        what = "%s %s" % (method, path.split("?")[0])
        for attempt in range(ATTEMPTS):
            if attempt:
                self.sleep(WAITS[attempt - 1])
            req = urllib.request.Request(self.api_url + path, method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Accept": "application/vnd.github+json",
                                                  "Authorization": "Bearer " + self.token,
                                                  "Content-Type": "application/json", "User-Agent": "replay-pr",
                                                  "X-GitHub-Api-Version": "2022-11-28"})
            try:
                with self.opener.open(req, timeout=self.timeout) as answer:
                    data = answer.read()
            except urllib.error.HTTPError as e:
                e.close()
                if e.code < 500:
                    raise Refused("%s: HTTP %d" % (what, e.code))
                why = "HTTP %d" % e.code
            except (OSError, http.client.HTTPException) as e:
                why = type(e).__name__
            else:
                try:
                    return json.loads(data.decode())
                except ValueError:
                    raise Refused("%s: the answer is not JSON" % what)
        raise Unavailable("%s: no answer after %d attempts (%s)" % (what, ATTEMPTS, why))

    def get(self, path):
        return self.request("GET", "/repos/%s/%s" % (REPOSITORY, path))

    def pull(self, number):
        return check_pull(self.get("pulls/%d" % number), number)

    def check_runs(self, sha):
        return check_runs(self.get("commits/%s/check-runs?check_name=all-jobs-passed&filter=latest&per_page=100" % sha))

    def latest_replay(self, sha):
        return latest_replay(self.get("commits/%s/status?per_page=100" % sha))

    def newer_failure(self, sha, before_id):
        return newer_failure(self.get("commits/%s/statuses?per_page=100" % sha), before_id)

    def post_status(self, sha, state, description):
        self.request("POST", "/repos/%s/statuses/%s" % (REPOSITORY, sha),
                     {"state": state, "context": "replay", "description": description})


def field(obj, path, kinds, what):
    """The value at the dotted path of obj, of one of the types kinds."""
    for key in path.split("."):
        if not isinstance(obj, dict) or key not in obj:
            raise Refused("unexpected answer to %s: %s" % (what, path))
        obj = obj[key]
    if type(obj) not in kinds:
        raise Refused("unexpected answer to %s: %s" % (what, path))
    return obj


def check_pull(answer, number):
    what = "GET pulls/%d" % number
    state, base_ref, head = (field(answer, k, (str,), what) for k in ("state", "base.ref", "head.sha"))
    repos = [(k, field(answer, k + ".repo.full_name", (str,), what)) for k in ("base", "head")]
    if state != "open":
        raise Refused("pull request #%d is %s, not open" % (number, state))
    if base_ref != "master":
        raise Refused("pull request #%d is based on %s, not master" % (number, base_ref))
    for name, repo in repos:
        if repo != REPOSITORY:
            raise Refused("the %s of pull request #%d is in %s, not %s" % (name, number, repo, REPOSITORY))
    if not SHA.fullmatch(head):
        raise Refused("unexpected answer to %s: head.sha" % what)
    return {"head": head, "base_ref": base_ref, "base_sha": field(answer, "base.sha", (str,), what), "state": state,
            "head_repo": repos[1][1]}


def check_runs(answer):
    """The all-jobs-passed check runs of GitHub Actions; refuses unless there
    is one at least and each is completed with success."""
    what = "GET check-runs"
    total, runs = field(answer, "total_count", (int,), what), field(answer, "check_runs", (list,), what)
    if total != len(runs):
        raise Refused("%s: total_count %d, %d listed" % (what, total, len(runs)))
    ours = [{"id": field(r, "id", (int,), what), "status": field(r, "status", (str,), what),
             "conclusion": field(r, "conclusion", (str, type(None)), what),
             "completed_at": field(r, "completed_at", (str, type(None)), what)}
            for r in runs if field(r, "app.slug", (str,), what) == "github-actions"]
    if not ours:
        raise Refused("CI: no all-jobs-passed check run on the head")
    for r in ours:
        if (r["status"], r["conclusion"]) != ("completed", "success"):
            raise Refused("CI: all-jobs-passed check run %d is %s" % (r["id"], r["conclusion"] or r["status"]))
    return ours


def latest_replay(answer):
    """The latest replay status of a combined-status answer, or None."""
    what = "GET status"
    total, statuses = field(answer, "total_count", (int,), what), field(answer, "statuses", (list,), what)
    if total != len(statuses):
        raise Refused("%s: total_count %d, %d listed" % (what, total, len(statuses)))
    for s in statuses:
        if field(s, "context", (str,), what) == "replay":
            return {"state": field(s, "state", (str,), what), "id": field(s, "id", (int,), what),
                    "description": field(s, "description", (str, type(None)), what)}
    return None


def blocks(latest):
    return latest is not None and latest["state"] in BLOCKING


def newer_failure(statuses, before_id):
    """Whether the statuses list has a replay failure or error with an id
    above before_id (status ids increase)."""
    if not isinstance(statuses, list):
        raise Refused("unexpected answer to GET statuses")
    return any(field(s, "context", (str,), "GET statuses") == "replay"
               and field(s, "state", (str,), "GET statuses") in BLOCKING
               and field(s, "id", (int,), "GET statuses") > (before_id or 0) for s in statuses)
