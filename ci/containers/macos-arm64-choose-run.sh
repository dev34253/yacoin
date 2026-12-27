#!/usr/bin/env bash
# Chooses the run whose arm64 macOS programs the workflow
# macos-arm64-tests.yml tests.
#
# Usage: RUN_ID=<run id or empty> GH_TOKEN=<token> \
#            ci/containers/macos-arm64-choose-run.sh
#
# RUN_ID is a run of yacoinbuildmultiplatform.yml in this repository, of any
# event and result. When it is empty, the script takes the newest run
# of a push to master whose job all-jobs-passed succeeded in the run's latest
# attempt, among the newest RUNS runs. The run must hold the three PROGRAMS,
# none of them expired. Prints the run's id, head commit, event, repository,
# branch or tag and conclusion, and writes run_id=<id> to GITHUB_OUTPUT.
#
# A RUN_ID given must be a run of the branch or tag GITHUB_REF_NAME. When
# GITHUB_EVENT_NAME is schedule and a run of master has uploaded the artifact
# macos-arm64-tests-passed-<id>, expired or not, the script prints one
# ::notice:: line, writes nothing and exits 0.
#
# Otherwise prints one ::error:: line, writes nothing and exits 1.
#
# Reads the API at GITHUB_API_URL for GITHUB_REPOSITORY, as the runner sets
# them, with curl, which tries a read that timed out or ended with HTTP 408,
# 429, 500, 502, 503 or 504 again, 4 tries in all. Needs curl and jq.
set -euo pipefail

WORKFLOW=yacoinbuildmultiplatform.yml
PROGRAMS=(yacoind-macos-arm64 yacoin-cli-macos-arm64 test_bitcoin-macos-arm64)
RUNS=20

error() { echo "::error::$*"; exit 1; }

for v in GH_TOKEN GITHUB_API_URL GITHUB_REPOSITORY GITHUB_EVENT_NAME GITHUB_REF_NAME GITHUB_OUTPUT; do
    [[ -n "${!v:-}" ]] || error "$v is empty or unset"
done
body=$(mktemp)
trap 'rm -f "$body"' EXIT

# get <path> <jq filter>: reads <path> of the repository's Actions API into
# the file body. Fails, with the reason in why, unless the answer is HTTP 200
# and the filter gives true for it.
get() {
    why=$(curl -sS --retry 3 --retry-max-time 130 --max-time 30 -H @- -o "$body" -w 'HTTP %{http_code}' \
        "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/$1" <<< "Authorization: Bearer $GH_TOKEN") || why="curl exit status $?"
    [[ "$why" == "HTTP 200" ]] || return 1
    why="not the API's JSON"
    jq -e "$2" "$body" > /dev/null 2>&1
}

id=${RUN_ID:-}
if [[ -z "$id" ]]; then
    get "workflows/$WORKFLOW/runs?branch=master&event=push&per_page=$RUNS" \
        '.workflow_runs | type == "array" and all(.[]; .id | type == "number")' || error "cannot read the runs of $WORKFLOW ($why)"
    for run in $(jq '.workflow_runs[].id' "$body"); do
        get "runs/$run/jobs?per_page=100" '.jobs | type == "array" and all(.[]; .name | type == "string")' ||
            error "cannot read the jobs of run $run ($why)"
        if jq -e 'any(.jobs[]; .name == "all-jobs-passed" and .conclusion == "success")' "$body" > /dev/null; then
            id=$run
            break
        fi
    done
    [[ -n "$id" ]] || error "all-jobs-passed succeeded in none of the newest $RUNS master runs; give a run id"
fi
[[ "$id" =~ ^[1-9][0-9]*$ ]] || error "the run id is not a positive number"

if [[ "$GITHUB_EVENT_NAME" == schedule ]]; then
    get "artifacts?name=macos-arm64-tests-passed-$id&per_page=100" \
        '.artifacts | type == "array" and all(.[]; .workflow_run | type == "object" or type == "null")' ||
        error "cannot read the artifacts of passed tests ($why)"
    passed=$(jq '[.artifacts[].workflow_run | select(.head_branch == "scratch/P2-141-c" and .head_repository_id == .repository_id) | .id][0]' "$body")
    if [[ "$passed" != null ]]; then
        echo "::notice::run $id: the tests passed already, in run $passed; no Mac is asked for"
        exit 0
    fi
fi

if ! get "runs/$id" 'all(.path, .head_sha, .event; type == "string")'; then
    [[ "$why" != "HTTP 404" ]] || error "there is no run $id"
    error "cannot read run $id ($why)"
fi
path=$(jq -r .path "$body")
[[ "$path" == ".github/workflows/$WORKFLOW" ]] || error "run $id is a run of $path, not of $WORKFLOW"
[[ "$(jq -r .head_repository.full_name "$body")" == "$GITHUB_REPOSITORY" ]] ||
    error "run $id: the run must belong to this repository"
[[ -z "${RUN_ID:-}" || "$(jq -r .head_branch "$body")" == "$GITHUB_REF_NAME" ]] ||
    error "run $id: the run must be of the branch or tag this workflow is started on ($GITHUB_REF_NAME)"
line=$(jq -r '"head commit \(.head_sha), event \(.event), repository \(.head_repository.full_name), " +
    "branch or tag \(.head_branch), conclusion \(.conclusion // .status)"' "$body")

get "runs/$id/artifacts?per_page=100" '.artifacts | type == "array" and all(.[]; .expired | type == "boolean")' ||
    error "cannot read the artifacts of run $id ($why)"
for p in "${PROGRAMS[@]}"; do
    state=$(jq -r --arg p "$p" '[.artifacts[] | select(.name == $p) | .expired]
        | if length == 0 then "missing" elif all then "expired" else "ok" end' "$body")
    [[ "$state" == ok ]] || error "run $id: $p is $state"
done
echo "run $id: $line"
echo "run_id=$id" >> "$GITHUB_OUTPUT"
