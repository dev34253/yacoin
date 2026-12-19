#!/usr/bin/env bash
# The result of the CI job all-jobs-passed: passes only when every job it
# needs passed.
#
# Usage: NEEDS_JSON=<needs context as JSON> MASTER_PUSH=true|false \
#            ANALYSIS_PUSH=true|false ci/containers/all-jobs-passed.sh
#
#   NEEDS_JSON   the needs context, ${{ toJSON(needs) }}: one object with an
#                entry {"result": ..., "outputs": {...}} per needed job
#   MASTER_PUSH  true on a push to master, false otherwise
#   ANALYSIS_PUSH
#                true on a push to master or to a scratch/ branch, false
#                otherwise
#
# A needed job passes when its result is success; prune-caches also passes
# when it was skipped and MASTER_PUSH is false, and ANALYSIS_JOB when it was
# skipped and ANALYSIS_PUSH is false. Prints one line per needed
# job ("ok   <job>: <result>" or "FAIL <job>: <result>") and a summary.
# Exit status 0 when every needed job passed; 1 when one did not, and when
# an input is missing, empty or not as described (needs jq).
#
# NO_RUNNER_JOB is the one job of the workflow with continue-on-error: true,
# so a run in which GitHub acquires no runner for it can pass; its result in
# the needs context is success also when it ran and failed. For that job,
# when its result is success, cancelled or abandoned, the jobs API decides,
# read with gh (GH_TOKEN, and GITHUB_REPOSITORY, GITHUB_RUN_ID and
# GITHUB_RUN_ATTEMPT as the runner sets them); the script reads the GitHub
# API for no other job and no other result. The jobs of this run attempt
# must hold exactly one job of that name; while its status is not
# completed, they are read again after 5, 15 and 30 seconds, 4 reads in
# all. The job passes, with "ok   <job>: <result> (jobs API: <conclusion>)",
# when its conclusion is success and its result is success. It also passes
# when GitHub acquired no runner for it, with a ::warning:: line and
# "ok   <job>: <result> (jobs API: cancelled, no runner acquired)": GitHub
# gives such a job the conclusion "cancelled" in the jobs API, and the job
# is cancelled, without a runner and without steps, and its started_at
# equals its created_at. When its completed_at is not earlier than its
# started_at, it is the original. When completed_at is earlier, it is a copy
# carried over from an earlier attempt (a copy keeps its original's
# completed_at and has no annotations), and the original is the one job of
# an earlier attempt with the same name and completed_at that is an original
# as above. The original's check run must have an annotation that starts
# with NOT_ACQUIRED. Anything else fails the job, with "FAIL <job>:
# <result> (jobs API: <conclusion>)" when the API showed one job of that name
# ("status <status>" when it did not complete), and "FAIL <job>: <result>"
# when it did not (a missing variable or gh, a failed API call); an
# ::error:: line before it says why.
#
# A GitHub API read that fails with a server error (HTTP 5xx), a timeout or
# a reset connection is tried again after 5, 15 and 30 seconds, 4 tries in
# all; any other failure is not. When it still fails, the error names the
# HTTP status, the timeout or reset connection, or gh's exit status, and the
# number of tries when it was tried again. A read that still fails (a rate
# limit, HTTP 403 or 429, is not tried again) fails NO_RUNNER_JOB, also in a
# run in which it passed.
# ALL_JOBS_PASSED_NO_BACKOFF=1, for the tests, reads and tries again without
# waiting.
set -euo pipefail

NO_RUNNER_JOB=unit-tests-macos-arm64
# The job that runs on pushes to master and to scratch/ branches only.
ANALYSIS_JOB=static-analysis
NOT_ACQUIRED="The job was not acquired by Runner of type hosted"
# jq: no_runner is true for a job that was cancelled without a runner (none
# or "") and without steps, started when it was created, with string
# timestamps; original is true for such a job that completed no earlier.
JQ_NO_RUNNER='def no_runner: .conclusion == "cancelled" and (.runner_name // "") == "" and ((.steps // []) | length) == 0
    and (.created_at | type) == "string" and .started_at == .created_at and (.completed_at | type) == "string";
  def original: no_runner and .completed_at >= .started_at;'
# The delays in seconds before the second, third and fourth try of an API
# read.
API_DELAYS=(5 15 30)

error() { echo "::error::$*"; exit 1; }

[[ -n "${NEEDS_JSON:-}" ]] || error "NEEDS_JSON is empty or unset"
[[ "${MASTER_PUSH:-}" == true || "${MASTER_PUSH:-}" == false ]] ||
    error "MASTER_PUSH is '${MASTER_PUSH:-}', not true or false"
[[ "${ANALYSIS_PUSH:-}" == true || "${ANALYSIS_PUSH:-}" == false ]] ||
    error "ANALYSIS_PUSH is '${ANALYSIS_PUSH:-}', not true or false"
command -v jq > /dev/null || error "jq is not installed"

# One line "<job><tab><result>" per needed job, in the order of the input.
# Anything but exactly one non-empty object of such entries is an error.
filter='
    if length != 1 or (.[0] | type) != "object" or (.[0] | length) == 0
    then error("not one non-empty JSON object") else .[0] end
    | to_entries[]
    | if (.key | test("^[A-Za-z0-9_-]+\\z")) and (.value | type) == "object"
         and (.value.result | type) == "string" and (.value.result | test("^[a-z_]+\\z"))
      then "\(.key)\t\(.value.result)"
      else error("no result for a needed job") end'
results=$(jq -r -s "$filter" <<< "$NEEDS_JSON" 2>&1) || error "NEEDS_JSON: ${results//$'\n'/ }"

# api_get <path>: reads <path> of the GitHub API, every page, with gh into
# api_out; gh's messages go to stderr. A try that fails with a server error
# (gh prints "gh: <message> (HTTP 5xx)" or "gh: HTTP 5xx") or with a timeout
# or a reset connection (gh prints Go's error, 'Get "<url>": ...' ending in
# "i/o timeout", "net/http: TLS handshake timeout" or "connection reset by
# peer") is tried again after the next of API_DELAYS. On failure sets
# api_why to the HTTP status, "timeout", "connection reset" or gh's exit
# status, followed by " after <n> tries" after more than one, and fails.
api_get() {
    local errf st status retry try=1
    errf=$(mktemp)
    while :; do
        st=0
        api_out=$(gh api --paginate "$1" < /dev/null 2> "$errf") || st=$?
        cat "$errf" >&2
        if (( st == 0 )); then rm -f "$errf"; return 0; fi
        retry=false
        status=$(sed -nE 's/^gh: (HTTP ([0-9]{3})|.* \(HTTP ([0-9]{3})\))$/\2\3/p' "$errf" | tail -n 1)
        if [[ -n "$status" ]]; then
            api_why="HTTP $status"
            [[ "$status" != 5?? ]] || retry=true
        elif grep -qE '^Get "[^"]*": (.*: )?(i/o timeout|net/http: TLS handshake timeout)$' "$errf"; then
            api_why=timeout; retry=true
        elif grep -qE '^Get "[^"]*": (.*: )?connection reset by peer$' "$errf"; then
            api_why="connection reset"; retry=true
        else
            api_why="gh exit status $st"
        fi
        if [[ "$retry" != true ]] || (( try > ${#API_DELAYS[@]} )); then
            break
        fi
        [[ "${ALL_JOBS_PASSED_NO_BACKOFF:-}" == 1 ]] || sleep "${API_DELAYS[try - 1]}"
        try=$((try + 1))
    done
    rm -f "$errf"
    (( try == 1 )) || api_why+=" after $try tries"
    return 1
}

# jobs_of <attempt>: sets jobs to the jobs of that attempt of this run, every
# page, as one JSON array; on failure sets api_why and fails.
jobs_of() {
    api_get "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$1/jobs?per_page=100" || return 1
    jobs=$(jq -s '[.[].jobs[]]' <<< "$api_out") || { api_why="not the jobs API's JSON"; return 1; }
}

# attempt_job <job>: sets job_json to the one job of that name among the
# jobs of this run attempt and api_seen to its conclusion. While its status
# is not completed, the jobs are read again after the next of API_DELAYS, 4
# reads in all. On failure prints why, sets api_seen to "status <status>"
# when the job did not complete, and fails.
attempt_job() {
    local v try=1 status
    for v in GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GH_TOKEN; do
        [[ -n "${!v:-}" ]] || { echo "::error::$1: cannot read the jobs API: $v is empty or unset"; return 1; }
    done
    [[ "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] ||
        { echo "::error::$1: cannot read the jobs API: GITHUB_RUN_ATTEMPT is '$GITHUB_RUN_ATTEMPT'"; return 1; }
    command -v gh > /dev/null || { echo "::error::$1: cannot read the jobs API: gh is not installed"; return 1; }
    while :; do
        jobs_of "$GITHUB_RUN_ATTEMPT" || { echo "::error::$1: cannot read the jobs of this run attempt ($api_why)"; return 1; }
        job_json=$(jq -c --arg n "$1" '[.[] | select(.name == $n)]
            | if length != 1 then error("\(length) jobs of that name in this run attempt") else .[0] end' <<< "$jobs" 2>&1) ||
            { echo "::error::$1: ${job_json//$'\n'/ }"; return 1; }
        status=$(jq -r '.status' <<< "$job_json")
        if [[ "$status" == completed ]]; then
            api_seen=$(jq -r '.conclusion' <<< "$job_json")
            return 0
        fi
        (( try <= ${#API_DELAYS[@]} )) || {
            api_seen="status $status"
            echo "::error::$1: not completed in the jobs API after $try reads (status $status)"
            return 1
        }
        [[ "${ALL_JOBS_PASSED_NO_BACKOFF:-}" == 1 ]] || sleep "${API_DELAYS[try - 1]}"
        try=$((try + 1))
    done
}

# not_acquired <job>: succeeds when job_json, the job of this run attempt,
# shows that GitHub acquired no runner for <job> (see the header); otherwise
# prints why not and fails.
not_acquired() {
    local facts kind id completed originals a
    # "original" or "copy", then the job's id and completed_at.
    facts=$(jq -r "$JQ_NO_RUNNER"'
        if (no_runner | not) then error("it ran, was not cancelled, or did not start when it was created")
        elif original then "original\t\(.id)\t\(.completed_at)"
        else "copy\t\(.id)\t\(.completed_at)" end' <<< "$job_json" 2>&1) ||
        { echo "::error::$1: cancelled, but ${facts//$'\n'/ }"; return 1; }
    IFS=$'\t' read -r kind id completed <<< "$facts"
    if [[ "$kind" == copy ]]; then
        # Carried over from an earlier attempt: its original decides.
        originals=""
        for (( a = GITHUB_RUN_ATTEMPT - 1; a >= 1; a-- )); do
            jobs_of "$a" || { echo "::error::$1: cannot read the jobs of run attempt $a ($api_why)"; return 1; }
            originals+=$(jq -r --arg n "$1" --arg c "$completed" "$JQ_NO_RUNNER"'
                .[] | select(.name == $n and .completed_at == $c and original) | " \(.id)"' <<< "$jobs") ||
                { echo "::error::$1: cannot read the jobs of run attempt $a"; return 1; }
        done
        id=${originals# }
        [[ -n "$id" && "$id" != *" "* ]] ||
            { echo "::error::$1: carried over from an earlier attempt without one original (${id:-none})"; return 1; }
    fi
    api_get "repos/$GITHUB_REPOSITORY/check-runs/$id/annotations" ||
        { echo "::error::$1: cannot read the annotations of job $id ($api_why)"; return 1; }
    jq -e -s --arg t "$NOT_ACQUIRED" 'add // [] | any(.[]; (.message // "") | startswith($t))' <<< "$api_out" > /dev/null ||
        { echo "::error::$1: cancelled, but job $id has no annotation '$NOT_ACQUIRED', or they are not the API's JSON"; return 1; }
}

# api_passed <job> <result>: succeeds when the jobs API shows that <job>
# succeeded and <result>, its result in needs, is success, or when GitHub
# acquired no runner for it (no_runner is then true); sets api_seen as
# attempt_job does. Otherwise prints why not and fails.
api_passed() {
    no_runner=false
    attempt_job "$1" || return 1
    if [[ "$api_seen" == success && "$2" == success ]]; then return 0; fi
    if jq -e "$JQ_NO_RUNNER"' no_runner' <<< "$job_json" > /dev/null; then
        not_acquired "$1" || return 1
        no_runner=true
        return 0
    fi
    echo "::error::$1: $2 in needs, $api_seen in the jobs API"
    return 1
}

total=0
failed=()
while IFS=$'\t' read -r job result; do
    total=$((total + 1))
    if [[ "$job" == "$NO_RUNNER_JOB" && ( "$result" == success || "$result" == cancelled || "$result" == abandoned ) ]]; then
        api_seen=""
        if api_passed "$job" "$result"; then
            if [[ "$no_runner" == true ]]; then
                echo "::warning::$job: no runner acquired; its tests did not run in this run attempt"
                echo "ok   $job: $result (jobs API: $api_seen, no runner acquired)"
            else
                echo "ok   $job: $result (jobs API: $api_seen)"
            fi
        else
            echo "FAIL $job: $result${api_seen:+ (jobs API: $api_seen)}"
            failed+=("$job")
        fi
    elif [[ "$result" == success ]]; then
        echo "ok   $job: $result"
    elif [[ "$job" == prune-caches && "$result" == skipped && "$MASTER_PUSH" == false ]]; then
        echo "ok   $job: $result (not a push to master)"
    elif [[ "$job" == "$ANALYSIS_JOB" && "$result" == skipped && "$ANALYSIS_PUSH" == false ]]; then
        echo "ok   $job: $result (not a push to master or to a scratch/ branch)"
    else
        echo "FAIL $job: $result"
        failed+=("$job")
    fi
done <<< "$results"

if (( ${#failed[@]} )); then
    joined=$(printf ', %s' "${failed[@]}")
    error "${#failed[@]} of $total needed jobs did not pass: ${joined:2}"
fi
echo "$total of $total needed jobs passed"
