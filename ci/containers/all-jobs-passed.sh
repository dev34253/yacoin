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
# NO_RUNNER_JOB also passes when GitHub acquired no runner for it, with a
# ::warning:: line and "ok   <job>: <result> (no runner acquired)". GitHub
# gives such a job the result "abandoned" in the needs context and the
# conclusion "cancelled" in the jobs API; the script checks a job whose
# result is abandoned or cancelled. Only for that job and those results does
# the script read the GitHub API, with gh (GH_TOKEN, and GITHUB_REPOSITORY, GITHUB_RUN_ID and
# GITHUB_RUN_ATTEMPT as the runner sets them). The jobs of this run attempt
# must hold exactly one job of that name, cancelled, without a runner and
# without steps, whose started_at equals its created_at. When its
# completed_at is not earlier than its started_at, it is the original. When
# completed_at is earlier, it is a copy carried over from an earlier attempt
# (a copy keeps its original's completed_at and has no annotations), and the
# original is the one job of an earlier attempt with the same name and
# completed_at that is an original as above. The original's check run must
# have an annotation that starts with NOT_ACQUIRED. Anything else, a missing
# variable or gh, or a failed API call fails the job as any other result
# but success.
#
# A GitHub API read that fails with a server error (HTTP 5xx), a timeout or
# a reset connection is tried again after 5, 15 and 30 seconds, 4 tries in
# all; any other failure is not. When it still fails, the error names the
# HTTP status, the timeout or reset connection, or gh's exit status, and the
# number of tries when it was tried again.
# ALL_JOBS_PASSED_NO_BACKOFF=1, for the tests, tries again without waiting.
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

# not_acquired <job>: succeeds when GitHub acquired no runner for <job> in
# this run attempt (see the header); otherwise prints why not and fails.
not_acquired() {
    local v jobs facts kind id completed originals a
    for v in GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GH_TOKEN; do
        [[ -n "${!v:-}" ]] || { echo "::error::$1: cannot check for a runner: $v is empty or unset"; return 1; }
    done
    [[ "$GITHUB_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] ||
        { echo "::error::$1: cannot check for a runner: GITHUB_RUN_ATTEMPT is '$GITHUB_RUN_ATTEMPT'"; return 1; }
    command -v gh > /dev/null || { echo "::error::$1: cannot check for a runner: gh is not installed"; return 1; }
    jobs_of "$GITHUB_RUN_ATTEMPT" || { echo "::error::$1: cannot read the jobs of this run attempt ($api_why)"; return 1; }
    # "original" or "copy", then the job's id and completed_at.
    facts=$(jq -r --arg n "$1" "$JQ_NO_RUNNER"'
        [.[] | select(.name == $n)]
        | if length != 1 then error("\(length) jobs of that name in this run attempt")
          elif (.[0] | no_runner | not) then error("it ran, was not cancelled, or did not start when it was created")
          elif (.[0] | original) then .[0] | "original\t\(.id)\t\(.completed_at)"
          else .[0] | "copy\t\(.id)\t\(.completed_at)" end' <<< "$jobs" 2>&1) ||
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

total=0
failed=()
while IFS=$'\t' read -r job result; do
    total=$((total + 1))
    if [[ "$result" == success ]]; then
        echo "ok   $job: $result"
    elif [[ "$job" == prune-caches && "$result" == skipped && "$MASTER_PUSH" == false ]]; then
        echo "ok   $job: $result (not a push to master)"
    elif [[ "$job" == "$ANALYSIS_JOB" && "$result" == skipped && "$ANALYSIS_PUSH" == false ]]; then
        echo "ok   $job: $result (not a push to master or to a scratch/ branch)"
    elif [[ "$job" == "$NO_RUNNER_JOB" && ( "$result" == cancelled || "$result" == abandoned ) ]] && not_acquired "$job"; then
        echo "::warning::$job: no runner acquired; its tests did not run in this run attempt"
        echo "ok   $job: $result (no runner acquired)"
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
