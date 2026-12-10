#!/usr/bin/env bash
# The result of the CI job all-jobs-passed: passes only when every job it
# needs passed.
#
# Usage: NEEDS_JSON=<needs context as JSON> MASTER_PUSH=true|false \
#            ci/containers/all-jobs-passed.sh
#
#   NEEDS_JSON   the needs context, ${{ toJSON(needs) }}: one object with an
#                entry {"result": ..., "outputs": {...}} per needed job
#   MASTER_PUSH  true on a push to master, false otherwise
#
# A needed job passes when its result is success; prune-caches also passes
# when it was skipped and MASTER_PUSH is false. Prints one line per needed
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
set -euo pipefail

NO_RUNNER_JOB=unit-tests-macos-arm64
NOT_ACQUIRED="The job was not acquired by Runner of type hosted"
# jq: no_runner is true for a job that was cancelled without a runner (none
# or "") and without steps, started when it was created, with string
# timestamps; original is true for such a job that completed no earlier.
JQ_NO_RUNNER='def no_runner: .conclusion == "cancelled" and (.runner_name // "") == "" and ((.steps // []) | length) == 0
    and (.created_at | type) == "string" and .started_at == .created_at and (.completed_at | type) == "string";
  def original: no_runner and .completed_at >= .started_at;'

error() { echo "::error::$*"; exit 1; }

[[ -n "${NEEDS_JSON:-}" ]] || error "NEEDS_JSON is empty or unset"
[[ "${MASTER_PUSH:-}" == true || "${MASTER_PUSH:-}" == false ]] ||
    error "MASTER_PUSH is '${MASTER_PUSH:-}', not true or false"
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

# jobs_of <attempt>: the jobs of that attempt of this run, every page, as one
# JSON array.
jobs_of() {
    gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$1/jobs?per_page=100" < /dev/null |
        jq -s '[.[].jobs[]]'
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
    jobs=$(jobs_of "$GITHUB_RUN_ATTEMPT") || { echo "::error::$1: cannot read the jobs of this run attempt"; return 1; }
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
            jobs=$(jobs_of "$a") || { echo "::error::$1: cannot read the jobs of run attempt $a"; return 1; }
            originals+=$(jq -r --arg n "$1" --arg c "$completed" "$JQ_NO_RUNNER"'
                .[] | select(.name == $n and .completed_at == $c and original) | " \(.id)"' <<< "$jobs") ||
                { echo "::error::$1: cannot read the jobs of run attempt $a"; return 1; }
        done
        id=${originals# }
        [[ -n "$id" && "$id" != *" "* ]] ||
            { echo "::error::$1: carried over from an earlier attempt without one original (${id:-none})"; return 1; }
    fi
    gh api --paginate "repos/$GITHUB_REPOSITORY/check-runs/$id/annotations" < /dev/null |
        jq -e -s --arg t "$NOT_ACQUIRED" 'add // [] | any(.[]; (.message // "") | startswith($t))' > /dev/null ||
        { echo "::error::$1: cancelled, but job $id has no annotation '$NOT_ACQUIRED', or it could not be read"; return 1; }
}

total=0
failed=()
while IFS=$'\t' read -r job result; do
    total=$((total + 1))
    if [[ "$result" == success ]]; then
        echo "ok   $job: $result"
    elif [[ "$job" == prune-caches && "$result" == skipped && "$MASTER_PUSH" == false ]]; then
        echo "ok   $job: $result (not a push to master)"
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
