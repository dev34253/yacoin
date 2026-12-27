#!/usr/bin/env bash
# Cancels this run of the workflow macos-arm64-tests.yml when no runner takes
# its job unit-tests-macos-arm64 within QUEUED seconds.
#
# Usage: GH_TOKEN=<token> ci/containers/macos-arm64-watch-runner.sh
#
# Reads the jobs of this run attempt every WATCH_POLL seconds. Exits 0 when
# the job runs or has ended. Cancels the run only on an answer that shows the
# job queued for QUEUED seconds or longer; then waits for the cancel to end
# this script. After any other answer, or a cancel the API does not accept, it
# reads again. Prints one ::error:: line and exits 1 WATCH_LIMIT seconds after
# its start, or when it still runs WATCH_CANCEL seconds after an accepted
# cancel. The WATCH_ variables are for its tests.
#
# Uses the API at GITHUB_API_URL for GITHUB_REPOSITORY, GITHUB_RUN_ID and
# GITHUB_RUN_ATTEMPT, as the runner sets them. Needs curl and jq.
set -euo pipefail

JOB=unit-tests-macos-arm64
QUEUED=720

error() { echo "::error::$*"; exit 1; }

for v in GH_TOKEN GITHUB_API_URL GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT; do
    [[ -n "${!v:-}" ]] || error "$v is empty or unset"
done
body=$(mktemp)
trap 'rm -f "$body"' EXIT

# request <HTTP status> <method> <path>: sends a request for <path> of this
# run, the answer into the file body. Fails, with the reason in why, unless
# the answer has the status.
request() {
    why=$(curl -sS --max-time 30 -X "$2" -H @- -o "$body" -w 'HTTP %{http_code}' \
        "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/$3" \
        <<< "Authorization: Bearer $GH_TOKEN") || why="curl exit status $?"
    [[ "$why" == "HTTP $1" ]]
}

while :; do
    if ! request 200 GET "attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100"; then
        why="cannot read its jobs ($why)"
    elif ! read -r status age < <(jq -r --arg job "$JOB" '[.jobs[] | select(.name == $job)][0]
            | if . then "\(.status) \(now - (.created_at | fromdateiso8601) | floor)" else "unlisted 0" end' "$body" 2> /dev/null); then
        why="cannot read its jobs (not the API's JSON)"
    elif [[ "$status" == in_progress || "$status" == completed ]]; then
        echo "$JOB is $status: nothing to cancel"
        exit 0
    elif [[ "$status" == queued ]] && (( age >= QUEUED )); then
        if request 202 POST cancel; then
            echo "::notice::no runner took $JOB within $QUEUED s: this run is cancelled"
            sleep "${WATCH_CANCEL:-300}"
            error "run $GITHUB_RUN_ID still runs after its cancel"
        fi
        why="the cancel was not accepted ($why)"
    else
        why="$JOB is $status"
    fi
    (( SECONDS < ${WATCH_LIMIT:-1020} )) || error "run $GITHUB_RUN_ID is not cancelled: $why"
    sleep "${WATCH_POLL:-15}"
done
