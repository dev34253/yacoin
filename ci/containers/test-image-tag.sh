#!/usr/bin/env bash
# Tests of image-tag.sh and of the CI workflow's use of its tags. Quick, no
# Docker needed.
#
# Usage: ci/containers/test-image-tag.sh
#
#   - the same files give the same tag, from any directory and locale;
#   - the inputs of each image are its Dockerfile and every file it COPYs or
#     ADDs (parsed here independently of image-tag.sh), and nothing else;
#   - changing any input changes the tag, changing any other file does not;
#   - what image-tag.sh cannot hash (globs, URLs, --from, missing files,
#     directories, line continuations, heredocs) is an error, not a wrong tag;
#   - every docker run in .github/workflows/ runs an image tagged by
#     image-tag.sh, for an image defined here, and the workflow leaves the
#     ccache config to the entrypoints;
#   - only the docker runs of the unit-tests-tsan mode turn Docker's seccomp
#     filter off (the mode needs it, see entrypoint.sh), and they do;
#   - every job that runs docker has exactly one image step, and no other job
#     has one;
#   - each job runs its image: the test, sanitizer, fuzz and coverage jobs
#     unit-tests-clang19 and static-analysis debian.13, build-ubuntu-2204,
#     build-low-difficulty and warnings ubuntu.22.04, unit-tests-gcc15
#     ubuntu.26.04, build-ubuntu-2204-arm64 ubuntu.22.04.arm64, the cross
#     builds their own (build-macos-arm64 the macos image); exactly
#     functional-tests, build-ubuntu-2204, build-ubuntu-2204-arm64,
#     build-windows, build-macos and unit-tests-gcc15 publish their image,
#     each logged in to the registry (registry-login 'true', packages:
#     write); build-ubuntu-2204-arm64 runs on ubuntu-24.04-arm and uploads
#     its unit test logs once, only on failure, named per attempt, and no
#     job that runs another image runs on an arm64 runner (a label ending in
#     -arm);
#   - the sanitizer jobs run their modes (unit-tests-asan, unit-tests-tsan,
#     fuzz-corpus, functional-tests-asan), with ccache off; the warnings job
#     runs its mode with ccache on; a job runs the no-wallet mode; the
#     compiler jobs unit-tests-gcc15 and unit-tests-clang19 each run their
#     mode in one docker run with ccache on and upload only when they fail;
#   - static-analysis runs only on a push to master or to a scratch/ branch
#     (its if: is all-jobs-passed's ANALYSIS_PUSH), on ubuntu-latest with a
#     timeout of 90 minutes; it runs the static-analysis mode in one docker
#     run with ccache off, in a step whose run: block is written as here
#     (its commands cannot fail it) and whose timeout of 80 minutes is above
#     the mode's build bound and default tool bound (read from
#     entrypoint.sh) and the time before them, and which the job's timeout
#     covers; an always() step removes its container; it uploads nothing
#     and no upload path of the workflow names it;
#   - unit-tests-asan runs one leg per sanitizer (SANITIZE),
#     functional-tests-asan and the coverage-functional-<n> jobs one shard
#     each (FTEST_SHARD), and coverage-report merges every shard;
#   - the caches: every save runs only on a push to master, with no run id
#     or attempt in its key; the jobs that save keep a depends entry
#     (<kind>-depends-<image tag>-<depends hash>, exact key only) and a
#     ccache entry (<kind>-ccache-<image tag>-<commit>), each saved under
#     the key its restore looked up and only without an exact hit; the build
#     jobs and the compiler jobs restore nothing on a tag push and, on a push
#     to master, only look up their keys (lookup-only), while no other job's
#     cache step sets lookup-only; the compiler jobs keep a depends entry
#     (<image>/depends-built-<job> and depends-sources) and a ccache entry of
#     the kind named after the job; build-low-difficulty uses the depends entry of
#     build-ubuntu-2204; build-macos-arm64 runs the macOS image's
#     build-arm64 mode and keeps a depends and a ccache entry of the kind
#     release-arm64, whose keys differ from build-macos's;
#     build-ubuntu-2204-arm64 runs the build-arm64 mode of its image and
#     keeps a depends and a ccache entry of the kind release; every saved
#     key, resolved (the image's tag id from image-tag.sh, 64 hex digits for
#     the depends hash, 40 for the commit), matches the pattern prune-caches
#     groups the entries by, and a key with anything else unresolved does
#     not; the sanitizer
#     and coverage jobs (fuzz-corpus, functional-tests-asan,
#     unit-tests-asan, unit-tests-tsan, coverage-unit, coverage-functional-<n>)
#     and static-analysis restore the functional-tests depends entry and
#     save none; the
#     unit-tests job restores the functional-tests depends entry, saves none
#     and keeps a ccache entry of its own
#     (unit-tests-ccache-<image tag>-<commit>, saved only on a push to master
#     without an exact hit); the warnings job keeps a depends and a ccache
#     entry of its own as the saving jobs do; prune-caches runs only
#     on a push to master, runs no docker, needs every job that saves a cache
#     and is the one job with actions: write;
#   - all-jobs-passed.sh passes only when every needed job succeeded (and
#     prune-caches succeeded or, outside a push to master, was skipped, and
#     static-analysis succeeded or, outside a push to master or to a
#     scratch/ branch, was skipped), and fails on any other result and on
#     empty, malformed or missing input (MASTER_PUSH and ANALYSIS_PUSH
#     included);
#     unit-tests-macos-arm64 (continue-on-error: true) with the result
#     success, abandoned or cancelled is decided by the jobs API of the run
#     attempt (a fake gh): with success, its conclusion success passes, also
#     for a copy carried over from an earlier attempt; with any of the
#     three, a job for which no runner was acquired, or the original of
#     such a copy, whose check run has GitHub's "not acquired" annotation,
#     passes with a warning; the line names the conclusion; a job not yet
#     completed is read again, 4 reads in all, waiting 5, 15 and 30
#     seconds; every other case of that job, any other job, a missing
#     variable or gh, and an API error fail; an API read that fails with a
#     server error (HTTP 5xx), a timeout or a reset connection is tried
#     again, 4 tries in all, waiting 5, 15 and 30 seconds (a fake sleep),
#     and any other error is not; a read that still fails names the HTTP
#     status or the kind of error, and the tries when it was tried again; a
#     run whose needs do not hold that job reads no API; planted copies of
#     the script, each with one condition changed, must fail their named
#     case;
#   - macos-arm64-tests.sh, on fake programs: prints the bash version, both
#     -version outputs with their exit statuses (also into LOGDIR/version.txt)
#     and run-unit-suites.sh's lines (logs in LOGDIR/suites), from any working
#     directory; exits 1 when a -version run or a suite fails, after running
#     every part; names a missing or not executable program and runs nothing;
#     exits 2 for a wrong number of arguments;
#   - the workflow's jobs are plain keys at two spaces under jobs:, the last
#     top-level key; the one line of the workflow, but full-line comments,
#     that names continue-on-error is the job-level "continue-on-error: true"
#     of all-jobs-passed.sh's NO_RUNNER_JOB; all-jobs-passed needs every
#     other job, runs always and is written as expected; exactly one step of
#     one job runs this script, with no if: on the step or the job. Planted
#     copies of the workflow, each with one change, must fail their named
#     check;
#   - unit-tests-macos-arm64 needs exactly build-macos-arm64, runs on
#     macos-26, has no if: and only contents: read, downloads exactly the
#     three arm64 programs (name and path only, from this run), which
#     build-macos-arm64 uploads (test_bitcoin too), makes them executable,
#     runs macos-arm64-tests.sh on them in one step as written here, and
#     uploads its LOGDIR only on failure, named per attempt; it runs no
#     docker, image step or cache; all-jobs-passed.sh's NO_RUNNER_JOB is that
#     job. Planted copies, each with one change, must fail their named check;
#   - the workflow has 23 jobs.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TAG="$HERE/image-tag.sh"

failures=()
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures+=("$*"); }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

work="$(mktemp -d "${TMPDIR:-/tmp}/yacoin-tag-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

mapfile -t images < <(cd "$HERE" && ls Dockerfile.* | sed 's/^Dockerfile\.//')
(( ${#images[@]} > 0 )) || { echo "no Dockerfiles in $HERE" >&2; exit 1; }

# The files a Dockerfile COPYs or ADDs, parsed here without image-tag.sh: the
# words of each COPY/ADD instruction without its options and its destination.
copied_files() {
    awk 'toupper($1) == "COPY" || toupper($1) == "ADD" {
             for (i = 2; i < NF; i++) if ($i !~ /^--/) print $i
         }' "$1" | LC_ALL=C sort -u
}

# tag_of <dir> <image>: the tag computed by a copy of image-tag.sh in <dir>.
tag_of() { "$1/image-tag.sh" "$2"; }

echo "== image-tag.sh on the images here =="
for image in "${images[@]}"; do
    if ! t1=$("$TAG" "$image"); then fail "$image: image-tag.sh failed"; continue; fi
    t2=$(cd / && LC_ALL=C "$TAG" "$image")
    t3=$(cd "$work" && LC_ALL=en_US.UTF-8 "$TAG" "$image" 2>/dev/null)
    check "$image: same tag on every run, from any directory and locale ($t1)" \
        test "$t1" = "$t2" -a "$t1" = "$t3"
    check "$image: tag is ghcr.io/dev34253/yacoin-build:$image-<12 hex digits>" \
        grep -qxE "ghcr\.io/dev34253/yacoin-build:${image//./\\.}-[0-9a-f]{12}" <<< "$t1"
    t4=$("$TAG" --repo registry.example/owner/name "$image")
    check "$image: --repo changes only the repository" test "$t4" = "registry.example/owner/name:${t1#*:}"

    mapfile -t inputs < <("$TAG" --inputs "$image")
    check "$image: the first input is Dockerfile.$image" test "${inputs[0]:-}" = "Dockerfile.$image"
    want=("Dockerfile.$image")
    mapfile -t -O 1 want < <(copied_files "$HERE/Dockerfile.$image")
    check "$image: the inputs are the Dockerfile and its COPY/ADD sources (${want[*]})" \
        test "${inputs[*]}" = "${want[*]}"
    (( ${#want[@]} > 1 )) || fail "$image: the Dockerfile copies no file (the parse above found nothing)"
done

# Each image's tag starts with its own image's name, so each image has a tag
# of its own (first on a copy of image-tag.sh whose tags drop the name).
# tag_names_ok <dir>: the tags of the copy of image-tag.sh in <dir>.
tag_names_ok() {
    local image t
    for image in "${images[@]}"; do
        t=$("$1/image-tag.sh" "$image") || return 1
        [[ "${t#*:}" == "$image-"* ]] || return 1
    done
}
names="$work/names"
cp -a "$HERE" "$names"
sed -i 's/^\( *echo "\$REPO:\)\$image-\(\$hash"\)$/\1\2/' "$names/image-tag.sh"
if cmp -s "$HERE/image-tag.sh" "$names/image-tag.sh"; then
    fail "planted (each image's tag starts with its own image's name): the copy is unchanged"
else
    tag_names_fail() { ! tag_names_ok "$1"; }
    check "a planted image-tag.sh whose tags drop the name fails: each image's tag starts with its own image's name" \
        tag_names_fail "$names"
fi
check "each image's tag starts with its own image's name" tag_names_ok "$HERE"

echo "== changing a file =="
mutable="$work/containers"
cp -a "$HERE" "$mutable"
declare -A before inputs_of
for image in "${images[@]}"; do
    before[$image]=$(tag_of "$mutable" "$image")
    # Searched as a whole: grep -q at the end of a pipe may exit before
    # image-tag.sh has written everything, which pipefail turns into a no.
    inputs_of[$image]=$("$TAG" --inputs "$image")
done
# Every file here: an input of some images, or of none.
mapfile -t files < <(cd "$HERE" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
for f in "${files[@]}"; do
    [[ "$f" != image-tag.sh ]] || continue
    cp -a "$mutable/$f" "$work/saved"
    printf '\n' >> "$mutable/$f"
    for image in "${images[@]}"; do
        after=$(tag_of "$mutable" "$image")
        if grep -qxF "$f" <<< "${inputs_of[$image]}"; then
            check "$image: changing its input $f changes the tag" test "$after" != "${before[$image]}"
        else
            check "$image: changing $f (not an input) keeps the tag" test "$after" = "${before[$image]}"
        fi
    done
    cp -a "$work/saved" "$mutable/$f"
done
# A change of content only, size unchanged, is seen too.
image=${images[0]}
sed -i '1s/^./X/' "$mutable/Dockerfile.$image"
check "$image: an edit that keeps the size changes the tag" test "$(tag_of "$mutable" "$image")" != "${before[$image]}"
cp -a "$HERE/Dockerfile.$image" "$mutable/Dockerfile.$image"
# The file mode as git records it (executable or not) is hashed; the bits a
# umask changes are not, so a checkout gives the same tag everywhere.
entry=$("$TAG" --inputs "$image" | sed -n 2p)
cp -a "$mutable/$entry" "$work/saved"
if [[ -x "$mutable/$entry" ]]; then chmod a-x "$mutable/$entry"; else chmod a+x "$mutable/$entry"; fi
check "$image: switching the executable bit of its input $entry changes the tag" \
    test "$(tag_of "$mutable" "$image")" != "${before[$image]}"
cp -a "$work/saved" "$mutable/$entry"; chmod g+w,o+w "$mutable/$entry"
check "$image: group and other write bits on $entry keep the tag" \
    test "$(tag_of "$mutable" "$image")" = "${before[$image]}"
cp -a "$work/saved" "$mutable/$entry"

echo "== Dockerfiles image-tag.sh must parse or reject =="
synth="$work/synth"
mkdir -p "$synth/sub"
cp "$HERE/image-tag.sh" "$synth/"
printf 'a\n' > "$synth/a.sh"; printf 'b\n' > "$synth/b.sh"; printf 'c\n' > "$synth/c.txt"; printf 'd\n' > "$synth/sub/d"
cat > "$synth/Dockerfile.multi" <<'EOF'
FROM scratch
# COPY not-a-file.sh /x
RUN echo one && \
    echo copy two
copy --chmod=755 b.sh a.sh /opt/
  ADD --chown=0:0 c.txt /c.txt
COPY sub/d /d
COPY a.sh /again
EOF
check "multi: options, lower case, indentation, comments, RUN continuations and duplicates" \
    test "$("$synth/image-tag.sh" --inputs multi | tr '\n' ' ')" = "Dockerfile.multi a.sh b.sh c.txt sub/d "
# A comment never continues onto the next line, even if it ends in a
# backslash; inside a continued instruction a comment line is dropped and the
# instruction goes on (as docker build parses it).
cat > "$synth/Dockerfile.comments" <<'END'
FROM scratch
# a comment that ends in a backslash \
COPY a.sh /a
RUN echo one \
# a comment inside the RUN \

  COPY nosuch.sh /not-a-copy
  # indented comment \
COPY b.sh /b
END
check "comments: a comment ending in a backslash does not hide the next COPY" \
    test "$("$synth/image-tag.sh" --inputs comments 2>&1 | tr '\n' ' ')" = "Dockerfile.comments a.sh b.sh "
reject() {
    local name="$1" line="$2" status=0
    printf 'FROM scratch\n%s\n' "$line" > "$synth/Dockerfile.$name"
    "$synth/image-tag.sh" "$name" > "$work/out" 2>&1 || status=$?
    check "rejected ($name): $line" test "$status" = 1
    grep -q 'error: ' "$work/out" || fail "$name: no 'error: ' message"
}
reject glob 'COPY *.sh /x/'
reject url 'ADD https://example.org/f /f'
reject from 'COPY --from=builder /x /x'
reject missing 'COPY nosuch.sh /x'
reject directory 'COPY sub /sub'
reject outside 'COPY ../x /x'
reject absolute 'COPY /etc/passwd /x'
reject continuation 'COPY a.sh \'
reject heredoc 'COPY <<EOF /x'
reject json 'COPY ["a.sh", "/x"]'
reject escape '# escape=`'
reject nodest 'COPY a.sh'
status=0; "$TAG" no-such-image > /dev/null 2>&1 || status=$?
check "an unknown image exits with status 2" test "$status" = 2
status=0; "$TAG" > /dev/null 2>&1 || status=$?
check "no image exits with status 2" test "$status" = 2

echo "== the workflow uses the tags =="
for wf in "$ROOT"/.github/workflows/*.yml; do
    name=${wf#"$ROOT"/}
    # Shell lines joined across their backslash continuations.
    joined=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$wf")
    # Commands, not comments that mention docker run.
    runs=$(grep -cE '^[[:space:]]*docker run ' <<< "$joined" || true)
    tagged=$(grep -E '^[[:space:]]*docker run ' <<< "$joined" | grep -c '"\$IMAGE_TAG"' || true)
    check "$name: all $runs docker runs run \"\$IMAGE_TAG\"" test "$runs" = "$tagged"
    check "$name: no image named directly (yacoin-build:<tag>)" \
        bash -c '! grep -nE "yacoin-build:[A-Za-z0-9\$]" "$1"' _ "$wf"
    while read -r image; do
        check "$name: IMAGE $image is defined here (Dockerfile.$image)" test -f "$HERE/Dockerfile.$image"
    done < <(sed -n 's/^ *IMAGE: *//p' "$wf" | LC_ALL=C sort -u)
    check "$name: leaves the ccache config to the entrypoints" bash -c '! grep -n "ccache\.conf" "$1"' _ "$wf"
    n=0
    while read -r run; do
        n=$((n + 1)); container="docker run $n"
        [[ ! "$run" =~ --name[[:space:]]+([^[:space:]]+) ]] || container=${BASH_REMATCH[1]}
        if [[ "$run" =~ \"\$IMAGE_TAG\"[[:space:]]+unit-tests-tsan[[:space:]]*$ ]]; then
            check "$name: $container (unit-tests-tsan) turns the seccomp filter off" \
                test "${run/ --security-opt seccomp=unconfined /}" != "$run"
        else
            check "$name: $container keeps the seccomp filter" test "${run/seccomp/}" = "$run"
        fi
        if [[ "$run" =~ \"\$IMAGE_TAG\"[[:space:]]+(unit-tests-asan|unit-tests-tsan|fuzz-corpus|functional-tests-asan)[[:space:]]*$ ]]; then
            check "$name: $container (${BASH_REMATCH[1]}) runs with ccache off" \
                test "${run/ -e CCACHE_DISABLE=1 /}" != "$run"
        fi
        if [[ "$run" =~ \"\$IMAGE_TAG\"[[:space:]]+warnings[[:space:]]*$ ]]; then
            check "$name: $container (warnings) runs with ccache on" test "${run/CCACHE_DISABLE/}" = "$run"
        fi
    done < <(grep -E '^[[:space:]]*docker run ' <<< "$joined" || true)
done
# The sanitizer jobs run their modes.
wf="$ROOT/.github/workflows/yacoinbuildmultiplatform.yml"
joined=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$wf")
for mode in unit-tests-asan unit-tests-tsan fuzz-corpus functional-tests-asan warnings no-wallet unit-tests-gcc15 unit-tests-clang19 \
            static-analysis; do
    check "${wf#"$ROOT"/}: a docker run of the $mode mode" \
        grep -qE '^[[:space:]]*docker run .*"\$IMAGE_TAG"[[:space:]]+'"$mode"'[[:space:]]*$' <<< "$joined"
done
# job_text_of <workflow> <job>: the text of a job, from its name to the next job.
job_text_of() { awk -v name="  $2:" '$0 == name { on = 1; print; next } on && /^  [A-Za-z0-9_-]+:$/ { exit } on' "$1"; }
job_text() { job_text_of "$wf" "$1"; }
# passes_var <var> <mode> <job text>: the job's docker run of <mode>, joined
# across its continuation lines, passes <var> to the container (-e <var>).
passes_var() {
    local joined_job
    joined_job=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' <<< "$3")
    grep -qE '^[[:space:]]*docker run .* -e '"$1"'( | .* )"\$IMAGE_TAG"[[:space:]]+'"$2"'[[:space:]]*$' <<< "$joined_job"
}
# unit-tests-asan: a leg per sanitizer, which the mode gets as SANITIZE.
job=$(job_text unit-tests-asan)
check "${wf#"$ROOT"/}: unit-tests-asan has the legs address and undefined" \
    grep -qx ' *sanitize: \[address, undefined\]' <<< "$job"
check "${wf#"$ROOT"/}: unit-tests-asan passes the leg's SANITIZE" \
    grep -qx ' *SANITIZE: \${{ matrix.sanitize }}' <<< "$job"
check "${wf#"$ROOT"/}: unit-tests-asan passes SANITIZE to the container" passes_var SANITIZE unit-tests-asan "$job"
# functional-tests-asan: shard K of the legs' number, as FTEST_SHARD.
job=$(job_text functional-tests-asan)
check "${wf#"$ROOT"/}: functional-tests-asan has a leg per shard" grep -qx ' *shard: \[1, 2\]' <<< "$job"
check "${wf#"$ROOT"/}: functional-tests-asan passes the leg's FTEST_SHARD" \
    grep -qx ' *FTEST_SHARD: \${{ matrix.shard }}/\${{ strategy.job-total }}' <<< "$job"
check "${wf#"$ROOT"/}: functional-tests-asan passes FTEST_SHARD to the container" \
    passes_var FTEST_SHARD functional-tests-asan "$job"
# coverage-functional-<k>: shard k of 2, each with its own artifact; the
# report needs and merges both.
for k in 1 2; do
    job=$(job_text "coverage-functional-$k")
    check "${wf#"$ROOT"/}: coverage-functional-$k runs shard $k/2" grep -qx " *FTEST_SHARD: $k/2" <<< "$job"
    check "${wf#"$ROOT"/}: coverage-functional-$k passes FTEST_SHARD to the container" \
        passes_var FTEST_SHARD cov-functional "$job"
    check "${wf#"$ROOT"/}: coverage-functional-$k names its artifact per shard and attempt" \
        grep -qx " *COVERAGE_ARTIFACT: coverage-functional-$k-\\\${{ github.run_attempt }}" <<< "$job"
done
job=$(job_text coverage-report)
check "${wf#"$ROOT"/}: coverage-report runs the tests of contrib/devtools/test with the ELF cases of the security check required" \
    grep -qx ' *SECURITY_CHECK_TESTS_REQUIRE=ELF python3 -I -B -m unittest discover -s contrib/devtools/test' <<< "$job"
check "${wf#"$ROOT"/}: coverage-report needs the unit job and both shards" \
    grep -qx ' *needs: \[coverage-unit, coverage-functional-1, coverage-functional-2\]' <<< "$job"
for k in 1 2; do
    check "${wf#"$ROOT"/}: coverage-report merges shard $k" grep -q "coverage/functional-$k/functional_test_coverage.info" <<< "$job"
    check "${wf#"$ROOT"/}: coverage-report checks the functions of shard $k" \
        grep -q "coverage/functional-$k/functional_test_functions.json" <<< "$job"
done

echo "== all-jobs-passed.sh =="
passed="$HERE/all-jobs-passed.sh"
check "all-jobs-passed.sh: jq is installed (the script needs it)" test -n "$(command -v jq)"
# needs_json <job>=<result>...: the needs context of these jobs as toJSON(needs) gives it.
needs_json() {
    local kv sep="" out="{"
    for kv in "$@"; do out+="$sep\"${kv%%=*}\": {\"result\": \"${kv#*=}\", \"outputs\": {}}"; sep=", "; done
    echo "$out}"
}
# verdict <exit code> <case> <MASTER_PUSH> <NEEDS_JSON> [<line>]: the script
# exits with <exit code> for these inputs and ANALYSIS_PUSH=$analysis (false
# unless a case sets it; - leaves a variable unset) and prints <line>; a
# failure prints an ::error:: line. The output stays in out.
analysis=false
verdict() {
    local code="$1" what="$2" master="$3" needs="$4" line="${5:-}" status=0
    local cmd=(env -i PATH="$PATH")
    [[ "$master" == - ]] || cmd+=(MASTER_PUSH="$master")
    [[ "$analysis" == - ]] || cmd+=(ANALYSIS_PUSH="$analysis")
    [[ "$needs" == - ]] || cmd+=(NEEDS_JSON="$needs")
    out=$("${cmd[@]}" "$passed" 2>&1) || status=$?
    check "all-jobs-passed.sh: $what: exit $code" test "$status" = "$code"
    if [[ -n "$line" ]]; then check "all-jobs-passed.sh: $what: prints '$line'" grep -qxF "$line" <<< "$out"; fi
    if [[ "$code" != 0 ]]; then check "all-jobs-passed.sh: $what: prints an error" grep -q '^::error::' <<< "$out"; fi
}
# input_error <case> <MASTER_PUSH> <NEEDS_JSON> <text>: the script exits 1
# for these inputs with an ::error:: line that holds <text>.
input_error() {
    verdict 1 "$1" "$2" "$3"
    check "all-jobs-passed.sh: $1: the error says '$4'" \
        awk -v t="$4" 'index($0, "::error::") == 1 && index($0, t) { f = 1 } END { exit !f }' <<< "$out"
}
all_ok=$(needs_json job-a=success job-b=success prune-caches=success)
verdict 0 "every job success" false "$all_ok" "3 of 3 needed jobs passed"
verdict 0 "every job success, push to master" true "$all_ok" "ok   job-b: success"
verdict 0 "every job success, multi-line JSON" false \
    $'{\n  "job-a": {\n    "result": "success",\n    "outputs": {}\n  },\n  "job-b": {\n    "result": "success",\n    "outputs": {}\n  }\n}' \
    "2 of 2 needed jobs passed"
verdict 1 "one job failure" false "$(needs_json job-a=success job-b=failure prune-caches=success)" "FAIL job-b: failure"
verdict 1 "one job failure, named in the error" false "$(needs_json job-a=success job-b=failure prune-caches=success)" \
    "::error::1 of 3 needed jobs did not pass: job-b"
verdict 1 "one job cancelled" false "$(needs_json job-a=success job-b=cancelled prune-caches=success)" "FAIL job-b: cancelled"
verdict 1 "one job skipped" false "$(needs_json job-a=success job-b=skipped prune-caches=success)" "FAIL job-b: skipped"
verdict 0 "prune-caches skipped, not a push to master" false "$(needs_json job-a=success job-b=success prune-caches=skipped)" \
    "ok   prune-caches: skipped (not a push to master)"
verdict 1 "prune-caches skipped, push to master" true "$(needs_json job-a=success job-b=success prune-caches=skipped)" \
    "FAIL prune-caches: skipped"
verdict 1 "prune-caches failure" false "$(needs_json job-a=success job-b=success prune-caches=failure)" \
    "FAIL prune-caches: failure"
verdict 1 "prune-caches cancelled" false "$(needs_json job-a=success prune-caches=cancelled)" "FAIL prune-caches: cancelled"
verdict 0 "matrix job success" false "$(needs_json job-a=success matrix-job=success)" "ok   matrix-job: success"
verdict 1 "matrix job failure" false "$(needs_json job-a=success matrix-job=failure)" "FAIL matrix-job: failure"
verdict 1 "unknown result" false "$(needs_json job-a=success job-b=nosuchresult)" "FAIL job-b: nosuchresult"
verdict 1 "two jobs not passed" false "$(needs_json job-a=failure job-b=cancelled)" \
    "::error::2 of 2 needed jobs did not pass: job-a, job-b"
object="not one non-empty JSON object"
no_result="no result for a needed job"
input_error "empty object" false '{}' "$object"
input_error "empty array" false '[]' "$object"
verdict 1 "malformed JSON" false '{"job-a": {"result": "success"'
verdict 1 "not JSON" false 'not json'
input_error "two objects" false "$(needs_json job-a=success) $(needs_json job-b=success)" "$object"
input_error "a job without result" false '{"job-a": {"outputs": {}}}' "$no_result"
input_error "a null result" false '{"job-a": {"result": null, "outputs": {}}}' "$no_result"
input_error "a job that is not an object" false '{"job-a": "success"}' "$no_result"
input_error "a result with a line break" false '{"job-a": {"result": "success\nFAIL", "outputs": {}}}' "$no_result"
input_error "a last result ending in a line break" false \
    '{"job-a": {"result": "success", "outputs": {}}, "job-b": {"result": "success\n", "outputs": {}}}' "$no_result"
input_error "a job id with a space" false '{"job a": {"result": "success", "outputs": {}}}' "$no_result"
input_error "a job id ending in a line break" false '{"job-a\n": {"result": "success", "outputs": {}}}' "$no_result"
input_error "NEEDS_JSON empty" false '' "NEEDS_JSON is empty or unset"
input_error "NEEDS_JSON unset" false - "NEEDS_JSON is empty or unset"
input_error "MASTER_PUSH unset" - "$all_ok" "not true or false"
input_error "MASTER_PUSH not true or false" yes "$all_ok" "not true or false"
# static-analysis runs on pushes to master and to scratch/ branches only.
verdict 0 "static-analysis skipped, not such a push" false \
    "$(needs_json job-a=success static-analysis=skipped prune-caches=skipped)" \
    "ok   static-analysis: skipped (not a push to master or to a scratch/ branch)"
analysis=true
verdict 0 "static-analysis success, push to a scratch/ branch" false \
    "$(needs_json job-a=success static-analysis=success prune-caches=skipped)" "3 of 3 needed jobs passed"
verdict 1 "static-analysis skipped, push to a scratch/ branch" false \
    "$(needs_json job-a=success static-analysis=skipped prune-caches=skipped)" "FAIL static-analysis: skipped"
verdict 1 "static-analysis skipped, push to master" true \
    "$(needs_json job-a=success static-analysis=skipped prune-caches=success)" "FAIL static-analysis: skipped"
analysis=false
verdict 1 "static-analysis failure" false "$(needs_json job-a=success static-analysis=failure)" \
    "FAIL static-analysis: failure"
verdict 1 "another job skipped, not such a push" false "$(needs_json job-a=skipped static-analysis=skipped)" \
    "FAIL job-a: skipped"
analysis=-
input_error "ANALYSIS_PUSH unset" false "$all_ok" "ANALYSIS_PUSH is '', not true or false"
analysis=yes
input_error "ANALYSIS_PUSH not true or false" false "$all_ok" "ANALYSIS_PUSH is 'yes', not true or false"
analysis=false

# The cancelled unit-tests-macos-arm64 without a runner. A fake gh answers
# "gh api [--paginate] <path>" for the jobs of attempt <n> of run 7 of o/r
# with the file jobs-<n> of the case's directory (several JSON documents for
# several pages) and for the annotations of check run <id> with
# annotations-<id>; without the file it fails as an HTTP error. While the
# file <file>.errors has lines, a call for <file> prints its first line on
# stderr, removes it and fails, as gh does on an HTTP error or a timeout.
# Otherwise a file <file>.once is answered once, and removed, before <file>.
# Every call is recorded in calls; a fake sleep next to it records "sleep
# <seconds>" there and returns at once.
nr_job=unit-tests-macos-arm64
ghstub="$work/gh-stub"
mkdir -p "$ghstub"
printf '%s\n' '#!/bin/sh' 'echo "$*" >> "$GH_STUB_DIR/calls"' '[ "$1" = api ] || exit 2' 'shift' \
    '[ "$1" = --paginate ] && shift' 'case "$1" in' \
    '    "repos/o/r/actions/runs/7/attempts/"*"/jobs?per_page=100")' \
    '        f=${1#repos/o/r/actions/runs/7/attempts/}; f="jobs-${f%%/*}" ;;' \
    '    repos/o/r/check-runs/*/annotations) f=${1#repos/o/r/check-runs/}; f="annotations-${f%%/*}" ;;' \
    '    *) echo "unexpected: $1" >&2; exit 3 ;;' 'esac' \
    'e="$GH_STUB_DIR/$f.errors"' \
    'if [ -s "$e" ]; then head -n 1 "$e" >&2; tail -n +2 "$e" > "$e.rest"; mv "$e.rest" "$e"; exit 1; fi' \
    'if [ -f "$GH_STUB_DIR/$f.once" ]; then cat "$GH_STUB_DIR/$f.once"; rm "$GH_STUB_DIR/$f.once"; exit 0; fi' \
    '[ -f "$GH_STUB_DIR/$f" ] || { echo "gh: HTTP 404 ($f)" >&2; exit 1; }' 'cat "$GH_STUB_DIR/$f"' > "$ghstub/gh"
printf '%s\n' '#!/bin/sh' 'echo "sleep $*" >> "$GH_STUB_DIR/calls"' > "$ghstub/sleep"
chmod +x "$ghstub/gh" "$ghstub/sleep"
# A PATH with bash and jq only, no gh.
nogh="$work/no-gh"
mkdir -p "$nogh"
ln -s "$(command -v bash)" "$nogh/bash"; ln -s "$(command -v jq)" "$nogh/jq"
# The times of the jobs API as GitHub gives them: an original that got no
# runner started when it was created (T0) and was cancelled later (T1); its
# copy in a later attempt was created and started with that attempt (T2, T3)
# and keeps the original's completed_at (T1). A job cancelled while it was
# queued completed at T4. A job that ran was created at T0, started at T1
# and completed at T2; its copy in attempt 2, created at T3, keeps its
# runner, steps, started_at and completed_at.
T0=2026-12-10T11:05:28Z T1=2026-12-10T11:44:13Z T2=2026-12-10T12:19:46Z T3=2026-12-10T12:40:00Z T4=2026-12-10T12:20:07Z
# nr_jobj <id> <name> <conclusion> <runner_name JSON> <steps JSON> <created> <started> <completed>:
# a completed job.
nr_jobj() {
    printf '{"id": %s, "name": "%s", "status": "completed", "conclusion": "%s", "runner_name": %s, "steps": %s, "created_at": "%s", "started_at": "%s", "completed_at": "%s"}' "$@"
}
# nr_page <job JSON>...: one page of the jobs API.
nr_page() { local IFS=,; printf '{"total_count": %s, "jobs": [%s]}\n' "$#" "$*"; }
nr_ok_job=$(nr_jobj 10 job-a success '"GitHub Actions 1"' '[{"name": "Set up job"}]' "$T0" "$T0" "$T1")
nr_original=$(nr_jobj 11 "$nr_job" cancelled '""' '[]' "$T0" "$T0" "$T1")
nr_annotations='[{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts"},
 {"annotation_level": "notice", "message": "A notice."}]'
nr_notice_only='[{"annotation_level": "notice", "message": "A notice."}]'
# nr_case <name>: a new directory for the case's files, in nr_dir.
nr_n=0
nr_case() { nr_n=$((nr_n + 1)); nr_dir="$work/no-runner-$nr_n"; mkdir -p "$nr_dir"; : > "$nr_dir/calls"; }
# nr_run <script> <needs JSON> [-<VAR> | <VAR>=<value>]...: runs the script
# with MASTER_PUSH=false, the needs, GITHUB_REPOSITORY=o/r, GITHUB_RUN_ID=7,
# GITHUB_RUN_ATTEMPT=1, GH_TOKEN=x, ALL_JOBS_PASSED_NO_BACKOFF=1 and the
# fake gh and sleep first on PATH; -<VAR> leaves a variable out,
# <VAR>=<value> sets one. Sets nr_st and nr_out.
nr_run() {
    local script="$1" needs="$2" a k
    shift 2
    local -A nr_vars=([PATH]="$ghstub:$PATH" [GH_STUB_DIR]="$nr_dir" [MASTER_PUSH]=false [ANALYSIS_PUSH]=false [NEEDS_JSON]="$needs"
                      [GITHUB_REPOSITORY]=o/r [GITHUB_RUN_ID]=7 [GITHUB_RUN_ATTEMPT]=1 [GH_TOKEN]=x
                      [ALL_JOBS_PASSED_NO_BACKOFF]=1)
    for a in "$@"; do
        if [[ "$a" == -* ]]; then unset "nr_vars[${a#-}]"; else nr_vars[${a%%=*}]=${a#*=}; fi
    done
    local cmd=(env -i)
    for k in "${!nr_vars[@]}"; do cmd+=("$k=${nr_vars[$k]}"); done
    nr_st=0
    nr_out=$("${cmd[@]}" "$script" 2>&1) || nr_st=$?
}
# The cases' names start with "all-jobs-passed.sh: $nr_prefix: ".
nr_prefix="no runner"
# nr_expect <name> <exit> [<line>]: the last run exited with <exit> and, if
# given, printed <line>; a failing run printed "FAIL ..." for the job.
nr_expect() {
    check "all-jobs-passed.sh: $nr_prefix: $1: exit $2" test "$nr_st" = "$2"
    if [[ -n "${3:-}" ]]; then check "all-jobs-passed.sh: $nr_prefix: $1: prints '$3'" grep -qxF "$3" <<< "$nr_out"; fi
}
# nr_calls <name> <n> <what> <call>: the last case's calls hold <call>
# exactly <n> times.
nr_calls() {
    check "all-jobs-passed.sh: $nr_prefix: $1: $2 $3" test "$(grep -cxF -- "$4" "$nr_dir/calls")" = "$2"
}
# nr_sleeps <name> <seconds>...: the last case waited exactly these delays,
# in this order (none without a delay given).
nr_sleeps() {
    local name="$1" delays="" got
    shift
    (( $# == 0 )) || delays=$(printf 'sleep %s\n' "$@")
    got=$(grep '^sleep' "$nr_dir/calls" || true)
    check "all-jobs-passed.sh: $nr_prefix: $name: waits ${*:-no delay}" test "$got" = "$delays"
}
# no_runner_cases <script>: the cases of the exception, run on <script>.
no_runner_cases() {
    # GitHub gives a job that no runner acquired the result "abandoned" in
    # the needs context ("cancelled" in the jobs API); one case passes
    # "cancelled" too.
    local s="$1" missed ok_line warn_line fail_line api_line jobs_path jobs_call ann_call e504 k nr_prefix="no runner"
    missed=$(needs_json job-a=success "$nr_job"=abandoned)
    jobs_path="repos/o/r/actions/runs/7/attempts/1/jobs?per_page=100"
    jobs_call="api --paginate $jobs_path"
    ann_call="api --paginate repos/o/r/check-runs/11/annotations"
    e504="gh: We couldn't respond to your request in time. Sorry about that. (HTTP 504)"
    ok_line="ok   $nr_job: abandoned (jobs API: cancelled, no runner acquired)"
    # A FAIL line names the job's conclusion when the API showed it.
    fail_line="FAIL $nr_job: abandoned"
    api_line="$fail_line (jobs API: cancelled)"
    warn_line="::warning::$nr_job: no runner acquired; its tests did not run in this run attempt"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "not acquired passes" 0 "$ok_line"
    check "all-jobs-passed.sh: no runner: not acquired passes: with a warning" grep -qxF "$warn_line" <<< "$nr_out"
    check "all-jobs-passed.sh: no runner: not acquired passes: 2 of 2" grep -qxF "2 of 2 needed jobs passed" <<< "$nr_out"
    nr_run "$s" "$(needs_json job-a=success "$nr_job"=cancelled)"
    nr_expect "not acquired, cancelled in needs, passes" 0 "ok   $nr_job: cancelled (jobs API: cancelled, no runner acquired)"
    # The original in an attempt of its own, on pages of their own.
    nr_case; { nr_page "$nr_ok_job"; nr_page "$nr_original"; } > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "jobs on two pages" 0 "$ok_line"
    # A copy carried over into attempt 2 (new id, no runner_name, created and
    # started with the attempt, completed when its original did): the
    # original of attempt 1 decides; the copy has no annotations.
    nr_case
    nr_page "$(nr_jobj 21 "$nr_job" cancelled null '[]' "$T2" "$T2" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"; echo '[]' > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=2
    nr_expect "a copy with its original passes" 0 "$ok_line"
    check "all-jobs-passed.sh: no runner: a copy with its original passes: reads the original's annotations" \
        grep -qx 'api --paginate repos/o/r/check-runs/11/annotations' "$nr_dir/calls"
    nr_case
    nr_page "$(nr_jobj 21 "$nr_job" cancelled null '[]' "$T2" "$T2" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_ok_job" > "$nr_dir/jobs-1"; echo '[]' > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=2
    nr_expect "a copy without an original fails" 1 "$api_line"
    nr_case
    nr_page "$(nr_jobj 31 "$nr_job" cancelled null '[]' "$T3" "$T3" "$T1")" > "$nr_dir/jobs-3"
    nr_page "$(nr_jobj 21 "$nr_job" cancelled '""' '[]' "$T0" "$T0" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_original" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"; echo "$nr_annotations" > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=3
    nr_expect "a copy with two originals fails" 1 "$api_line"
    # A chain of copies: attempt 3 copies attempt 2's copy of attempt 1's
    # original; only the original counts.
    nr_case
    nr_page "$(nr_jobj 31 "$nr_job" cancelled null '[]' "$T3" "$T3" "$T1")" > "$nr_dir/jobs-3"
    nr_page "$(nr_jobj 21 "$nr_job" cancelled null '[]' "$T2" "$T2" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_original" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"; echo '[]' > "$nr_dir/annotations-21"; echo '[]' > "$nr_dir/annotations-31"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=3
    nr_expect "a chain of copies passes" 0 "$ok_line"
    nr_case
    nr_page "$(nr_jobj 31 "$nr_job" cancelled null '[]' "$T3" "$T3" "$T1")" > "$nr_dir/jobs-3"
    nr_page "$(nr_jobj 21 "$nr_job" cancelled '""' '[]' "$T0" "$T0" "$T1")" > "$nr_dir/jobs-2"
    echo "$nr_annotations" > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=3
    nr_expect "an earlier attempt's jobs that cannot be read fail" 1 "$api_line"
    nr_case; nr_page "$(nr_jobj 11 "$nr_job" cancelled '"GitHub Actions 2"' '[]' "$T0" "$T0" "$T1")" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "cancelled with a runner fails" 1 "$api_line"
    nr_case; nr_page "$(nr_jobj 11 "$nr_job" cancelled '""' '[{"name": "Set up job"}]' "$T0" "$T0" "$T1")" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "cancelled with steps fails" 1 "$api_line"
    nr_case; nr_page "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_notice_only" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "cancelled without the annotation fails" 1 "$api_line"
    nr_case; nr_page "$(nr_jobj 10 job-a cancelled '""' '[]' "$T0" "$T0" "$T1")" "$nr_original" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-10"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$(needs_json job-a=cancelled)"
    nr_expect "another job without a runner fails" 1 "FAIL job-a: cancelled"
    check "all-jobs-passed.sh: no runner: another job without a runner fails: no API call" test ! -s "$nr_dir/calls"
    : > "$nr_dir/calls"
    nr_run "$s" "$(needs_json job-a=abandoned)"
    nr_expect "another job abandoned fails" 1 "FAIL job-a: abandoned"
    check "all-jobs-passed.sh: no runner: another job abandoned fails: no API call" test ! -s "$nr_dir/calls"
    nr_case; nr_page "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$(needs_json job-a=success "$nr_job"=failure)"
    nr_expect "the job's failure fails" 1 "FAIL $nr_job: failure"
    check "all-jobs-passed.sh: no runner: the job's failure fails: no API call" test ! -s "$nr_dir/calls"
    nr_run "$s" "$(needs_json job-a=success "$nr_job"=skipped)"
    nr_expect "the job skipped fails" 1 "FAIL $nr_job: skipped"
    check "all-jobs-passed.sh: no runner: the job skipped fails: no API call" test ! -s "$nr_dir/calls"
    nr_case
    nr_run "$s" "$(needs_json job-a=success job-b=success)" -GITHUB_REPOSITORY -GITHUB_RUN_ID -GITHUB_RUN_ATTEMPT \
        -GH_TOKEN PATH="$nogh"
    nr_expect "needs without the job: no API, no variables, no gh needed" 0 "2 of 2 needed jobs passed"
    nr_case; nr_page "$nr_original" > "$nr_dir/jobs-1"
    nr_run "$s" "$missed"
    nr_expect "the annotations cannot be read" 1 "$api_line"
    nr_case; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "the jobs cannot be read" 1 "$fail_line"
    nr_case; echo 'not json' > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "malformed jobs" 1 "$fail_line"
    nr_calls "malformed jobs" 1 "read of the jobs" "$jobs_call"
    # A read that fails with a server error (HTTP 5xx), a timeout or a reset
    # connection is tried again, 4 tries in all; any other failure is not.
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "$e504" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "504 then 200 passes" 0 "$ok_line"
    check "all-jobs-passed.sh: no runner: 504 then 200 passes: with a warning" grep -qxF "$warn_line" <<< "$nr_out"
    nr_calls "504 then 200 passes" 2 "reads of the jobs" "$jobs_call"
    nr_sleeps "504 then 200 passes"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    printf '%s\n' "$e504" "$e504" "$e504" "$e504" "$e504" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "504 throughout fails" 1 "$fail_line"
    check "all-jobs-passed.sh: no runner: 504 throughout fails: names the status and the tries" grep -qxF \
        "::error::$nr_job: cannot read the jobs of this run attempt (HTTP 504 after 4 tries)" <<< "$nr_out"
    nr_calls "504 throughout fails" 4 "reads of the jobs" "$jobs_call"
    nr_sleeps "504 throughout fails"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    printf '%s\n' "$e504" "$e504" "$e504" "$e504" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed" -ALL_JOBS_PASSED_NO_BACKOFF
    nr_expect "504 throughout without ALL_JOBS_PASSED_NO_BACKOFF" 1 "$fail_line"
    nr_sleeps "504 throughout without ALL_JOBS_PASSED_NO_BACKOFF" 5 15 30
    nr_calls "504 throughout without ALL_JOBS_PASSED_NO_BACKOFF" 4 "reads of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "gh: Not Found (HTTP 404)" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "404 is not tried again" 1 "$fail_line"
    check "all-jobs-passed.sh: no runner: 404 is not tried again: names the status" grep -qxF \
        "::error::$nr_job: cannot read the jobs of this run attempt (HTTP 404)" <<< "$nr_out"
    nr_calls "404 is not tried again" 1 "read of the jobs" "$jobs_call"
    # "HTTP 503" inside the message of another status.
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "gh: Validation Failed: HTTP 503 (HTTP 422)" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "422 naming a 503 is not tried again" 1 "$fail_line"
    nr_calls "422 naming a 503 is not tried again" 1 "read of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    printf '%s\n' "error connecting to api.github.com" "check your internet connection or https://githubstatus.com" \
        > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "an error without a status is not tried again" 1 "$fail_line"
    nr_calls "an error without a status is not tried again" 1 "read of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "Get \"https://api.github.com/$jobs_path\": net/http: TLS handshake timeout" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "a timeout then 200 passes" 0 "$ok_line"
    nr_calls "a timeout then 200 passes" 2 "reads of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    for k in 1 2 3 4; do
        echo "Get \"https://api.github.com/$jobs_path\": dial tcp 192.0.2.1:443: i/o timeout"
    done > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "a timeout throughout fails" 1 "$fail_line"
    check "all-jobs-passed.sh: no runner: a timeout throughout fails: names the timeout and the tries" grep -qxF \
        "::error::$nr_job: cannot read the jobs of this run attempt (timeout after 4 tries)" <<< "$nr_out"
    nr_calls "a timeout throughout fails" 4 "reads of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "Get \"https://api.github.com/$jobs_path\": read tcp 192.0.2.2:50122->192.0.2.1:443: read: connection reset by peer" \
        > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$missed"
    nr_expect "a reset connection then 200 passes" 0 "$ok_line"
    nr_calls "a reset connection then 200 passes" 2 "reads of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    echo "gh: HTTP 502" > "$nr_dir/annotations-11.errors"
    nr_run "$s" "$missed"
    nr_expect "annotations: 502 then 200 passes" 0 "$ok_line"
    nr_calls "annotations: 502 then 200 passes" 2 "reads of the annotations" "$ann_call"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    printf '%s\n' "gh: HTTP 503" "gh: HTTP 503" "gh: HTTP 503" "gh: HTTP 503" > "$nr_dir/annotations-11.errors"
    nr_run "$s" "$missed"
    nr_expect "annotations: 503 throughout fails" 1 "$api_line"
    check "all-jobs-passed.sh: no runner: annotations: 503 throughout fails: names the status and the tries" grep -qxF \
        "::error::$nr_job: cannot read the annotations of job 11 (HTTP 503 after 4 tries)" <<< "$nr_out"
    nr_calls "annotations: 503 throughout fails" 4 "reads of the annotations" "$ann_call"
    # The jobs of an earlier attempt, read for a copy.
    nr_case
    nr_page "$(nr_jobj 21 "$nr_job" cancelled null '[]' "$T2" "$T2" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$e504" > "$nr_dir/jobs-1.errors"
    echo "$nr_annotations" > "$nr_dir/annotations-11"; echo '[]' > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=2
    nr_expect "an earlier attempt's jobs: 504 then 200 passes" 0 "$ok_line"
    nr_case
    nr_page "$(nr_jobj 21 "$nr_job" cancelled null '[]' "$T2" "$T2" "$T1")" > "$nr_dir/jobs-2"
    nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"
    printf '%s\n' "$e504" "$e504" "$e504" "$e504" > "$nr_dir/jobs-1.errors"
    echo "$nr_annotations" > "$nr_dir/annotations-11"; echo '[]' > "$nr_dir/annotations-21"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=2
    nr_expect "an earlier attempt's jobs: 504 throughout fails" 1 \
        "::error::$nr_job: cannot read the jobs of run attempt 1 (HTTP 504 after 4 tries)"
    nr_case; nr_page "$nr_ok_job" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "the job not in the attempt's jobs" 1 "$fail_line"
    nr_case; nr_page "$nr_original" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "the job twice in the attempt's jobs" 1 "$fail_line"
    nr_case; nr_page "$(nr_jobj 11 "$nr_job" success '""' '[]' "$T0" "$T0" "$T1")" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "the API's conclusion not cancelled" 1 "$fail_line (jobs API: success)"
    nr_case; nr_page "$(nr_jobj 11 "$nr_job" cancelled '""' '[]' "$T0" "$T2" "$T3")" > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "started after it was created" 1 "$api_line"
    nr_case
    nr_page '{"id": 11, "name": "'"$nr_job"'", "status": "completed", "conclusion": "cancelled", "runner_name": "", "steps": [], "created_at": null, "started_at": null, "completed_at": "'"$T1"'"}' > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "no created_at and started_at" 1 "$api_line"
    # Cancelled by hand while queued: no runner and no steps either, but
    # GitHub's annotation says so instead.
    nr_case; nr_page "$(nr_jobj 11 "$nr_job" cancelled '""' '[]' "$T2" "$T2" "$T4")" > "$nr_dir/jobs-1"
    printf '%s\n' '[{"annotation_level": "failure", "message": "The run was canceled by @someone."},' \
        ' {"annotation_level": "notice", "message": "A notice."}]' > "$nr_dir/annotations-11"
    nr_run "$s" "$missed"
    nr_expect "cancelled while queued fails" 1 "$api_line"
    local v
    for v in GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GH_TOKEN; do
        nr_case; nr_page "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
        nr_run "$s" "$missed" "-$v"
        nr_expect "$v unset" 1 "$fail_line"
    done
    # The jobs of an attempt "x" exist here, so only the check of the
    # variable rejects it.
    nr_case; nr_page "$nr_original" > "$nr_dir/jobs-x"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed" GITHUB_RUN_ATTEMPT=x
    nr_expect "GITHUB_RUN_ATTEMPT not a number" 1 "$fail_line"
    nr_case; nr_page "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$missed" PATH="$nogh"
    nr_expect "gh missing" 1 "$fail_line"
}
# api_cases <script>: the cases of unit-tests-macos-arm64 with any other
# result in needs than abandoned, and with a conclusion other than a
# cancelled one without a runner in the jobs API, run on <script>. The job
# has continue-on-error: true, so its result in needs is success also when
# it failed; the jobs API decides.
api_cases() {
    local s="$1" ok fail jobs_call jobs_call_2 ann_calls served served_fail in_progress copy e504 v nr_prefix="$nr_job"
    ok=$(needs_json job-a=success "$nr_job"=success)
    fail="FAIL $nr_job: success"
    jobs_call="api --paginate repos/o/r/actions/runs/7/attempts/1/jobs?per_page=100"
    jobs_call_2="api --paginate repos/o/r/actions/runs/7/attempts/2/jobs?per_page=100"
    e504="gh: We couldn't respond to your request in time. Sorry about that. (HTTP 504)"
    served=$(nr_jobj 11 "$nr_job" success '"GitHub Actions 3"' '[{"name": "Set up job"}]' "$T0" "$T1" "$T2")
    served_fail=$(nr_jobj 12 "$nr_job" failure '"GitHub Actions 3"' '[{"name": "Set up job"}]' "$T0" "$T1" "$T2")
    in_progress='{"id": 11, "name": "'"$nr_job"'", "status": "in_progress", "conclusion": null, "runner_name": "GitHub Actions 3", "steps": [{"name": "Set up job"}], "created_at": "'"$T0"'", "started_at": "'"$T1"'", "completed_at": null}'
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, jobs API success passes" 0 "ok   $nr_job: success (jobs API: success)"
    check "all-jobs-passed.sh: $nr_prefix: needs success, jobs API success passes: 2 of 2" \
        grep -qxF "2 of 2 needed jobs passed" <<< "$nr_out"
    nr_calls "needs success, jobs API success passes" 1 "read of the jobs" "$jobs_call"
    ann_calls=$(grep -c '/annotations$' "$nr_dir/calls" || true)
    check "all-jobs-passed.sh: $nr_prefix: needs success, jobs API success passes: no read of annotations" test "$ann_calls" = 0
    nr_case; nr_page "$nr_ok_job" "$served_fail" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, jobs API failure fails" 1 "$fail (jobs API: failure)"
    check "all-jobs-passed.sh: $nr_prefix: needs success, jobs API failure fails: named in the error" \
        grep -qxF "::error::1 of 2 needed jobs did not pass: $nr_job" <<< "$nr_out"
    nr_case; nr_page "$nr_ok_job" "$(nr_jobj 11 "$nr_job" skipped '""' '[]' "$T0" "$T0" "$T0")" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, jobs API skipped fails" 1 "$fail (jobs API: skipped)"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$ok"
    nr_expect "needs success, no runner acquired passes" 0 "ok   $nr_job: success (jobs API: cancelled, no runner acquired)"
    check "all-jobs-passed.sh: $nr_prefix: needs success, no runner acquired passes: with a warning" grep -qxF \
        "::warning::$nr_job: no runner acquired; its tests did not run in this run attempt" <<< "$nr_out"
    nr_case; nr_page "$nr_ok_job" "$nr_original" > "$nr_dir/jobs-1"; echo "$nr_notice_only" > "$nr_dir/annotations-11"
    nr_run "$s" "$ok"
    nr_expect "needs success, cancelled without the annotation fails" 1 "$fail (jobs API: cancelled)"
    nr_case
    nr_page "$nr_ok_job" "$(nr_jobj 11 "$nr_job" cancelled '"GitHub Actions 3"' '[{"name": "Set up job"}]' "$T0" "$T1" "$T2")" \
        > "$nr_dir/jobs-1"
    echo "$nr_annotations" > "$nr_dir/annotations-11"
    nr_run "$s" "$ok"
    nr_expect "needs success, cancelled with a runner fails" 1 "$fail (jobs API: cancelled)"
    nr_case; nr_page "$nr_ok_job" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, the job not in the attempt's jobs fails" 1 "$fail"
    # The job that succeeded comes first.
    nr_case; nr_page "$served" "$served_fail" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, the job twice in the attempt's jobs fails" 1 "$fail"
    # Not completed in the jobs API: read again, 4 reads in all.
    nr_case; nr_page "$in_progress" > "$nr_dir/jobs-1.once"; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "not completed, then completed passes" 0 "ok   $nr_job: success (jobs API: success)"
    nr_calls "not completed, then completed passes" 2 "reads of the jobs" "$jobs_call"
    nr_sleeps "not completed, then completed passes"
    nr_case; nr_page "$in_progress" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok" -ALL_JOBS_PASSED_NO_BACKOFF
    nr_expect "not completed throughout fails" 1 "$fail (jobs API: status in_progress)"
    check "all-jobs-passed.sh: $nr_prefix: not completed throughout fails: says so" grep -qxF \
        "::error::$nr_job: not completed in the jobs API after 4 reads (status in_progress)" <<< "$nr_out"
    nr_calls "not completed throughout fails" 4 "reads of the jobs" "$jobs_call"
    nr_sleeps "not completed throughout fails" 5 15 30
    # Only the status says that the job did not complete.
    nr_case; nr_page "${in_progress/'"conclusion": null'/'"conclusion": "success"'}" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "not completed throughout, with a conclusion, fails" 1 "$fail (jobs API: status in_progress)"
    # abandoned or cancelled in needs: only a job without a runner passes.
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    nr_run "$s" "$(needs_json job-a=success "$nr_job"=abandoned)"
    nr_expect "abandoned in needs, jobs API success fails" 1 "FAIL $nr_job: abandoned (jobs API: success)"
    nr_run "$s" "$(needs_json job-a=success "$nr_job"=cancelled)"
    nr_expect "cancelled in needs, jobs API success fails" 1 "FAIL $nr_job: cancelled (jobs API: success)"
    # A copy carried over into attempt 2 keeps its original's conclusion.
    copy=$(nr_jobj 21 "$nr_job" success '"GitHub Actions 3"' '[{"name": "Set up job"}]' "$T3" "$T1" "$T2")
    nr_case; nr_page "$copy" > "$nr_dir/jobs-2"; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok" GITHUB_RUN_ATTEMPT=2
    nr_expect "a copy of a job that succeeded passes" 0 "ok   $nr_job: success (jobs API: success)"
    nr_calls "a copy of a job that succeeded passes" 1 "read of the jobs of attempt 2" "$jobs_call_2"
    nr_calls "a copy of a job that succeeded passes" 0 "reads of the jobs of attempt 1" "$jobs_call"
    nr_case; nr_page "${copy/'"conclusion": "success"'/'"conclusion": "failure"'}" > "$nr_dir/jobs-2"
    nr_page "$nr_ok_job" "$served_fail" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok" GITHUB_RUN_ATTEMPT=2
    nr_expect "a copy of a job that failed fails" 1 "$fail (jobs API: failure)"
    # API errors: as for a job without a runner, never a pass on needs alone.
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"; echo "gh: Not Found (HTTP 404)" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$ok"
    nr_expect "needs success, 404 fails" 1 "$fail"
    nr_calls "needs success, 404 fails" 1 "read of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    printf '%s\n' "$e504" "$e504" "$e504" "$e504" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$ok" -ALL_JOBS_PASSED_NO_BACKOFF
    nr_expect "needs success, 504 throughout fails" 1 "$fail"
    check "all-jobs-passed.sh: $nr_prefix: needs success, 504 throughout fails: names the status and the tries" grep -qxF \
        "::error::$nr_job: cannot read the jobs of this run attempt (HTTP 504 after 4 tries)" <<< "$nr_out"
    nr_calls "needs success, 504 throughout fails" 4 "reads of the jobs" "$jobs_call"
    nr_sleeps "needs success, 504 throughout fails" 5 15 30
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"; echo "$e504" > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$ok"
    nr_expect "needs success, 504 then 200 passes" 0 "ok   $nr_job: success (jobs API: success)"
    nr_calls "needs success, 504 then 200 passes" 2 "reads of the jobs" "$jobs_call"
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    echo "Get \"https://api.github.com/repos/o/r/actions/runs/7/attempts/1/jobs?per_page=100\": net/http: TLS handshake timeout" \
        > "$nr_dir/jobs-1.errors"
    nr_run "$s" "$ok"
    nr_expect "needs success, a timeout then 200 passes" 0 "ok   $nr_job: success (jobs API: success)"
    nr_case; echo 'not json' > "$nr_dir/jobs-1"
    nr_run "$s" "$ok"
    nr_expect "needs success, malformed jobs fail" 1 "$fail"
    for v in GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GH_TOKEN; do
        nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
        nr_run "$s" "$ok" "-$v"
        nr_expect "needs success, $v unset fails" 1 "$fail"
    done
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-x"
    nr_run "$s" "$ok" GITHUB_RUN_ATTEMPT=x
    nr_expect "needs success, GITHUB_RUN_ATTEMPT not a number fails" 1 "$fail"
    nr_case; nr_page "$nr_ok_job" "$served" > "$nr_dir/jobs-1"
    nr_run "$s" "$ok" PATH="$nogh"
    nr_expect "needs success, gh missing fails" 1 "$fail"
}
no_runner_cases "$passed"
api_cases "$passed"
# Planted copies of the script, one condition of the exception changed each,
# must fail their named case.
# nr_plant <case> <sed script> [<cases> <prefix>]: the copy runs the cases
# of no_runner_cases, or of <cases>, whose names start with <prefix>.
nr_plant() {
    local case="$1" sed_script="$2" cases="${3:-no_runner_cases}" prefix="${4:-no runner}"
    local copy="$work/all-jobs-passed-planted.sh" cases_out
    sed -e "$sed_script" "$passed" > "$copy"; chmod +x "$copy"
    if cmp -s "$passed" "$copy"; then fail "all-jobs-passed.sh: planted ($case): the copy is unchanged"; return; fi
    cases_out=$("$cases" "$copy") || true
    check "all-jobs-passed.sh: planted copy fails: $case" grep -qxF "FAIL  all-jobs-passed.sh: $prefix: $case" <<< "$cases_out"
}
# api_plant <case> <sed script>: nr_plant with the cases of api_cases.
api_plant() { nr_plant "$1" "$2" api_cases "$nr_job"; }
nr_plant "cancelled with a runner fails: exit 1" 's/ and (\.runner_name \/\/ "") == ""//'
nr_plant "cancelled with steps fails: exit 1" 's/ and ((\.steps \/\/ \[\]) | length) == 0//'
nr_plant "cancelled without the annotation fails: exit 1" 's/(\.message \/\/ "") | startswith(\$t)/true/'
nr_plant "an earlier attempt's jobs that cannot be read fail: exit 1" \
    's/^\( *\)jobs_of "\$a" || {.*}$/\1jobs_of "$a" || jobs="[]"/'
nr_plant "another job without a runner fails: exit 1" 's/\[\[ "\$job" == "\$NO_RUNNER_JOB" && /[[ /'
nr_plant "cancelled without the annotation fails: exit 1" 's/^\( *\)not_acquired "\$1" || return 1$/\1:/'
nr_plant "not acquired passes: exit 0" 's/ || "\$result" == abandoned//'
nr_plant "a copy without an original fails: exit 1" 's/# Carried over from an earlier attempt: its original decides\./return 0/'
nr_plant "started after it was created: exit 1" 's/ and \.started_at == \.created_at//'
nr_plant "no created_at and started_at: exit 1" 's/(\.created_at | type) == "string" and //'
nr_plant "a chain of copies passes: exit 0" 's/and \.completed_at == \$c and original)/and .completed_at == $c and no_runner)/'
nr_plant "a copy with two originals fails: exit 1" 's/^\( *\)id=\${originals# }$/\1id=${originals##* }/'
nr_plant "GITHUB_RUN_ATTEMPT not a number: exit 1" 's/^\( *\)\[\[ "\$GITHUB_RUN_ATTEMPT" =~ .* \]\] ||$/\1true ||/'
nr_plant "504 then 200 passes: exit 0" \
    's/^\( *\)if \[\[ "\$retry" != true \]\] || (( try > \${#API_DELAYS\[@\]} )); then$/\1if true; then/'
nr_plant "404 is not tried again: 1 read of the jobs" 's/^\( *\)retry=false$/\1retry=true/'
nr_plant "504 throughout fails: 4 reads of the jobs" 's/(( try > \${#API_DELAYS\[@\]} ))/(( try > ${#API_DELAYS[@]} + 1 ))/'
nr_plant "504 throughout without ALL_JOBS_PASSED_NO_BACKOFF: waits 5 15 30" 's/^API_DELAYS=(5 15 30)$/API_DELAYS=(5 15 15)/'
nr_plant "a timeout then 200 passes: exit 0" 's/api_why=timeout; retry=true/api_why=timeout/'
nr_plant "a reset connection then 200 passes: exit 0" 's/api_why="connection reset"; retry=true/api_why="connection reset"/'
nr_plant "504 throughout fails: names the status and the tries" 's/ after \$try tries//'
nr_plant "422 naming a 503 is not tried again: 1 read of the jobs" \
    's/^\( *\)status=\$(sed .*$/\1status=$(grep -oE "HTTP [0-9]{3}" "$errf" | head -n 1 | cut -c6-)/'
nr_plant "annotations: 502 then 200 passes: exit 0" \
    's/^\( *\)api_get \("repos\/\$GITHUB_REPOSITORY\/check-runs\/\$id\/annotations"\) ||$/\1api_out=$(gh api --paginate \2 < \/dev\/null) ||/'
# The job's branch without success: the plain success branch takes it.
api_plant "needs success, jobs API failure fails: exit 1" 's/( "\$result" == success || /( /'
# api_passed as a condition of the job's branch, which a failure falls
# through to the plain success branch.
api_plant "needs success, GH_TOKEN unset fails: exit 1" \
    's/^\( *\)if \[\[ "\$job" == "\$NO_RUNNER_JOB" \(.*\) \]\]; then$/\1if [[ "$job" == "$NO_RUNNER_JOB" \2 ]] \&\& api_passed "$job" "$result"; then/
     s/^\( *\)if api_passed "\$job" "\$result"; then$/\1if true; then/'
# api_passed: any conclusion with success in needs.
api_plant "needs success, jobs API skipped fails: exit 1" \
    's/if \[\[ "\$api_seen" == success && "\$2" == success \]\]/if [[ "$2" == success ]]/'
# api_passed: the conclusion success not taken.
api_plant "needs success, jobs API success passes: exit 0" 's/"\$api_seen" == success && /"$api_seen" == succeeded \&\& /'
# api_passed: the conclusion success with any result in needs.
api_plant "abandoned in needs, jobs API success fails: exit 1" 's/ && "\$2" == success \]\]/ ]]/'
# attempt_job: no second read.
api_plant "not completed, then completed passes: exit 0" 's/(( try <= \${#API_DELAYS\[@\]} )) ||/false ||/'
# attempt_job: one read less.
api_plant "not completed throughout fails: 4 reads of the jobs" 's/^\( *\)local v try=1 status$/\1local v try=2 status/'
# attempt_job: the status not checked.
api_plant "not completed throughout, with a conclusion, fails: exit 1" 's/if \[\[ "\$status" == completed \]\]; then/if true; then/'
# attempt_job: the first job of that name.
api_plant "needs success, the job twice in the attempt's jobs fails: exit 1" \
    's/| if length != 1 then error(.*) else \.\[0\] end/| .[0]/'

echo "== macos-arm64-tests.sh =="
mat="$HERE/macos-arm64-tests.sh"
# mat_tree <dir>: fakes of the three programs in <dir>/bin. Each call is
# recorded in $MAT_CALLS. The -version runs exit with FAKE_YACOIND_STATUS and
# FAKE_CLI_STATUS (default 0); test_bitcoin lists the suites alpha_tests and
# beta_tests, and beta_tests fails when FAKE_FAIL_BETA is set.
mat_tree() {
    mkdir -p "$1/bin"
    printf '%s\n' '#!/bin/sh' 'echo "yacoind $*" >> "$MAT_CALLS"' 'echo "Yacoin version: v0.0.0-fake"' \
        'exit "${FAKE_YACOIND_STATUS:-0}"' > "$1/bin/yacoind"
    printf '%s\n' '#!/bin/sh' 'echo "yacoin-cli $*" >> "$MAT_CALLS"' 'echo "Yacoin Core RPC client version v0.0.0-fake"' \
        'exit "${FAKE_CLI_STATUS:-0}"' > "$1/bin/yacoin-cli"
    printf '%s\n' '#!/bin/sh' 'echo "test_bitcoin $1" >> "$MAT_CALLS"' 'case "$1" in' \
        "--list_content) printf 'alpha_tests*\\n    a_case*\\nbeta_tests*\\n    b_case*\\n' >&2; exit 0 ;;" \
        '--run_test=beta_tests) if [ -n "${FAKE_FAIL_BETA:-}" ]; then echo "beta_tests failed" >&2; exit 201; fi ;;' \
        'esac' "printf '\\n*** No errors detected\\n' >&2" > "$1/bin/test_bitcoin"
    chmod +x "$1/bin/yacoind" "$1/bin/yacoin-cli" "$1/bin/test_bitcoin"
}
# mat_run <dir> [VAR=value...] -- [argument...]: runs the script in <dir>
# with these variables; sets st (exit status) and out (stdout and stderr).
mat_run() {
    local dir="$1" mat_vars=()
    shift
    while [[ "$1" != -- ]]; do mat_vars+=("$1"); shift; done
    shift
    : > "$dir/calls"
    st=0
    out=$(cd "$dir" && env MAT_CALLS="$dir/calls" ${mat_vars[@]+"${mat_vars[@]}"} bash "$mat" "$@" 2>&1) || st=$?
}
has_line() { grep -qxF "$1" <<< "$out"; }
d="$work/mat-pass"; mat_tree "$d"
mat_run "$d" -- bin logs 2
check "macos-arm64-tests.sh: all pass: exit 0" test "$st" = 0
check "macos-arm64-tests.sh: all pass: prints the bash version" has_line "bash $BASH_VERSION, $(uname -sm)"
check "macos-arm64-tests.sh: all pass: prints yacoind's version line" has_line "Yacoin version: v0.0.0-fake"
check "macos-arm64-tests.sh: all pass: prints yacoin-cli's version line" has_line "Yacoin Core RPC client version v0.0.0-fake"
check "macos-arm64-tests.sh: all pass: yacoind -version: exit status 0" has_line "yacoind -version: exit status 0"
check "macos-arm64-tests.sh: all pass: yacoin-cli -version: exit status 0" has_line "yacoin-cli -version: exit status 0"
check "macos-arm64-tests.sh: all pass: both suites pass" has_line "2 passed, 0 failed (logs: logs/suites)"
check "macos-arm64-tests.sh: all pass: version.txt holds both exit statuses" \
    test "$(grep -c -e '^yacoind -version: exit status 0$' -e '^yacoin-cli -version: exit status 0$' "$d/logs/version.txt")" = 2
check "macos-arm64-tests.sh: all pass: the suites' summary is in LOGDIR/suites" test -f "$d/logs/suites/summary.txt"
mat_run "$d" FAKE_YACOIND_STATUS=1 -- bin logs 2
check "macos-arm64-tests.sh: yacoind -version fails: exit 1" test "$st" = 1
check "macos-arm64-tests.sh: yacoind -version fails: prints its exit status" has_line "yacoind -version: exit status 1"
check "macos-arm64-tests.sh: yacoind -version fails: the suites still run" has_line "2 passed, 0 failed (logs: logs/suites)"
mat_run "$d" FAKE_CLI_STATUS=3 -- bin logs 2
check "macos-arm64-tests.sh: yacoin-cli -version fails: exit 1" test "$st" = 1
check "macos-arm64-tests.sh: yacoin-cli -version fails: prints its exit status" has_line "yacoin-cli -version: exit status 3"
check "macos-arm64-tests.sh: yacoin-cli -version fails: the suites still run" has_line "2 passed, 0 failed (logs: logs/suites)"
mat_run "$d" FAKE_FAIL_BETA=1 -- bin logs 2
check "macos-arm64-tests.sh: a suite fails: exit 1" test "$st" = 1
check "macos-arm64-tests.sh: a suite fails: its FAIL line" has_line "FAIL beta_tests"
check "macos-arm64-tests.sh: a suite fails: its log in LOGDIR/suites" grep -q 'beta_tests failed' "$d"/logs/suites/*-beta_tests.log
for p in test_bitcoin yacoind yacoin-cli; do
    d="$work/mat-no-$p"; mat_tree "$d"; rm "$d/bin/$p"
    mat_run "$d" -- bin logs 2
    check "macos-arm64-tests.sh: $p missing: exit 1" test "$st" = 1
    check "macos-arm64-tests.sh: $p missing: named" has_line "bin/$p: missing or not executable"
    check "macos-arm64-tests.sh: $p missing: nothing runs" test ! -s "$d/calls" -a ! -e "$d/logs"
done
d="$work/mat-noexec"; mat_tree "$d"; chmod -x "$d/bin/test_bitcoin"
mat_run "$d" -- bin logs 2
check "macos-arm64-tests.sh: test_bitcoin not executable: exit 1 and named" \
    test "$st:$(has_line "bin/test_bitcoin: missing or not executable" && echo y)" = 1:y
d="$work/mat-pass"
mat_run "$d" -- bin logs
check "macos-arm64-tests.sh: two arguments: exit 2" test "$st" = 2
mat_run "$d" -- bin logs 2 extra
check "macos-arm64-tests.sh: four arguments: exit 2" test "$st" = 2
# Relative paths from another working directory: run-unit-suites.sh is found
# from the script's own directory.
mkdir -p "$d/elsewhere"
mat_run "$d/elsewhere" -- ../bin ../logs-elsewhere 1
check "macos-arm64-tests.sh: from another working directory: exit 0" test "$st" = 0
check "macos-arm64-tests.sh: from another working directory: both suites pass" \
    has_line "2 passed, 0 failed (logs: ../logs-elsewhere/suites)"

echo "== the workflow's caches =="
# The cache steps of a workflow, read without a YAML parser from the layout
# the workflow is written in (jobs at two spaces, steps at "      - ", their
# keys at eight, the keys under with: and env: at ten). One tab-separated
# line per fact:
#   J <job> env <name> <value>     a variable of the job's env:
#   J <job> if <condition>         the job's if:
#   J <job> needs <job>            a job in the job's needs: (a flow list
#                                  [a, b], a single job or a block list)
#   J <job> perm <line>            a line of the job's permissions:
#   W perm <line>                  a line of the workflow's permissions:
#   C <job> <n> <field> <value>    the n-th actions/cache step of the job:
#                                  uses, id, if, keyraw, key, path, rkey,
#                                  lookup (its lookup-only input, as written)
# key, path and rkey (the restore-keys) are resolved as the runner would:
# ${{ env.V }} from the job's env: and the $GITHUB_ENV lines of earlier
# steps; ${{ steps.<id>.outputs.cache-primary-key }} as the key of that
# step; ${{ steps.<id>.outputs.tag }} of the image action as <tag:IMAGE>,
# IMAGE being the action's resolved image input; in a run: block, $V from a
# shell assignment earlier in the block, the step's env:, the job's env: or
# the $GITHUB_ENV lines of earlier steps (a $GITHUB_ENV line sets nothing
# for the rest of its own block). ${V##*:} of <tag:IMAGE> gives <tagid:IMAGE>
# (the image-<hash> part of the tag). $GITHUB_* and $RUNNER_* stay as they
# are, other ${{ }} expressions too; anything else that does not resolve
# becomes {unresolved:V}. A multi-line if: is {multiline}.
cache_records() {
    awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function indent_of(s) { match(s, /^ */); return RLENGTH }
    function keyname(s) { s = trim(s); sub(/:.*/, "", s); return s }
    function value(s,   k) { s = trim(s); k = keyname(s); return trim(substr(s, length(k) + 2)) }
    function expr(s,   out, i, j, e, v, name) {
        out = ""
        while ((i = index(s, "${{")) > 0) {
            out = out substr(s, 1, i - 1); s = substr(s, i)
            j = index(s, "}}")
            if (j == 0) break
            e = trim(substr(s, 4, j - 4)); v = substr(s, 1, j + 1); s = substr(s, j + 2)
            if (e ~ /^env\.[A-Za-z_][A-Za-z0-9_]*$/) {
                name = substr(e, 5)
                if (name in genv) v = genv[name]
                else if (name in jenv) v = expr(jenv[name])
                else v = "{unresolved:" e "}"
            } else if (e ~ /^steps\.[A-Za-z0-9_-]+\.outputs\.cache-primary-key$/) {
                name = e; sub(/^steps\./, "", name); sub(/\..*/, "", name)
                v = (name in key_of) ? key_of[name] : "{unresolved:" e "}"
            } else if (e ~ /^steps\.[A-Za-z0-9_-]+\.outputs\.tag$/) {
                name = e; sub(/^steps\./, "", name); sub(/\..*/, "", name)
                v = (name in tag_of) ? tag_of[name] : "{unresolved:" e "}"
            }
            out = out v
        }
        return out s
    }
    function cut_tag(v) {
        if (v ~ /^<tag:[^>]*>$/) return "<tagid:" substr(v, 6)
        if (v ~ /[<{$]/) return "{" v "##*:}"
        sub(/^.*:/, "", v); return v
    }
    function shell(s,   out, m, name, cut, v) {
        out = ""
        while (match(s, /\$(\{[A-Za-z_][A-Za-z0-9_]*(##\*:)?\}|[A-Za-z_][A-Za-z0-9_]*)/)) {
            out = out substr(s, 1, RSTART - 1)
            m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
            name = m; sub(/^\$\{?/, "", name); sub(/\}$/, "", name)
            cut = sub(/##\*:$/, "", name)
            if (name in sh) v = sh[name]
            else if (name in senv) v = expr(senv[name])
            else if (name in jenv) v = expr(jenv[name])
            else if (name in genv) v = genv[name]
            else if (name ~ /^(GITHUB|RUNNER)_/) v = "$" name
            else v = "{unresolved:" name "}"
            out = out (cut ? cut_tag(v) : v)
        }
        return out s
    }
    function run_line(t,   name, v) {
        t = trim(t)
        if (t ~ /^echo "[A-Za-z_][A-Za-z0-9_]*=.*" >> "\$GITHUB_ENV"$/) {
            t = substr(t, 7); sub(/" >> "\$GITHUB_ENV"$/, "", t)
            name = t; sub(/=.*/, "", name)
            pend[name] = shell(substr(t, length(name) + 2))
        } else if (t ~ /^[A-Za-z_][A-Za-z0-9_]*=/) {
            name = t; sub(/=.*/, "", name)
            sh[name] = shell(substr(t, length(name) + 2))
        }
    }
    function out(f, v) { printf "C\t%s\t%d\t%s\t%s\n", job, n, f, v }
    function end_step(   i, k) {
        if (!instep) return
        if (uses ~ /yacoin-build-image$/ && sid != "") tag_of[sid] = "<tag:" expr(w["image"]) ">"
        if (uses ~ /^actions\/cache/) {
            n++
            out("uses", uses); out("id", sid); out("if", sif); out("keyraw", w["key"])
            k = expr(w["key"]); out("key", k)
            if (sid != "") key_of[sid] = k
            if ("path" in w) out("path", expr(w["path"]))
            for (i = 1; i <= npath; i++) out("path", expr(paths[i]))
            if ("restore-keys" in w) out("rkey", expr(w["restore-keys"]))
            for (i = 1; i <= nrkey; i++) out("rkey", expr(rkeys[i]))
            if ("lookup-only" in w) out("lookup", w["lookup-only"])
        }
        for (k in pend) genv[k] = pend[k]
        split("", pend); split("", sh); split("", senv); split("", w)
        npath = nrkey = 0; uses = sid = sif = ""; instep = 0
    }
    function new_job(name) {
        end_step()
        job = name; n = 0; jsec = ""
        split("", jenv); split("", genv); split("", key_of); split("", tag_of)
        printf "J\t%s\tname\t%s\n", job, job
    }
    /^jobs:[ ]*$/ { injobs = 1; next }
    !injobs {
        if ($0 ~ /^permissions:/) wperm = 1
        else if ($0 ~ /^[^ ]/) wperm = 0
        else if (wperm && trim($0) != "") printf "W\tperm\t%s\n", trim($0)
        next
    }
    /^  [A-Za-z0-9_-]+:[ ]*$/ { new_job(keyname($0)); next }
    {
        line = $0; ind = indent_of(line)
        if (blk != "") {
            if (trim(line) == "" || ind > blkind) {
                if (blk == "run") run_line(line)
                else if (blk == "path") paths[++npath] = trim(line)
                else if (blk == "restore-keys") rkeys[++nrkey] = trim(line)
                next
            }
            blk = ""
        }
        if (trim(line) == "" || trim(line) ~ /^#/) next
        if (ind == 4) {
            end_step()
            jsec = keyname(line)
            if (jsec == "if") printf "J\t%s\tif\t%s\n", job, value(line)
            if (jsec == "needs" && value(line) != "") {
                v = value(line)
                if (v ~ /^\[.*\]$/) v = substr(v, 2, length(v) - 2)
                nn = split(v, items, ",")
                for (i = 1; i <= nn; i++) printf "J\t%s\tneeds\t%s\n", job, trim(items[i])
            }
            next
        }
        if (jsec == "needs" && ind == 6 && trim(line) ~ /^- /) {
            printf "J\t%s\tneeds\t%s\n", job, trim(substr(trim(line), 3)); next
        }
        if (jsec == "env" && ind == 6) { jenv[keyname(line)] = value(line); printf "J\t%s\tenv\t%s\t%s\n", job, keyname(line), value(line); next }
        if (jsec == "permissions" && ind == 6) { printf "J\t%s\tperm\t%s\n", job, trim(line); next }
        if (jsec != "steps") next
        if (line ~ /^      - /) { end_step(); instep = 1; line = "        " substr(line, 9); ind = 8 }
        if (ind == 8) {
            k = keyname(line); v = value(line); ssec = k
            if (v ~ /^[|>]/) { blk = (k == "run") ? "run" : "other"; blkind = 8; if (k == "if") sif = "{multiline}"; next }
            if (k == "uses") uses = v
            else if (k == "id") sid = v
            else if (k == "if") sif = v
            else if (k == "run") run_line(v)
            next
        }
        if (ind == 10 && ssec == "with") {
            k = keyname(line); v = value(line)
            if (v ~ /^[|>]/) { blk = k; blkind = 10 } else w[k] = v
            next
        }
        if (ind == 10 && ssec == "env") { senv[keyname(line)] = value(line); next }
    }
    END { end_step() }
    ' "$1"
}

# The hashFiles call of the depends key: every depends build input.
depends_hash="\${{ hashFiles('depends/packages/*.mk', 'depends/patches/**', 'depends/Makefile', 'depends/funcs.mk', 'depends/hosts/*.mk', 'depends/builders/*.mk') }}"
# The event that saves caches.
master_push="github.event_name == 'push' && github.ref == 'refs/heads/master'"
# The events static-analysis runs on.
analysis_push="github.event_name == 'push' && (github.ref == 'refs/heads/master' || startsWith(github.ref, 'refs/heads/scratch/'))"

# The compiler jobs: each builds with one compiler and runs the mode of its
# name.
compiler_jobs=(unit-tests-gcc15 unit-tests-clang19)
lookup_check="only the build and compiler jobs' cache restores set lookup-only"

# cache_checks <workflow>: the checks of the workflow's caches.
cache_checks() {
    local recs job n m i id ok key kind image dir want fs_key fs_paths saves combined restores savers needed
    local -A dkind=([build-low-difficulty]=release [build-ubuntu-2204]=release
                    [build-windows]=release [build-macos]=release [build-macos-arm64]=release-arm64
                    [build-ubuntu-2204-arm64]=release [functional-tests]=functional-tests [warnings]=warnings
                    [unit-tests-gcc15]=unit-tests-gcc15 [unit-tests-clang19]=unit-tests-clang19)
    local -A ckind=([build-low-difficulty]=low-difficulty [build-ubuntu-2204]=release
                    [build-windows]=release [build-macos]=release [build-macos-arm64]=release-arm64
                    [build-ubuntu-2204-arm64]=release [functional-tests]=functional-tests [warnings]=warnings
                    [unit-tests-gcc15]=unit-tests-gcc15 [unit-tests-clang19]=unit-tests-clang19)
    # The jobs whose restores are skipped on a tag push and only look up
    # their keys on a push to master: the build jobs and the compiler jobs.
    local build_jobs=(build-ubuntu-2204 build-low-difficulty build-windows build-macos build-macos-arm64 build-ubuntu-2204-arm64
                      "${compiler_jobs[@]}")
    local restore_jobs=(fuzz-corpus functional-tests-asan unit-tests-asan unit-tests-tsan coverage-unit coverage-functional-1
                        coverage-functional-2 static-analysis)
    # Jobs that restore the functional-tests depends entry and keep a ccache
    # entry of their own kind, named after the job.
    local own_ccache_jobs=(unit-tests)
    recs=$(cache_records "$1")
    # field <job> <n> <field>: the values of a field of the job's n-th cache step.
    field() { awk -F'\t' -v j="$1" -v n="$2" -v f="$3" '$1 == "C" && $2 == j && $3 == n && $4 == f { print $5 }' <<< "$recs"; }
    # steps_of <job> <uses regex>: the numbers of the job's cache steps.
    steps_of() { awk -F'\t' -v j="$1" -v u="$2" '$1 == "C" && $2 == j && $4 == "uses" && $5 ~ u { print $3 }' <<< "$recs"; }
    # step_id <job> <id>: the number of the job's cache step with that id.
    step_id() { awk -F'\t' -v j="$1" -v i="$2" '$1 == "C" && $2 == j && $4 == "id" && $5 == i { print $3 }' <<< "$recs"; }
    # saves_of <job> <id>: the job's save steps that save the key of step <id>.
    saves_of() {
        awk -F'\t' -v j="$1" -v k="\${{ steps.$2.outputs.cache-primary-key }}" \
            '$1 == "C" && $2 == j && $4 == "keyraw" && $5 == k { print $3 }' <<< "$recs"
    }
    job_env() { awk -F'\t' -v j="$1" -v v="$2" '$1 == "J" && $2 == j && $3 == "env" && $4 == v { print $5 }' <<< "$recs"; }
    jobs_of() { awk -F'\t' '$1 == "J" && $3 == "name" { print $2 }' <<< "$recs"; }

    # Saves: only on a push to master, keys without the run.
    for job in $(jobs_of); do
        mapfile -t saves < <(steps_of "$job" '^actions/cache/save@')
        mapfile -t combined < <(steps_of "$job" '^actions/cache@')
        (( ${#saves[@]} + ${#combined[@]} )) || continue
        ok=1
        (( ${#combined[@]} == 0 )) || ok=0
        for n in "${saves[@]}"; do
            key=$(field "$job" "$n" keyraw)
            id=$(sed -n 's/^\${{ steps\.\([A-Za-z0-9_-]*\)\.outputs\.cache-primary-key }}$/\1/p' <<< "$key")
            want="\${{ success() && $master_push && steps.$id.outputs.cache-hit != 'true' }}"
            if [[ "$id" == ccache && ( "$job" == unit-tests || "$job" == functional-tests ) ]]; then
                [[ "$(field "$job" "$n" if)" == "$want" || "$(field "$job" "$n" if)" == "${want/success()/!cancelled()}" ]] || ok=0
            else
                [[ -n "$id" && "$(field "$job" "$n" if)" == "$want" ]] || ok=0
            fi
        done
        check "$job: the cache save runs only on a push to master" test "$ok" = 1
        ok=1
        for n in "${saves[@]}" "${combined[@]}"; do
            key=$(field "$job" "$n" key)
            [[ -n "$key" && ! "$key" =~ run_id|run_attempt|run_number|GITHUB_RUN_|\{unresolved ]] || ok=0
        done
        check "$job: the saved key holds no run id or attempt" test "$ok" = 1
    done

    # The jobs that save: a depends entry and a ccache entry, each saved
    # under the key its restore looked up, when that restore had no exact hit.
    for job in "${!dkind[@]}"; do
        image=$(job_env "$job" IMAGE)
        dir=depends-built; [[ "${dkind[$job]}" == release || "${dkind[$job]}" == release-arm64 ]] || dir=depends-built-tests
        [[ " ${compiler_jobs[*]} " != *" $job "* ]] || dir=depends-built-$job
        for id in depends ccache; do
            n=$(step_id "$job" "$id"); ok=1
            mapfile -t saves < <(saves_of "$job" "$id")
            if [[ -z "$n" || "$(field "$job" "$n" uses)" != actions/cache/restore@* || ${#saves[@]} != 1 ]]; then
                ok=0
            else
                [[ "$(field "$job" "${saves[0]}" if)" == *" && steps.$id.outputs.cache-hit != 'true' }}" ]] || ok=0
                [[ "$(field "$job" "${saves[0]}" path)" == "$(field "$job" "$n" path)" ]] || ok=0
            fi
            check "$job: the $id save is skipped on an exact restore" test "$ok" = 1
        done
        n=$(step_id "$job" depends)
        check "$job: the depends entry holds $image/$dir and depends-sources" \
            test "$(field "$job" "${n:-0}" path)" = "\$RUNNER_TEMP/yacoin-cache/$image/$dir"$'\n'"\$RUNNER_TEMP/yacoin-cache/depends-sources"
        n=$(step_id "$job" ccache)
        kind=${ckind[$job]}
        check "$job: the ccache entry holds $image/ccache" \
            test "$(field "$job" "${n:-0}" path)" = "\$RUNNER_TEMP/yacoin-cache/$image/ccache"
        check "$job: the ccache key holds the image tag and the commit" \
            test "$(field "$job" "${n:-0}" key)|$(field "$job" "${n:-0}" rkey)" = \
                 "$kind-ccache-<tagid:$image>-\$GITHUB_SHA|$kind-ccache-<tagid:$image>-"
    done

    # Every depends restore: the image tag and the depends inputs, exact key only.
    for job in "${!dkind[@]}" "${restore_jobs[@]}" "${own_ccache_jobs[@]}"; do
        kind=${dkind[$job]:-functional-tests}
        image=$(job_env "$job" IMAGE)
        n=$(step_id "$job" depends)
        check "$job: the depends key holds the image tag" \
            test "$(field "$job" "${n:-0}" key)|$(field "$job" "${n:-0}" rkey)" = "$kind-depends-<tagid:$image>-$depends_hash|"
    done

    # The build jobs restore nothing on a tag push.
    for job in "${build_jobs[@]}"; do
        mapfile -t restores < <(steps_of "$job" '^actions/cache/restore@')
        ok=1; (( ${#restores[@]} == 2 )) || ok=0
        for n in "${restores[@]}"; do
            [[ "$(field "$job" "$n" if)" == "\${{ !startsWith(github.ref, 'refs/tags/') }}" ]] || ok=0
        done
        check "$job: the cache restore is skipped on a tag push" test "$ok" = 1
    done

    # On a push to master the build jobs' restores only look up their keys;
    # on any other run they restore.
    for job in "${build_jobs[@]}"; do
        mapfile -t restores < <(steps_of "$job" '^actions/cache/restore@')
        ok=1; (( ${#restores[@]} == 2 )) || ok=0
        for n in "${restores[@]}"; do
            [[ "$(field "$job" "$n" lookup)" == "\${{ $master_push }}" ]] || ok=0
        done
        check "$job: the cache restore downloads nothing on a push to master" test "$ok" = 1
    done
    ok=1
    while IFS=$'\t' read -r job n; do
        [[ " ${build_jobs[*]} " == *" $job "* && "$(field "$job" "$n" uses)" == actions/cache/restore@* ]] || ok=0
    done < <(awk -F'\t' '$1 == "C" && $4 == "lookup" { print $2 "\t" $3 }' <<< "$recs")
    check "$lookup_check" test "$ok" = 1

    # The sanitizer and coverage jobs restore the functional-tests depends
    # entry, with its paths, and save none.
    n=$(saves_of functional-tests depends)
    fs_key=$(field functional-tests "${n:-0}" key); fs_paths=$(field functional-tests "${n:-0}" path)
    for job in "${restore_jobs[@]}"; do
        mapfile -t restores < <(steps_of "$job" '^actions/cache')
        ok=0
        if (( ${#restores[@]} == 1 )); then
            n=${restores[0]}
            [[ "$(field "$job" "$n" uses)" != actions/cache/restore@* || -z "$fs_key" ||
               "$(field "$job" "$n" key)" != "$fs_key" || "$(field "$job" "$n" path)" != "$fs_paths" ]] || ok=1
        fi
        check "$job: restores the functional-tests depends entry and nothing else" test "$ok" = 1
        check "$job: saves no cache" test -z "$(steps_of "$job" '^actions/cache(/save)?@')"
    done

    # The jobs with a ccache entry of their own: the functional-tests depends
    # entry, restored only, and their ccache entry, saved under the key its
    # restore looked up when that restore had no exact hit.
    for job in "${own_ccache_jobs[@]}"; do
        image=$(job_env "$job" IMAGE)
        n=$(step_id "$job" depends); ok=0
        [[ -z "$n" || "$(field "$job" "$n" uses)" != actions/cache/restore@* || -z "$fs_key" ||
           "$(field "$job" "$n" key)" != "$fs_key" || "$(field "$job" "$n" path)" != "$fs_paths" ]] || ok=1
        check "$job: restores the functional-tests depends entry" test "$ok" = 1
        check "$job: saves no depends entry" test -z "$(saves_of "$job" depends)"
        n=$(step_id "$job" ccache)
        check "$job: the ccache entry holds $image/ccache" \
            test "$(field "$job" "${n:-0}" path)" = "\$RUNNER_TEMP/yacoin-cache/$image/ccache"
        check "$job: the ccache key holds the image tag and the commit" \
            test "$(field "$job" "${n:-0}" key)|$(field "$job" "${n:-0}" rkey)" = \
                 "$job-ccache-<tagid:$image>-\$GITHUB_SHA|$job-ccache-<tagid:$image>-"
        mapfile -t saves < <(steps_of "$job" '^actions/cache(/save)?@')
        ok=0
        if [[ -n "$n" && "$(field "$job" "$n" uses)" == actions/cache/restore@* && ${#saves[@]} == 1 &&
              "$(field "$job" "${saves[0]}" keyraw)" == "\${{ steps.ccache.outputs.cache-primary-key }}" &&
              "$(field "$job" "${saves[0]}" if)" == *" && steps.ccache.outputs.cache-hit != 'true' }}" &&
              "$(field "$job" "${saves[0]}" path)" == "$(field "$job" "$n" path)" ]]; then
            ok=1
        fi
        check "$job: saves the ccache entry only, skipped on an exact restore" test "$ok" = 1
    done

    # One key, one path list (the paths are part of the entry's version).
    ok=$(awk -F'\t' '$1 == "C" && $4 == "key" { key[$2 SUBSEP $3] = $5 }
                     $1 == "C" && $4 == "path" { p[$2 SUBSEP $3] = p[$2 SUBSEP $3] "|" $5 }
                     END { r = 1
                           for (s in key) { if (key[s] in seen && seen[key[s]] != p[s]) r = 0; seen[key[s]] = p[s] }
                           print r }' <<< "$recs")
    check "the cache steps of one key have one path list" test "$ok" = 1
    ok=1
    # The depends restore and the depends save of both jobs.
    for i in step_id saves_of; do
        n=$("$i" build-ubuntu-2204 depends); m=$("$i" build-low-difficulty depends)
        [[ -n "$n" && -n "$m" &&
           "$(field build-ubuntu-2204 "$n" key)" == "$(field build-low-difficulty "$m" key)" &&
           "$(field build-ubuntu-2204 "$n" path)" == "$(field build-low-difficulty "$m" path)" ]] || ok=0
    done
    check "build-low-difficulty: the depends entry is that of build-ubuntu-2204" test "$ok" = 1

    # build-macos-arm64 runs the build-arm64 mode of the macOS image, and its
    # depends and ccache keys are not build-macos's.
    check "build-macos-arm64 runs the build-arm64 mode" \
        grep -qE '^[[:space:]]*docker run .*"\$IMAGE_TAG"[[:space:]]+build-arm64[[:space:]]*$' \
        <<< "$(job_text_of "$1" build-macos-arm64 | sed -e ':a' -e '/\\$/N; s/\\\n//; ta')"
    ok=1
    for id in depends ccache; do
        n=$(step_id build-macos "$id"); m=$(step_id build-macos-arm64 "$id")
        [[ -n "$n" && -n "$m" && "$(field build-macos "$n" key)" != "$(field build-macos-arm64 "$m" key)" ]] || ok=0
    done
    n=$(step_id build-macos ccache); m=$(step_id build-macos-arm64 ccache)
    [[ "$(field build-macos "${n:-0}" rkey)" != "$(field build-macos-arm64 "${m:-0}" rkey)" ]] || ok=0
    check "build-macos-arm64: its cache keys differ from build-macos's" test "$ok" = 1
    check "build-ubuntu-2204-arm64 runs the build-arm64 mode" \
        grep -qE '^[[:space:]]*docker run .*"\$IMAGE_TAG"[[:space:]]+build-arm64[[:space:]]*$' \
        <<< "$(job_text_of "$1" build-ubuntu-2204-arm64 | sed -e ':a' -e '/\\$/N; s/\\\n//; ta')"

    # Every saved key, resolved (<tagid:IMAGE> to the image's tag id from
    # image-tag.sh, or <image>-<12 zeros> for an image it does not know; the
    # depends hash to 64 hex digits; $GITHUB_SHA to 40), matches the pattern
    # prune-caches groups the entries by; a key with anything else left
    # unresolved does not.
    local pattern resolved
    pattern=$(job_text_of "$1" prune-caches | sed -n 's/.*select(\.key | test("\([^"]*\)")).*/\1/p' | head -n 1)
    ok=1
    while IFS=$'\t' read -r job n; do
        key=$(field "$job" "$n" key)
        resolved=$key
        while [[ "$resolved" =~ \<tagid:([^>]*)\> ]]; do
            image=${BASH_REMATCH[1]} want=$("$TAG" "$image" 2>/dev/null) || want="x:$image-000000000000"
            resolved=${resolved//"<tagid:$image>"/"${want##*:}"}
        done
        resolved=${resolved//"$depends_hash"/"$(printf '%064d' 0)"}
        resolved=${resolved//"\$GITHUB_SHA"/"$(printf '%040d' 0)"}
        if [[ -z "$pattern" || "$resolved" == *[\$\{\<]* ]] || ! grep -qE "$pattern" <<< "$resolved"; then
            echo "  $job: $key -> $resolved"; ok=0
        fi
    done < <(awk -F'\t' '$1 == "C" && $4 == "uses" && $5 ~ /^actions\/cache\/save@/ { print $2 "\t" $3 }' <<< "$recs")
    check "every saved cache key matches the pattern of prune-caches" test "$ok" = 1

    # prune-caches: the job that deletes cache entries.
    job=$(job_text_of "$1" prune-caches)
    ok=0
    if [[ -n "$job" && "$(awk -F'\t' '$1 == "J" && $2 == "prune-caches" && $3 == "if" { print $4 }' <<< "$recs")" == \
          "\${{ !cancelled() && $master_push }}" ]]; then
        grep -qE 'docker|actions/checkout' <<< "$job" || ok=1
    fi
    check "prune-caches runs only on a push to master and runs no docker" test "$ok" = 1
    savers=$(awk -F'\t' '$1 == "C" && $4 == "uses" && $5 ~ /^actions\/cache(\/save)?@/ { print $2 }' <<< "$recs" | LC_ALL=C sort -u)
    needed=$(awk -F'\t' '$1 == "J" && $2 == "prune-caches" && $3 == "needs" { print $4 }' <<< "$recs" | LC_ALL=C sort -u)
    check "prune-caches needs every job that saves a cache and nothing else" test -n "$savers" -a "$needed" = "$savers"
    check "prune-caches is the one job with actions: write" test \
        "$(awk -F'\t' '($1 == "J" && $3 == "perm" && $4 ~ /^actions: *write/) { print $2 }
                       ($1 == "W" && $3 ~ /^actions: *write/) { print "(workflow)" }' <<< "$recs" | sort -u)" = prune-caches
}

cache_checks "$wf"

publish_check="exactly functional-tests, build-ubuntu-2204, build-ubuntu-2204-arm64, build-windows, build-macos and unit-tests-gcc15 publish"
# logged_in <job text>: the job's image step logs in to the registry, and the
# job may write packages.
logged_in() { grep -qx "          registry-login: 'true'" <<< "$1" && grep -qE '^      packages: write( |$)' <<< "$1"; }
# image_checks <workflow>: the image each job runs, and the jobs that
# publish theirs.
image_checks() {
    local job image text want publishers=""
    for want in functional-tests=debian.13 functional-tests-asan=debian.13 unit-tests=debian.13 \
                unit-tests-asan=debian.13 unit-tests-tsan=debian.13 fuzz-corpus=debian.13 coverage-unit=debian.13 \
                coverage-functional-1=debian.13 coverage-functional-2=debian.13 coverage-report=debian.13 \
                build-ubuntu-2204=ubuntu.22.04 build-low-difficulty=ubuntu.22.04 warnings=ubuntu.22.04 \
                build-windows=windows build-macos=macos build-macos-arm64=macos \
                unit-tests-gcc15=ubuntu.26.04 unit-tests-clang19=debian.13 build-ubuntu-2204-arm64=ubuntu.22.04.arm64 \
                static-analysis=debian.13; do
        job=${want%%=*} image=${want#*=}
        check "$job: runs the $image image" test "$(job_text_of "$1" "$job" | sed -n 's/^      IMAGE: *//p')" = "$image"
    done
    while read -r job; do
        text=$(job_text_of "$1" "$job")
        grep -qE '^ +publish: ' <<< "$text" || continue
        publishers+="${publishers:+ }$job"
        check "$job: publishes with registry-login 'true' and packages: write" logged_in "$text"
    done < <(awk '/^jobs:$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:$/ { j = $1; sub(/:$/, "", j); print j }' "$1")
    check "$publish_check" \
        test "$(tr ' ' '\n' <<< "$publishers" | LC_ALL=C sort | tr '\n' ' ')" = \
            "build-macos build-ubuntu-2204 build-ubuntu-2204-arm64 build-windows functional-tests unit-tests-gcc15 "
    # The arm64 image's job runs on an arm64 runner, and no job that runs
    # another image runs on one (a runs-on label ending in -arm).
    check "build-ubuntu-2204-arm64: runs on ubuntu-24.04-arm" \
        test "$(job_text_of "$1" build-ubuntu-2204-arm64 | sed -n 's/^    runs-on: *//p')" = ubuntu-24.04-arm
    local bad=""
    while IFS=$'\t' read -r job image text; do
        [[ "$image" == *.arm64 || "$text" != *-arm ]] || bad+=" $job"
    done < <(awk '/^jobs:$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:$/ { j = $1; sub(/:$/, "", j); img[j] = ""; ro[j] = ""; order[++n] = j }
                  on && /^    runs-on:/ { ro[j] = $2 } on && /^      IMAGE:/ { img[j] = $2 }
                  END { for (i = 1; i <= n; i++) if (img[order[i]] != "") print order[i] "\t" img[order[i]] "\t" ro[order[i]] }' "$1")
    [[ -z "$bad" ]] || echo "  on an arm64 runner:$bad"
    check "no job that runs an amd64 image runs on an arm64 runner" test -z "$bad"
    # The arm64 job's uploads (if|name|path each): its unit test logs once,
    # on failure only, named per attempt; its other uploads are not the logs.
    local uploads want_logs="failure()|unit-test-logs-ubuntu-22.04-arm64-\${{ github.run_attempt }}|build/docker-ubuntu.22.04.arm64/build-arm64/unit-test-logs/"
    uploads=$(job_text_of "$1" build-ubuntu-2204-arm64 | awk '
        function flush() { if (up) print c "|" n "|" p; up = 0; c = n = p = "" }
        /^      - / { flush(); up = ($0 ~ /uses: actions\/upload-artifact@/); next }
        up && /^        if: / { c = $0; sub(/^ *if: */, "", c) }
        up && /^          name: / { n = $0; sub(/^ *name: */, "", n) }
        up && /^          path: / { p = $0; sub(/^ *path: */, "", p) }
        END { flush() }')
    check "build-ubuntu-2204-arm64: one upload, on failure only, of its unit test logs, named per attempt" \
        test "$(grep -c 'unit-test-logs' <<< "$uploads")|$(grep -c '^failure()|' <<< "$uploads")|$(grep -xF "$want_logs" <<< "$uploads")" = "1|1|$want_logs"
}

echo "== the jobs' images =="
image_checks "$wf"

# all-jobs-passed as written, without its comments, blank lines and the
# entries of its needs: block.
aggregate_job="  all-jobs-passed:
    needs:
    if: \${{ always() }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read  # the jobs of this run attempt
      checks: read  # a job's annotations
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803  # v6.1.0
        with:
          persist-credentials: false
      - name: results of the needed jobs
        env:
          NEEDS_JSON: \${{ toJSON(needs) }}
          MASTER_PUSH: \${{ $master_push }}
          ANALYSIS_PUSH: \${{ $analysis_push }}
          GH_TOKEN: \${{ github.token }}
        run: ci/containers/all-jobs-passed.sh"
layout="the workflow's jobs are plain keys at two spaces"
# The one job with continue-on-error: all-jobs-passed.sh's NO_RUNNER_JOB.
coe_job=$(sed -n 's/^NO_RUNNER_JOB=//p' "$HERE/all-jobs-passed.sh")
coe_rule="the workflow's one continue-on-error is the line '    continue-on-error: true' of $coe_job"
# coe_lines <workflow>: the lines that name continue-on-error, but full-line
# comments, then the number of such lines in that job equal to the line.
coe_lines() {
    { grep -F continue-on-error "$1" | grep -vE '^[[:space:]]*#' || true; } | LC_ALL=C sort
    job_text_of "$1" "$coe_job" | grep -cxF "    continue-on-error: true" || true
}

# aggregate_checks <workflow>: the checks of the workflow's jobs and of
# all-jobs-passed, the job that needs every other job.
aggregate_checks() {
    local recs line bad others needed text
    recs=$(cache_records "$1")
    # Every line at two spaces under jobs: is a job key the checks here read,
    # and jobs: is the last top-level key: no line after it starts in
    # column 0 but blank lines and comments.
    bad=$(awk '/^jobs:[ ]*$/ { on = 1; next }
               on && /^[^ #]/ { print; next }
               on && /^  [^ ]/ && !/^  #/ && !/^  [A-Za-z0-9_-]+:$/' "$1")
    if [[ -z "$bad" ]]; then
        pass "$layout"
    else
        while IFS= read -r line; do fail "$layout: $line"; done <<< "$bad"
    fi
    check "$coe_rule" test "$(coe_lines "$1")" = "    continue-on-error: true"$'\n'1
    others=$(awk -F'\t' '$1 == "J" && $3 == "name" && $2 != "all-jobs-passed" { print $2 }' <<< "$recs" | LC_ALL=C sort)
    needed=$(awk -F'\t' '$1 == "J" && $2 == "all-jobs-passed" && $3 == "needs" { print $4 }' <<< "$recs" | LC_ALL=C sort)
    check "all-jobs-passed needs every other job and nothing else" test "$needed" = "$others"
    check "all-jobs-passed runs always" \
        test "$(awk -F'\t' '$1 == "J" && $2 == "all-jobs-passed" && $3 == "if" { print $4 }' <<< "$recs")" = "\${{ always() }}"
    text=$(job_text_of "$1" all-jobs-passed | awk '{ t = $0; sub(/^[ \t]+/, "", t) } t == "" || t ~ /^#/ { next }
                                                   inneeds && /^      - / { next } { inneeds = ($0 == "    needs:"); print }')
    check "all-jobs-passed is written as expected" test "$text" = "$aggregate_job"
    check "$tag_tests_step" test "$(tag_test_steps "$1")" = "$tag_tests_job"$'\t\t'
}

tag_tests_step="one step of one job runs test-image-tag.sh, with no if: on the step or the job"
tag_tests_job=build-ubuntu-2204
# tag_test_steps <workflow>: one line per step that runs this script (a
# command line of the step, not a comment, that names it): the job, the
# step's if: and the job's if: (wherever it stands in the job),
# tab-separated, printed at the end of the job.
tag_test_steps() {
    awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function after_colon(s) { return trim(substr(s, index(s, ":") + 1)) }
    function end_step() { if (hit) sifs[++ns] = sif; hit = 0; sif = "" }
    function end_job(   i) { end_step(); for (i = 1; i <= ns; i++) printf "%s\t%s\t%s\n", job, sifs[i], jif; ns = 0 }
    /^jobs:[ ]*$/ { on = 1; next }
    !on { next }
    /^  [A-Za-z0-9_-]+:[ ]*$/ { end_job(); job = trim($0); sub(/:$/, "", job); jif = ""; insteps = 0; next }
    /^    [^ #]/ { end_step(); insteps = ($0 ~ /^    steps:/); if ($0 ~ /^    if:/) jif = after_colon($0); next }
    !insteps { next }
    /^      - / { end_step(); line = "        " substr($0, 9) } !/^      - / { line = $0 }
    trim(line) ~ /^#/ { next }
    line ~ /^        if:/ { sif = after_colon(line) }
    line ~ /(^|[ \t:|])(\.\/)?ci\/containers\/test-image-tag\.sh([ \t;]|$)/ { hit = 1 }
    END { end_job() }
    ' "$1"
}

echo "== the workflow's jobs and all-jobs-passed =="
aggregate_checks "$wf"
# A full-line comment that names continue-on-error sets nothing.
sed '/^  fuzz-corpus:$/a\    # continue-on-error: true' "$wf" > "$work/comment.yml"
coe_out=$(aggregate_checks "$work/comment.yml") || true
check "$coe_rule: a full-line comment on another job is not counted" grep -qxF "PASS  $coe_rule" <<< "$coe_out"

# The job that runs the arm64 macOS programs on an arm64 macOS runner.
mt_job=unit-tests-macos-arm64
mt_label=macos-26
mt_bindir=build/macos-arm64/bin
mt_logdir=build/macos-arm64/unit-test-logs
mt_run="/bin/bash ci/containers/macos-arm64-tests.sh $mt_bindir $mt_logdir \"\$(sysctl -n hw.ncpu)\""
mt_chmod="chmod +x $mt_bindir/yacoind $mt_bindir/yacoin-cli $mt_bindir/test_bitcoin"
mt_artifacts="test_bitcoin-macos-arm64 yacoin-cli-macos-arm64 yacoind-macos-arm64"
mt_download="actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131  # v7.0.0"
mt_upload_name="unit-test-logs-macos-arm64-\${{ github.run_attempt }}"
# step_records <workflow> <job>: one tab-separated line per key of each step
# of the job, "<step number>\t<key>\t<value>", the keys under with: as
# with.<key>, from the layout the workflow is written in (steps at
# "      - ", their keys at eight spaces, the keys under with: at ten);
# any other line of a step gives "<n>\tother\t<line>".
step_records() {
    job_text_of "$1" "$2" | awk '
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function kv(s, prefix,   k, v) { s = trim(s); k = s; sub(/:.*/, "", k); v = substr(s, length(k) + 2)
                                     printf "%d\t%s%s\t%s\n", n, prefix, k, trim(v) }
    /^    steps:[ ]*$/ { on = 1; next }
    on && /^    [^ ]/ { on = 0 }
    !on { next }
    /^      - / { n++; sec = ""; line = "        " substr($0, 9) } !/^      - / { line = $0 }
    trim(line) == "" || trim(line) ~ /^#/ { next }
    line ~ /^        [^ ]/ { k = trim(line); sub(/:.*/, "", k); sec = k; kv(line, ""); next }
    line ~ /^          [^ ]/ && sec == "with" { kv(line, "with."); next }
    { printf "%d\tother\t%s\n", n, trim(line) }'
}
# macos_test_checks <workflow>: the checks of the job that runs the arm64
# macOS programs.
macos_test_checks() {
    local recs text steps n ok names keys run words got build_uploads name
    recs=$(cache_records "$1")
    text=$(job_text_of "$1" "$mt_job")
    steps=$(step_records "$1" "$mt_job")
    jfield() { awk -F'\t' -v j="$mt_job" -v f="$1" '$1 == "J" && $2 == j && $3 == f { print $4 }' <<< "$recs"; }
    # sfield <n> <key>: the value of a key of step n; snums <key> <value regex>: the steps with a matching key.
    sfield() { awk -F'\t' -v n="$1" -v k="$2" '$1 == n && $2 == k { print $3 }' <<< "$steps"; }
    snums() { awk -F'\t' -v k="$1" -v v="$2" '$2 == k && $3 ~ v { print $1 }' <<< "$steps"; }
    check "$mt_job: needs exactly build-macos-arm64" test "$(jfield needs)" = build-macos-arm64
    check "$mt_job: runs on $mt_label" test "$(grep '^    runs-on:' <<< "$text")" = "    runs-on: $mt_label"
    check "$mt_job: has no if:" test -z "$(jfield if)"
    check "$mt_job: permissions are exactly contents: read" test "$(jfield perm)" = "contents: read"
    # The downloads: the three programs of this run, by name only.
    ok=1 names=""
    for n in $(snums uses '^actions/download-artifact'); do
        [[ "$(sfield "$n" uses)" == "$mt_download" ]] || ok=0
        keys=$(awk -F'\t' -v n="$n" '$1 == n && $2 ~ /^with\./ { print $2 }' <<< "$steps" | LC_ALL=C sort | tr '\n' ' ')
        [[ "$keys" == "with.name with.path " && "$(sfield "$n" with.path)" == "$mt_bindir" ]] || ok=0
        names+="$(sfield "$n" with.name)"$'\n'
    done
    [[ "$(LC_ALL=C sort <<< "${names%$'\n'}" | tr '\n' ' ')" == "$mt_artifacts " ]] || ok=0
    check "$mt_job: downloads exactly the three arm64 programs of this run (name and path only)" test "$ok" = 1
    # Each of them is an upload of build-macos-arm64, test_bitcoin too.
    build_uploads=$(step_records "$1" build-macos-arm64 |
        awk -F'\t' '$2 == "with.name" { name[$1] = $3 } $2 == "with.path" { path[$1] = $3 }
                    $2 == "with.if-no-files-found" { nf[$1] = $3 }
                    END { for (n in name) print name[n] "\t" path[n] "\t" nf[n] }')
    ok=1
    for name in $mt_artifacts; do grep -q "^$name"$'\t' <<< "$build_uploads" || ok=0; done
    grep -qxF "test_bitcoin-macos-arm64"$'\t'"\${{ github.workspace }}/release-root/bin/test_bitcoin"$'\t'error \
        <<< "$build_uploads" || ok=0
    check "build-macos-arm64: uploads the three programs $mt_job downloads, test_bitcoin too" test "$ok" = 1
    # The test step: the script on the downloaded programs, as written here.
    n=$(snums run 'macos-arm64-tests\.sh')
    ok=0
    if [[ -n "$n" && "$n" != *$'\n'* && "$(sfield "$n" run)" == "$mt_run" && -z "$(sfield "$n" if)" ]]; then ok=1; fi
    check "$mt_job: one step runs '$mt_run', without if:" test "$ok" = 1
    run=$(sfield "${n%%$'\n'*}" run)
    read -ra words <<< "$run"
    # The logs: uploaded only on failure, from the LOGDIR the test step passes.
    ok=0
    n=$(snums uses '^actions/upload-artifact')
    if [[ -n "$n" && "$n" != *$'\n'* ]]; then
        keys=$(awk -F'\t' -v n="$n" '$1 == n && $2 ~ /^with\./ { print $2 }' <<< "$steps" | LC_ALL=C sort | tr '\n' ' ')
        got="$(sfield "$n" if)|$keys|$(sfield "$n" with.name)|$(sfield "$n" with.path)|"
        got+="$(sfield "$n" with.if-no-files-found)|$(sfield "$n" with.retention-days)"
        [[ "$got" == "failure()|with.if-no-files-found with.name with.path with.retention-days |$mt_upload_name|${words[3]:-}|error|14" ]] && ok=1
    fi
    check "$mt_job: one upload, on failure only, of the LOGDIR of the test step" test "$ok" = 1
    check "$mt_job: makes the three programs executable" test "$(snums run '^chmod ' | wc -l):$(sfield "$(snums run '^chmod ')" run)" = "1:$mt_chmod"
    ok=1
    grep -qE '^[[:space:]]*(- )?(run: )?docker |yacoin-build-image|actions/cache|^ +publish:|^ +IMAGE:' <<< "$text" && ok=0
    check "$mt_job: runs no docker, no image step, no cache, no publish" test "$ok" = 1
    check "all-jobs-passed.sh: its NO_RUNNER_JOB is $mt_job, a job on $mt_label" \
        test "$(sed -n 's/^NO_RUNNER_JOB=//p' "$HERE/all-jobs-passed.sh")|$(job_text_of "$1" "$mt_job" | grep -c "^    runs-on: $mt_label$")" = "$mt_job|1"
}
echo "== the arm64 macOS test job =="
macos_test_checks "$wf"

# image_step_checks <workflow>: each job that runs docker, or has an image
# step, has exactly one image step and runs docker.
image_step_checks() {
    local job runs steps
    while IFS=$'\t' read -r job runs steps; do
        check "$job: one image step, and it runs docker" \
            test "$steps:$(( runs > 0 ))" = 1:1
    done < <(awk '/^jobs:$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:$/ { j = $1; sub(/:$/, "", j); order[++n] = j; next }
                  on && /^[[:space:]]*docker run / { r[j]++ } on && /uses: \.\/\.github\/actions\/yacoin-build-image/ { s[j]++ }
                  END { for (i = 1; i <= n; i++) if (r[order[i]] + s[order[i]]) print order[i] "\t" r[order[i]] + 0 "\t" s[order[i]] + 0 }' "$1")
}

# compiler_job_checks <workflow>: each compiler job runs its mode in its one
# docker run, with ccache on, and uploads only when it fails.
compiler_job_checks() {
    local job text joined runs ok conds
    for job in "${compiler_jobs[@]}"; do
        text=$(job_text_of "$1" "$job")
        joined=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' <<< "$text")
        runs=$(grep -E '^[[:space:]]*docker run ' <<< "$joined") || runs=""
        ok=0
        if [[ -n "$runs" && "$runs" != *$'\n'* && "$runs" =~ \"\$IMAGE_TAG\"[[:space:]]+${job}[[:space:]]*$ &&
              "$runs" != *CCACHE_DISABLE* ]]; then
            ok=1
        fi
        check "$job: one docker run, of the $job mode with ccache on" test "$ok" = 1
        # The if: of each upload step (none: "none").
        conds=$(awk '/^      - / { if (on) print c; on = 0 }
                     /^      - uses: actions\/upload-artifact@/ { on = 1; c = "none" }
                     on && /^        if: / { c = substr($0, 13) }
                     END { if (on) print c }' <<< "$text")
        [[ -n "$conds" && -z "$(grep -vx 'failure()' <<< "$conds")" ]] && ok=1 || ok=0
        check "$job: uploads only when it fails" test "$ok" = 1
    done
}

echo "== the compiler jobs =="
compiler_job_checks "$wf"

# plant <check> <job> <sed script>: a copy of the workflow with the script
# applied to one job's lines must fail <check>.
# static-analysis: the job of the static-analysis mode.
analysis_if="static-analysis runs only on a push to master or to a scratch/ branch"
analysis_env="all-jobs-passed's ANALYSIS_PUSH is static-analysis's if:"
analysis_run="static-analysis: one docker run, of the static-analysis mode with ccache off"
analysis_block="static-analysis: the run: block of its analysis step is written as expected"
analysis_timeout="static-analysis: the analysis step's timeout is above the mode's bounds, within the job's"
analysis_cleanup="static-analysis: an always() step removes its container"
analysis_upload="static-analysis uploads nothing and no upload path names it"
# The run: block of the analysis step, as written.
analysis_run_block='set +e
mkdir -p "$ANALYSIS_CACHE"
docker run --rm --init --name static-analysis -v "$GITHUB_WORKSPACE":/src -v "$ANALYSIS_CACHE":/cache \
  -e CCACHE_DISABLE=1 "$IMAGE_TAG" static-analysis
echo "== static-analysis: exit status $? (advisory) =="'
# analysis_job_checks <workflow>
analysis_job_checks() {
    local text joined steps block step_min job_min build_bound tool_bound env_if
    text=$(job_text_of "$1" static-analysis)
    check "$analysis_if" test "$(sed -n 's/^    if: //p' <<< "$text")|$(sed -n 's/^    runs-on: //p' <<< "$text")" = \
        "\${{ $analysis_push }}|ubuntu-latest"
    env_if=$(job_text_of "$1" all-jobs-passed | sed -n 's/^          ANALYSIS_PUSH: //p')
    check "$analysis_env" test -n "$env_if" -a "$env_if" = "$(sed -n 's/^    if: //p' <<< "$text")"
    joined=$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' <<< "$text")
    check "$analysis_run" test "$(grep -cE '^[[:space:]]*docker run ' <<< "$joined")|$(grep -cE \
        '^[[:space:]]*docker run .* -e CCACHE_DISABLE=1 "\$IMAGE_TAG"[[:space:]]+static-analysis[[:space:]]*$' <<< "$joined")" = "1|1"
    # The steps, one record each: its timeout-minutes, its if: and its run:
    # block without the indentation of the block (separated by \x1f).
    steps=$(awk '
        function out() { if (n) printf "%s\x1f%s\x1f%s\x1e", tm, cond, blk; n = 0; tm = cond = blk = ""; inrun = 0 }
        /^      - / { out(); n = 1 }
        /^        timeout-minutes: / { tm = $2 }
        /^        if: / { c = $0; sub(/^        if: /, "", c); cond = c }
        inrun && /^          / { l = substr($0, 11); blk = blk (blk == "" ? "" : "\n") l; next }
        inrun { inrun = 0 }
        /^        run: \|$/ { inrun = 1; next }
        /^        run: / { r = $0; sub(/^        run: /, "", r); blk = r }
        END { out() }' <<< "$text")
    block=$(awk -v RS='\x1e' -F '\x1f' 'index($3, "static-analysis\n") || $3 ~ /static-analysis$/ { if ($3 ~ /\$IMAGE_TAG/) { print $3; exit } }' <<< "$steps")
    check "$analysis_block" test "$block" = "$analysis_run_block"
    step_min=$(awk -v RS='\x1e' -F '\x1f' '$3 ~ /\$IMAGE_TAG/ { print $1; exit }' <<< "$steps")
    job_min=$(sed -n 's/^    timeout-minutes: //p' <<< "$text")
    build_bound=$(sed -n 's/^analysis_build_bound=\([0-9]*\)$/\1/p' "$ROOT/ci/containers/entrypoint.sh")
    tool_bound=$(sed -n 's/^analysis_bound="\${STATIC_ANALYSIS_TIMEOUT:-\([0-9]*\)}"$/\1/p' "$ROOT/ci/containers/entrypoint.sh")
    # 10 minutes for the image, depends and configure before the bounds.
    check "$analysis_timeout" test "${step_min:-0}" -ge $(( (${build_bound:-99999} + ${tool_bound:-99999}) / 60 + 10 )) \
        -a "${job_min:-0}" -ge $(( ${step_min:-99999} + 5 ))
    check "$analysis_cleanup" test "$(awk '/^      - / { n++ } /^        if: always\(\)$/ { a[n] = 1 }
        /^          docker rm -f static-analysis / { d[n] = 1 } END { for (i in a) if (d[i]) print "yes" }' <<< "$text")" = yes
    check "$analysis_upload" test -z "$(grep -F upload-artifact <<< "$text")$(awk '
        /^  [A-Za-z0-9_-]+:$/ || /^      - / { up = 0 } /uses: actions\/upload-artifact@/ { up = 1 }
        up && /static-analysis/' "$1")"
}

plant() {
    local want="$1" job="$2" script="$3" range copy="$work/planted.yml" out
    range=$(awk -v name="  $job:" '$0 == name { s = NR; next }
                                   s && /^  [A-Za-z0-9_-]+:$/ { print s "," NR - 1; done = 1; exit }
                                   END { if (s && !done) print s ",$" }' "$wf")
    if [[ -z "$range" ]]; then fail "planted ($want): the workflow has no job $job"; return; fi
    sed -e "$range{" -e "$script" -e "}" "$wf" > "$copy"
    if cmp -s "$wf" "$copy"; then fail "planted ($want): the copy is unchanged"; return; fi
    out=$(cache_checks "$copy"; aggregate_checks "$copy"; image_step_checks "$copy"; image_checks "$copy"
          macos_test_checks "$copy"; compiler_job_checks "$copy"; analysis_job_checks "$copy") || true
    check "planted copy of $job fails: $want" grep -qxF "FAIL  $want" <<< "$out"
}
plant "unit-tests: one image step, and it runs docker" unit-tests \
    's|^        uses: ./.github/actions/yacoin-build-image$|&\n      - name: image again\n        uses: ./.github/actions/yacoin-build-image|'
plant "build-windows: one image step, and it runs docker" build-windows "/uses: .\/.github\/actions\/yacoin-build-image/d"
plant "build-macos: one image step, and it runs docker" build-macos "/^[[:space:]]*docker run /d"
plant "build-windows: the cache save runs only on a push to master" build-windows \
    "/steps\.ccache\.outputs\.cache-hit/s/ && github\.event_name == 'push' && [^&]* && / \&\& /"
plant "unit-tests: the cache save runs only on a push to master" unit-tests \
    "/steps\.ccache\.outputs\.cache-hit/s/ && github\.event_name == 'push' && [^&]* && / \&\& /"
plant "build-ubuntu-2204: the cache save runs only on a push to master" build-ubuntu-2204 \
    "/steps\.depends\.outputs\.cache-hit/s/&& \(github\.event_name == 'push' && [^&]*\) &&/\&\& !(\1) \&\&/"
plant "functional-tests-asan: the cache save runs only on a push to master" functional-tests-asan \
    "s|actions/cache/restore@|actions/cache@|"
plant "functional-tests: the cache save runs only on a push to master" functional-tests \
    "/steps\.depends\.outputs\.cache-hit/s/success()/!cancelled()/"
plant "unit-tests: the saved key holds no run id or attempt" unit-tests \
    "/KEY_CCACHE=/s/\" >> /-\${{ github.run_id }}\" >> /"
plant "functional-tests: the depends save is skipped on an exact restore" functional-tests \
    "s/ && steps\.depends\.outputs\.cache-hit != 'true'//"
plant "build-macos: the depends key holds the image tag" build-macos \
    "/KEY_DEPENDS=/s/\$image_key/\$IMAGE/"
plant "build-ubuntu-2204: the depends key holds the image tag" build-ubuntu-2204 \
    "s/^\( *\)image_key=\(.*\)$/\1echo \"KEY_IMAGE=\2\" >> \"\$GITHUB_ENV\"/; /KEY_DEPENDS=/s/\$image_key/\$KEY_IMAGE/"
plant "build-low-difficulty: the cache restore is skipped on a tag push" build-low-difficulty \
    "/^        id: ccache$/{n;d}"
plant "build-low-difficulty: the cache restore downloads nothing on a push to master" build-low-difficulty \
    "/^        id: ccache$/,/^      - /{/^ *lookup-only:/d}"
plant "build-ubuntu-2204: the cache restore downloads nothing on a push to master" build-ubuntu-2204 \
    "/^        id: depends$/,/^      - /s/^\( *lookup-only:\).*/\1 true/"
plant "build-macos: the cache restore downloads nothing on a push to master" build-macos \
    "/lookup-only:/s/ && github\.ref == 'refs\/heads\/master'//"
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - build-macos-arm64$/d"
plant "prune-caches needs every job that saves a cache and nothing else" prune-caches "/^    needs: /s/, build-macos-arm64//"
plant "build-macos-arm64: its cache keys differ from build-macos's" build-macos-arm64 "s/release-arm64-/release-/"
plant "build-macos-arm64: the depends key holds the image tag" build-macos-arm64 "s/release-arm64-/release-/"
plant "build-macos-arm64 runs the build-arm64 mode" build-macos-arm64 "s/\"\$IMAGE_TAG\" build-arm64$/\"\$IMAGE_TAG\"/"
arm64_job=build-ubuntu-2204-arm64
plant "$arm64_job runs the build-arm64 mode" "$arm64_job" "s/\"\$IMAGE_TAG\" build-arm64$/\"\$IMAGE_TAG\"/"
plant "$arm64_job: runs on ubuntu-24.04-arm" "$arm64_job" "s/^    runs-on: ubuntu-24.04-arm$/    runs-on: ubuntu-latest/"
plant "no job that runs an amd64 image runs on an arm64 runner" build-ubuntu-2204 \
    "s/^    runs-on: ubuntu-latest$/    runs-on: ubuntu-24.04-arm/"
plant "$arm64_job: runs the ubuntu.22.04.arm64 image" "$arm64_job" "s/^      IMAGE: ubuntu\.22\.04\.arm64$/      IMAGE: ubuntu.22.04/"
plant "$publish_check" "$arm64_job" "/^          publish: /d"
plant "build-ubuntu-2204-arm64: one upload, on failure only, of its unit test logs, named per attempt" "$arm64_job" "s/^        if: failure()$/        if: always()/"
plant "build-ubuntu-2204-arm64: one upload, on failure only, of its unit test logs, named per attempt" "$arm64_job" "/^        if: failure()$/d"
plant "build-ubuntu-2204-arm64: one upload, on failure only, of its unit test logs, named per attempt" "$arm64_job" "s/^\\(          name: unit-test-logs-ubuntu-22.04-arm64\\)-\\\${{ github\\.run_attempt }}$/\\1/"
plant "build-ubuntu-2204-arm64: one upload, on failure only, of its unit test logs, named per attempt" "$arm64_job" "s|^          path: build/docker-ubuntu.22.04.arm64/build-arm64/unit-test-logs/$|          path: build/logs/|"
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - $arm64_job$/d"
plant "prune-caches needs every job that saves a cache and nothing else" prune-caches "/^    needs: /s/, $arm64_job//"
plant "every saved cache key matches the pattern of prune-caches" "$arm64_job" \
    "s/^      IMAGE: ubuntu\.22\.04\.arm64$/      IMAGE: ubuntu-22.04-arm64/"
plant "every saved cache key matches the pattern of prune-caches" "$arm64_job" \
    "s/image_key=\\\${IMAGE_TAG##\*:}/image_key=\\\${IMAGE_TAG##*\\/}/"
plant "$lookup_check" unit-tests \
    "/^          key: \${{ env\.KEY_DEPENDS }}$/a\          lookup-only: \${{ $master_push }}"
plant "fuzz-corpus: restores the functional-tests depends entry and nothing else" fuzz-corpus \
    "s|/depends-built-tests$|/depends-built|"
plant "build-low-difficulty: the depends entry is that of build-ubuntu-2204" build-low-difficulty \
    "s|/depends-built$|/depends-built-tests|"
plant "build-low-difficulty: the depends entry is that of build-ubuntu-2204" build-low-difficulty \
    "s/release-depends-/low-difficulty-depends-/"
plant "prune-caches is the one job with actions: write" build-ubuntu-2204 \
    "/^      contents: read$/a\      actions: write"
plant "prune-caches runs only on a push to master and runs no docker" prune-caches \
    "s/^    if: .*/    if: \${{ !cancelled() }}/"
plant "prune-caches needs every job that saves a cache and nothing else" prune-caches "/^    needs: /s/, warnings,/,/"
plant "prune-caches needs every job that saves a cache and nothing else" prune-caches "/^    needs: /s/\]/, coverage-unit]/"
plant "warnings: the cache save runs only on a push to master" warnings \
    "/steps\.ccache\.outputs\.cache-hit/s/ && github\.event_name == 'push' && [^&]* && / \&\& /"
plant "warnings: the ccache key holds the image tag and the commit" warnings "s/warnings-ccache-/functional-tests-ccache-/"
plant "warnings: the depends key holds the image tag" warnings "s/warnings-depends-/functional-tests-depends-/"
plant "warnings: the depends save is skipped on an exact restore" warnings \
    "s/ && steps\.depends\.outputs\.cache-hit != 'true'//"
plant "warnings: the depends save is skipped on an exact restore" warnings \
    "s/key: \${{ steps\.depends\.outputs\.cache-primary-key }}/key: \${{ steps.depends.outputs.cache-matched-key }}/"
plant "warnings: the ccache save is skipped on an exact restore" warnings \
    "s/ && steps\.ccache\.outputs\.cache-hit != 'true'//"
plant "unit-tests: runs the debian.13 image" unit-tests "s/^      IMAGE: debian\.13$/      IMAGE: windows/"
plant "functional-tests: runs the debian.13 image" functional-tests "s/^      IMAGE: debian\.13$/      IMAGE: ubuntu.22.04/"
plant "warnings: runs the ubuntu.22.04 image" warnings "s/^      IMAGE: ubuntu\.22\.04$/      IMAGE: debian.13/"
plant "$publish_check" functional-tests \
    "/^          publish: /d"
plant "build-macos-arm64: runs the macos image" build-macos-arm64 "s/^      IMAGE: macos$/      IMAGE: windows/"
plant "$publish_check" build-macos-arm64 \
    "s|^          image: \${{ env\.IMAGE }}$|&\n          publish: \${{ $master_push }}|"
plant "$publish_check" unit-tests \
    "s|^          image: \${{ env\.IMAGE }}$|&\n          publish: \${{ $master_push }}|"
plant "functional-tests: publishes with registry-login 'true' and packages: write" functional-tests \
    "/^          registry-login: 'true'$/d"
plant "functional-tests: publishes with registry-login 'true' and packages: write" functional-tests \
    "/^      packages: write/d"
plant "unit-tests: restores the functional-tests depends entry" unit-tests "s/functional-tests-depends-/unit-tests-depends-/"
plant "unit-tests: saves no depends entry" unit-tests \
    "s/key: \${{ steps\.ccache\.outputs\.cache-primary-key }}/key: \${{ steps.depends.outputs.cache-primary-key }}/"
plant "$tag_tests_step" build-ubuntu-2204 "/^      - name: image tag tests$/,/^        run: ci\/containers\/test-image-tag\.sh$/d"
plant "$tag_tests_step" build-ubuntu-2204 "/^      - name: image tag tests$/a\        if: \${{ github.event_name == 'push' }}"
plant "$tag_tests_step" build-ubuntu-2204 "/^    timeout-minutes: 60$/a\    if: \${{ github.event_name == 'push' }}"
# A job if: after the job's steps, on its last line.
plant "$tag_tests_step" build-ubuntu-2204 \
    "/^          name: yacoin-cli-ubuntu-22\.04$/{n;n;s/$/\n    if: \${{ github.event_name == 'push' }}/}"
new_job='  new-job:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo'
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - unit-tests$/d"
plant "all-jobs-passed needs every other job and nothing else" fuzz-corpus "/^  fuzz-corpus:$/i\\$new_job"
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed \
    "s/^      - functional-tests$/      - functional-test/"
plant "all-jobs-passed runs always" all-jobs-passed "s/^    if: .*/    if: \${{ !cancelled() }}/"
plant "all-jobs-passed runs always" all-jobs-passed "/^    if: /d"
plant "all-jobs-passed is written as expected" all-jobs-passed "/MASTER_PUSH:/s/ && github\.ref == 'refs\/heads\/master'//"
plant "all-jobs-passed is written as expected" all-jobs-passed \
    "/^      - name: results of the needed jobs$/a\        if: \${{ false }}"
plant "$coe_rule" build-ubuntu-2204 "/^    timeout-minutes: 60$/a\    continue-on-error: true"
plant "$coe_rule" build-ubuntu-2204 "/^    timeout-minutes: 60$/a\    \"continue-on-error\": true"
plant "$coe_rule" build-ubuntu-2204 "/^    timeout-minutes: 60$/a\    continue-on-error : true"
plant "$coe_rule" build-ubuntu-2204 \
    "/^      - uses: actions\/checkout@[0-9a-f]\{40\}  # v6\.1\.0$/a\      - { run: echo, continue-on-error: true }"
plant "$layout:   new-job:  # x" fuzz-corpus "/^  fuzz-corpus:$/i\\${new_job/new-job:/new-job:  # x}"
plant "$layout:   \"new-job\":" fuzz-corpus "/^  fuzz-corpus:$/i\\${new_job/new-job:/\"new-job\":}"
# A quoted scalar continued at column 0, then a commented job key.
continued='  new-job:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "echo\nx"\n  hidden-job:  # x\n    runs-on: ubuntu-latest'
plant "$layout: x\"" fuzz-corpus "/^  fuzz-corpus:$/i\\$continued"
plant "$layout:   hidden-job:  # x" fuzz-corpus "/^  fuzz-corpus:$/i\\$continued"

plant "$mt_job: needs exactly build-macos-arm64" "$mt_job" "/^    needs: /d"
plant "$mt_job: needs exactly build-macos-arm64" "$mt_job" "s/^    needs: build-macos-arm64$/    needs: build-macos/"
plant "$mt_job: runs on $mt_label" "$mt_job" "s/^    runs-on: $mt_label$/    runs-on: macos-latest/"
plant "$mt_job: runs on $mt_label" "$mt_job" "s/^    runs-on: $mt_label$/    runs-on: macos-15/"
plant "$mt_job: has no if:" "$mt_job" "/^    timeout-minutes: /a\    if: \${{ github.event_name == 'push' }}"
plant "$mt_job: permissions are exactly contents: read" "$mt_job" "/^      contents: read$/a\      actions: write"
plant "$mt_job: downloads exactly the three arm64 programs of this run (name and path only)" "$mt_job" \
    "s/^          name: yacoin-cli-macos-arm64$/          name: yacoind-macos/"
plant "$mt_job: downloads exactly the three arm64 programs of this run (name and path only)" "$mt_job" \
    "s|^          path: $mt_bindir$|&\n          run-id: 1|"
plant "$mt_job: downloads exactly the three arm64 programs of this run (name and path only)" "$mt_job" \
    "s/^          name: test_bitcoin-macos-arm64$/          pattern: test_bitcoin-macos-arm64/"
plant "$mt_job: downloads exactly the three arm64 programs of this run (name and path only)" "$mt_job" \
    "s/^          name: yacoind-macos-arm64$/          name: yacoind-macos-arm64\n          github-token: x/"
plant "build-macos-arm64: uploads the three programs $mt_job downloads, test_bitcoin too" build-macos-arm64 \
    "s|/release-root/bin/test_bitcoin$|/release-root/bin/yacoind|"
plant "build-macos-arm64: uploads the three programs $mt_job downloads, test_bitcoin too" build-macos-arm64 \
    "s/^          name: test_bitcoin-macos-arm64$/          name: test_bitcoin/"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" "s/^        if: failure()$/        if: always()/"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" "/^        if: failure()$/d"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" \
    "s|^          path: $mt_logdir$|          path: build/macos-arm64/logs|"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" \
    "s| $mt_logdir \"| build/macos-arm64/logs \"|"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" \
    "s/^          if-no-files-found: error$/          if-no-files-found: warn/"
plant "$mt_job: one upload, on failure only, of the LOGDIR of the test step" "$mt_job" \
    "s/-\${{ github\.run_attempt }}$//"
plant "$mt_job: one step runs '$mt_run', without if:" "$mt_job" "s/hw\.ncpu)\"$/hw.ncpu)\" || true/"
plant "$mt_job: one step runs '$mt_run', without if:" "$mt_job" "s|^        run: /bin/bash ci/|        run: bash ci/|"
plant "$mt_job: one step runs '$mt_run', without if:" "$mt_job" \
    "s|^        run: /bin/bash ci/|        if: \${{ github.event_name == 'push' }}\n&|"
plant "$mt_job: makes the three programs executable" "$mt_job" "s| $mt_bindir/test_bitcoin$||"
plant "$mt_job: runs no docker, no image step, no cache, no publish" "$mt_job" \
    "s|^        run: chmod +x |        run: docker run --rm x \&\& chmod +x |"
plant "$mt_job: runs no docker, no image step, no cache, no publish" "$mt_job" \
    "/^    steps:$/a\      - uses: ./.github/actions/yacoin-build-image"
plant "$mt_job: runs no docker, no image step, no cache, no publish" "$mt_job" \
    "/^    steps:$/a\      - uses: actions/cache/restore@caa296126883cff596d87d8935842f9db880ef25  # v5.1.0"
plant "all-jobs-passed.sh: its NO_RUNNER_JOB is $mt_job, a job on $mt_label" "$mt_job" "s/^  $mt_job:$/  $mt_job-x:/"
plant "$coe_rule" "$mt_job" "s/^  $mt_job:$/  $mt_job-x:/"
plant "$coe_rule" "$mt_job" "/^    continue-on-error: true$/d"
plant "$coe_rule" "$mt_job" "s/^    continue-on-error: true$/    continue-on-error: false/"
plant "$coe_rule" "$mt_job" "s/^    continue-on-error: true$/    continue-on-error: \${{ always() }}/"
plant "$coe_rule" "$mt_job" "s/^    continue-on-error: true$/    \"continue-on-error\": true/"
plant "$coe_rule" "$mt_job" "s/^    continue-on-error: true$/    continue-on-error : true/"
plant "$coe_rule" "$mt_job" "s/^    continue-on-error: true$/&  # x/"
# On the test step instead of the job.
plant "$coe_rule" "$mt_job" "/^    continue-on-error: true$/d; s|^        run: /bin/bash ci/|        continue-on-error: true\n&|"
# The job as an anchor, and another job as its alias.
plant "$layout:   $mt_job: &mac" "$mt_job" "s/^  $mt_job:$/  $mt_job: \&mac/"
plant "$layout:   new-job: *mac" fuzz-corpus "/^  fuzz-corpus:$/i\  new-job: *mac"
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - $mt_job$/d"

# The compiler jobs.
plant "unit-tests-gcc15: runs the ubuntu.26.04 image" unit-tests-gcc15 "s/^      IMAGE: ubuntu\.26\.04$/      IMAGE: debian.13/"
plant "unit-tests-clang19: runs the debian.13 image" unit-tests-clang19 "s/^      IMAGE: debian\.13$/      IMAGE: ubuntu.26.04/"
plant "$publish_check" unit-tests-gcc15 "/^          publish: /d"
plant "$publish_check" unit-tests-clang19 \
    "s|^          image: \${{ env\.IMAGE }}$|&\n          publish: \${{ $master_push }}|"
plant "unit-tests-gcc15: publishes with registry-login 'true' and packages: write" unit-tests-gcc15 "/^      packages: write/d"
plant "unit-tests-gcc15: the cache restore is skipped on a tag push" unit-tests-gcc15 "/^        id: depends$/{n;d}"
plant "unit-tests-clang19: the cache restore downloads nothing on a push to master" unit-tests-clang19 \
    "/^        id: ccache$/,/^      - /{/^ *lookup-only:/d}"
plant "unit-tests-clang19: the depends entry holds debian.13/depends-built-unit-tests-clang19 and depends-sources" \
    unit-tests-clang19 "s|/depends-built-unit-tests-clang19$|/depends-built-tests|"
plant "unit-tests-gcc15: the cache save runs only on a push to master" unit-tests-gcc15 \
    "/steps\.ccache\.outputs\.cache-hit/s/ && github\.event_name == 'push' && [^&]* && / \&\& /"
plant "unit-tests-gcc15: the depends key holds the image tag" unit-tests-gcc15 "s/unit-tests-gcc15-depends-/unit-tests-depends-/"
plant "unit-tests-clang19: the ccache key holds the image tag and the commit" unit-tests-clang19 \
    "s/unit-tests-clang19-ccache-/unit-tests-ccache-/"
plant "prune-caches needs every job that saves a cache and nothing else" prune-caches "/^    needs: /s/, unit-tests-clang19//"
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - unit-tests-gcc15$/d"
plant "unit-tests-clang19: one docker run, of the unit-tests-clang19 mode with ccache on" unit-tests-clang19 \
    "s/\"\$IMAGE_TAG\" unit-tests-clang19$/\"\$IMAGE_TAG\" unit-tests-gcc15/"
plant "unit-tests-gcc15: one docker run, of the unit-tests-gcc15 mode with ccache on" unit-tests-gcc15 \
    "s/-e CCACHE_MAXSIZE=250M /&-e CCACHE_DISABLE=1 /"
plant "unit-tests-gcc15: uploads only when it fails" unit-tests-gcc15 "/^        if: failure()$/d"

analysis_job_checks "$wf"
plant "$analysis_block" static-analysis 's/^          set +e$/&\n          set -e/'
plant "$analysis_block" static-analysis 's/"\$IMAGE_TAG" static-analysis$/& || exit 1/'
plant "$analysis_run" static-analysis 's/"\$IMAGE_TAG" static-analysis$/"$IMAGE_TAG" compdb/'
plant "$analysis_run" static-analysis 's/-e CCACHE_DISABLE=1 //'
plant "$analysis_if" static-analysis "s/ || startsWith(github.ref, 'refs\/heads\/scratch\/')//"
plant "$analysis_env" all-jobs-passed 's/^\(          ANALYSIS_PUSH:\) .*/\1 false/'
plant "$analysis_timeout" static-analysis 's/^        timeout-minutes: 80$/        timeout-minutes: 30/'
plant "$analysis_timeout" static-analysis 's/^    timeout-minutes: 90$/    timeout-minutes: 80/'
plant "$analysis_cleanup" static-analysis '/^        if: always()$/,$d'
plant "$analysis_upload" static-analysis \
    's|^          docker rm -f static-analysis .*$|&\n      - uses: actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f  # v6.0.0\n        with:\n          name: reports\n          path: build/docker-debian.13/static-analysis/reports/|'
plant "static-analysis: saves no cache" static-analysis \
    's|^          docker rm -f static-analysis .*$|&\n      - uses: actions/cache/save@caa296126883cff596d87d8935842f9db880ef25  # v5.1.0\n        with:\n          path: x\n          key: static-analysis-ccache-x|'
plant "all-jobs-passed needs every other job and nothing else" all-jobs-passed "/^      - static-analysis$/d"

# A job added or removed is a deliberate change of this number.
jobs=$(awk '/^jobs:$/ { on = 1; next } on && /^  [A-Za-z0-9_-]+:$/ { n++ } END { print n + 0 }' "$wf")
check "${wf#"$ROOT"/}: 23 jobs ($jobs)" test "$jobs" = 23
action="$ROOT/.github/actions/yacoin-build-image/action.yml"
check "the image action computes the tag with image-tag.sh" grep -q 'ci/containers/image-tag.sh' "$action"
for wf in "$ROOT"/.github/workflows/*.yml; do image_step_checks "$wf"; done

echo "== ${#failures[@]} failure(s) =="
if (( ${#failures[@]} )); then printf '  %s\n' "${failures[@]}"; exit 1; fi
