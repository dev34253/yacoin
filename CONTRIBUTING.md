# Contributing to YACoin

These rules apply to every contributor, human or coding agent.

## Pull requests

- Work on a branch named `task/<id>-<slug>`. Pull requests go to `dev34253/yacoin` `master`, never to `yacoin/yacoin`. No direct pushes to
  `master`.
- Fill in the pull request template, [`.github/pull_request_template.md`](.github/pull_request_template.md): the task, what changed, how it
  was tested, the acceptance criteria with their evidence, and the checks.
- A pull request is merged after an independent review approves it and CI is green, and after the owner's approval where these rules
  require it.

## Tests

- Develop test-first: write a failing test, then the code that makes it pass. Every change adds or extends functional tests in
  `test/functional/`, not only unit tests.
- Test coverage only goes up. The coverage check (`./dev.sh cov-check` after `./dev.sh cov`, and the CI job `coverage-report`) compares the
  coverage against the targets in [`contrib/devtools/coverage-targets.json`](contrib/devtools/coverage-targets.json). A file that now meets
  its target is recorded as met, and a recorded value that rises is written there, in the same pull request (see
  [`doc/developer-build.md`](doc/developer-build.md)).
- Compiler warnings only go down. The CI job `warnings` (`./dev.sh container warnings`) builds with configure's warning flags (the
  `warning flags` line of the configure summary) and fails when a class of warnings has more unique locations than
  [`contrib/devtools/warning-counts.json`](contrib/devtools/warning-counts.json) records; a pull request that removes warnings lowers the
  values there. A value rises only in a pull request of its own for a toolchain change (a compiler or library version, or the warning
  flags) that adds locations without a code change, with the old and the new count of each class in its description.
- CI builds the node's C++ code with warnings as errors (`configure --enable-werror`), except the counting build of the `warnings` job,
  with gcc 10 (MinGW-w64), 11, 14 and 15 and clang 18 and 19. The container modes (`./dev.sh container`) configure as CI does. A build
  of your own configures the same way with the compiler flags of the `unit-tests` mode, here against a depends prefix without Qt:
  `CONFIG_SITE=<prefix>/share/config.site ./configure --enable-werror CPPFLAGS=-isystem<prefix>/include CXXFLAGS="-O1 -g" CFLAGS="-O1 -g"`
  (see [Warnings as errors](ci/containers/README.md#warnings-as-errors)).
- Before opening a pull request, build and run the unit and functional tests: `./dev.sh all`, or the container modes
  `./dev.sh container unit-tests` and `./dev.sh container functional-tests` (see [`doc/developer-build.md`](doc/developer-build.md)). CI must
  pass; it also runs the unit tests under AddressSanitizer with LeakSanitizer and under UBSan (the two legs of the
  `unit-tests-asan` job) and under ThreadSanitizer (the `unit-tests-tsan` job), and the functional tests under
  AddressSanitizer, LeakSanitizer and UBSan (the `functional-tests-asan` job, two shards). `./dev.sh asan` or
  `./dev.sh container unit-tests-asan`, `./dev.sh container unit-tests-tsan` and `./dev.sh container functional-tests-asan`
  run them locally. `SANITIZE=address ./dev.sh container unit-tests-asan` (or `undefined`) runs one leg of
  `unit-tests-asan`, `FTEST_SHARD=1/2 ./dev.sh container functional-tests-asan` (or `2/2`) one shard of
  `functional-tests-asan`, as CI does. `unit-tests-asan` and `./dev.sh asan` leave out the test cases listed in
  `test/sanitizer_suppressions/asan-excluded-cases`, and `functional-tests-asan` the scripts listed in
  `test/sanitizer_suppressions/asan-excluded-scripts`. Among others, CI also builds depends, `yacoind`, `yacoin-cli` and
  `test_bitcoin` with gcc 15 (the `unit-tests-gcc15` job, with `yacoin-qt`) and with clang 19 (the `unit-tests-clang19` job) and
  runs every unit test suite on both builds; `./dev.sh container unit-tests-gcc15` and `./dev.sh container unit-tests-clang19`
  run these builds locally. The CI job `unit-tests-gcc15` then runs the GUI tests, which need a second command locally (see
  [`doc/developer-build.md`](doc/developer-build.md#gui-tests)). The unit tests on arm64 macOS are a workflow of their own, `macos-arm64-tests.yml`, which runs
  by a timer on `master` and can be started by hand (see [`ci/containers/README.md`](ci/containers/README.md#github-actions)).
- The C and C++ lines a change adds or modifies follow [`.clang-format`](.clang-format). `ci/containers/check.sh --steps format` runs
  locally the check that the `unit-tests` job runs in CI; it compares the work tree with the merge base of `HEAD` and `origin/master` (see
  [`ci/containers/README.md`](ci/containers/README.md#format)). The check covers the lines a change adds or modifies: it fails when
  clang-format would change one of them, or the indentation or empty lines in front of it. clang-format fits an added line to the unchanged
  code before it: in code indented otherwise than the style, an added line is indented to match that code, not by the style's own
  indentation. clang-format formats such a line together with the code that forms one unit with it, for example all lines of a call over
  several lines or of a `#define`; the step prints the expected formatting of the other lines clang-format would change with them as a note,
  and, when the step passes, the expected order of `#include` lines and of `using` declarations, and a change need not take it. Lines a
  change only deletes are not checked, a block of lines it moves unchanged counts as existing code, and existing code is not reformatted.
- The C++ lines a change adds or edits follow the [C++ coding guide](doc/cpp-coding-guide.md), with the exceptions it names. Existing code
  is not restyled to match it.

## Rules

- Consensus-critical code is `src/consensus/`, `src/validation.cpp`, `src/pow.*`, `src/kernel.*`, `src/script/`, `src/primitives/`,
  `src/chainparams*`, `src/scrypt*`, `src/bignum.h`, `src/arith_uint256.*`, the token validation code, and the serialisation of blocks,
  transactions and coins. A change to it is never mixed with refactoring or formatting. The pull request says whether the change is neutral
  (no block changes validity) or a rule change. It carries a replay result
  ([`contrib/replay/README.md`](contrib/replay/README.md#replay-of-a-pull-request)) and merges only with a green `replay` status on its
  reviewed head commit; a rule change also needs the owner's approval.
- A new or upgraded dependency has its source checked before its hash is pinned, as [`depends/packages.md`](depends/packages.md) describes:
  against the upstream signature or published hash, or, where upstream publishes neither, against an independent source. Each `depends/`
  recipe pins the SHA-256 hash of its source, which every download is checked against; [`ci/depends-sources.sh`](ci/depends-sources.sh)
  checks that every source can still be downloaded over https and that the mirror's copy matches that hash.
- The required language level is C++17 without GNU extensions; `configure` stops without a C++17 compiler
  ([`configure.ac`](configure.ac)).
- Files in this repository describe only the current state: no task ids, no planned work, no history of where files came from. That
  belongs in commit messages.
- This repository is public: do not describe security findings in commits, pull requests or code comments. Report a vulnerability
  privately, as [`SECURITY.md`](SECURITY.md) describes.
