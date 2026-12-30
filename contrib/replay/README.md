# Replay

`replay.py` imports the block history from a node's block files into a new data directory with a given `yacoind` binary,
with `-reindex` and `-replayvalidation=report`, and writes a report of the resulting state. Two reports, from two builds
or from a build and a synced node, are compared with one command.

A snapshot replay starts from a snapshot, a read-only copy of the databases of a replay up to a height H, and imports
the main-chain blocks above H (see [Snapshot replay](#snapshot-replay)).

`replay-pr.py` replays a pull request from its number and sets its commit status (see [`replay-pr.py`](#replay-prpy)).

Requirements: Python 3.8 or newer, standard library only, on a Unix system (the run measures the node with `wait4`).
The scripts run under `python3 -I`.

## Commands

### `run`

```
contrib/replay/replay.py run [--up-to-height H --chain DATADIR | --snapshot SNAPSHOT --chain DATADIR] [--regtest]
                             [--stop-at-height N] [--kill-at-first-invalid-block] [--node-container ARGV]
                             [--dbcache MB] [--port P] [--rpcport R] YACOIND SOURCE_BLOCKS OUT [-- NODE_ARGS...]
```

Without `--snapshot` (a full replay):

1. Checks that `YACOIND` is executable, that `SOURCE_BLOCKS` holds `blk00000.dat`, that `OUT` does not exist and is not
   inside `SOURCE_BLOCKS`, that both ports are free (not with `--node-container`) and that no `NODE_ARGS` sets an
   option that is refused (below);
   otherwise it exits with status 2 and creates nothing.
2. Creates `OUT/datadir/blocks/` and copies `blk00000.dat`, `blk00001.dat`, … from `SOURCE_BLOCKS` into it, in number
   order up to the first missing number. Nothing else is taken from the source (no `rev` files, no index), and nothing
   in `SOURCE_BLOCKS` is written. With `--up-to-height H`, `OUT/datadir/blocks/` gets block files with only the
   main-chain blocks 0 to H of the chain instead (see [The chain](#the-chain)).
3. Writes `OUT/datadir/yacoin.conf` (a comment only) and starts

   ```
   YACOIND -datadir=OUT/datadir -conf=OUT/datadir/yacoin.conf -daemon=0 -reindex -replayvalidation=report
           -connect=0 -listen=0 -dnsseed=0 -discover=0 -upnp=0 -listenonion=0 -server=0 -disablewallet
           -printtoconsole=0 -port=P -rpcport=R [-dbcache=MB] [-stopatheight=N] NODE_ARGS...
   ```

   Without `NODE_ARGS`, the replay node makes no network connections and uses its own ports (defaults 17788 and 17789;
   `--port`, `--rpcport`). Every other setting is the node's default; `NODE_ARGS` after `--` are passed on unchanged,
   for example `-- -par=2`. Options in `NODE_ARGS` can make the node connect to other nodes or read and write files
   outside `OUT` (for example `-addnode`, `-pid`). The options the script sets itself are refused after
   `--` (also in their `-no` form and with more than one leading dash): `-datadir`, `-conf`, `-daemon`, `-reindex`,
   `-replayvalidation`, `-connect`, `-listen`, `-dnsseed`, `-discover`, `-upnp`, `-listenonion`, `-server`,
   `-disablewallet`, `-printtoconsole`, `-port`, `-rpcport`, `-dbcache`, `-stopatheight`, `-loadblock`, `-regtest`.
   `-reindex-fast` is refused too: only the script gives the node a reindex option, which a full run has and a
   snapshot run does not.
4. Follows `OUT/datadir/debug.log`, which it reads only when it is a regular file reached through no symbolic link (each
   path component below `OUT/datadir` is opened without following one). When the node logs `Done loading`, the script
   sends it SIGTERM and waits for it to exit. With `--stop-at-height N` the node stops itself at height N
   (`-stopatheight`) and exits with status 1. With `--kill-at-first-invalid-block` the script kills the node at the
   first block it marks invalid (see [Kill at the first invalid block](#kill-at-the-first-invalid-block)).
5. Computes the digest of `OUT/datadir` (as `digest` does) and makes the block-file check (below) on
   `OUT/datadir/blocks/blk*.dat`, unless the node's log named an invalid block with `--kill-at-first-invalid-block`;
   reads the failure lines of `-replayvalidation` from `debug.log` and writes the report files into `OUT`. Before
   that, it checks every entry below `OUT/datadir` with `lstat`: when one is neither a directory nor a regular file,
   or a directory cannot be listed for lack of permission, it takes no digest and makes no block-file check
   (`digest_error`: "the data directory holds PATH, which is neither a directory nor a regular file" or "cannot read
   the data directory: …"). An error while it opens `debug.log` or checks `OUT/datadir` other than a symbolic link, a
   file in place of a directory or a missing permission ends the script without a report (exit status 1).

The run is **complete** when the node exited with status 0 (with `--stop-at-height N`: 0 or 1, and the tip is at height
N), `debug.log` has the line `replayvalidation: mode report`, every `replayvalidation: failure` line in it has the
expected form, it has `Reindexing finished`, the digest could be computed, the block-file check passes, with
`--up-to-height H` the tip is at height H, and with `--kill-at-first-invalid-block` the node marked no block invalid
before `Done loading`; otherwise it
is **incomplete**, with the reasons in the report (also when the node cannot be started: "cannot start the node: …").
The exit status is 0 for a complete run and 1 for an incomplete one (3 with `--node-container`, below).

The **block-file check** reads the block files the node was given and checks that every block of the block files is in
the block index with its data, and that no stored block lies above the tip (not with `--stop-at-height`, where the
blocks above N are stored but not connected). A record starts with the 4-byte marker that begins `blk00000.dat`,
followed by its size (80 to 1000000 bytes) and the block; anything else is skipped byte by byte. A block is matched
with the block index by its header fields (version, previous block, merkle root, time, bits, nonce). The reasons of an
incomplete run are "N blocks of the block files are not in the block index", "stored blocks above the tip, up to
height X" and, when the block index holds stored blocks, "no block records found in the block files".

If the script gets SIGINT, SIGTERM or SIGHUP while the node runs (or while it starts the node, once the node has
started), it sends the node (with `--node-container`, the container command) SIGTERM, waits for it to exit and exits
with status 128 plus the signal number, without a report; further such signals are ignored meanwhile. At any other time,
for example after the node has exited or when the node cannot be started, these signals end the script: SIGINT with exit
status 130 (log line "interrupted by SIGINT"), SIGTERM and SIGHUP by their default action; report files the script has
not finished writing by then are missing or incomplete; `report.json` is written last, so it is missing then.
A signal the script was started with ignored (for example SIGHUP
under `nohup`) stays ignored. If the script is killed with SIGKILL, the node goes on running; stop it by hand, for
example with `pkill -TERM -f -- "-datadir=OUT/datadir"` (with `--node-container`, remove the container).

The node's output is in `OUT/node-stdout.log` and `OUT/node-stderr.log`, its log in `OUT/datadir/debug.log` (after a
kill at the first invalid block, in `OUT/debug.log`).

With `--regtest` the node runs on regtest: its command line has `-regtest` after `-daemon=0`, and its chain files are
in the data directory's `regtest` subdirectory, as for every regtest node. The block files are copied into
`OUT/datadir/regtest/blocks/`, the script follows `OUT/datadir/regtest/debug.log`, the digest and the block-file check
are taken on `OUT/datadir/regtest`, and the report has `"regtest": true`; `yacoin.conf` stays in `OUT/datadir`. The
rules the node checks under (activation heights and the other regtest options) are given as `NODE_ARGS`. A run without
`--regtest` has the node command line and the report fields described above.

#### In a container

With `--node-container ARGV` the node runs in a container. `ARGV` is a JSON list of strings: the container command up to
the node's command line, which mounts `OUT/datadir` at `/datadir` and `YACOIND` at `/yacoind`. The script runs `ARGV`
followed by the command line of step 3 with these paths (`/yacoind -datadir=/datadir -conf=/datadir/yacoin.conf …`),
sends the SIGTERM of step 4 to the container command, and reads the data directory on the host as in steps 4 and 5.
The ports are not checked, the report's `command` is the whole command, `exit_status` is the container command's (a
node ended by signal N gives 128 + N), and `cpu_seconds`, `user_seconds`, `system_seconds` and `peak_rss_kib` are
null. When the container command ends with exit status 125, 126, 127 or 137, or by a signal, the script reads nothing
more of the data directory, writes no report and exits with status 3. `--node-container` is not taken with
`--snapshot`, `--up-to-height` or `--kill-at-first-invalid-block`.

#### Kill at the first invalid block

With `--kill-at-first-invalid-block` the script kills the node (SIGKILL) as soon as `debug.log` has the node's first
`InvalidChainFound: invalid block=HASH  height=N` line before `Done loading`; such a line after `Done loading` changes
nothing. The option watches only the node's `InvalidChainFound: invalid block=` lines; a block the node refuses without
such a line does not trigger it, and the run goes on as without the option. Failure lines of `-replayvalidation` do not
trigger it.

After the kill the script takes no digest and makes no block-file check. It moves the node's `debug.log` to
`OUT/debug.log` and deletes `OUT/datadir` and, for a snapshot run, `OUT/import`. The report is incomplete, its first
reason "the node marked block HASH at height N invalid; killed (--kill-at-first-invalid-block)" (without "; killed"
when the node ended before the kill), followed by the other reasons of such a run, for example "node ended by signal
SIGKILL" and "no digest". The report has
`kill_at_first_invalid_block` and `invalid_block` (see [Report files](#report-files)); `compare` refuses it. If the
script gets SIGINT, SIGTERM or SIGHUP after the kill, it sends the node nothing more, and it finishes moving `debug.log`
and deleting these directories before it exits, without a report.

The option is taken with `--up-to-height`, `--snapshot` and `--stop-at-height`. A run with the option in which the node
marks no block invalid before `Done loading` is reported as without it, apart from the two fields.

#### The chain

`--chain DATADIR` names a stopped node's data directory whose block index gives the main chain: the blocks from genesis
to the chainstate's best block, one per height. For a regtest node it is the `regtest` subdirectory of its data
directory. It is needed with `--up-to-height` and with `--snapshot`, and refused
(exit status 2) when a running node holds the lock of `DATADIR`, when its block index or chainstate cannot be read, when
its chain does not reach the heights the run needs, or when `OUT` is inside `DATADIR`. Nothing in `DATADIR` is written.

The script finds the main-chain block of each height it needs in the block files of `SOURCE_BLOCKS` by its header
fields and writes the records (marker, size and block, unchanged) into block files of its own, `blk00000.dat`,
`blk00001.dat`, …, in height order; a file ends before a record would bring it to 128 MiB. Blocks that are not on the
main chain are not written. When the block of a height is not in the source block files, or is there more than once
with different content, the run ends before the node starts: the report is incomplete and names the height.
`--up-to-height` is not taken with `--stop-at-height` or `--snapshot`.

#### Snapshot run

With `--snapshot SNAPSHOT --chain DATADIR` (a snapshot replay):

1. Checks as above, and that `OUT` is not inside `SNAPSHOT`, that `SNAPSHOT` has a `snapshot.json` of a known format
   and was made from a run on the same chain (with `--regtest` from a run with `--regtest`, without it from one
   without), that `SNAPSHOT/failures.tsv` can be read, has the number of failures of `snapshot.json` and matches its
   entry in the snapshot's manifest, that the chain of `DATADIR` holds the snapshot's block at its height H and goes
   above it, and that `--stop-at-height N`, if given, is above H and not above the chain's tip. The manifest lists
   `failures.tsv`; a snapshot run refuses (exit status 2) a snapshot whose `failures.tsv` differs from that entry, with
   the same message as for a database file. A snapshot whose manifest has no `failures.tsv` entry is accepted; its
   `failures.tsv` is checked by its row count only.
2. Writes the main-chain blocks from H + 1 to the chain's tip into `OUT/import/` (see [The chain](#the-chain)).
3. Copies the database files of the snapshot's manifest into `OUT/datadir` (with `--regtest`, `OUT/datadir/regtest`;
   copies, never links), checking each against the manifest. A file that is missing or differs ends the run before
   the node starts: the report is incomplete and names the file.
4. Starts

   ```
   YACOIND -datadir=OUT/datadir -conf=OUT/datadir/yacoin.conf -daemon=0 -replayvalidation=report
           -connect=0 -listen=0 -dnsseed=0 -discover=0 -upnp=0 -listenonion=0 -server=0 -disablewallet
           -printtoconsole=0 -port=P -rpcport=R [-dbcache=MB] [-stopatheight=N]
           -loadblock=OUT/import/blk00000.dat -loadblock=OUT/import/blk00001.dat …
           -loadblock=OUT/import/blk00000.dat -loadblock=OUT/import/blk00001.dat … NODE_ARGS...
   ```

   The node opens the copied block index, chainstate and token database and imports the blocks of the block files.
   The block files are given to the node twice. The script writes them in height order, each block after its parent
   (see [The chain](#the-chain)), so the node imports the blocks in the first pass, and the second pass reads the same
   files again. Blocks still missing after that show in the block-file check.
5. Stops the node as above, computes the digest, makes the block-file check on `OUT/import/` and writes the same
   report files; after a kill at the first invalid block, it takes neither and deletes `OUT/datadir` and `OUT/import`.

The snapshot run is **complete** when the node exited as above, `debug.log` has the line `replayvalidation: mode
report`, every `replayvalidation: failure` line in it has the expected form, it has no `Reindexing finished`, it has
`Done loading`, an `Importing blocks
file` line for every `-loadblock` file and no `Could not open blocks file` line, the digest could be computed, the
block-file check passes and the tip is at height H or above.

### `snapshot`

```
contrib/replay/replay.py snapshot RUN_OUT SNAPSHOT
```

Makes the snapshot `SNAPSHOT` of the data directory of the full run in `RUN_OUT`, usually a run with
`--up-to-height`.

1. Refuses (exit status 2, nothing created) when `SNAPSHOT` exists or is inside `RUN_OUT`, when `RUN_OUT` has no
   `report.json`, or the report is not of a run, not complete, of a snapshot run, of a run with `--stop-at-height` or
   without a digest, when `RUN_OUT/failures.tsv` cannot be read or does not have the report's number of failures, when
   `RUN_OUT/datadir` lacks `blocks/`, `blocks/index/`, `chainstate/` or `tokens/`, and when a running node holds the
   lock of `RUN_OUT/datadir`. For a run with `--regtest`, `RUN_OUT/datadir/regtest` takes the place of
   `RUN_OUT/datadir` here and below.
2. Copies the databases of `RUN_OUT/datadir` into `SNAPSHOT`: `blocks/` (the `blk` and `rev` files and `blocks/index`),
   `chainstate/` and `tokens/`, nothing else, and records the size and SHA-256 of every file in a manifest.
3. Computes the digest of the copy, which must have the tip and digest of the run's report, and makes the block-file
   check on the copy's `blk` files, which must pass. The block files must hold every block that the block index holds
   with its data. Otherwise the command exits with status 1 and writes no
   `snapshot.json`; a directory without `snapshot.json` is not a snapshot.
4. Writes `SNAPSHOT/snapshot.json`: `format` (1), `height`, `hash`, `digest` and `sections` of the state, the run's
   `command`, `binary` (path and SHA-256), `source`, `up_to_height` and `chain`, its `failures`, `failure_blocks` and
   `failures_off_main_chain`, the run directory (`run`), the time it was made (`made`), the `manifest`, and for a run
   with `--regtest` `"regtest": true`; copies the
   run's `report.json` and `failures.tsv` beside it, `failures.tsv` with its size and SHA-256 in the manifest too; and
   makes every file and directory of `SNAPSHOT` read-only.

### `digest`

```
contrib/replay/replay.py digest DATADIR OUT
```

Writes the report files of the state in `DATADIR` into `OUT` (which must not exist), without the fields of a run. For
a regtest node, `DATADIR` is the `regtest` subdirectory of its data directory. The
node of `DATADIR` must be stopped; the command refuses a data directory whose lock a running node holds, and a
chainstate that was not closed cleanly. Nothing in `DATADIR` is changed. Exit status 0; 1 when the digest cannot be
computed (including a data directory whose lock a running node holds); 2 when the command is refused (`DATADIR` is
not a directory, `OUT` exists).

The digest has these sections, each a record count and a SHA-256:

| Section | Content |
|---|---|
| `chain` | per height of the main chain, from genesis to the chainstate's best block: the block hash and the fields of its block index record (`blocks/index`); bookkeeping fields (file positions, status flags, writer version) are not part of the chain digest |
| `undo` | per height above genesis: the SHA-256 of the block's undo record in the `rev` files (the record's checksum is checked) |
| `coins` | every unspent-output record of the chainstate, key and value bytes as stored (the values without the chainstate's obfuscation), in key order |
| `tokens` | the token records (`A`) of the token database |
| `tokenindex` | the address records of the token database (`B`, `C`; present with `-tokenindex`) |

The overall digest is the SHA-256 over the sections' counts and digests. The databases are read by a LevelDB reader in
`replaylib/leveldb.py` (tables, write-ahead logs and the MANIFEST; uncompressed tables only).

### `compare`

```
contrib/replay/replay.py compare [--expected-failures FILE] REPORT_A REPORT_B
```

`REPORT_A` and `REPORT_B` are output directories of `run` or `digest` (or their `report.json`); any other path is an
error (exit status 2). Prints `identical` and
exits with status 0 when both reports are complete, their tips, every section and every height row agree, and neither
has a failure other than the expected failures (below). It refuses (exit status 2) the report of a run killed at the
first invalid block ("killed at the first invalid block; no digest"). It refuses (exit status 2) a report whose
`failures.tsv` does not have the number of failures of its `report.json` (a missing file has none; a `digest` has no
failures), and the report of a `run` without that number. A report without `replay_validation` and
`unread_failure_lines` is compared as one with them. Otherwise it exits with status 1 and prints:

- `first difference at height H: …`: the lowest height with a row that differs (naming the columns, with both values),
  a row present in one report only, or a failure that is not expected;
- `status: …` when a report is incomplete, `tip: …` when the tips differ;
- `sections that differ: …`: the sections whose count or digest differs (a section such as `coins` is named without a
  height).

`compare` takes an optional file of expected failures (`--expected-failures`); a failure listed there is not a
difference. The file has one entry per line, `BLOCK CHECK TX INPUT` (the fields of the failure line, `-` where the line
has `-`); `#` starts a comment. An entry matches a failure by block hash, check, transaction and input. A malformed
line is an error (exit status 2).

## Report files

`report.json`:

| Field | Content |
|---|---|
| `format`, `kind` | report format version (1); `run` or `digest` |
| `mode`, `snapshot` | run: `full` or `snapshot`; the snapshot's `path`, `height`, `hash`, `digest` and `binary` (path and SHA-256 of the build that made it; null for a full run) |
| `blocks_above_snapshot` | snapshot run: the tip's height minus the snapshot's height H (null for a full run and without a digest); also in the summary line `run` prints |
| `status`, `incomplete_reasons` | `complete` or `incomplete`, and why |
| `start_time`, `end_time` | UTC |
| `datadir` | the data directory the digest was taken from; for a run with `--regtest`, the node's data directory, whose `regtest` subdirectory the digest was taken from; null for a run that ended before it created the data directory |
| `regtest` | run with `--regtest`: `true`; absent otherwise |
| `tip` | `height` and `hash` of the chainstate's best block |
| `sections`, `digest`, `digest_error` | `count` and `sha256` per section; the overall digest; the error if there is no digest |
| `phases.digest_seconds` | time of the digest |
| `command` | run: the node's full command line (with `--node-container`, the container command with it) |
| `binary` | run: `path` and `sha256` of `YACOIND` |
| `source`, `block_files` | run: `SOURCE_BLOCKS`; `count` and `bytes` of the block files the node was given |
| `up_to_height`, `chain` | run: `--up-to-height`, or null; the chain's `datadir` and the `height` and `hash` of its tip, or null without `--chain` |
| `block_file_check` | run: `blocks` (distinct blocks in the block files), `not_in_index` (of these, the blocks the block index does not hold with their data), `stored_above_tip` (the highest height of a stored block above the tip, or null); null when the check was not made |
| `stop_at_height` | run: `--stop-at-height`, or null |
| `kill_at_first_invalid_block`, `invalid_block` | run with `--kill-at-first-invalid-block` only: `true`; the `height` and `hash` of the block the node marked invalid, or null. With `invalid_block` set, `digest`, `digest_error`, `tip` and `block_file_check` are null, `sections` is empty and `phases` has no `digest_seconds` |
| `exit_status`, `exit_signal` | run: the node's exit status, or the signal that ended it |
| `wall_seconds`, `cpu_seconds`, `user_seconds`, `system_seconds`, `peak_rss_kib` | run: the node process from start to exit (CPU time and peak resident memory from `wait4`; with `--node-container`, the wall time of the container command, the others null) |
| `phases` | run: `copy_seconds`, `reindex_finished_seconds` and `done_loading_seconds` (from the node's start), `node_seconds`, `digest_seconds`, `block_file_check_seconds`; with `--chain`, `chain_seconds` (reading the chain) |
| `reindex_finished`, `done_loading` | run: whether `debug.log` has these lines |
| `replay_validation` | run: whether `debug.log` has the line `replayvalidation: mode report` |
| `unread_failure_lines` | run: the number of `replayvalidation: failure` lines that do not have the expected form; they are not counted in `failures` and not in `failures.tsv` |
| `hash_threads` | run: the number of hash threads the node logged (the first line `Using N threads for hash calculation` of `debug.log`), or null without such a line |
| `failures`, `failure_blocks`, `failures_off_main_chain` | run: failure lines of `-replayvalidation`, the number of distinct blocks among them, and of failures whose block is not on the main chain at its height; a snapshot run's failures include those of the run the snapshot was made from |

`heights.tsv.gz`: one row per height of the main chain: `height`, `hash`, `mint`, `moneysupply` (from the block index
record), `chain` (the SHA-256 of the height's part of the `chain` section), `undo` (the undo record's SHA-256, `-` for
none).

`failures.tsv`: one row per failure line of the expected form: `height`, `block`, `check`, `tx`, `input`, `main` (1 if
the block is on the main chain), `error`. A `digest` writes the header only.

## Comparing two builds

Run each build on the same block files, then compare the reports:

```
contrib/replay/replay.py run /path/to/build-a/yacoind /data/blocks-copy /data/replay-a
contrib/replay/replay.py run /path/to/build-b/yacoind /data/blocks-copy /data/replay-b
contrib/replay/replay.py compare /data/replay-a /data/replay-b
```

To compare a run with the node the block files came from, stop that
node, take its digest and compare:

```
contrib/replay/replay.py digest /data/node-datadir /data/node-digest
contrib/replay/replay.py compare /data/node-digest /data/replay-a
```

Both reports describe the state at their tip; when the node is ahead of the block files, replay to the same height with
`--stop-at-height`.

## Snapshot replay

A full replay is needed for a change to proof of work, hashing, block loading or the serialisation of coins or undo
data, and before each release. For a change to block loading or to the serialisation of coins or undo data, and before
each release, that is a full run without `--up-to-height`, which gives the node the block files as they are: undo data
is read when the chain reorganises, and only that run has the reorganisations of the block files. For a change to proof
of work or hashing, the full replay in two parts (below) suffices. For the other consensus-critical changes a snapshot
replay suffices. When in doubt, the full run without `--up-to-height`.

A snapshot replay accepts and connects the main-chain blocks above H with the candidate build. The state up to H
(block index, chainstate, token database and undo data) is the snapshot's, made by the build that made the snapshot.

H is the tip of the chain minus a number of blocks, chosen for a snapshot replay to fit the time available (see the time
per block under [Resources](#resources)). A snapshot is made from a run up to H, with the stopped node the block files
come from as the chain:

```
contrib/replay/replay.py run --up-to-height H --chain /data/node-datadir /path/to/build/yacoind /data/blocks-copy \
    /data/replay-to-h
contrib/replay/replay.py snapshot /data/replay-to-h /data/snapshot
```

A full replay in two parts: `run --up-to-height H` with build B, `snapshot`, then `run --snapshot` with the same build
B. Every main-chain block is accepted and connected by B, so the report of the snapshot run serves as B's full replay
of the main chain, and its run up to H gives a new snapshot. For a change to block loading or to the serialisation of
coins or undo data, and before a release, run a full replay without `--up-to-height`: it gives the node the block files
as they are. `snapshot` also takes a full run without `--up-to-height`, at its tip.

The `snapshot` command checks the copy against the run's report (tip and digest) and its block files and its
block index against each other; every snapshot run checks the snapshot's `failures.tsv` against the manifest when the
manifest lists it,
before it creates anything, and each database file while copying it. A snapshot is stored read-only and never written
to: each run works on its own copy. Deleting a snapshot needs write permission first:
`chmod -R u+w /data/snapshot && rm -rf /data/snapshot`.

Comparing two builds from the same snapshot, on the same block files:

```
contrib/replay/replay.py run --snapshot /data/snapshot --chain /data/node-datadir /path/to/build-a/yacoind \
    /data/blocks-copy /data/snap-a
contrib/replay/replay.py run --snapshot /data/snapshot --chain /data/node-datadir /path/to/build-b/yacoind \
    /data/blocks-copy /data/snap-b
contrib/replay/replay.py compare /data/snap-a /data/snap-b
```

A snapshot run's report compares with a full run's or a digest's as any two reports do. A snapshot run's failures
include those of the run the snapshot was made from, in its report and its `failures.tsv`.

## Replay of a pull request

A consensus-critical pull request gets a replay of its head commit in the mode that [Snapshot replay](#snapshot-replay)
names for its change. The head's report is compared with the state of the node the block files come from and with a
replay of `master` in the same mode. The result is posted in the pull request as a comment, with the mode (full replay,
full replay in two parts or snapshot replay), the replayed commit and the result: `identical`, or the first differing
height and the check; and as the commit status `replay` on the head commit. A pull request merges only with that status
green on its reviewed head commit. A later commit keeps the result only when it changes no file compiled into `yacoind`
and nothing of its build (for example `configure.ac`, the makefiles, `build-aux/`, `depends/`); the same holds for its
merge with `master`.

## `replay-pr.py`

```
contrib/replay/replay-pr.py NUMBER
```

Takes the pull request `NUMBER` of `dev34253/yacoin`, derives everything else from its configuration, the GitHub API and
git, and sets the commit status `replay` of the pull request's head by the rule below. It needs `git` and Docker or
Podman besides the requirements above.

The **configuration** is `$XDG_CONFIG_HOME/yacoin-replay/config.json` (`~/.config/yacoin-replay/config.json` when
`XDG_CONFIG_HOME` is not an absolute path), a JSON object with these keys:

| Key | Value |
|---|---|
| `reference_dir` | absolute path of the reference folder (below), without `:` or `,` |
| `reference_sums_sha256` | the SHA-256 of `SHA256SUMS`, 64 lowercase hex digits |
| `state_dir` | absolute path of the command's state folder, a directory (not a symbolic link) owned by the command's account and not writable by group or others, without `:` or `,` |
| `free_space_floor_gb` | integer from 1 to 1000000: the free space the state folder's file system needs at the start and during the replay, in GB of 10^9 bytes; it must also cover what both run slots, their build steps included, can write in the 5 seconds between two readings |
| `token_file` | absolute path of a file without permissions for group or others, holding a GitHub token of 1 to 255 visible ASCII characters and an optional final newline |
| `container_runtime` | `docker` (a rootful Docker daemon) or `podman` (rootless Podman) |
| `container_command` | the runtime's command: a list of non-empty strings whose first is the absolute path of an executable file, for example `["/usr/bin/podman"]` |
| `api_url` | optional: `https://api.github.com` (default), or `http://` with a loopback IP address and optionally a port |
| `git_remote` | optional: an `https://` URL without user, query or fragment, or an absolute path (default `https://github.com/dev34253/yacoin.git`) |
| `node_cpus` | optional: integer from 1 to the number of the machine's CPUs: the CPU limit of the node's container in the replay (default 4); the build's containers have 4 |
| `node_hash_threads` | optional: integer from 1 to the number of the machine's CPUs: the node's `-hashcalcthreads` in the replay (without the key the option is not given) |

`node_cpus` and `node_hash_threads` are independent: neither changes the other. A node with more busy threads than the
CPUs its container may use is held back by the runtime's limit.

A configuration file or directory writable by group or others, a key missing or unknown, or a value not as above
refuses the run before anything is sent. The command adds group and other write to its umask, so the files and
folders that it and the programs it starts on the host create are not writable by group or others. It then checks the
state folder and everything in it except the contents of `runs/`: each must be a directory or regular file of the
command's account, not writable by group or others; otherwise, or when one of them cannot be read or listed, it refuses
the run before anything is sent and before the report is written. Otherwise the command writes its report from the
start and then:

1. takes one of two run slots, `STATE/slots/1.lock` and `2.lock` (`flock`, held until the command ends), and refuses
   when both are held; refuses when the free space of the state folder is below the floor;
2. reads the pull request and refuses unless it is open, its base is `master` and its base and head are in
   `dev34253/yacoin`; reads the `all-jobs-passed` check runs of GitHub Actions on the head (the latest attempt) and
   refuses unless there is one and each completed with `success`; reads the head's combined status and refuses when
   the latest `replay` status is `failure` or `error`: a failure on a head is cleared only by hand;
3. fetches `master` and `refs/pull/NUMBER/head` into the bare repository `STATE/git` (git without the user's and the
   system's configuration; one run at a time, under `STATE/slots/git.lock`; a fetch is tried up to three times, with
   waits of 5 and 15 seconds) and refuses when the fetched head is not
   the head the pull request names; pins the head and `master` as `refs/replay/<run>/head` and `refs/replay/<run>/master`
   in one transaction (`<run>` the name of the run's directory; the merge base stays reachable through `master`); when
   the run ends, after any outcome, deletes the pins that still name their commits and reports any it could not remove;
   writes into the report the product-tree files the head changes against its merge base with `master` (the diff of
   [Replay of a pull request](#replay-of-a-pull-request)), none without a merge base;
4. reads the list of replayed programs (below) and refuses when it is malformed, when the list, its directories or a
   candidate's program file are writable by group or others or not a regular file or directory, or when a candidate's
   program file is missing or has another SHA-256;
5. checks the reference folder and refuses when `SHA256SUMS` has another SHA-256, a line is malformed, lists a path
   twice or a path that is absolute or leaves the folder, one of `blocks/blk00000.dat`, `digest/report.json`,
   `digest/heights.tsv.gz`, `master/report.json`, `master/heights.tsv.gz` and `expected-failures` is not listed, a
   listed file is missing or differs, a regular file is not listed, the folder holds anything other than regular files
   and directories, `digest/report.json` is not the report of a complete `digest`, `master/report.json` is not the
   report of a complete `run`, `digest/failures.tsv` has a row, `master/report.json` has no number of failures or
   another number than `master/failures.tsv` has rows (a missing file has none), or `expected-failures` cannot be
   read as `compare` reads it; the same check is made
   again after the replay (step 8 of the build-and-replay step);
6. runs the build-and-replay step (below): its result is `identical`, `different`, `incomplete-build` or
   `incomplete-other`, with a text that is printed and kept in the report, and the commit it built; a result for
   another commit than the head is `incomplete-other`;
7. after an `identical` replay of the head (not a program comparison), appends the head's program to the list of
   replayed programs (below);
8. reads the pull request and the combined status again and refuses, setting nothing, when a check of step 2 on them
   fails now or the head moved;
9. sets `replay` on the head: `identical`: `success`, `full replay of <short sha>: identical`, or `full replay
   replaced by a program comparison with <short sha>: identical` when the head's program equals that commit's
   replayed program; `different` and `incomplete-build`: `failure`, `not identical`; anything else: no status. After
   a POST that failed, it reads the combined status once: the status is confirmed, not set or unknown. After
   `success` it reads the head's statuses once: a `replay` failure or error newer than the one of step 2 means a
   failure was set on the head during the run.

The **reference folder** holds `SHA256SUMS` (the SHA-256 of every other file in it, in the format of `sha256sum`) and:

| Entry | Content |
|---|---|
| `blocks/` | the block files `blk00000.dat`, `blk00001.dat`, … of the reference chain, which the replay reads |
| `digest/` | the report files of `replay.py digest` of the node the block files come from |
| `master/` | the report files of `master`'s replay (`replay.py run`, without `--up-to-height` or `--snapshot`) on the same block files |
| `expected-failures` | the expected failures of `compare` (see [`compare`](#compare)); may be empty |

`digest/` and `master/` hold `report.json`, `heights.tsv.gz` and `failures.tsv`, which may be missing when the report
has no failures. The command does
not check which commit `master/` was replayed from; it records what `master/report.json` names about it.

The **list of replayed programs** for the reference folder whose `SHA256SUMS` has the SHA-256 `S` is
`STATE/programs/S/list.jsonl`, one JSON object per line with exactly the keys `sha256` (64 lowercase hex digits, the
program's SHA-256), `commit` (40 lowercase hex digits), `kind`, `result` and `report` (strings), for example
`{"sha256": "<64 hex digits>", "commit": "<40 hex digits>", "kind": "full replay", "result": "identical", "report":
"<path of its report>"}`. Each program file is `STATE/programs/S/<sha256>`. A missing list is an empty one, so a new
reference folder starts with an empty list. An entry with the kind `full replay` and the result `identical` is a
candidate; the other entries are not used and their files are not read.

The command appends to the list only the result of a replay of the head's program that is `identical`, never the
result of a program comparison. It creates `STATE/programs/` and `STATE/programs/S/` with mode 0700 where they are
missing; then, under `STATE/slots/programs.lock`, it writes the program file (mode 0400) when it is missing, and
appends the line with the kind `full replay`, the result `identical` and the run's report, on a line of its own
also when the list's last line has no newline. A program that is already listed as an identical full replay is not
appended again. The program file must still have the SHA-256 of the build, and an existing program file with other
content is not overwritten. When the append fails, it is logged and kept in the report, with the reason of a
refusal or the class of any other error; the status and the exit status do not change. The entry stays when the
run is refused later, for example because the head moved.

The **build-and-replay step** builds the head's `yacoind`, compares it with the candidates and, without an equal
one, replays it:

1. clones the pinned head from `STATE/git` into `RUN/src` without tags (`RUN` is the run's directory);
2. builds the image `yacoin-replay-build:debian.13-<the first 12 hex digits of the Dockerfile's SHA-256>` from the
   head's `ci/containers/Dockerfile.debian.13` with the context `ci/containers`, with the network;
3. runs each of these steps in a container of that image (`run --rm --pull never --cpus 4 --security-opt
   no-new-privileges`, `RUN/src` mounted at
   `/src`, `HOME=/tmp`, under `nice -n 19`), all but the depends download with `--network none`: the first lines of
   `gcc --version`, `g++ --version` and `ld --version`; `make -C depends HOST=x86_64-pc-linux-gnu NO_QT=1
   download-one`; `make -C depends HOST=x86_64-pc-linux-gnu NO_QT=1`; `./autogen.sh`;
   `CONFIG_SITE=/src/depends/x86_64-pc-linux-gnu/share/config.site ./configure --prefix=/ --disable-tests
   CFLAGS="-pipe -O2" CXXFLAGS="-pipe -O2"`; `make -j4`. With `docker` the container runs as the command's user and
   group (`--user`), with `podman` as the command's user through `--userns keep-id`;
4. copies `src/yacoind` to `RUN/yacoind` and `config.log` to `RUN/build/config.log` when each is a regular file inside
   `RUN/src`, and removes `RUN/src` (also when a step fails, and before the replay);
5. finds in the program, from the file itself, the 20 bytes of the GNU build ID (the section `.note.gnu.build-id`),
   the one version string `v<n>.<n>.<n>.<n>-<12 hex digits>`, whose digits must be the head's and not be followed by
   `-dirty`, and the one date string `YYYY-MM-DD HH:MM:SS +ZZZZ`; otherwise the program is no build of the head;
6. compares it with each candidate's program in list order: two programs of the same size with these regions at the
   same offsets are equal when every byte other than the build ID, the 12 digits and the date's digits (not its
   separators or sign) is equal. The first equal candidate gives `identical`, compared with its commit. A
   candidate's file that no longer has its SHA-256 refuses the run;
7. with no equal candidate, replays the program with this directory's `replay.py` (of the command, not of the head)
   on the host, under `nice -n 19` and the command's own Python:
   `nice -n 19 <python> -I contrib/replay/replay.py run --node-container ARGV RUN/yacoind <reference folder>/blocks
   RUN/replay/out [-- -hashcalcthreads=N]`, a full replay on the main chain (`RUN/replay/` is made by the command;
   `-hashcalcthreads=N` is given when `node_hash_threads` is set to `N`). The node runs in one container of the same
   image (`ARGV`), with the options of step 3, but the value of `node_cpus` for `--cpus`, with `--network none`,
   `--stop-signal SIGKILL`, without a working directory, under `nice -n 19`, and with these mounts:

   | Host | Container |
   |---|---|
   | `RUN/replay/out/datadir` (the node's data directory) | `/datadir` |
   | `RUN/yacoind` | `/yacoind`, read-only |

   The node uses the default ports in the container's own network namespace. The output of `replay.py` goes to
   `RUN/build/replay.log`, the node's standard output and error to `RUN/replay/out/node-stdout.log` and
   `node-stderr.log`. After the replay the command removes the container (`rm -f`). While `replay.py` runs, the
   command reads the free space of the state folder's file system when it starts, every 5 seconds and when it has
   ended; a reading below the floor, or one that fails, stops the replay: the command kills `replay.py` (SIGKILL),
   removes the container (`rm -f`, each given 60 seconds) every second while a process's command line names it,
   for at most 60 seconds, and once more a second after none does, reads nothing of `RUN/replay/out` and runs no
   comparison; the result is `incomplete-other` with the text `stopped: free space below the floor: ...` or
   `stopped: the free space cannot be read: ...`, which also names any process still naming the container. A stop
   of `replay-pr.py` during a step ends that step's container in the same way;
8. reads the replay's report when `replay.py` ended with 0 or 1, `RUN/replay/out` is the real directory
   `RUN/replay/out` (not a symbolic link) and its `report.json`, `heights.tsv.gz` and `failures.tsv` are regular
   files; when `replay.py` ended with 0 and the report is complete, or with 1 and the report is incomplete, checks
   the reference folder again as in step 5 and refuses the run when the check fails (the reason begins with
   `after the replay:` and names the file), then runs
   `replay.py compare --expected-failures <reference folder>/expected-failures` of this directory on the host, once
   with `digest/` and once with `master/` as the first report and `RUN/replay/out` as the second;
9. decides the result: `identical` when the replay ended with 0, its report is complete and both comparisons ended
   with 0 and printed exactly `identical`; `different` when the replay ended with 0 and its report is complete, and a
   comparison ended with 1 and printed only lines of a difference (`first difference at height`, `status:`, `tip:`,
   `sections that differ:`); `incomplete-build` for the same comparisons of a replay that ended with 1 and whose
   report is incomplete; `incomplete-other` without a report, when the replay ended with another exit status or with
   a report whose status does not go with it, and when a comparison ended or printed otherwise.

Every failure of the build or the container runtime (the checkout, the image, any step, the container command, no
image ID, no `yacoind`, a program that is no build of the head, an exception) is `incomplete-other` and sets no
status. A stop of `replay-pr.py` sets no status (below); so does a stop of the node's container (`docker stop`,
`podman stop`), which makes `replay.py` exit with 3: `replay.py` exits with 3 and writes no report when the node's
container command ends with exit status 125, 126, 127 or 137, or by a signal. An out-of-memory kill of the node and
the node's own exit status 137 set none either, nor does a replay stopped below the free-space floor or a reference
folder that changed during the replay (refused). A SIGTERM sent to the node itself (for example
`docker kill -s TERM`) counts as the node's own exit.

The node can write its data directory `RUN/replay/out/datadir` and its container's own file system, and it decides
what its output files `RUN/replay/out/node-stdout.log` and `node-stderr.log` hold (with `podman`, the runtime's log
driver may also keep that output). It cannot write `replay.py`'s report files in `RUN/replay/out`, `RUN/yacoind`,
`RUN/build/`, `RUN/report.json`, the reference folder or anything else in the state folder. `replay.py`, the
comparisons and the result run on the host with this directory's code.
`RUN/` keeps `report.json`, `yacoind`, `build/` (a log per step, `image-id` and `config.log`) and `replay/` (the
replay's report files, its data directory and the node's logs). The images stay in the runtime's store and are
removed by hand.

Each GitHub API request is tried up to three times (waits of 5 and 15 seconds, a timeout of 30 seconds) on a 5xx answer, a
timeout or a connection error; any other answer is not retried. No redirect is followed and no proxy is taken from
the environment. The token goes only into the requests' `Authorization` header.

Exit status: 0 identical and `success` set; 1 another result; 2 refused; 3 the status not set, unknown, or a failure
set on the head during the run; 4 an error (the report has the exception's class and frames, no status is set).
Ctrl-C ends the command as Python does. SIGTERM and SIGHUP end it with exit status 143 and 129 after the same clean-up
(the running container removed, the run's source tree and the pins removed, `RUN/replay/` kept, the report written
with the outcome `interrupted`), unless the command was started with that signal ignored (for example SIGHUP under
`nohup`): then it stays ignored. A SIGTERM or SIGHUP during the clean-up is ignored, and the command ends with its
outcome and exit status.
Every program the command starts runs in a session of its own, so a hang-up of the command's terminal does not reach it.

The report is `STATE/runs/<UTC time>-<NUMBER>-<pid>/report.json`, written at the start and at the end: the
command's directory, git commit, whether it is clean and the SHA-256 over its files' paths and contents; the
configuration without the token; the times; the step reached; the slot and the free space; the pull request, check
runs and `replay` status read; the fetched `master` and head, the merge base and the product-tree files; the number
of candidates in the list of replayed programs and the append (`programs.append`: `appended`, `already listed` or
`not appended:` with the reason); the number of reference files and the `binary`, `commit`,
`start_time` and `end_time` of `master/report.json` (null where it has none); the build (runtime and command,
image tag, ID and the Dockerfile's SHA-256, the tool versions, each step's command, exit status, seconds and log,
for the replay step the free space read (the floor, the interval, the number of readings, the lowest reading, and a
stop: its seconds, the reading or why it failed), for a stopped step the exit statuses of `rm -f` and the processes
still naming the container,
the program's path, size, SHA-256, version and date strings and region offsets, the comparisons with their verdicts
and differing bytes, whether the source tree was removed; the CPU limit of the replay's container (`node_cpus`) and
the number of hash threads the node logged (`node_hash_threads`, null without one or without a replay report); the
replay's report path, status, incomplete reasons, tip and the node's exit status or signal, and each comparison's
command, exit status and output); the build-and-replay result; the re-check; the status
set; whether the pins were removed; the outcome (a result, `refused`, `error` or `interrupted`), the reason and the
exit status. Pins left by a killed run are
deleted by hand (`git --git-dir STATE/git update-ref -d <ref>`). The `runs/` directories are removed by hand.

### Setting up and starting it

The **state folder** is a folder of its own below the home of the command's account, for example made with
`mkdir -m 700 ~/replay-state`. It is not the root of a mounted file system: `lost+found` there belongs to root, and the
command refuses a state folder with an entry of another account. The reference folder lies outside it.

The **reference folder** is best owned by another account, so that the command's account can read but not change it.
Block files and report files on the same file system can be put into it as hard links (`ln`) instead of copies. A hard
link is the same file, with the same owner, permissions and content, so only files that nothing writes any more are
linked, never those of a running node's data directory. When the folder is complete, its owner writes `SHA256SUMS`; the
last command prints the value for `reference_sums_sha256`:

```
cd /data/replay-reference
find . -type f ! -path ./SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS
sha256sum SHA256SUMS
```

So that the end of its shell does not stop a run, it is started under `nohup`, in the background and with its output in
a file:

```
nohup python3 -I contrib/replay/replay-pr.py NUMBER >~/replay-NUMBER.log 2>&1 </dev/null &
```

The line `replay-pr: report: ...` in that file names the run's report.

With `podman` the containers run with `--userns keep-id`. Root inside a container is then not the account itself but the
first of its subordinate user ids: the second field of the account's line in `/etc/subuid`. With runc, every directory
above Podman's image storage (`podman info --format '{{.Store.GraphRoot}}'` prints its path) must let that id pass;
otherwise each container ends with exit status 126 and "permission denied". An execute-only ACL entry for that id on
each directory that does not let it pass is enough, for example for a storage in `~/.local/share/containers/storage`:

```
setfacl -m u:<id>:--x ~ ~/.local ~/.local/share ~/.local/share/containers
```

A later `chmod` of such a directory can leave the entry without effect; `getfacl` then shows `#effective:---` beside it.

With Podman's systemd cgroup manager, `nohup` alone does not keep a run going after the account's last logout: the
containers run below the account's `user@<uid>.service`, which systemd then stops unless the account lingers
(`loginctl enable-linger <account>`).

## Block files

The source is the `blocks/` directory of a synced node, or a copy of it. Copy it while that node is stopped, or in two
passes: a first copy while it runs (for example with `rsync -a`), then stop the node, copy again (`rsync -a --delete`),
and start it. `run` reads only the `blk*.dat` files of the source.

## Resources

Disk: `OUT` holds a copy of the block files plus the databases the node rebuilds (`blocks/index`, `chainstate`,
`tokens`), the `rev` files and `debug.log`. A snapshot holds the block files and these databases; a snapshot run's
`OUT` holds a copy of the snapshot plus the block files in `OUT/import/`. The digest reads the block index, chainstate
and token databases into memory; the digest and the block-file check share one read of the block index, and `--chain`
reads the block index of the chain once. The digest keeps per height 113 bytes (block hash, chain-record and undo
digests, mint and money supply).

Time and memory: one full run (without `--up-to-height`) took about 65 hours of wall time and about 65 hours of CPU
time, with a peak memory of about 1.7 GB for the node (`peak_rss_kib`); the digest of the result took under two minutes.
On a synthetic regtest data directory of 200,000 heights, the script's own peak memory after the node (digest,
block-file check and report files) was about 180 MiB on one machine.

A snapshot replay took about 1.2 seconds of wall time per block above H, plus about 4 minutes for reading the chain,
copying the snapshot, the digest and the block-file check, with a peak memory of about 1.8 GB for the node; the
snapshot took about 1.8 GB on disk. These times and sizes are from one machine.
