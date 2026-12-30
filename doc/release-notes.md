Release notes
=============

Unreleased
----------

### New options

- `-replayvalidation=<mode>`: validation for replays of the block history. With
  `report`, the node checks the input scripts of each block it connects and the block
  signature of each proof-of-stake block, and logs each failure as one line, going on
  after a failure:

  ```
  replayvalidation: failure height=<height> block=<hash> check=<script|block-signature> tx=<txid|-> input=<index|-> error=<script error|->
  ```

  With `reject` a block with such a failure is also rejected
  (`replay-validation-failed`). A block rejected this way stays marked invalid in the
  block index when the node is later started without the option. `0` (the default)
  turns the mode off; any other value is an error at startup. The mode's checks store
  nothing in the signature or script caches.

- `-testactivationheight=name@height` (regtest only): sets the activation height of a consensus rule for tests. To mine
  blocks with `newlogic` at 2 or more, set `heliopolis` to the same height.

### Other changes

- The hash calculation threads also hash the headers of block files during `-reindex`, `-loadblock` and the
  `bootstrap.dat` import.
- Regtest: the activation heights `newlogic` and `tokens` default to 0, and `-testactivationheight` accepts both
  names. A regtest node started without height options mines and accepts blocks. On regtest, setting `newlogic`
  both with `-testactivationheight` and with `-testnetNewLogicBlockNumber`, or `tokens` both with
  `-testactivationheight` and with `-tokenSupportBlockNumber`, is an error at startup.
- Regtest uses its own checkpoint data (its genesis block) and a token fee lock of 10 YAC for 10 blocks in
  every build. The checkpoints and the token fee lock mainnet uses are unchanged in both builds.
- Regtest uses its own stake-modifier checkpoint (one, at its genesis block) in every build. The stake-modifier
  checkpoints mainnet uses are unchanged in both builds.
- The help no longer lists `-detachdb`, `-btcyacprovider` and `-usdbtcprovider`. No code reads these options; a node
  started with them starts as before.
- The help gives the values the node uses for `-dbcache` (4 to 16384, default 450), `-checkblocks` (default 60, 0 = all),
  `-checklevel` (0 to 4, default 3), `-initSyncDownloadTimeout` (default 900), `-port` (default 7688) and, on a machine with one
  processor core, `-hashcalcthreads` (default 1). The help and the GUI's options say what `-par` does: 0 stands for as many
  threads as processor cores, up to 16, and a value below 0 is the same as 1. The node uses the same values as before.
- `configure` looks only for `python3.6`, `python3.5`, `python3.4` and `python3` as the Python interpreter, no
  longer for `python2.7`, `python2` or `python`.
- Windows: the `modifier` field of `getblock` and `getblockbynumber` is 16 hex digits, and the 64-bit values in the
  `ComputeNextStakeModifier` and `CheckStakeKernelHash` debug-log lines and in the `-printcreation` reward lines
  print as their format says (hex after `0x`), without a trailing `64d`, `64u` or `64x`.
- The GUI no longer supports BIP70 payment requests or payment request files, as Bitcoin Core 0.20 did. A `yacoin:`
  URI with an `r=` parameter and no valid address, and a payment request file given on the command line, show a
  message that payment requests are not supported; nothing is fetched. `yacoin:` URIs with a valid address still work
  as plain payment URIs (address, amount, label, message); an `r=` parameter in them is ignored.
- The GUI's payment server no longer has a root certificate store, as Bitcoin Core 0.20 did: it loads no root
  certificates, and `-rootcertificates` and `-allowselfsignedrootcertificates` are no longer used or listed in the
  help. `yacoin-qt` started with either option starts as before.
- The transaction details no longer show a merchant for a transaction paid through a payment request.
- The send dialog no longer has pages for payment requests, and *File > Open URI...* no longer has a button to select
  a payment request file. Payment request entries already stored with wallet transactions stay in the wallet, and
  the GUI ignores them. Saved receive requests keep their stored format: requests saved by earlier versions are
  listed, and requests saved now are listed by earlier versions.
- GUI, coin control: the preview computes the fee per byte with the set fee as the minimum, instead of in steps of
  1000 bytes, and shows change below 0.01 YAC as change instead of adding it to the fee. It stays an estimate, since
  the size of the transaction is estimated; the size shown counts 8 bytes more than before for the fixed part of a
  transaction. The tooltip of the fee, after-fee and change fields gives the fee of one byte, or 0 while the fee is the
  set fee; while no coin is selected, these fields have no tooltip.
- GUI: the *Edit sending address* dialog shows a message when the address is changed to an invalid one, or to one that
  is already in the address book, and leaves the entry as it was. A label and an address changed together are both
  saved.
- GUI: in a recipient entry, a label filled in from the address book or a `yacoin:` URI is cleared when the address
  changes to one without a label in the address book. A label the user typed or edited stays in that case.
- GUI: turning coin control off also unticks *Custom change address*; the address stays in the field.
- GUI: when no new receiving address can be made, *Request payment* shows a message and keeps the form, instead of
  opening a request window without an address.
- GUI: an expired ban leaves the table of banned peers at the next regular check of the list; before, it could stay
  until the list changed for another reason.
- GUI: when the saved data directory cannot be checked, for example because it is below a directory the user may not
  enter, the dialog for choosing a data directory opens at the start. Such a directory typed in that dialog shows
  "Cannot create data directory here." Before, the program ended in both cases.
- GUI: the window could hang when a connection to the handler of `yacoin:` URIs ended before it had sent one; it no
  longer does.
- GUI: a `yacoin://` link on the command line, passed on by the desktop or entered in *Open URI...* keeps the whole
  address; before, its first character was lost. `yacoin-qt` started with a link that has a wrong address shows a
  message; before, it ended with an error, as it did with a `yacoin://` link that had a valid address. A link does not
  choose the chain: `yacoin-qt` started with `-regtest` before a link stays on regtest. Until now it started on the main
  chain when the link's address was valid.
- Linux, *Start Yacoin Core on system login* on regtest: the autostart file is named `yacoin-regtest.desktop`; before,
  it was `yacoin-regtest.lnk`, which desktops do not read. The option shows as off until it is turned on again. An old
  `.lnk` file has no effect and can be deleted.
- Linux, *Start Yacoin Core on system login*: the autostart file has the program's path in quotes, so a path with a
  space is read as one path. An existing file is rewritten when *OK* is pressed in the options with the option on.
- Windows, *Start Yacoin Core on system login*: the shortcut keeps characters of the program's path that are not in the
  system code page. An existing shortcut is rewritten when *OK* is pressed in the options with the option on.
- UPnP support is removed, as Bitcoin Core 29.0 did: the node and the GUI no longer map the listening port with UPnP.
  The help no longer lists `-upnp`; a node started with `-upnp` (with any value, on the command line or in the
  configuration file) starts and gives the warning "Unsupported argument -upnp ignored." The options dialog no longer
  has the *Map port using UPnP* check box, and the setting saved by earlier versions is ignored. The licence notice no
  longer credits the UPnP library's author.
- Linux: the binaries are supported on distributions with glibc 2.35 or later, such as Ubuntu 22.04 or later; earlier
  versions are not supported.
- Windows: the binaries are built for Windows 10 or later (64-bit); earlier Windows versions are not supported.
- macOS: the binaries need macOS 11 or later; earlier macOS versions are not supported.
- Windows: paths, command-line arguments and the configuration file are read as UTF-8, so the data directory and the
  paths given in options, RPC calls and the GUI may contain any Unicode character; text that is not valid UTF-8 is
  read in the system code page, as before. Paths in the debug log and in RPC replies are written in UTF-8, and the
  console uses UTF-8.
- The texts of file system errors in start-up errors, RPC errors and the debug log are those of the C++ standard
  library, for example `filesystem error: cannot create directories: Not a directory [<path>]`.
- `backupwallet` and the GUI's *Backup Wallet* also work where the file system refuses a change of permissions, as
  FAT drives mounted for another user and some network shares do. On Windows the copy goes straight onto the target,
  as before. On Linux and macOS:
  - The copy goes to a temporary file (`backup-` and six characters) in the target's folder, which then replaces
    the target: a failed backup leaves an older one of that name as it was, the folder needs room for both, and a
    node that is killed can leave the temporary file behind.
  - The backup is a new file that only the node's user can read, where the file system has permissions.
  - An existing file that cannot be replaced (its folder refuses it, or the file is on another file system than its
    folder) is written in place: a failure can leave it incomplete, and it keeps its owner and, where the change is
    refused, its permissions, so other users may be able to read the keys in it. Where that file belongs to another
    user and its folder has the sticky bit, as `/tmp` has, the backup fails instead.
  - A backup onto an existing target that is neither a regular file nor a directory fails.
- A send leaves out coins whose transaction has a later time than the new transaction, which may not spend them. If the
  send would be possible with such a coin, the error says so. The balances and `listunspent` still show these coins.
- A token transaction without YAC change keeps the reserved key when one of its outputs pays to it. Before, the key went
  back to the key pool and could be used for a later address.
- `sendtoaddress` and `sendmany` fail with `Transaction too large` when the transaction is too large for the wallet;
  before, the error message was empty.
- `encryptwallet` on an unencrypted wallet, and `walletpassphrase` and `walletpassphrasechange` on an encrypted one,
  answer a passphrase of 262,144 bytes or more with error -1 (`std::bad_alloc`).
- The immature balance (`immature_balance` of `getwalletinfo`, and the GUI) also counts a stake that is not mature yet,
  as it counts a coinbase.
- `sendtoaddress`, `sendmany` and the GUI refuse to take the fee from an amount that is not larger than the part of the
  fee it pays, with `The transaction amount is too small to pay the fee`. Such a send is no longer stored in the wallet.
- The start-up error for an invalid line in the configuration file no longer drops the texts `%option%`, `%original_token%` and
  `%prefix%` from the quoted line, and an invalid line containing `%invalid_line%` no longer makes the start-up hang.
- The `unit-tests-tsan` container mode (`./dev.sh container unit-tests-tsan`, the CI job of that name) also runs
  `configure` with address randomisation off, and stops after `configure`, naming the `config.log` and the check (or
  the missing `config.log`), when the build or one of its sub-configures (`src/secp256k1`, `src/univalue`) answered as
  for a cross build, a big-endian host or, where it checks for one, a native compiler that does not work, or has no
  answer to the cross-compiling or byte-order check.
- A node started on a data directory that has `blk0001.dat` but no `blocks/` directory yet and whose block index
  (`txleveldb/`) has the format of versions before 1.0.1 stops at startup with an error that says how to go on: keep
  `wallet.dat`, which holds the keys to the coins, and leave it and the folder `database` where they are; move `txleveldb` and
  the files `blk0001.dat`, `blk0002.dat` and so on out of the directory, and start again. The block chain is then downloaded
  again. The refused start creates no `blocks/` directory and links no block files. Data directories whose block index has
  the format of versions 1.0.1 to 1.4.0 are upgraded as before; other data directories start as before.
- `COPYING` names the code in the source tree whose header gives another license or that has its own LICENSE or COPYING
  file, and points to `doc/assets-attribution.txt`, which lists that code and has entries for icons and images with
  their designers, with their files, license and where the license text is.
- `getaddrmaninfo` lists all entries of the address manager except those of low quality, no longer at most 2500 chosen at
  random.
- `getblockbynumber` gives the error "Block not found on disk" when the block cannot be read from disk.
- `waitfornewblock`, `waitforblock` and `waitforblockheight` end when the client has closed the connection.
- `setmocktime` works on regtest only; on the main network it gives an error.
- `createrawtransaction` refuses a fourth argument.
- `yacoin-cli`: with `-rpcclienttimeout=0` a call waits up to five years for its answer (the help says "0 for no timeout"); before, it
  ended after 50 seconds without an answer. A negative value now does the same as 0.
- The generated configuration file has no `port` and `rpcport` lines any more; the ports are the network's defaults. An existing file is
  not changed: one generated by an earlier version keeps its lines `port=7688` and `rpcport=7687`, which apply to whichever network is
  started with it. Remove both lines to use the network's defaults.
- The pid file is in the network's data directory: on regtest the default is `<datadir>/regtest/yacoind.pid`, and a relative `-pid` name
  is taken from `<datadir>/regtest`. On the main network the pid file stays where it was, and an absolute `-pid` path is used as given.
  (Windows has no pid file.)
- `yacoind`, `yacoin-qt` and `yacoin-cli` end with an error message and exit status 1 when the data directory cannot be used: the one
  given with `-datadir`, the one a `datadir=` line in the configuration file sets, or the default one. The message gives the directory and
  the reason, and for a `datadir=` line the line and the configuration file. Before, a node with a `datadir=` line that was empty or named
  a missing directory used the current directory. Without `-datadir`, `yacoin-qt` opens the dialog for choosing a data directory when the
  saved one, or the default one when none is saved, is missing or cannot be checked.
- When the configuration file has a `datadir=` line, `yacoin-cli` and `yacoind <command>` must be able to see its directory from where they
  run. If they cannot, for example because it is below a directory they may not enter, give them `-datadir=<existing directory>` and the
  absolute path of the configuration file with `-conf` on the command line; the `datadir=` line then does not count.
- `yacoind` and `yacoin-qt` end with an error message and exit status 1 when the network's directory in the data directory cannot be
  created (for example because a file has its name).
- When `debug.log` cannot be opened at start, `yacoind` and `yacoin-qt` stop with an error message that names the file and the reason.
  `yacoind` ends with exit status 1, and with `-daemon` the message comes before the node goes into the background. With
  `-printtoconsole`, which sends the log to the console, the node starts all the same.
- When `debug.log` cannot be opened again after SIGHUP, the node goes on writing to the file it has open and writes one line there with
  the reason; the next SIGHUP tries again.
- Windows: `yacoind <command>` initialises Windows networking before it sends the command, as `yacoin-cli` does.
- `listtransactions` returns the requested entries also when `count` plus `skip` is above 2147483647; before, such a
  call could end the node.
- `gettransaction` has `txid` and `time` once. `time` is the wallet's time, which was the second of the two values; the
  transaction's own time is in `hex`.
- `listreceivedbyaccount` with `include_watchonly`: `involvesWatchonly` could be missing for an account with several
  addresses; it is now set when any address counted in the amount is watch-only.
- `listtransactions`, `listsinceblock` and `gettransaction` give the received entries of a stake the category `generate`,
  `immature` or `orphan`, as for a coinbase; before, it was `receive`.
- `getreceivedbyaccount` no longer counts stake outputs, like `getreceivedbyaddress` and the `listreceivedby*` calls;
  before, they were in its sum.
- A sent entry of `gettransaction`'s `token_details` has the operation (`transfer_token`) in the new key
  `token_operation` and the token's type (for example `YA-token`) in `token_type`, as a received entry does; before,
  `token_type` held the operation.
- `issue` refuses a `units` value outside 0 to 6, such as 256, with -8 ("Invalid parameter: units must be between
  0-6."); before, another value was used for some of them, such as 0 for 256.
- `reissue` refuses a `new_units` value outside -1 to 6, such as 258, with -8 ("Unable to reissue token: unit must be
  between 6 and -1"); before, the error was -25 with a longer text, or, for some values such as 258, another value was
  used.
- `reissue` refuses an invalid `change_address` with -5; before, it was ignored and the change went to a new address of
  the wallet.
- `listmytokens` with a token name without `*` lists only the token with that name; before, it listed every token whose
  name starts with it. `NAME*` lists those, as before.
- `listmytokens` with a negative `start` that goes back beyond the first token starts at the first token; before, the
  list was empty.
- `transfer` and `transferfromaddress` with a quantity of 0 of a token the wallet holds, other than an owner token, fail
  with -25 ("Token Transfer amounts must be greater than 0"); before, the error could be -4 with a wrong transaction fee.
- An address or a private key whose text holds a NUL byte is refused. The text from the NUL byte on used to be ignored.
- `importprivkey`, `importaddress`, `importpubkey` and `importwallet` end with an error when their rescan was stopped
  (code -1, "Rescan aborted by user.") or came to a block that could not be read (code -4, "Rescan was unable to fully
  rescan the blockchain. Some transactions may be missing."); they used to answer as after a complete rescan. What was
  imported stays in the wallet, and a start with `-rescan` scans the block chain again. The message of the GUI's *Import
  Keys...* tells when the rescan did not cover every block.
- `addredeemscript` and `importaddress` with `p2sh=true` refuse a redeem script of more than 520 bytes (code -8).
  `importwallet` of a dump whose section lines start with `@` imports the key of a line with such a script, but not the
  script and its label, and ends with the error "Error adding some keys/scripts to wallet" (code -4). This text replaces
  "Error adding some keys to wallet" in every case.
  `signrawtransaction` no longer signs with a redeem script of more than 520 bytes; the result was incomplete before too.
- `importaddress` with `p2sh=true` takes the redeem script of a timelock address whose key is in the wallet, or of a
  multisig address whose keys are all in the wallet: the address becomes the wallet's own and gets the label. The call
  used to end with an error.
- `importprivkey`, `importaddress`, `importpubkey` and `addredeemscript` keep the label of an address that has one when
  the call gives no label. They used to clear it. An empty label still clears it.
- `importwallet` of a dump whose section lines start with `@` gives the address of an HD master key no address book entry.

### Build changes

- The Linux binaries are built on Ubuntu 22.04 with gcc 11.4.
- The Linux release build checks its programs with `contrib/devtools/symbol-check.py` (`make -C src check-symbols`): they
  need no glibc symbol version newer than 2.35 and only the allowed shared libraries.
- The Linux, Windows and macOS release builds check their programs with `contrib/devtools/security-check.py`
  (`make -C src check-security`; the macOS builds pass `OTOOL=llvm-otool`): ELF programs for PIE, NX, RELRO and Canary, PE
  programs for DYNAMIC_BASE, HIGH_ENTROPY_VA, NX, RELOC_SECTION and Canary, Mach-O programs for PIE, NOUNDEFS, NX,
  LAZY_BINDINGS, Canary and FIXUP_CHAINS. The command also checks the static libraries in `EXTRA_LIBRARIES` of
  `src/Makefile.am` that the programs link: Canary, in every object that defines a C++ function. With
  `--disable-hardening`, `make -C src check-security` checks nothing.
- `configure` no longer has the `--enable-glibc-back-compat` option and ignores it when it is given (it warns about it
  only with `--enable-option-checking`); `src/compat/glibc_compat.cpp`, which only that option compiled, is deleted.
- The Windows binaries are built on Ubuntu 22.04 with gcc 10.3 and MinGW-w64 8.0.0.
- The macOS binaries are built on Ubuntu 24.04 with clang 18.1.3 and lld 18.1.3, against the macOS 14.0 SDK of Xcode 15.0.
- depends builds its packages for arm64 macOS without the GUI packages (`make -C depends HOST=aarch64-apple-darwin NO_QT=1`),
  and `./dev.sh container macos build-arm64` builds `yacoind` and `yacoin-cli` for arm64 macOS against them, without the
  GUI; CI builds them on every pull request and uploads them.
- When cross-built, the arm64 macOS programs (`yacoind`, `yacoin-cli`, `test_bitcoin`) are linked with an ad-hoc code
  signature, which macOS on Apple silicon needs to run arm64 code; the macOS image's `build-arm64` mode checks each
  program's signature after the install with the new `contrib/devtools/adhoc-signature-check.py`.
- The workflow `macos-arm64-tests.yml`, started by a timer or by hand, runs `yacoind -version`, `yacoin-cli -version` and all
  unit test suites of `test_bitcoin` of the arm64 macOS programs of a CI run on a GitHub-hosted arm64 macOS runner
  (`macos-26`). It cancels its own run when no such runner takes the job within 12 minutes.
- CI builds `yacoind` and `yacoin-cli` for ARM64 Linux (`aarch64-linux-gnu`, glibc 2.35 or newer) on a GitHub-hosted arm64
  runner and runs the unit tests there; the ARM64 build has no GUI.
- `./dev.sh container build-arm64-cross` builds `yacoind`, `yacoin-cli` and `test_bitcoin` for ARM64 Linux on an x86_64
  machine, in the new `ubuntu.22.04.cross-arm64` image (an amd64 Docker only), and runs the symbol and security checks, then all
  unit test suites under `qemu-aarch64`; the programs are cross-compiled with gcc 11.4 (Ubuntu 22.04's cross compiler).
- depends no longer provides its own macOS compiler and linker; a macOS cross build uses clang, lld and llvm 18 of the
  build machine and the libc++ headers of the SDK (see `doc/cross-compilation-with-depends-system.md`).
- The macOS SDK file is made with `contrib/macdeploy/gen-sdk` from Xcode 15.0 (see `depends/README.md`).
- On macOS, `configure` adds `-Wl,-fixup_chains` when the linker accepts it and removes the `bind_at_load` lines from the
  generated `libtool`, as Bitcoin Core v28.0's `configure` does.
- `configure` adds its compiler warning flags to the C++ compiles of the node's sources also when `CXXFLAGS` is
  set, as in builds with depends' `config.site`; the configure summary lists them in its `warning flags` line.
  LevelDB is compiled without them and keeps configure's other C++ flags. The UniValue and libsecp256k1
  sub-builds keep their own flags; C files and the macOS Objective-C++ files get none of these flags. Flags given
  in `CXXFLAGS` come after the warning flags on the compile line, so `CXXFLAGS=-w` turns the warnings off and a
  `-Wno-` flag there turns off its warning.
- Windows builds configured without `CXXFLAGS` no longer get `-w`.
- `configure` no longer has the `--with-comparison-tool` and `--enable-comparison-tool-reorg-tests` options and ignores
  them when they are given (it warns about them only with `--enable-option-checking`); no test used them.
- `configure` no longer has the `--enable-experimental-asm` option and ignores it when it is given (it warns about it
  only with `--enable-option-checking`); with it, `yacoind` and `test_bitcoin` did not link on x86_64.
- `configure` no longer has the `--with-libressl` option and ignores it when it is given (it warns about it only with
  `--enable-option-checking`); the option ignored its value, and the check now always stops on an unsupported OpenSSL.
- `configure` no longer has the `--disable-gui-tests` option and ignores it when it is given (it warns about it only
  with `--enable-option-checking`); `make` builds the GUI test program only when it is named.
- `configure` no longer has the `--disable-man` option and ignores it when it is given (it warns about it only with
  `--enable-option-checking`); `make install` installs no man pages.
- `configure` no longer has the `--with-libs` option and ignores it when it is given (it warns about it only with
  `--enable-option-checking`); the option built no library, and with tests the build stopped.
- The `configure` summary no longer has the `with zmq` line, and `--with-utils` names only `yacoin-cli`.
- `--disable-lcov` and `--enable-lcov=no` configure without coverage; before, they turned it on.
- With a Berkeley DB other than 4.8, `--without-incompatible-bdb` (and `--with-incompatible-bdb=no`) stops `configure`,
  as it does without the option; before, it accepted that version with a warning, as `--with-incompatible-bdb` does.
- `make dist`, in the source tree or out of tree, makes a source tarball that configures and builds. It holds every file
  git tracks, the files autotools generates and `MANIFEST`, the list of the tracked files, from which `make dist` works in
  the unpacked tarball. It stops with an error when a tracked file is missing and in a directory that is neither a git
  checkout nor unpacked from a tarball made by `make dist`.
- A build from the source tarball, unpacked outside a git repository, shows the date of its commit in
  `yacoind -version`, in the log and in a wallet dump; before, the date was empty.
- New `configure` option `--enable-werror` (default no): treats compiler warnings in the C++ compiles of the
  node's sources and LevelDB as errors. `configure` stops if the compiler cannot use `-Werror`. The summary's
  `werror` line shows the setting.
- `configure` no longer adds `-Wno-implicit-fallthrough` to the warning flags (the last release added it when
  `CXXFLAGS` was unset); gcc warns about `switch` cases that fall through without a marker.
- `--enable-lcov` also adds `-fprofile-update=atomic` to `CFLAGS` and `CXXFLAGS`; `configure` stops if the C++
  compiler does not accept it. `make cov-unit` and `make cov-functional` fail when lcov finds a negative count.
- The GUI no longer needs protobuf, and depends builds Qt without OpenSSL support, as Bitcoin Core 0.20 did:
  `configure` no longer checks for protobuf or `protoc`, and depends no longer builds them. `configure` no longer
  has the `--with-protoc-bindir` option and ignores it when it is given (it warns about it only with
  `--enable-option-checking`).
- depends no longer builds miniupnpc and no longer has the `NO_UPNP` option. `configure` no longer looks for
  miniupnpc, no longer has the `--with-miniupnpc` and `--enable-upnp-default` options and ignores them when they are
  given (it warns about them only with `--enable-option-checking`); its summary no longer has the `with upnp` line.
- `configure` no longer supports Qt 4: `--with-gui` accepts `yes`, `no`, `qt5` and `auto` (the default), and
  `--with-gui=qt4` or any other value stops `configure` with an error that names these values. The GUI needs Qt 5.
- 32-bit builds (i686 Linux, 32-bit Windows, 32-bit ARM and other 32-bit hosts) are no longer supported.
  `configure` stops at once for 32-bit host triplets such as `i686-pc-linux-gnu`, `i686-w64-mingw32`,
  `arm-linux-gnueabihf` and `mipsel-linux-gnu`, and for a C++ compiler that builds 32-bit code.
- A build configured with `--disable-wallet` compiles and links `yacoind`, `yacoin-cli`, `test_bitcoin` and, with
  `--enable-bench`, `bench_yacoin`; it still needs the Berkeley DB headers. Such a build has no wallet options, and the
  RPCs whose code calls the wallet are not compiled in it: the wallet's RPCs, `getwork`, `issue`, `transfer`,
  `transferfromaddress`, `reissue` and `listmytokens`. Mining with `-gen` or `setgenerate` needs a build with the wallet.
- depends builds Boost 1.92.0 and no Boost.System library (Boost.System is header-only).
- `configure` needs Boost 1.64.0 or later and stops when it finds no Boost or an older one. With a Boost that ships no
  `boost_system` library (such as 1.92) it links none; when the library is present it is linked as before.
- depends builds libevent 2.1.13-stable from libevent's release archive (signed upstream), which includes a generated
  `configure`; building libevent no longer runs its `autogen.sh` and needs no autoconf, automake or libtool.
- depends builds zlib 1.4 (signed upstream) and qrencode 4.1.1. qrencode's source is the archive GitHub generates for its
  `v4.1.1` tag, which has no generated `configure`, so a depends build with the GUI runs qrencode's `autogen.sh` and needs
  autoconf, automake, libtool and pkg-config.
- depends builds expat 2.11.0, FreeType 2.15.0 and Fontconfig 2.18.4, and no longer builds its dbus package, which no
  build uses. Fontconfig's build needs gperf and Python 3, so a Linux depends build with the GUI needs them.
- depends builds libX11 1.8.14, libXau 1.0.12, libxcb 1.17.0, xcb-proto 1.17.0 and xtrans 1.6.0, and xorgproto
  2026.1 in place of the separate xproto and xextproto packages. It no longer builds libXext: none of the libraries
  depends installs links it, and `yacoin-qt` does not need it.
- depends builds Berkeley DB 4.8.30 with gcc 14, gcc 15 and clang 19 on x86_64 Linux, as well as with the compilers of
  the CI builds.
- On x86_64 Linux, depends' `openssl` package, and with it `make -C depends NO_QT=1`, also builds against
  glibc 2.43 (Ubuntu 26.04), which has no `<termio.h>`.
- The macOS release build includes `yacoin-qt`; depends builds Qt with clang 18 against the macOS 14.0 SDK.
- depends builds Qt with gcc 14, gcc 15 and clang 19 on x86_64 Linux, as well as with the compilers of the CI builds;
  with clang as the host compiler (`x86_64_linux_CC`, `x86_64_linux_CXX`), Qt is compiled with that compiler.
- `yacoin-qt` built on Ubuntu 26.04 with gcc 15 and depends' Qt starts and saves its settings (before, it ended at the
  start with "buffer overflow detected", a wrong alarm: the buffer is large enough).
- YACoin's own sources without the GUI build with gcc 14, gcc 15 and clang 19 on x86_64 Linux, as well as with the
  compilers of the CI builds.
- Running `make` in `depends` again with nothing changed leaves the install prefix as it is (before, it was removed
  and unpacked again on every run). The prefix is unpacked again when a package is built again, or when the packages,
  their build ids or `config.site.in` change.
- depends no longer builds ccache, as Bitcoin Core did; `configure` uses a ccache it finds on `PATH`, as it does without
  depends (`--disable-ccache` turns it off). A build directory configured against a depends prefix of an earlier
  version names depends' own ccache in `CC` and `CXX`; run `configure` there again. The build images install
  their distribution's ccache, and `./dev.sh` needs ccache on `PATH`.
- `contrib/devtools/run-unit-suites.sh` runs under bash 3.2 (macOS's `/bin/bash`); its `--exclude-cases` option needs
  bash 4 or newer and is refused under an older bash.
- YACoin no longer needs the Boost.Program_options library: depends no longer builds it, and `configure` no longer
  looks for it, no longer has the `--with-boost-program-options` option and ignores it when it is given (it warns
  about it only with `--enable-option-checking`).
- A gcc build for 64-bit ARM Linux (`aarch64-linux-gnu`, without the GUI) links `yacoind` and `test_bitcoin`; it failed
  on the call to `detect_cpu`.
- Building needs a C++17 compiler: `configure` adds `-std=c++17` (or the compiler's equivalent switch) to the C++
  compiler and stops if none of them works. depends passes `-std=c++17` to the C++ compiles of the Boost libraries and
  of Berkeley DB's C++ interface. The oldest compilers the CI builds use are gcc 10.3 (MinGW-w64, Windows) and
  clang 18.1.3 (macOS).
