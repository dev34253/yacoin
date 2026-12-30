#!/usr/bin/env python3
# Copyright (c) 2017-2019 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test command-line and config file arguments.

The chain selection and the init errors run on a node with a main data
directory (no regtest line in its yacoin.conf, no blocks mined on main),
the other checks on the framework's regtest node.

- Chain selection: main by default, -regtest with its own data
  subdirectory, -testnet refused at start.
- Init errors: invalid config file lines, -testnet with -regtest, -bind
  with -listen=0, removed options (-socks, -tor, -rpcssl), an invalid
  -rpcallowip, -acceptnonstdtxn on main, -testactivationheight on main
  and with an unknown name on regtest, -testnetNewLogicBlockNumber or
  -tokenSupportBlockNumber with -testactivationheight for the same height.
- -testactivationheight on regtest: the node starts, also with newlogic
  and tokens and no other height option.
- A regtest node without height options mines blocks and has them after a
  restart.
- Warnings for unknown -debug/-debugexclude categories and the removed
  -debugnet/-benchmark/-upnp (-upnp with any value, on the command line or
  in the config file).
- -pid, -rpcbind without -rpcallowip, -rpcworkqueue/-rpcthreads below 1,
  -printtoconsole.
- A first start without a configuration file, on main and on regtest: the
  generated file has no port lines, and with -listen=0 the node has no
  listening port; yacoin-cli reaches a regtest node started with it. An
  existing file is kept. -testnet is refused.
- A main and a regtest node on one data directory: each has its own pid file.
- Data directories that cannot be used, given with -datadir or with a
  datadir= line in the configuration file, the default data directory and
  the regtest directory: an error message and exit status 1, and nothing is
  written into the current directory; yacoin-cli and yacoind <command> do the
  same. A datadir= line is not looked at when -datadir is on the command line.
- A debug.log that cannot be opened: an error message with the file and the
  reason and exit status 1, also with -daemon; the node starts once the
  obstacle is removed. With -printtoconsole the node starts.
- -detachdb, -btcyacprovider and -usdbtcprovider, which no code reads: the
  node starts with them and answers RPC.
- A trailing argument in the yacoin: URI form with a mixed-case scheme: the
  node starts and answers RPC.
- -conf (relative and absolute), the command line winning over the
  file, the first of two values in a file winning, sections, and a
  negated option in the file and on the command line.
- A data directory whose name has a space and characters outside ASCII: the
  node starts there with its chain and wallet, and dumpwallet writes a file
  named likewise into it.
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import contextmanager

from test_framework.authproxy import JSONRPCException
from test_framework.netutil import get_bind_addrs
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch, TestNodeCLI
from test_framework.util import assert_equal, assert_raises_rpc_error, rpc_port, wait_until

HTTP_START_ERROR = "Error: Unable to start HTTP server. See debug log for details."
OFFLINE_ARGS = ['-connect=0', '-listen=0', '-dnsseed=0', '-listenonion=0']
BROADCAST_DISABLED = "Error: Wallet transaction broadcasting is disabled with -walletbroadcast"


class ConfArgsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.supports_cli = False

    def write_conf(self, node, name, drop=(), extra=()):
        """Write a copy of the node's yacoin.conf to name in its datadir,
        without the lines starting with one of drop and with extra lines."""
        with open(os.path.join(node.datadir, 'yacoin.conf'), encoding='utf8') as f:
            lines = [l for l in f.read().splitlines() if not l.startswith(tuple(drop))]
        path = os.path.join(node.datadir, name)
        with open(path, 'w', encoding='utf8') as f:
            f.write('\n'.join(lines + list(extra)) + '\n')
        return path

    @contextmanager
    def without_height_options(self, node):
        """Start the node without the framework's -testnetNewLogicBlockNumber
        within the block."""
        args = node.args
        node.args = [a for a in args if not a.startswith('-testnetNewLogicBlockNumber=')]
        try:
            yield
        finally:
            node.args = args

    def run_test(self):
        self.stop_node(0)
        self.main_node = self.main_test_node()
        self.test_chain_selection()
        self.test_init_errors()
        self.test_warnings()
        self.test_options()
        self.test_first_start()
        self.test_existing_config_file()
        self.test_pid_files()
        self.test_unusable_datadirs()
        self.test_unusable_log_file()
        self.test_config_files()
        self.test_non_ascii_datadir()

    def start_main_node(self, extra_args=None):
        self.main_node.start(extra_args)
        self.main_node.wait_for_rpc_connection()

    def stop_main_node(self):
        self.main_node.stop_node()
        self.main_node.wait_until_stopped()

    def test_chain_selection(self):
        node = self.main_node
        regtest_dir = os.path.join(node.datadir, 'regtest')
        self.log.info("The default chain is main, in the datadir itself")
        self.start_main_node()
        assert_equal(node.gettimechaininfo()['chain'], 'main')
        self.stop_main_node()
        assert not os.path.exists(regtest_dir)
        assert os.path.isfile(os.path.join(node.datadir, 'debug.log'))

        self.log.info("-regtest selects regtest, in the regtest subdirectory")
        self.start_main_node(['-regtest=1'])
        assert_equal(node.gettimechaininfo()['chain'], 'regtest')
        assert_equal(node.getblockcount(), 0)
        self.stop_main_node()
        assert os.path.isfile(os.path.join(regtest_dir, 'debug.log'))
        assert os.path.isdir(os.path.join(regtest_dir, 'blocks'))

        self.log.info("-testactivationheight on regtest, given twice")
        self.start_main_node(['-regtest=1', '-testactivationheight=cltv@10', '-testactivationheight=heliopolis@5'])
        assert_equal(node.gettimechaininfo()['chain'], 'regtest')
        assert_equal(node.getblockcount(), 0)
        self.stop_main_node()

        self.log.info("-testactivationheight=newlogic and tokens on regtest, no other height option")
        with self.without_height_options(node):
            self.start_main_node(['-regtest=1', '-testactivationheight=newlogic@5', '-testactivationheight=tokens@7'])
            assert_equal(node.gettimechaininfo()['chain'], 'regtest')
            assert_equal(node.getblockcount(), 0)
            self.stop_main_node()

        self.log.info("Regtest without height options: blocks are mined and kept after a restart")
        with self.without_height_options(node):
            self.start_main_node(['-regtest=1'])
            assert_equal(node.gettimechaininfo()['chain'], 'regtest')
            hashes = node.generate(3)
            assert_equal(len(hashes), 3)
            assert_equal(node.getblockcount(), 3)
            assert_equal(node.getbestblockhash(), hashes[-1])
            self.stop_main_node()
            self.start_main_node(['-regtest=1'])
            assert_equal(node.getblockcount(), 3)
            assert_equal(node.getbestblockhash(), hashes[-1])
            node.generate(1)
            assert_equal(node.getblockcount(), 4)
            self.stop_main_node()

        self.log.info("-testnet alone: the chain parameters know no testnet")
        node.assert_start_raises_init_error(['-testnet=1'], "Error: CreateChainParams: Unknown chain test.",
                                            match=ErrorMatch.FULL_TEXT)

    def test_init_errors(self):
        node = self.main_node
        self.log.info("Invalid config file lines")
        for line in ['foo', 'foo bar']:
            self.write_conf(node, 'bad.conf', extra=[line])
            node.assert_start_raises_init_error(['-conf=bad.conf'],
                "Error reading configuration file: the options configuration file contains an invalid line '%s'" % line)
        self.write_conf(node, 'bad.conf', extra=['=v'])
        node.assert_start_raises_init_error(['-conf=bad.conf'], "Error reading configuration file: unrecognised option")

        self.log.info("Invalid argument combinations and removed options")
        for args, message in [
            (['-testnet=1', '-regtest=1'], "Error: Invalid combination of -regtest and -testnet."),
            (['-bind=127.0.0.1', '-listen=0'], "Error: Cannot set -bind or -whitebind together with -listen=0"),
            (['-whitebind=127.0.0.1:1', '-listen=0'], "Error: Cannot set -bind or -whitebind together with -listen=0"),
            (['-socks=5'], "Error: Unsupported argument -socks found. Setting SOCKS version isn't possible anymore, only SOCKS5 proxies are supported."),
            (['-tor=1'], "Error: Unsupported argument -tor found, use -onion."),
            (['-rpcssl=1'], "Error: SSL mode for RPC (-rpcssl) is no longer supported.\n" + HTTP_START_ERROR),
            (['-rpcallowip=300.0.0.1'], "Error: Invalid -rpcallowip subnet specification: 300.0.0.1. Valid are a single IP (e.g. 1.2.3.4), "
                                        "a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24).\n" + HTTP_START_ERROR),
            (['-acceptnonstdtxn=1'], "Error: acceptnonstdtxn is not currently supported for main chain"),
            (['-testactivationheight=cltv@10'], "Error: -testactivationheight may only be used on regtest."),
            (['-regtest=1', '-testactivationheight=nosuchrule@10'],
             "Error: Invalid name (nosuchrule@10) for -testactivationheight=name@height."),
            (['-regtest=1', '-testnetNewLogicBlockNumber=0', '-testactivationheight=newlogic@5'],
             "Error: Cannot set -testnetNewLogicBlockNumber together with -testactivationheight=newlogic@height."),
            (['-regtest=1', '-tokenSupportBlockNumber=10', '-testactivationheight=tokens@10'],
             "Error: Cannot set -tokenSupportBlockNumber together with -testactivationheight=tokens@height."),
        ]:
            node.assert_start_raises_init_error(args, message, match=ErrorMatch.FULL_TEXT)

    def test_warnings(self):
        node = self.nodes[0]
        self.log.info("Warnings for unknown debug categories and removed options")
        self.start_node(0, ['-debug=foo', '-debugexclude=foo', '-debugnet=1', '-benchmark=1', '-upnp=1'])
        self.stop_node(0, expected_stderr='\n'.join([
            "Warning: Unsupported logging category -debug=foo.",
            "Warning: Unsupported logging category -debugexclude=foo.",
            "Warning: Unsupported argument -debugnet ignored, use -debug=net.",
            "Warning: Unsupported argument -benchmark ignored, use -debug=bench.",
            "Warning: Unsupported argument -upnp ignored.",
        ]))

        self.log.info("-upnp=0 on the command line and upnp=1 in the config file")
        self.start_node(0, ['-upnp=0'])
        self.stop_node(0, expected_stderr="Warning: Unsupported argument -upnp ignored.")
        self.write_conf(node, 'upnp.conf', extra=['upnp=1'])
        self.start_node(0, ['-conf=upnp.conf'])
        self.stop_node(0, expected_stderr="Warning: Unsupported argument -upnp ignored.")

    def test_options(self):
        node = self.nodes[0]
        custom_pid = node.chain_path('custom.pid')
        default_pid = node.chain_path('yacoind.pid')

        self.log.info("-pid, -rpcbind without -rpcallowip, -rpcworkqueue/-rpcthreads 0")
        with node.assert_debug_log([
            "WARNING: option -rpcbind was ignored because -rpcallowip was not specified, refusing to allow everyone to connect",
            "HTTP: creating work queue of depth 1",
            "HTTP: starting 1 worker threads",
        ]):
            self.start_node(0, ['-pid=custom.pid', '-rpcbind=127.0.0.1', '-rpcworkqueue=0', '-rpcthreads=0'])
        with open(custom_pid, encoding='utf8') as f:
            assert_equal(f.read(), "%d\n" % node.process.pid)
        assert not os.path.exists(default_pid)
        self.stop_node(0)
        assert not os.path.exists(custom_pid)

        self.log.info("The default pid file")
        self.start_node(0)
        with open(default_pid, encoding='utf8') as f:
            assert_equal(f.read(), "%d\n" % node.process.pid)
        # The default config, for comparison with the files below.
        assert_equal(node.getmininginfo()['Epoch Interval'], 10)
        assert_equal(node.resendwallettransactions(), [])
        count = node.getblockcount()
        self.stop_node(0)
        assert not os.path.exists(default_pid)

        self.log.info("Options no code reads: -detachdb, -btcyacprovider, -usdbtcprovider")
        self.start_node(0, ['-detachdb', '-btcyacprovider=a', '-usdbtcprovider=b'])
        assert_equal(node.getblockcount(), count)
        self.stop_node(0)

        self.log.info("A trailing yacoin: URI argument with a mixed-case scheme")
        self.start_node(0, ['YaCoin:example'])
        assert_equal(node.getblockcount(), count)
        self.stop_node(0)

        self.log.info("-printtoconsole")
        self.start_node(0, ['-printtoconsole=1'])
        with open(node.stdout.name, encoding='utf8') as f:
            assert 'Using data directory' in f.read()
        self.stop_node(0)

    def new_datadir(self, name):
        path = os.path.join(self.options.tmpdir, name)
        os.mkdir(path)
        return path

    @contextmanager
    def daemon(self, datadir, *args):
        """Run yacoind on datadir with OFFLINE_ARGS and args only, without
        the framework's yacoin.conf; stop it with SIGTERM at the end."""
        with open(datadir + '.stdout', 'w', encoding='utf8') as stdout, open(datadir + '.stderr', 'a', encoding='utf8') as stderr:
            process = subprocess.Popen([self.options.bitcoind, '-datadir=' + datadir] + OFFLINE_ARGS + list(args),
                                       stdout=stdout, stderr=stderr)
        try:
            yield process
            self.stop_daemon(process)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def stop_daemon(self, process):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        assert_equal(process.wait(60), 0)

    def wait_for_file(self, process, path, found):
        """Wait until path exists and found(its content) is true."""
        def file_ready():
            assert process.poll() is None, "yacoind ended with exit status %s" % process.returncode
            if not os.path.isfile(path):
                return False
            with open(path, encoding='utf8') as f:
                return found(f.read())
        wait_until(file_ready)

    def wait_for_loading(self, process, chain_dir):
        self.wait_for_file(process, os.path.join(chain_dir, 'debug.log'), lambda log: 'Done loading' in log)

    def rpc_info(self, process, cli):
        """The result of getrpcinfo through cli, once the node answers."""
        info = {}

        def answers():
            assert process.poll() is None, "yacoind ended with exit status %s" % process.returncode
            try:
                info.update(cli.getrpcinfo())
            except (JSONRPCException, subprocess.CalledProcessError):
                return False
            return True
        wait_until(answers)
        return info

    def test_first_start(self):
        self.log.info("First start without a configuration file: no port lines, and no listening port with -listen=0")
        for chain, args in (('main', []), ('regtest', ['-regtest'])):
            datadir = self.new_datadir('first-start-' + chain)
            with self.daemon(datadir, *args) as process:
                self.wait_for_loading(process, os.path.join(datadir, 'regtest') if args else datadir)
                with open(os.path.join(datadir, 'yacoin.conf'), encoding='utf8') as f:
                    names = [line.split('=')[0].strip() for line in f if '=' in line and not line.startswith('#')]
                assert len(names) > 0
                assert_equal([name for name in names if name in ('port', 'rpcport')], [])
                if sys.platform.startswith('linux'):
                    assert_equal(get_bind_addrs(process.pid), [])

        if self.is_cli_compiled():
            self.log.info("yacoin-cli -regtest without -rpcport reaches a regtest node started with the generated file")
            # The RPC port is a test port, so that no default port is bound.
            address = '127.0.0.1:%d' % rpc_port(1)
            datadir = os.path.join(self.options.tmpdir, 'first-start-regtest')
            cli = TestNodeCLI(self.options.bitcoincli, datadir)('-regtest', '-rpcconnect=' + address)
            with self.daemon(datadir, '-regtest', '-server=1', '-rpcallowip=127.0.0.1', '-rpcbind=' + address) as process:
                assert_equal(self.rpc_info(process, cli)['RPCport'], 17687)

        self.log.info("-testnet is refused")
        p = subprocess.run([self.options.bitcoind, '-datadir=' + self.new_datadir('first-start-testnet'), '-testnet'] + OFFLINE_ARGS,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
        assert_equal((p.returncode, p.stderr), (1, "Error: CreateChainParams: Unknown chain test.\n"))

    def test_existing_config_file(self):
        if not self.is_cli_compiled():
            return
        self.log.info("An existing configuration file is kept")
        datadir = self.new_datadir('existing-file')
        path = os.path.join(datadir, 'yacoin.conf')
        content = b'port=7688\nrpcport=7687\n'
        with open(path, 'wb') as f:
            f.write(content)
        cli = TestNodeCLI(self.options.bitcoincli, datadir)('-regtest', '-rpcport=%d' % rpc_port(1))
        with self.daemon(datadir, '-regtest', '-server=1', '-rpcallowip=127.0.0.1', '-rpcbind=127.0.0.1:%d' % rpc_port(1)) as process:
            assert_equal(self.rpc_info(process, cli)['RPCport'], 7687)
        with open(path, 'rb') as f:
            assert_equal(f.read(), content)

    def test_pid_files(self):
        self.log.info("A main and a regtest node on one data directory have their own pid files")
        datadir = self.new_datadir('two-chains')
        regtest_dir = os.path.join(datadir, 'regtest')
        main_pid, regtest_pid = [os.path.join(d, 'yacoind.pid') for d in (datadir, regtest_dir)]
        with self.daemon(datadir) as main:
            self.wait_for_loading(main, datadir)
            with self.daemon(datadir, '-regtest') as regtest:
                self.wait_for_loading(regtest, regtest_dir)
                self.wait_for_file(main, main_pid, lambda text: text == '%d\n' % main.pid)
                self.wait_for_file(regtest, regtest_pid, lambda text: text == '%d\n' % regtest.pid)
                self.stop_daemon(main)
                assert not os.path.exists(main_pid)
                with open(regtest_pid, encoding='utf8') as f:
                    assert_equal(f.read(), '%d\n' % regtest.pid)
        assert not os.path.exists(regtest_pid)

    def run_refused(self, program, args, home):
        """Run program (the path and a command, if any) with args and HOME
        home in a new directory. Check that it ends with exit status 1 and
        that the directory is empty; return the directory and stderr."""
        cwd = os.path.realpath(tempfile.mkdtemp(dir=self.options.tmpdir))
        p = subprocess.run(program[:1] + args + OFFLINE_ARGS + program[1:], cwd=cwd, env=dict(os.environ, HOME=home),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
        assert_equal(p.returncode, 1)
        assert_equal(os.listdir(cwd), [])
        return cwd, p.stderr

    def test_unusable_datadirs(self):
        missing = os.path.join(self.options.tmpdir, 'missing-datadir')
        file = os.path.join(self.options.tmpdir, 'file')
        with open(file, 'w', encoding='utf8'):
            pass
        too_long = os.path.join(self.options.tmpdir, 'x' * 300)
        home = self.new_datadir('home')
        os.mkdir(os.path.join(home, '.yacoin'))
        conf = os.path.join(home, '.yacoin', 'yacoin.conf')
        # The directory as it is given, and the message; %s is the current directory.
        cases = (
            (missing, 'Specified data directory "' + missing + '" does not exist.\n'),
            (file, 'Specified data directory "' + file + '" is not a directory.\n'),
            ('', 'Specified data directory "" does not exist.\n'),
            ('missing', 'Specified data directory "missing" (%s/missing) does not exist.\n'),
            (too_long, 'Data directory "' + too_long + '" cannot be used: filesystem error: status: File name too long [' + too_long + ']\n'),
        )
        daemon = [self.options.bitcoind]
        programs = [daemon, daemon + ['getblockcount']]
        if self.is_cli_compiled():
            programs.append([self.options.bitcoincli, 'getblockcount'])
        for program in programs:
            self.log.info("Data directories that cannot be used: %s" % ' '.join([os.path.basename(program[0])] + program[1:]))
            for datadir, message in cases:
                cwd, stderr = self.run_refused(program, ['-datadir=' + datadir], home)
                assert_equal(stderr, 'Error: ' + message.replace('%s', cwd))

                with open(conf, 'w', encoding='utf8') as f:
                    f.write('datadir=%s\n' % datadir)
                cwd, stderr = self.run_refused(program, [], home)
                assert_equal(stderr, 'Error: The line "datadir=%s" in the configuration file %s: ' % (datadir, conf) + message.replace('%s', cwd))

            # A file in the place of the home directory
            _, stderr = self.run_refused(program, [], file)
            assert_equal(stderr, 'Error: Data directory "%s/.yacoin" cannot be used: filesystem error: cannot create '
                                 'directories: Not a directory [%s/.yacoin]\n' % (file, file))

        self.log.info("A file in the place of the regtest directory")
        file_named_regtest = self.new_datadir('file-named-regtest')
        for name, content in (('regtest', ''), ('yacoin.conf', 'listen=0\n')):
            with open(os.path.join(file_named_regtest, name), 'w', encoding='utf8') as f:
                f.write(content)
        _, stderr = self.run_refused(daemon, ['-datadir=' + file_named_regtest, '-regtest'], home)
        assert 'Not a directory' in stderr, stderr

        self.log.info("A datadir= line that names a missing directory, and -datadir on the command line")
        with open(conf, 'w', encoding='utf8') as f:
            f.write('datadir=%s\nrpcuser=user\nrpcpassword=password\n' % missing)
        datadir = self.new_datadir('command-line-wins')
        port = rpc_port(1)
        with self.daemon(datadir, '-regtest', '-conf=' + conf, '-server=1', '-rpcallowip=127.0.0.1', '-rpcbind=127.0.0.1:%d' % port) as process:
            self.wait_for_loading(process, os.path.join(datadir, 'regtest'))
            if self.is_cli_compiled():
                self.rpc_info(process, TestNodeCLI(self.options.bitcoincli, datadir)('-regtest', '-conf=' + conf, '-rpcport=%d' % port))
        assert not os.path.exists(missing)

    def test_unusable_log_file(self):
        missing = os.path.join(self.options.tmpdir, 'missing', 'debug.log')
        for number, (name, block, unblock, reason) in enumerate((
            ('a directory', os.mkdir, os.rmdir, 'Is a directory'),
            ('a link into a missing directory', lambda path: os.symlink(missing, path), os.unlink, 'No such file or directory'),
        )):
            self.log.info("debug.log is %s: an error message and exit status 1, also with -daemon" % name)
            datadir = self.new_datadir('log-file-%d' % number)
            regtest_dir = os.path.join(datadir, 'regtest')
            log_path = os.path.join(regtest_dir, 'debug.log')
            os.mkdir(regtest_dir)
            for daemon_args in ([], ['-daemon']):
                block(log_path)
                p = self.run_daemon_command(datadir, '-regtest', *daemon_args)
                assert_equal(p.returncode, 1)
                message = "Error: Could not open debug log file %s: %s\n" % (log_path, reason)
                assert message in p.stderr, p.stderr

                self.log.info("The node starts without the obstacle, arguments %s" % daemon_args)
                unblock(log_path)
                if daemon_args:
                    self.start_and_stop_in_background(datadir, regtest_dir)
                else:
                    with self.daemon(datadir, '-regtest') as process:
                        self.wait_for_loading(process, regtest_dir)
                os.remove(log_path)

            self.log.info("The node starts with -printtoconsole")
            block(log_path)
            with self.daemon(datadir, '-regtest', '-printtoconsole') as process:
                self.wait_for_file(process, datadir + '.stdout', lambda log: 'Done loading' in log)
            assert not os.path.isfile(log_path)

    def run_daemon_command(self, datadir, *args):
        """Run yacoind as daemon() does until the command ends."""
        return subprocess.run([self.options.bitcoind, '-datadir=' + datadir] + OFFLINE_ARGS + list(args),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60)

    def start_and_stop_in_background(self, datadir, regtest_dir):
        """Start a regtest node with -daemon and stop it with SIGTERM."""
        def logged(text):
            with open(os.path.join(regtest_dir, 'debug.log'), encoding='utf8') as f:
                return text in f.read()

        p = self.run_daemon_command(datadir, '-regtest', '-daemon')
        assert_equal((p.returncode, p.stderr), (0, ''))
        try:
            wait_until(lambda: logged('Done loading'))
        finally:
            with open(os.path.join(regtest_dir, 'yacoind.pid'), encoding='utf8') as f:
                os.kill(int(f.read()), signal.SIGTERM)
        wait_until(lambda: logged('Yacoin exited'))

    def test_config_files(self):
        node = self.nodes[0]
        self.log.info("-conf, relative to the datadir and absolute")
        # Without the file's own epochinterval line: the first value wins.
        path = self.write_conf(node, 'alt.conf', drop=['epochinterval='], extra=['epochinterval=12', 'nowalletbroadcast=1'])
        self.start_node(0, ['-conf=alt.conf'])
        assert_equal(node.getmininginfo()['Epoch Interval'], 12)
        # A negated option in the file.
        assert_raises_rpc_error(-4, BROADCAST_DISABLED, node.resendwallettransactions)
        self.stop_node(0)
        self.log.info("The command line wins over the file")
        self.start_node(0, ['-conf=' + path, '-epochinterval=14'])
        assert_equal(node.getmininginfo()['Epoch Interval'], 14)
        assert_raises_rpc_error(-4, BROADCAST_DISABLED, node.resendwallettransactions)
        self.stop_node(0)

        self.log.info("Two values in a file: the first wins; options in a section are ignored")
        self.write_conf(node, 'dup.conf', drop=['epochinterval='],
                        extra=['epochinterval=15', 'epochinterval=16', '[test]', 'nowalletbroadcast=1'])
        self.start_node(0, ['-conf=dup.conf'])
        assert_equal(node.getmininginfo()['Epoch Interval'], 15)
        # In the section it is test.nowalletbroadcast: no effect (outside
        # a section, as in alt.conf, it disables broadcasting).
        assert_equal(node.resendwallettransactions(), [])
        self.stop_node(0)

        self.log.info("A negated option on the command line")
        self.start_node(0, ['-nowalletbroadcast'])
        assert_raises_rpc_error(-4, BROADCAST_DISABLED, node.resendwallettransactions)

    def test_non_ascii_datadir(self):
        node = self.nodes[0]
        self.log.info("A data directory whose name has a space and characters outside ASCII")
        old = node.datadir
        new = os.path.join(os.path.dirname(old), 'node0 \u00e9\u4e2d')
        count = node.getblockcount()
        self.stop_node(0)
        shutil.copytree(old, new)
        saved = (node.args, node.stdout_dir, node.stderr_dir)
        node.datadir = node.cli.datadir = new
        node.args = [('-datadir=' + new) if a.startswith('-datadir=') else a for a in saved[0]]
        node.stdout_dir, node.stderr_dir = os.path.join(new, 'stdout'), os.path.join(new, 'stderr')
        try:
            self.start_node(0)
            assert_equal(node.getblockcount(), count)
            dump = os.path.join(new, 'dump \u00e9\u4e2d.txt')
            node.dumpwallet(dump)
            assert os.path.isfile(dump)
            self.stop_node(0)
            with open(node.chain_path('debug.log'), encoding='utf-8') as f:
                log = f.read()
            assert 'Using data directory %s\n' % node.chain_path() in log
            assert 'Done loading' in log
            for name in ('.lock', 'wallet.dat', 'blocks', 'chainstate', 'db.log'):
                assert os.path.exists(node.chain_path(name)), name
        finally:
            node.datadir = node.cli.datadir = old
            node.args, node.stdout_dir, node.stderr_dir = saved


if __name__ == '__main__':
    ConfArgsTest().main()
