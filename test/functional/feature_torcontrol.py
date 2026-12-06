#!/usr/bin/env python3
# Copyright (c) 2026 The Yacoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Tor control thread's start, reconnect and stop.

- A node with the framework's yacoin.conf starts no Tor control: the
  framework writes listenonion=0 there.
- With that line removed (the node's default -listenonion) and -torcontrol
  pointing at a local port that refuses connections: the connection error,
  the reconnect timer, a second connection error after the timer, then a
  clean stop (exit code 0, "tor: Thread interrupt").
- With that line removed and -listen=0: -listenonion is set to 0 by the
  parameter interaction and no Tor control starts.
- An unparsable -torcontrol: the address error and the failed connection
  attempt are logged; the node still serves RPC and stops cleanly.
- A local control port that offers the HASHEDPASSWORD and COOKIE methods
  and refuses the password: with -torpassword holding a double quote, both
  methods are logged, the password is sent with the double quote escaped,
  the failed authentication is logged, and the node stops cleanly.
- A local control port that offers the NULL method and refuses
  AUTHENTICATE: the node sends AUTHENTICATE without an argument, logs the
  failed authentication and stops cleanly.
- A local control port that offers the SAFECOOKIE method with a 32-byte
  cookie file: the node sends AUTHCHALLENGE SAFECOOKIE with its nonce. When
  the port answers the challenge, the node logs it as successful and sends
  AUTHENTICATE with the client hash computed from the cookie and both nonces,
  which the port refuses; when the port refuses the challenge, the node logs
  that and sends no AUTHENTICATE. Both times the node stops cleanly.

The framework's nodes run without Tor control because a node stopped before
its Tor control thread has entered its event loop can hang in shutdown. This
test removes the listenonion=0 line to test the node's default, and stops a
node whose thread runs an event loop only after the thread has logged a line
from inside that loop.
"""

import hashlib
import hmac
import os
import re
import socket
import threading

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    wait_until,
)

BIND = "-bind=127.0.0.1"
NO_ONION_LINE = "listenonion=0\n"
CONNECT_ERROR = "tor: Error connecting to Tor control socket"
# The SAFECOOKIE keys and sizes of the Tor control protocol
SERVER_KEY = b"Tor safe cookie authentication server-to-controller hash"
CLIENT_KEY = b"Tor safe cookie authentication controller-to-server hash"
COOKIE_SIZE = 32
NONCE_SIZE = 32


def safecookie_hash(key, cookie, client_nonce, server_nonce):
    """HMAC-SHA256 with key over the cookie and the client and server nonces."""
    return hmac.new(key, cookie + client_nonce + server_nonce, hashlib.sha256).digest()


class TorControlTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # The framework's bind=127.0.0.1 line is an init error with -listen=0;
        # the other starts get -bind=127.0.0.1 as an argument.
        self.bind_to_localhost_only = False
        self.extra_args = [[BIND]]

    def run_test(self):
        node = self.nodes[0]
        conf = os.path.join(node.datadir, 'yacoin.conf')

        self.log.info("Framework node: no Tor control")
        with open(conf, encoding='utf8') as f:
            assert NO_ONION_LINE in f.readlines()
        self.stop_node(0)
        assert_equal(self.tor_lines(self.debug_log()), [])

        with open(conf, encoding='utf8') as f:
            lines = f.readlines()
        with open(conf, 'w', encoding='utf8') as f:
            f.writelines(l for l in lines if l != NO_ONION_LINE)

        self.log.info("Default -listenonion, Tor control port refuses connections")
        # A TCP socket that is bound but not listening: connections to its
        # port are refused, and no other process can take the port meanwhile.
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        target = "127.0.0.1:%d" % closed.getsockname()[1]
        try:
            start = self.log_size()
            self.start_node(0, [BIND, "-torcontrol=" + target])
            # Both errors and the reconnect line are logged from inside the
            # thread's event loop; the second one after the reconnect timer
            # (1 s) fired.
            wait_until(lambda: self.debug_log(start).count(CONNECT_ERROR) >= 2, timeout=30)
            log = self.debug_log(start)
            first = log.index(CONNECT_ERROR)
            reconnect = log.index("tor: Not connected to Tor control port %s, trying to reconnect" % target)
            second = log.index(CONNECT_ERROR, first + 1)
            assert first < reconnect < second
            assert "tor: Re-initiating connection" not in log
            assert "tor: Initiating connection" not in log
            node.getblockcount()
            self.stop_node(0)
            assert "tor: Thread interrupt" in self.debug_log(start)
        finally:
            closed.close()

        self.log.info("-listen=0 turns Tor control off")
        start = self.log_size()
        self.start_node(0, ["-listen=0"])
        self.stop_node(0)
        log = self.debug_log(start)
        assert "parameter interaction: -listen=0 -> setting -listenonion=0" in log
        assert_equal(self.tor_lines(log), [])

        self.log.info("Unparsable -torcontrol")
        start = self.log_size()
        bad = "127.0.0.1:notaport"
        self.start_node(0, [BIND, "-torcontrol=" + bad])
        # Logged by the thread before its event loop, which then has no event
        # and returns at once: the stop below cannot be lost.
        wait_until(lambda: "tor: Initiating connection to Tor control port %s failed" % bad in self.debug_log(start), timeout=30)
        log = self.debug_log(start)
        assert "tor: Error parsing socket address %s" % bad in log
        assert CONNECT_ERROR not in log
        assert_equal(node.getblockcount(), 0)
        self.stop_node(0)
        assert "tor: Thread interrupt" in self.debug_log(start)

        self.log.info("Password authentication: the double quote is sent escaped")
        control = FakeTorControl()
        try:
            start = self.log_size()
            self.start_node(0, [BIND, "-debug=tor", "-torcontrol=127.0.0.1:%d" % control.port, '-torpassword=pass"word'])
            # Logged from inside the thread's event loop, after the reply to
            # the authentication command.
            wait_until(lambda: "tor: Authentication failed" in self.debug_log(start), timeout=30)
            log = self.debug_log(start)
            # The methods are logged in the order of a set: check each one.
            assert "tor: Supported authentication method: HASHEDPASSWORD" in log
            assert "tor: Supported authentication method: COOKIE" in log
            assert "tor: Using HASHEDPASSWORD authentication" in log
            assert_equal(node.getblockcount(), 0)
            self.stop_node(0)
            assert "tor: Thread interrupt" in self.debug_log(start)
        finally:
            control.close()
        assert_equal(control.commands, ['PROTOCOLINFO 1', 'AUTHENTICATE "pass\\"word"'])

        self.log.info("NULL authentication")
        control = FakeTorControl(methods="NULL")
        log = self.run_with_control(control, "tor: Authentication failed")
        assert "tor: Using NULL authentication" in log
        assert_equal(control.commands, ['PROTOCOLINFO 1', 'AUTHENTICATE'])

        cookie_file = os.path.join(self.options.tmpdir, "control_auth_cookie")
        cookie = os.urandom(COOKIE_SIZE)
        with open(cookie_file, 'wb') as f:
            f.write(cookie)

        self.log.info("SAFECOOKIE authentication: challenge answered")
        control = FakeTorControl(methods="SAFECOOKIE", cookie_file=cookie_file, cookie=cookie, answer_challenge=True)
        log = self.run_with_control(control, "tor: Authentication failed")
        assert "tor: Using SAFECOOKIE authentication, reading cookie authentication from %s" % cookie_file in log
        assert "tor: SAFECOOKIE authentication challenge successful" in log
        assert_equal(len(control.commands), 3)
        client_nonce = self.client_nonce(control.commands)
        client_hash = safecookie_hash(CLIENT_KEY, cookie, client_nonce, control.server_nonce)
        assert_equal(control.commands[2], "AUTHENTICATE " + client_hash.hex())

        self.log.info("SAFECOOKIE authentication: challenge refused")
        control = FakeTorControl(methods="SAFECOOKIE", cookie_file=cookie_file, cookie=cookie)
        log = self.run_with_control(control, "tor: SAFECOOKIE authentication challenge failed")
        assert "tor: SAFECOOKIE authentication challenge successful" not in log
        assert_equal(len(control.commands), 2)
        self.client_nonce(control.commands)

    def run_with_control(self, control, last_line):
        """Starts the node with Tor control at control's port, waits until it
        has logged last_line, stops it and returns what it logged."""
        try:
            start = self.log_size()
            self.start_node(0, [BIND, "-debug=tor", "-torcontrol=127.0.0.1:%d" % control.port])
            # Logged from inside the thread's event loop, after the reply to
            # the node's last command.
            wait_until(lambda: last_line in self.debug_log(start), timeout=30)
            assert_equal(self.nodes[0].getblockcount(), 0)
            self.stop_node(0)
            log = self.debug_log(start)
            assert "tor: Thread interrupt" in log
            return log
        finally:
            control.close()

    def client_nonce(self, commands):
        """The client nonce of the AUTHCHALLENGE command, the second command
        after PROTOCOLINFO."""
        assert_equal(commands[0], 'PROTOCOLINFO 1')
        match = re.fullmatch(r"AUTHCHALLENGE SAFECOOKIE ([0-9a-f]{%d})" % (2 * NONCE_SIZE), commands[1])
        assert match is not None, commands[1]
        return bytes.fromhex(match.group(1))

    def debug_log(self, start=0):
        """debug.log from byte offset start on."""
        with open(self.nodes[0].debug_log_path, 'rb') as f:
            f.seek(start)
            return f.read().decode('utf-8')

    def log_size(self):
        return os.path.getsize(self.nodes[0].debug_log_path)

    def tor_lines(self, log):
        """The Tor control lines: its own and its thread's start and exit."""
        return [l for l in log.splitlines() if re.search(r"(^| )tor: |torcontrol thread", l)]


class FakeTorControl:
    """A Tor control port on 127.0.0.1 for one connection: it answers
    PROTOCOLINFO with the given methods (by default HASHEDPASSWORD and
    COOKIE) and, with a cookie, that cookie's file; it refuses AUTHENTICATE,
    keeps the connection open and records every command.

    AUTHCHALLENGE SAFECOOKIE with answer_challenge: the reply carries a random
    server nonce and the server hash computed from the cookie and both nonces
    as the control protocol specifies; without answer_challenge it refuses the
    challenge. Any other command is refused as unrecognized."""

    def __init__(self, methods="HASHEDPASSWORD,COOKIE", cookie_file=None, cookie=None, answer_challenge=False):
        self.methods = methods
        self.cookie_file = cookie_file
        self.cookie = cookie
        self.answer_challenge = answer_challenge
        self.server_nonce = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(60)
        self.port = self.listener.getsockname()[1]
        self.commands = []
        self.conn = None
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        self.conn = conn
        with conn:
            buf = b""
            while True:
                try:
                    data = conn.recv(4096)
                except OSError:
                    return
                if not data:
                    return
                buf += data
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    command = line.decode('utf-8')
                    self.commands.append(command)
                    if command.startswith("PROTOCOLINFO"):
                        auth = "250-AUTH METHODS=" + self.methods
                        if self.cookie_file is not None:
                            auth += ' COOKIEFILE="%s"' % self.cookie_file
                        conn.sendall(("250-PROTOCOLINFO 1\r\n%s\r\n250 OK\r\n" % auth).encode('utf-8'))
                    elif command.startswith("AUTHENTICATE"):
                        conn.sendall(b"515 Authentication failed\r\n")
                    elif command.startswith("AUTHCHALLENGE SAFECOOKIE "):
                        conn.sendall(self.challenge_reply(command[len("AUTHCHALLENGE SAFECOOKIE "):]))
                    else:
                        conn.sendall(b"510 Unrecognized command\r\n")

    def challenge_reply(self, client_nonce_hex):
        if not self.answer_challenge:
            return b"513 Challenge refused\r\n"
        self.server_nonce = os.urandom(NONCE_SIZE)
        server_hash = safecookie_hash(SERVER_KEY, self.cookie, bytes.fromhex(client_nonce_hex), self.server_nonce)
        return ("250 AUTHCHALLENGE SERVERHASH=%s SERVERNONCE=%s\r\n" %
                (server_hash.hex().upper(), self.server_nonce.hex().upper())).encode('utf-8')

    def close(self):
        """Stop accepting, shut down a connection that is still open and wait
        until the thread has ended."""
        for sock in (self.listener, self.conn):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.listener.close()
        self.thread.join(timeout=60)
        assert not self.thread.is_alive()


if __name__ == '__main__':
    TorControlTest().main()
