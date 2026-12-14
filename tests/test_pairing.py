"""Run the host and restricted agents as independent, disposable processes."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from test_compact import lines
from test_protocol import BIN, ROOT, Vault


class Pairing(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name) / ".memory-vault" / "v2"
        self.env = dict(os.environ, HOME=home.name, USERPROFILE=home.name)

    def cli(self, mode, name, *flags, raw=b"", fail=False):
        proc = subprocess.run([BIN, mode, "--profile", name, *flags], input=raw,
                              env=self.env, capture_output=True, timeout=15)
        self.assertFalse(b"mv2." in proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode != 0, fail, proc.stderr)
        if fail:
            self.assertFalse(proc.stdout)
            self.assertRegex(proc.stderr, rb"^vault: [a-z_]+\r?\n$")
        return proc.stdout

    def host(self, name, operation, **args):
        raw = self.cli("run", name, "--admin", raw=lines({"op": operation, "args": args}))
        result = json.loads(raw)
        self.assertTrue(result["ok"], result.get("error"))
        return result.get("result")

    @contextmanager
    def live(self, mode, name, *flags):
        # A watchdog bounds pipe reads on Windows too. Each readiness check
        # below uses a real reply, so no process startup delay is assumed.
        with subprocess.Popen([BIN, mode, "--profile", name, *flags], env=self.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            watchdog = threading.Timer(40, proc.kill)
            watchdog.start()
            try:
                yield proc
                out, err = proc.communicate(timeout=10)
                self.assertFalse(b"mv2." in out + err)
                self.assertEqual(proc.returncode, 0, err)
            finally:
                watchdog.cancel()
                watchdog.join()
                if proc.poll() is None:
                    proc.kill()

    def pair(self, peer="bob", alias="blue", *, via=None):
        route = ("--via", via) if via else ()
        with self.live("invite", "alice", "--as", alias, *route) as host:
            ticket = host.stdout.readline(36 * 1024 + 2)
            self.assertTrue(ticket.startswith(b"mv2.") and ticket.endswith(b"\n"))
            if via:
                self.cli("pair", peer, "--as", "green", raw=ticket, fail=True)
            self.cli("pair", peer, "--as", "green", *route, raw=ticket)
        return ticket

    @contextmanager
    def chat(self, name, alias, *flags):
        with self.live("agent", name, "--chat", alias, *flags) as proc:
            def call(**request):
                proc.stdin.write(lines(request))
                proc.stdin.flush()
                row = proc.stdout.readline(1025)
                self.assertTrue(row.endswith(b"\n"), "missing agent reply")
                self.assertLessEqual(len(row), 1024)
                self.assertNotRegex(row, rb"[0-9a-f]{64}|mv[12]\.|127\.0\.0\.1")
                return json.loads(row)

            self.assertTrue(call(receive=True)["ok"])
            yield call

    def wait_for_mail(self, call):
        deadline = time.monotonic() + 16
        while not (reply := call(receive=True))["messages"]:
            self.assertLess(time.monotonic(), deadline, "background delivery timed out")
            time.sleep(0.05)
        self.assertTrue(reply["untrusted"])
        self.assertGreater(reply["next"], 0)
        return reply["messages"]

    def assert_delivery(self, call, text, expected):
        # A background sync can own the retry lock. Recheck the same durable
        # job before sending the next message, including on slow hosts.
        post = {"send": text, "request": uuid4().hex}
        deadline = time.monotonic() + 12
        while (reply := call(**post)) == {"ok": True, "state": "queued"}:
            self.assertLess(time.monotonic(), deadline, f"timed out waiting for {expected}")
            time.sleep(0.05)
        self.assertEqual(reply, {"ok": True, "state": expected})

    @unittest.skipUnless(os.name == "posix", "requires POSIX SIGINT")
    def test_interrupt_releases_profile_without_stdin_eof(self):
        for mode, flags in (("pair", ("--as", "blue")), ("remember", ())):
            with self.subTest(mode=mode):
                with self.live(mode, mode, *flags) as proc:
                    db = self.root / "data" / ("v-" + mode) / "vault.db"
                    deadline = time.monotonic() + 10
                    while not (db.exists() and db.stat().st_size):
                        self.assertIsNone(proc.poll(), "exited before opening the profile")
                        self.assertLess(time.monotonic(), deadline, "profile creation timed out")
                        time.sleep(0.02)
                    # Neither a complete invitation line nor EOF for a note.
                    proc.stdin.write(b"unfinished")
                    proc.stdin.flush()
                    proc.send_signal(signal.SIGINT)
                    self.assertEqual(proc.wait(timeout=5), 0)
                self.assertEqual(self.host(mode, "status")["memories"], 0)

    def test_offline_retry_bidirectional_and_unpair(self):
        ticket = self.pair()
        mail = "琥珀色样品已到达"
        post = {"send": mail, "request": "fixture-retry"}
        with self.chat("alice", "blue") as a:
            for _ in range(2):
                self.assertEqual(a(**post), {"ok": True, "state": "queued"})
            self.assertEqual(a(remember="disabled")["error"], "unauthorized")
            self.assertEqual(a(recall="disabled")["error"], "unauthorized")
            self.cli("pair", "stranger", "--as", "bad", raw=ticket, fail=True)
        with self.chat("bob", "green", "--notes", "--bridge-notes") as b, self.chat("alice", "blue") as a:
            # Sending endpoint restarted. Do not resubmit the request or sync by hand.
            self.assertEqual(self.wait_for_mail(b), [{"from": "green", "text": mail}])
            self.assertFalse(b(recall="琥珀色")["hits"])
            self.assertTrue(b(remember="local only")["saved"])
            self.assert_delivery(b, "received", "saved")
            self.assertEqual(a(receive=True)["messages"], [{"from": "blue", "text": "received"}])
        alice, bob = (self.host(name, "status") for name in ("alice", "bob"))
        self.assertEqual(alice["pending"], 0)
        self.assertEqual(bob["inbox"], 1)
        for name, other in (("alice", bob["id"]), ("bob", alice["id"])):
            peer = self.host(name, "peer", id=other)
            self.assertEqual(peer["allow"], {"send": True, "receive": True})
            db = (self.root / "data" / ("v-" + name) / "vault.db").read_bytes()
            for marker in (mail.encode(), other.encode(), ticket.strip(), b"local only"):
                self.assertFalse(marker in db)
        self.cli("unpair", "alice", "--as", "blue")
        self.cli("agent", "alice", "--chat", "blue", fail=True)

    def test_v2_file_invitation_and_separate_profiles(self):
        # An existing v1 path must never be overwritten or treated as a v2 database.
        legacy = self.root.parent / "data" / "v-alice" / "vault.db"
        legacy.parent.mkdir(parents=True)
        legacy.write_bytes(b"synthetic former profile")
        private = self.root / "handoff" / "one.invite"
        with self.live("invite", "alice", "--as", "blue", "--out", private) as host:
            self.assertEqual(json.loads(host.stdout.readline(200)), {"ready": True})
            token = private.read_bytes()
            self.assertTrue(token.startswith(b"mv2.") and token.endswith(b"\n"))
            self.assertLessEqual(len(token), 36 * 1024 + 1)
            if os.name != "nt":
                self.assertEqual(private.stat().st_mode & 0o077, 0)
            self.cli("pair", "bob", "--as", "green", raw=token)
        self.assertEqual(legacy.read_bytes(), b"synthetic former profile")
        self.cli("invite", "other", "--as", "blue", "--out", private, fail=True)
        self.assertEqual(private.read_bytes(), token)
        self.cli("pair", "bob", "--as", "green", "--out", private, fail=True)
        self.assertTrue((self.root / "data" / "v-alice" / "vault.db.keys").is_file())

    def test_orphan_receive_key_does_not_create_an_unlock_file(self):
        stale = self.root / "data" / "v-orphan" / "vault.db.keys"
        stale.parent.mkdir(parents=True, mode=0o700)
        stale.write_bytes(b"synthetic sidecar")
        self.cli("init", "orphan", fail=True)
        self.assertFalse((self.root / "keys" / "v-orphan.key").exists())
        self.assertFalse(stale.with_name("vault.db").exists())
        self.assertEqual(stale.read_bytes(), b"synthetic sidecar")

    def test_private_invitation_and_pins(self):
        bob = json.loads(self.cli("init", "bob"))["id"]
        with self.live("invite", "alice", "--as", "blue", "--expect", bob) as host:
            ticket = host.stdout.readline(36 * 1024 + 2)
            self.cli("pair", "other", "--as", "green", raw=ticket, fail=True)
            self.cli("pair", "bob", "--as", "green", "--expect", "0" * 64, raw=ticket, fail=True)
            self.cli("pair", "bob", "--as", "green", raw=ticket[:-30] + b"\n", fail=True)
            self.cli("pair", "bob", "--as", "green", raw=ticket)
        self.cli("agent", "other", "--chat", "green", fail=True)
        alice = self.host("alice", "status")["id"]
        self.cli("invite", "alice", "--as", "blue", "--expect", "1" * 64, fail=True)
        with self.live("invite", "alice", "--as", "blue", "--expect", bob) as host:
            with self.live("pair", "bob", "--as", "green", "--expect", alice) as client:
                # A complete piped line suffices. Do not send EOF yet.
                client.stdin.write(host.stdout.readline(36 * 1024 + 2).rstrip() + b"\r\n")
                client.stdin.flush()
                self.assertEqual(json.loads(client.stdout.readline(4096)), {"paired": "green", "id": alice})
            self.assertEqual(json.loads(host.stdout.readline(36 * 1024 + 2)), {"paired": "blue", "id": bob})
        with self.live("invite", "alice", "--as", "blue", "--renew") as host:
            renewal = host.stdout.readline(36 * 1024 + 2)
            self.cli("pair", "other", "--as", "green", raw=renewal, fail=True)
            self.cli("pair", "bob", "--as", "green", raw=renewal)
        with self.chat("alice", "blue", "--notes", "--bridge-notes") as a:
            secret = ticket[:128].decode("ascii")
            self.assertEqual(a(remember=secret)["error"], "private_input")
            self.assertEqual(a(send=secret)["error"], "private_input")
            self.assertEqual(a(send="blocked", to=bob)["error"], "unauthorized")
            self.assertFalse(a(send="blocked", memories=[bob])["ok"])
            for field in ("to", "request"):
                for blank in ("", None):
                    self.assertEqual(a(send="blocked", **{field: blank})["error"], "invalid")
        self.assertEqual(self.host("alice", "status")["pending"], 0)
        for flags in (("--as", "local"), ("--as", "../escape"), ("--as", "green", "--scope", "lan"),
                      ("--as", "green", "--listen", "0.0.0.0:0")):
            self.cli("invite", "test", *flags, fail=True)

    def test_two_contacts_private_pages_and_fixed_destination(self):
        self.pair()
        self.pair("carol", "teal")
        with self.chat("alice", "blue") as a, self.chat("bob", "green") as b:
            self.assertEqual(a(send="blocked", to="teal")["error"], "unauthorized")
            self.assert_delivery(b, "blue only", "saved")
        bob = self.host("bob", "status")["id"]
        long_text = "蓝" * 400
        self.host("alice", "send", to=bob, request="pending-blue", text=long_text)
        with self.chat("bob", "green") as b, self.chat("alice", "teal") as a, self.chat("carol", "green") as c:
            # Starting a different chat must not flush blue's due mail.
            self.assertFalse(b(receive=True)["messages"])
            self.assertFalse(a(receive=True)["messages"])
            for msg in ("one", "two", "three"):
                self.assert_delivery(c, msg, "saved")
            page = a(receive=True)
            self.assertEqual([m["text"] for m in page["messages"]], ["one", "two"])
            self.assertEqual(page["next"], 2)
            self.assertEqual(a(receive=True, after=page["next"])["messages"],
                             [{"from": "teal", "text": "three"}])
        with self.chat("bob", "green") as b, self.chat("alice", "blue") as a:
            # The host may send longer text. Only a bounded UTF-8 preview reaches the model.
            preview, = self.wait_for_mail(b)
            self.assertTrue(preview["truncated"])
            self.assertEqual(preview["from"], "green")
            self.assertTrue(preview["text"] and long_text.startswith(preview["text"]))
            self.assertLessEqual(len(preview["text"].encode()), 280)
            self.assertEqual(a(receive=True)["messages"], [{"from": "blue", "text": "blue only"}])

    def test_relay_example(self):
        cmd = [sys.executable, "-B", "-Werror", ROOT / "examples" / "relay.py", BIN]
        result = subprocess.run(cmd, capture_output=True, timeout=60, env=self.env, check=True)
        self.assertNotIn(b"mv2.", result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "before_receive": "stored", "after_receive": "saved", "relay_restarted": True, "inbox_items": 1,
        })

    def test_two_relay_example(self):
        cmd = [sys.executable, "-B", "-Werror", ROOT / "examples" / "two_relay.py", BIN]
        result = subprocess.run(cmd, capture_output=True, timeout=60, env=self.env, check=True)
        self.assertNotIn(b"mv2.", result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "first": ["queued", "stored", "saved"],
            "second": ["queued", "stored", "stored", "saved"],
            "first_copies": 2, "second_copies": [1, 2], "signed_receipts": 2,
            "outage_poll_failures": 1, "duplicate_copies": 2, "inbox_items": 2,
            "duplicate_inbox_items": 0,
        })

    def test_pair_via_approved_relay_without_inbound_ports(self):
        config = (BIN, self.root / "relay", self.root / "keys" / "relay.key")
        relay = Vault.init(*config)
        ids = {name: json.loads(self.cli("init", name))["id"] for name in ("alice", "bob", "carol")}
        self.cli("invite", "alice", "--as", "blue", "--via", relay, fail=True)
        with Vault(*config, admin=True, listen="127.0.0.1:0") as server:
            for name in ids:
                self.host(name, "trust", expected=relay, card=server.call("card"), allow={"relay": True})
            for name, alias in (("bob", "blue"), ("carol", "teal")):
                for src, dest in (("alice", name), (name, "alice")):
                    server.call("lane", **{"from": ids[src], "to": ids[dest], "until": int(time.time()) + 172800,
                                           "items": 32, "bytes": 256 * 1024})
                self.pair(name, alias, via=relay)
            for name, other in (("alice", "bob"), ("bob", "alice")):
                peer = self.host(name, "peer", id=ids[other])
                self.assertEqual(peer["via"], [relay])
                self.assertFalse(peer["card"]["endpoints"])
            with self.chat("alice", "blue") as a:
                self.assert_delivery(a, "outbound only", "stored")
            # Three full six-item relay pages for blue precede the first teal
            # item. Fetching teal must not import or acknowledge any blue mail.
            blue = [{"from": "blue", "text": f"reply {i}"} for i in range(18)]
            with self.chat("bob", "green") as b:
                self.assertEqual(self.wait_for_mail(b), [{"from": "green", "text": "outbound only"}])
                for item in blue:
                    self.assert_delivery(b, item["text"], "stored")
            with self.chat("carol", "green") as c:
                self.assert_delivery(c, "teal reply", "stored")
            first = json.loads(self.cli("receive", "alice", "--chat", "teal"))
            self.assertEqual(first["messages"], [{"from": "teal", "text": "teal reply"}])
            self.assertEqual(first["next"], 1)
            self.assertEqual(self.host("alice", "status")["inbox"], 1)
            for offset in range(0, len(blue), 2):
                page = json.loads(self.cli("receive", "alice", "--chat", "blue", "--after", str(offset)))
                self.assertEqual(page["messages"], blue[offset:offset + 2])
            self.assertEqual(self.host("alice", "status")["inbox"], len(blue) + 1)
        # Relay offline. The cached page is still local and must be labelled incomplete.
        cached = json.loads(self.cli("receive", "alice", "--chat", "teal"))
        self.assertTrue(cached["offline"] and cached["partial"])
        self.assertEqual(cached["messages"], first["messages"])
        empty = json.loads(self.cli("receive", "alice", "--chat", "teal", "--after", "1"))
        self.assertTrue(empty["offline"] and empty["partial"])
        self.assertEqual(empty["messages"], [])

    def test_mcp_host_selects_tools(self):
        self.pair()

        def send(index, **args):
            return {"jsonrpc": "2.0", "id": index, "method": "tools/call",
                    "params": {"name": "send", "arguments": args}}

        requests = lines(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            send(3, text="MCP message"), send(4, text="蓝" * 400),
            send(5, text="blocked", to="blue"), send(6, text="blocked", request="hidden-key"))
        for extra in ((), ("--notes", "--bridge-notes")):
            raw = self.cli("mcp", "alice", "--chat", "blue", *extra, raw=requests)
            self.assertNotRegex(raw, rb"[0-9a-f]{64}|mv[12]\.|127\.0\.0\.1")
            _, listing, result, *rejected = raw.splitlines()
            self.assertLess(len(listing), 1100)
            tools = {t["name"]: t["inputSchema"] for t in json.loads(listing)["result"]["tools"]}
            self.assertEqual(set(tools), {"send", "receive"} | ({"remember", "recall"} if extra else set()))
            self.assertEqual(tools["send"]["required"], ["text"])
            self.assertNotIn("to", tools["send"]["properties"])
            self.assertFalse(json.loads(result)["result"]["isError"])
            self.assertEqual(len(rejected), 3)
            self.assertTrue(all(json.loads(row)["result"]["isError"] for row in rejected))
        self.assertEqual(self.host("alice", "status")["pending"], 2)
        for flags in (("--allow", "send"), ("--network",), ("--listen", "127.0.0.1:0")):
            self.cli("agent", "alice", "--chat", "blue", *flags, fail=True)
        self.cli("agent", "alice", "--chat", "unknown", fail=True)

    def test_notes_create_once_and_fail_closed(self):
        self.cli("agent", "mini", "--notes", raw=lines({"remember": "sunflower"}))
        raw = self.cli("agent", "mini", "--notes", raw=lines({"recall": "sunflower"}, {"send": "no"}))
        note, denied = map(json.loads, raw.splitlines())
        self.assertEqual(note["hits"], [{"text": "sunflower", "from": "local"}])
        self.assertEqual(denied["error"], "unauthorized")
        self.cli("agent", "mini", "--notes", "--network", fail=True)
        key = self.root / "keys" / "v-mini.key"
        key.rename(key.with_suffix(".away"))
        self.cli("agent", "mini", "--notes", fail=True)
        self.assertFalse(key.exists())

    def test_one_shot_commands_treat_stdin_as_text(self):
        text = b'{"send":"sample data"}'
        saved = self.cli("remember", "alice", "--topic", "example", "--aka", "sunrise", raw=text + b"\r\n")
        self.assertTrue(json.loads(saved)["saved"])
        found = json.loads(self.cli("recall", "alice", raw=b"sunrise"))
        self.assertEqual(found["hits"][0]["text"], text.decode())
        self.pair()
        self.cli("send", "alice", "--chat", "blue", "--request", "", raw=text, fail=True)
        with self.chat("bob", "green"):
            for _ in range(2):
                sent = self.cli("send", "alice", "--chat", "blue", "--request", "test-one-shot", raw=text)
                self.assertEqual(json.loads(sent)["state"], "saved")
        page = json.loads(self.cli("receive", "bob", "--chat", "green"))
        self.assertEqual(page["messages"], [{"from": "green", "text": text.decode()}])
        self.assertEqual(page["next"], 1)
        after = json.loads(self.cli("receive", "bob", "--chat", "green", "--after", str(page["next"])))
        self.assertFalse(after["messages"])
