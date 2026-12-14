"""One bounded receive on a paired JSON Lines agent. Real loopback, disposable homes."""

import json
import os
import signal
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, TimeoutError

import test_pairing as pairing
from test_mcp_current import META
from test_work import call


EMPTY = {"ok": True, "messages": [], "untrusted": True}


class Wait(unittest.TestCase):
    cli, host = pairing.Pairing.cli, pairing.Pairing.host
    live, chat = pairing.Pairing.live, pairing.Pairing.chat
    assert_delivery = pairing.Pairing.assert_delivery

    def setUp(self):
        pairing.Pairing.setUp(self)
        pairing.Pairing.pair(self)

    def pending(self, pool, reader, **args):
        reader.stdin.write(pairing.lines({"receive": True, "wait_ms": 60000, **args}))
        reader.stdin.flush()
        # Windows pipes do not support select. Keep one reader until the reply.
        line = pool.submit(reader.stdout.readline, 1025)
        with self.assertRaises(TimeoutError):
            line.result(timeout=0.1)
        return line

    def test_wake_after_receipt_timeout_and_restart(self):
        pairing.Pairing.pair(self, "carol", "teal")
        with self.chat("alice", "teal"):
            sent = self.cli("send", "carol", "--chat", "green", raw=b"other contact")
            self.assertEqual(json.loads(sent)["state"], "saved")

        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.live("agent", "alice", "--inbox", "blue") as reader, self.chat("bob", "green") as send:
                self.assertEqual(call(reader, receive=True), EMPTY)
                args = {}
                for text in ("first", "second"):
                    line = self.pending(pool, reader, **args)
                    self.assert_delivery(send, text, "saved")
                    page = json.loads(line.result(timeout=5))
                    self.assertTrue(page["ok"] and page["untrusted"])
                    self.assertEqual(page["messages"], [{"from": "blue", "text": text}])
                    self.assertGreater(page["next"], args.get("after", 0))
                    if not args:
                        # Empty pages have no next. Keep the last nonempty cursor.
                        args["after"] = page["next"]
                        start = time.monotonic()
                        blank = pool.submit(call, reader, receive=True, wait_ms=150, **args)
                        self.assertEqual(blank.result(timeout=5), EMPTY)
                        self.assertGreaterEqual(time.monotonic() - start, 0.09)
                self.assertEqual(call(reader, send="blocked")["error"], "unauthorized")

            with self.live("agent", "alice", "--chat", "blue") as reader:
                # Reuse the cursor after closing both profiles. No new mail is sent.
                replay = pool.submit(call, reader, receive=True, wait_ms=60000, **args)
                self.assertEqual(replay.result(timeout=5), page)
                self.assertEqual(call(reader, receive=True, after=page["next"], wait_ms=1), EMPTY)
        self.assertEqual(self.host("alice", "status")["inbox"], 3)
        self.assertEqual(self.host("bob", "status")["pending"], 0)

    def test_one_wait_then_input_eof_allows_receipt(self):
        with ThreadPoolExecutor(max_workers=1) as pool, self.chat("bob", "green") as send:
            with self.live("agent", "alice", "--inbox", "blue") as reader:
                self.assertEqual(call(reader, receive=True), EMPTY)
                page = self.pending(pool, reader)
                reader.stdin.close()
                reader.stdin = None
                self.assert_delivery(send, "draft", "saved")
                self.assertEqual(json.loads(page.result(timeout=5))["messages"], [{"from": "blue", "text": "draft"}])
                self.assertEqual(reader.wait(timeout=5), 0)
        self.assertEqual(self.host("bob", "status")["pending"], 0)

    def test_strict_inputs_and_grants(self):
        bad = [{"receive": True, "wait_ms": n} for n in (0, -1, 60001, 1.5, True, None, "1")]
        bad.extend([{"receive": False, "wait_ms": 1}, {"send": "blocked", "wait_ms": 1}])
        # Keep numeric spelling intact until the agent parses it.
        raw = pairing.lines(*bad)
        for n in (b"1.0", b"1e0", b"1.00000000000000000001"):
            raw += b'{"receive":true,"wait_ms":' + n + b'}\n'
            raw += b'{"receive":true,"wait_ms":1,"after":' + n + b'}\n'
        rows = self.cli("agent", "alice", "--chat", "blue", raw=raw).splitlines()
        self.assertEqual(len(rows), len(raw.splitlines()))
        for line, row in zip(raw.splitlines(), rows):
            with self.subTest(line=line):
                self.assertEqual(json.loads(row).get("error"), "invalid")
        self.assertEqual(self.host("alice", "status")["pending"], 0)

        wait = pairing.lines({"receive": True, "wait_ms": 1})
        self.assertEqual(json.loads(self.cli("agent", "alice", raw=wait))["error"], "unauthorized")
        for extra in ((), ("--network",)):
            raw = pairing.lines({"receive": True}) + wait
            rows = self.cli("agent", "alice", "--allow", "receive", *extra, raw=raw)
            ordinary, denied = map(json.loads, rows.splitlines())
            self.assertEqual(ordinary, EMPTY)
            self.assertEqual(denied["error"], "invalid")

        raw = pairing.lines(
            {"jsonrpc": "2.0", "method": "tools/list", "id": 1, "params": {"_meta": META}},
            {"jsonrpc": "2.0", "method": "tools/call", "id": 2,
             "params": {"_meta": META, "name": "receive", "arguments": {"wait_ms": 1}}})
        listing, reply = self.cli("mcp", "alice", "--inbox", "blue", raw=raw).splitlines()
        self.assertNotIn(b"wait_ms", listing)
        self.assertTrue(json.loads(reply)["result"]["isError"])

    @unittest.skipUnless(os.name == "posix", "requires POSIX SIGINT")
    def test_interrupt_wait_with_open_stdin(self):
        with ThreadPoolExecutor(max_workers=1) as pool, self.live("agent", "alice", "--chat", "blue") as reader:
            self.assertEqual(call(reader, receive=True), EMPTY)
            line = self.pending(pool, reader)
            reader.send_signal(signal.SIGINT)
            self.assertEqual(reader.wait(timeout=5), 0)
            if row := line.result(timeout=5):
                self.assertEqual(json.loads(row)["error"], "unavailable")
        self.assertEqual(self.host("alice", "status")["inbox"], 0)
