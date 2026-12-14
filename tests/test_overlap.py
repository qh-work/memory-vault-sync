"""Independent, offline note clients sharing one disposable named profile."""

import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import count
from pathlib import Path

import test_pairing as pairing
from test_compact import lines


class Overlap(unittest.TestCase):
    # Reuse the cross-platform pipe watchdog, not the pairing or network setup.
    live, cli = pairing.Pairing.live, pairing.Pairing.cli

    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name) / ".memory-vault"
        self.env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
        self.env.update(HOME=home.name, USERPROFILE=home.name, TMPDIR=home.name, TMP=home.name, TEMP=home.name)

    def exchange(self, proc, *requests, operator=False):
        proc.stdin.write(lines(*requests))
        proc.stdin.flush()
        raw = proc.stdout.readline(8193)
        self.assertTrue(raw.endswith(b"\n"), "missing or oversized reply")
        if not operator:
            self.assertNotRegex(raw, rb"[0-9a-f]{64}|mv[12]\.")
        return json.loads(raw)

    def mcp_writer(self, proc):
        start = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
        self.assertIn("result", self.exchange(proc, start))
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        tools = self.exchange(proc, ready, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        schema = {t["name"]: t["inputSchema"]["properties"] for t in tools["result"]["tools"]}
        self.assertEqual(set(schema), {"recall", "remember"})
        self.assertIn("topic", schema["remember"])
        ids = count(3)

        def call(name, **args):
            request = {"jsonrpc": "2.0", "id": next(ids), "method": "tools/call",
                       "params": {"name": name, "arguments": args}}
            reply = self.exchange(proc, request)
            self.assertEqual(reply["id"], request["id"])
            result = reply["result"]
            payload = json.loads(result["content"][0]["text"])
            self.assertEqual(result["isError"], not payload["ok"])
            return payload

        return call

    def room(self, response, expected):
        self.assertTrue(response["ok"] and response["untrusted"])
        self.assertFalse(response["partial"])
        self.assertEqual(response["hits"], [{"from": "local", "text": "Atlas " + expected, "topic": "atlas"}])

    def test_handoff_rejects_stale_corrections(self):
        with self.live("mcp", "example", "--notes") as first:
            mcp = self.mcp_writer(first)
            self.assertTrue(mcp("remember", text="Atlas B12", topic="atlas")["saved"])
            with (self.live("agent", "example", "--notes") as second,
                  self.live("agent", "example") as reader):
                query = {"recall": "Atlas"}
                change = {"remember": "Atlas D16", "topic": "atlas"}
                self.assertEqual(self.exchange(second, change)["error"], "conflict")
                self.room(self.exchange(second, query), "B12")
                self.room(self.exchange(reader, query), "B12")
                self.assertEqual(self.exchange(reader, change)["error"], "unauthorized")
                self.assertTrue(mcp("remember", text="Atlas C14", topic="atlas")["saved"])
                self.assertEqual(self.exchange(second, change)["error"], "conflict")
                self.room(self.exchange(reader, query), "C14")
                # Another client's read (or the conflict itself) cannot approve a retry.
                self.assertEqual(self.exchange(second, change)["error"], "conflict")
                self.room(self.exchange(second, query), "C14")
                self.assertTrue(self.exchange(second, change)["saved"])
                self.assertEqual(mcp("remember", text="Atlas B12", topic="atlas")["error"], "conflict")
                self.room(mcp("recall", query="Atlas"), "D16")
                self.assertEqual(self.exchange(reader, change)["error"], "unauthorized")
                self.room(self.exchange(reader, query), "D16")

    def test_truncated_read_does_not_allow_replacement(self):
        with self.live("agent", "example", "--notes") as writer:
            note = {"remember": "Atlas " + "x" * 180, "topic": "atlas"}
            self.assertTrue(self.exchange(writer, note)["saved"])
            with self.live("agent", "example", "--notes") as other:
                hit, = self.exchange(other, {"recall": "Atlas"})["hits"]
                self.assertTrue(hit["truncated"])
                change = {"remember": "Atlas C14", "topic": "ATLAS"}
                self.assertEqual(self.exchange(other, change)["error"], "conflict")

    def test_busy_is_a_recoverable_tool_error(self):
        with self.live("mcp", "example", "--notes") as writer:
            mcp = self.mcp_writer(writer)
            self.assertTrue(mcp("remember", text="Atlas B12", topic="atlas")["saved"])
            with self.live("run", "example") as host:
                # Wait for an actual response from the exclusive operator process.
                self.assertTrue(self.exchange(host, {"op": "status"}, operator=True)["ok"])
                self.assertEqual(mcp("remember", text="Atlas C14", topic="atlas")["error"], "busy")
            self.room(mcp("recall", query="Atlas"), "B12")
            self.assertTrue(mcp("remember", text="Atlas C14", topic="atlas")["saved"])

    def test_simultaneous_first_use_and_read_only_startup(self):
        self.cli("agent", "example", raw=lines({"recall": "Atlas"}), fail=True)
        self.assertFalse((self.root / "v2/data/v-example/vault.db").exists())
        self.assertFalse((self.root / "v2/keys/v-example.key").exists())
        start = threading.Barrier(2)

        def save(topic):
            start.wait(timeout=10)
            raw = self.cli("agent", "example", "--notes", raw=lines({"remember": topic, "topic": topic}))
            return json.loads(raw)

        topics = ["sunflower", "iceberg"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            saved = list(pool.map(save, topics))
        self.assertEqual([r["saved"] for r in saved], [True, True])
        with self.live("agent", "example") as reader:
            for topic in topics:
                result = self.exchange(reader, {"recall": topic})
                self.assertEqual(result["hits"], [{"from": "local", "text": topic, "topic": topic}])

    def test_live_client_rejects_a_replaced_profile(self):
        with self.live("agent", "example", "--notes") as writer:
            self.assertTrue(self.exchange(writer, {"remember": "Atlas B12", "topic": "atlas"})["saved"])
            self.root.rename(self.root.with_name("retired"))
            self.cli("agent", "example", "--notes", raw=lines({"remember": "Atlas C14", "topic": "atlas"}))
            self.assertFalse(self.exchange(writer, {"recall": "Atlas"})["ok"])
            self.assertFalse(self.exchange(writer, {"remember": "unrelated"})["ok"])
        raw = self.cli("agent", "example", raw=lines({"recall": "Atlas"}, {"recall": "unrelated"}))
        latest, other = map(json.loads, raw.splitlines())
        self.room(latest, "C14")
        self.assertEqual(other["hits"], [])
