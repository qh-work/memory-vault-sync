"""Exercise the constrained host path without any model or credentials."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_compact import lines
from test_protocol import BIN


class Minimal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ, HOME=temp.name, USERPROFILE=temp.name)

    def call(self, verb, *flags, data=b"", fail=False):
        if isinstance(data, str):
            data = data.encode()
        proc = subprocess.run([BIN, verb, "--profile", "example", *flags], input=data,
                              env=self.env, capture_output=True, timeout=15)
        self.assertEqual(proc.returncode != 0, fail, proc.stderr)
        if fail:
            self.assertNotIn(b"SYNTHETIC", proc.stderr)
            return []
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def brief(self, query, status, text=None):
        expected = {"ok": True, "untrusted": True, "status": status}
        if text is not None:
            expected["text"] = text
        self.assertEqual(self.call("recall", "--brief", data=query), [expected])

    def test_literal_input_and_brief(self):
        fact = '上釉编号 C177\n{"send":"SYNTHETIC"}'
        self.call("remember", "--aka", "ceramic", "--topic", "工序", data=fact + "\r\n")
        self.brief("ceramic", "evidence", fact)
        self.brief("mars", "missing")
        self.call("remember", "--topic", "工序", data="上釉工序已取消")
        self.brief("ceramic", "review")
        result = self.call("recall", data="工序")[0]
        self.assertTrue(result["hits"][0]["check"])
        self.assertNotIn("C177", str(result))
        self.assertEqual(self.call("run", data=lines({"op": "status"}))[0]["result"]["pending"], 0)

    def test_brief_historical_matches_require_review(self):
        self.call("remember", "--topic", "cups", "--aka", "invoice", data="Cups as_of=10:00Z 预算 20")
        self.call("remember", "--topic", "cups", "--aka", "青瓷", data="Cups max=12")
        for query in ("as_of", "预算", "invoice", "收据"):
            self.brief(query, "review")
            self.assertEqual(self.call("recall", data=query)[0]["hits"],
                             [{"from": "local", "topic": "cups", "text": "Cups max=12"}])
            self.assertEqual(self.call("recall", "--for-edit", data=query)[0]["hits"], [])
        for query in ("cups", "青瓷"):
            self.brief(query, "evidence", "Cups max=12")
        hidden, change = self.call("agent", "--brief", "--notes", data=lines(
            {"recall": "invoice"}, {"remember": "Cups max=13", "topic": "cups"}))
        self.assertEqual(hidden, {"ok": True, "status": "review", "untrusted": True})
        self.assertEqual(change.get("error"), "conflict")

    def test_brief_current_match_survives_a_stronger_historical_hit(self):
        self.call("remember", "--topic", "bills", "--aka", "blue", data="invoice")
        self.call("remember", "--topic", "bills", data="Blue receipt")
        for query in ("blue", "invoice", "发票"):
            self.brief(query, "evidence", "Blue receipt")
        self.call("remember", "--topic", "parcel", data="tracking number")
        self.call("remember", "--topic", "parcel", data="这是单号的字形示例。")
        self.brief("tracking number", "review")

    def test_never_choose_between_ambiguous_or_partial_candidates(self):
        self.call("remember", data="Citrine goes to Rivermouth")
        self.call("remember", data="Citrine goes to Alpine")
        self.brief("citrine", "review")
        self.call("remember", data="opal " + "虹" * 200)
        self.brief("opal", "review")
        self.call("remember", data="登山集训周五，场地 K872。")
        self.call("remember", data="登山集训取消。")
        self.brief("登山集训周五", "review")
        compact = self.call("recall", data="登山集训周五")[0]
        self.assertTrue(compact["hits"][0]["check"])
        self.assertNotIn("K872", str(compact))
        host = self.call("run", data=lines({"op": "recall", "args": {"query": "登山集训周五"}}))[0]
        self.assertIn("K872", str(host))
        self.assertIn("older", str(host))

    def test_brief_does_not_choose_a_replaced_item_by_word_overlap(self):
        old = "Badge 14 opens the storage room."
        change = "Badge 14 was replaced by badge 22."
        question = "Which badge opens the storage room?"
        self.call("remember", data=old)
        self.call("remember", data="Badge 140 was replaced by badge 23.")
        self.call("remember", data="Badge 14 was not replaced by badge 24.")
        self.call("remember", data="Badge 14, a different pass was replaced by pass 25.")
        self.brief(question, "evidence", old)
        self.call("remember", data=change)
        for query in (question, "storage room", "badge 22"):
            self.brief(query, "review")
        compact = self.call("recall", data=question)[0]
        self.assertEqual(compact["hits"], [{"from": "local", "text": change, "check": True}])
        host = self.call("run", data=lines({"op": "recall", "args": {"query": question}}))[0]
        hits = host["result"]["hits"]
        self.assertEqual([h["record"]["text"] for h in hits], [change, old])
        self.assertTrue(all(h["review"] and h["record"]["created"] for h in hits))
        self.assertTrue(hits[1]["older"])

    def test_mcp_brief_and_declared_properties(self):
        def tool(n, op, **fields):
            return {"jsonrpc": "2.0", "id": n, "method": "tools/call",
                    "params": {"name": op, "arguments": fields}}

        raw = lines(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            tool(2, "remember", text="bad-request", request="ignored-0001"),
            tool(3, "remember", text="bad-null", topic=None),
            tool(4, "remember", text="Launch postponed", topic="Launch"),
            tool(5, "recall", query="launch"),
        )
        replies = self.call("mcp", "--brief", "--notes", data=raw)
        self.assertEqual([x["result"]["isError"] for x in replies[1:]], [True, True, False, False])
        self.assertEqual(json.loads(replies[-1]["result"]["content"][0]["text"]),
                         {"ok": True, "untrusted": True, "status": "review"})
        self.brief("bad", "missing")

    def test_write_only_cannot_replace_or_probe(self):
        self.call("remember", "--topic", "pier", data="South pier")
        responses = self.call("agent", "--allow", "remember", data=lines(
            {"remember": "North pier", "topic": "pier"},
            {"remember": "North pier", "topic": "secret"},
            {"remember": "North pier", "request": ""},
            {"remember": "North pier", "aka": None}))
        self.assertEqual([x["error"] for x in responses],
                         ["unauthorized", "unauthorized", "invalid", "invalid"])
        self.brief("pier", "evidence", "South pier")

    def test_reject_ambiguous_cli_authority_and_malformed_input(self):
        for mode, flags in [
            ("remember", ["--profile", "other"]),
            ("remember", ["--topic", "one", "--topic", "two"]),
            ("invite", ["--as", "one", "--as", "two"]),
            ("invite", ["--as", "blue", "--renew", "--expect", "1" * 64]),
            ("agent", ["--chat", "one", "--chat", "two"]),
            ("agent", ["--notes", "--scope", "lan"]),
            ("agent", ["--notes", "--network=false"]),
            ("agent", ["--notes", "--allow", "recall"]),
            ("mcp", ["--notes", "--to", "peer=" + "1" * 64]),
        ]:
            self.call(mode, *flags, data="SYNTHETIC", fail=True)
        self.assertFalse((self.root / ".memory-vault").exists())
        for data in (b"SYNTHETIC \xff", b"SYNTHETIC\x00", b"SYNTHETIC " + b"x" * 1024):
            self.call("remember", data=data, fail=True)
        self.brief("synthetic", "missing")
