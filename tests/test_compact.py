"""The compact tools work without model access to files, keys or the shell."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_protocol import BIN, Vault


def lines(*calls):
    return "".join(json.dumps(c, ensure_ascii=False, separators=(",", ":")) + "\n" for c in calls).encode()


class Compact(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.env = dict(os.environ, HOME=str(root), USERPROFILE=str(root))
        self.root = root
        self.a = self.invoke("init")[0]["id"]

    def invoke(self, mode, *flags, raw=b"", fail=False):
        result = subprocess.run([BIN, mode, "--profile", "demo", *flags], env=self.env,
                                input=raw, capture_output=True, timeout=25)
        self.assertEqual(result.returncode != 0, fail, result.stderr)
        if fail:
            self.assertFalse(result.stdout)
            return []
        if mode == "agent":
            for row in result.stdout.splitlines():
                self.assertLessEqual(len(row), 1024)
                self.assertNotIn(self.a.encode(), row)
        return [json.loads(row) for row in result.stdout.splitlines()]

    def test_default_minimal_and_write_only(self):
        note = {"remember": "轻量模型使用蓝绿色"}
        find = {"recall": "轻量"}
        blocked = self.invoke("agent", raw=lines(note, {"receive": True}, {"send": "ok", "to": "blue"}))
        self.assertEqual([row["error"] for row in blocked], ["unauthorized"] * 3)
        writes = self.invoke("agent", "--allow", "remember", raw=lines(note, note, find))
        self.assertEqual(writes[0], {"saved": True, "ok": True})
        self.assertEqual(writes[1], writes[0])
        self.assertEqual(writes[2]["error"], "unauthorized")
        got = self.invoke("agent", raw=lines(find))[0]
        self.assertTrue(got["untrusted"])
        self.assertEqual(got["hits"], [{"from": "local", "text": note["remember"]}])
        status = self.invoke("run", raw=lines({"op": "status"}))[0]["result"]
        self.assertEqual(status["memories"], 1)
        self.assertEqual(status["pending"], 0)
        self.invoke("init", fail=True)
        for option in ["--admin", "--send", "--allow=recall,revoke", "--allow=send",
                       "--allow=remember,remember", "--to=blue=" + self.a]:
            self.invoke("agent", option, fail=True)

    def test_text_budget_and_strict_dispatch(self):
        raw = lines({"remember": ("海蓝" * 120)}, {"remember": "海蓝" + "\x01" * 500},
                    {"recall": "海蓝"}, {"remember": "x" * 1025}, {"recall": "a" * 257},
                    {"remember": "a", "recall": "b"}, {"recall": "hi", "to": "unknown"},
                    {"op": "trust"}, {"remember": "note", "supersedes": []})
        replies = self.invoke("agent", "--allow", "remember,recall", raw=raw)
        self.assertTrue(all(row["ok"] for row in replies[:3]))
        self.assertEqual(len(replies[2]["hits"]), 2)
        self.assertTrue(all(hit["truncated"] for hit in replies[2]["hits"]))
        self.assertTrue(all(row["error"] == "invalid" for row in replies[3:]))

    def test_alias_consent_and_no_implicit_network(self):
        config = (BIN, self.root / "peer", self.root / "keys" / "peer.key")
        peer = Vault.init(*config)
        with Vault(*config, admin=True, listen="127.0.0.1:0") as other:
            flags = ("--allow", "send", "--to", "blue=" + peer)
            call = {"to": "blue", "send": "颜色建议", "request": "host-id-001"}
            self.assertEqual(self.invoke("agent", *flags, raw=lines(call))[0]["error"], "unauthorized")
            alice_card = self.invoke("run", "--admin", raw=lines({"op": "card"}))[0]["result"]
            other.call("trust", card=alice_card, expected=self.a, allow={"receive": True})
            trust = {"op": "trust", "args": {"expected": peer, "card": other.call("card"),
                                             "allow": {"send": True}}}
            self.assertTrue(self.invoke("run", "--admin", raw=lines(trust))[0]["ok"])
            replies = self.invoke("agent", *flags, raw=lines({**call, "to": peer},
                                  {**call, "to": "unknown"}, {**call, "memories": []}, call, call))
            self.assertTrue(all(not r["ok"] for r in replies[:3]))
            self.assertEqual(replies[3:], [{"ok": True, "state": "queued"}] * 2)
            self.assertFalse(other.call("receive"))
            report = self.invoke("run", "--admin", "--network", raw=lines({"op": "sync"}))
            self.assertEqual(report[0]["result"]["saved"], 1)
            self.assertEqual(len(other.call("receive")), 1)

    def test_mcp_tool_sizes_and_authority(self):
        raw = lines(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "remember", "arguments": {"text": "blocked"}}})
        result = self.invoke("mcp", raw=raw)
        self.assertEqual([t["name"] for t in result[1]["result"]["tools"]], ["recall"])
        self.assertLessEqual(len(lines(result[1])), 300)
        self.assertIn("error", result[2])
        full = self.invoke("mcp", "--bridge-notes", "--allow", "recall,remember,receive,send", "--to", "teal=" + self.a, raw=raw)
        self.assertEqual(len(full[1]["result"]["tools"]), 4)
        self.assertNotIn(self.a.encode(), lines(full[1]))
        self.assertLess(len(lines(full[1])), 1100)
