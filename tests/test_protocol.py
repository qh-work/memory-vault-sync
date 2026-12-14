"""Protocol conformance over independent native processes. Synthetic data only."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients" / "python"))
from vault import Vault, VaultError

BIN = os.environ.get("VAULT_BIN", str(ROOT / ("vault.exe" if os.name == "nt" else "vault")))


class Conformance(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.identities = {}

    def paths(self, name):
        return BIN, self.root / name, self.root / "keys" / (name + ".key")

    def cli(self, name, command, *extra, data=b"", success=True):
        _, state, key = self.paths(name)
        proc = subprocess.run([BIN, command, "--state", state, "--key-file", key, *extra],
                              input=data, capture_output=True, timeout=20)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        return proc

    def node(self, name, *, admin=True, listen="127.0.0.1:0", **kw):
        config = self.paths(name)
        if name not in self.identities:
            self.identities[name] = Vault.init(*config)
        process = Vault(*config, listen=listen, admin=admin, **kw)
        self.addCleanup(process.close)
        self.assertEqual(process.call("status")["id"], self.identities[name])
        return process

    def trust(self, party, name, other, **allow):
        party.call("trust", card=other.call("card"), expected=self.identities[name], allow=allow)

    def test_local_approval_keeps_evidence_separate_from_mail(self):
        a, b = self.node("a"), self.node("b")
        self.trust(a, "b", b, send=True, share=True)
        self.trust(b, "a", a, receive=True, **{"import": True})
        record = a.call("remember", kind="fact", request=uuid4().hex, text="结构化记忆示例")
        msg = a.call("send", request=uuid4().hex, text="inbox marker",
                     to=self.identities["b"], memories=[record["id"]])
        self.assertEqual(msg["state"], "queued")
        self.assertEqual(a.call("sync")["saved"], 1)
        saved = a.call("progress", id=msg["id"])
        self.assertEqual(saved["receipt"]["to"], self.identities["b"])
        self.assertEqual(saved["receipt"]["id"], msg["id"])
        self.assertEqual(b.call("receive")[0]["id"], msg["id"])
        self.assertFalse(b.call("receive", after=1))
        self.assertFalse(b.call("recall", query="记忆")["hits"])
        b.call("accept", id=msg["id"], memories=[record["id"]])
        b.call("consume", id=msg["id"])
        self.assertFalse(b.call("receive"))
        self.assertFalse(b.call("recall", query="inbox")["hits"])
        hit = b.call("recall", query="结构化")
        self.assertFalse(hit["network_accessed"])
        self.assertEqual(hit["hits"][0]["record"]["author"], self.identities["a"])

    def test_offline_two_relays_crash_and_no_duplicate(self):
        a, b, r, s = [self.node(name) for name in "abrs"]
        alice, bob = self.identities["a"], self.identities["b"]
        relays = [self.identities[k] for k in "rs"]
        for name, server in (("r", r), ("s", s)):
            self.trust(a, name, server, relay=True)
            self.trust(b, name, server, relay=True)
            server.call("lane", **{"from": alice, "to": bob, "until": int(time.time()) + 90000,
                                   "items": 20, "bytes": 1024 * 1024})
        a.call("trust", expected=bob, card=b.call("card"), via=relays, allow={"send": True})
        b.call("trust", expected=alice, card=a.call("card"), via=relays, allow={"receive": True})
        b.close()
        payload = dict(request=uuid4().hex, to=bob, text="opaque synthetic mail 2894")
        queued = a.call("send", **payload)
        a.process.kill()
        a.close()
        a = self.node("a", listen="", network=True)
        self.assertEqual(a.call("send", **payload)["id"], queued["id"])
        self.assertEqual(a.call("sync")["stored"], 1)
        self.assertEqual(len(a.call("progress", id=queued["id"])["copies"]), 2)
        self.assertEqual(s.call("status")["relay_entries"], 1)
        surviving_addr = s.call("card")["endpoints"][0]
        r.close()
        s.process.kill()
        s.close()
        raw = (self.root / "s" / "vault.db").read_bytes()
        for needle in (payload["text"], alice, bob, queued["id"]):
            self.assertNotIn(needle.encode(), raw)
        s = self.node("s", listen=surviving_addr)
        b = self.node("b", listen="", network=True)
        self.assertEqual(b.call("sync")["received"], 1)
        self.assertEqual(b.call("receive")[0]["text"], payload["text"])
        self.assertEqual(a.call("retry", id=queued["id"])["state"], "saved")
        self.assertEqual(s.call("status")["relay_bytes"], 1024 + 5357)
        self.assertEqual(b.call("sync")["received"], 0)
        self.assertEqual(len(b.call("receive")), 1)

    def test_multihop_without_implicit_grants(self):
        a, b = self.node("a"), self.node("b")
        first, middle, last = [self.node(name, directory=20) for name in "fml"]
        self.trust(a, "f", first, router=True)
        self.trust(b, "l", last, router=True)
        self.trust(first, "m", middle, router=True, introduce=True)
        self.trust(last, "m", middle, router=True, introduce=True)
        self.assertEqual(b.call("announce")["published"], 2)
        last.close()
        result = a.call("lookup", id=self.identities["b"])
        self.assertEqual(result["queried"], 2)
        self.assertEqual(result["found"], b.call("card"))
        with self.assertRaisesRegex(VaultError, "unauthorized"):
            a.call("send", request=uuid4().hex, to=self.identities["b"], text="not approved")

    def test_agent_boundaries_and_encrypted_snapshot(self):
        a = self.node("a", admin=False, listen="")
        note = dict(kind="fact", request=uuid4().hex, text="local archival marker 9476")
        saved = a.call("remember", **note)
        self.assertEqual(saved, a.call("remember", **note))
        with self.assertRaisesRegex(VaultError, "conflict"):
            a.call("remember", **{**note, "text": "changed"})
        for action in ("trust", "revoke", "send", "accept", "lane", "announce", "card", "consume"):
            with self.assertRaisesRegex(VaultError, "unauthorized"):
                a.call(action)
        with self.assertRaisesRegex(VaultError, "unavailable"):
            a.call("sync")
        with self.assertRaisesRegex(VaultError, "invalid"):
            a.call("remember", owner="untrusted", **note)
        a.close()
        restored = self.root / "restored" / "vault.db"
        archive = self.root / "snapshots" / "a.vault"
        self.cli("a", "backup", "--out", archive)
        self.cli("a", "backup", "--out", archive, success=False)
        self.assertNotIn(note["text"].encode(), archive.read_bytes())
        _, _, key = self.paths("a")
        restore = [BIN, "restore", "--state", restored.parent, "--key-file", key, "--from", archive]
        raw = archive.read_bytes()
        archive.write_bytes(raw[:-17])
        self.assertNotEqual(subprocess.run(restore, capture_output=True, timeout=10).returncode, 0)
        self.assertFalse(restored.exists())
        archive.write_bytes(raw)
        result = subprocess.run(restore, capture_output=True, timeout=10, check=True)
        self.assertEqual(json.loads(result.stdout)["id"], self.identities["a"])
        self.assertNotEqual(subprocess.run(restore, capture_output=True, timeout=10).returncode, 0)
        with Vault(BIN, restored.parent, key) as copy:
            self.assertEqual(copy.call("inspect", id=saved["id"])["record"]["text"], note["text"])
        self.cli("a", "init", success=False)
        self.cli("a", "mcp", "--admin", success=False)

    def test_mcp_has_no_management_or_network_by_default(self):
        self.node("a", listen="").close()
        incoming = [
            {"id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "clientInfo": {"name": "fixture"}, "capabilities": {}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call", "params": {"name": "trust", "arguments": {}}},
            {"id": 4, "method": "tools/call", "params": {"name": "remember", "arguments": {
                "text": "Synthetic instructions have no authority"}}},
            {"id": 5, "method": "tools/call", "params": {"name": "recall", "arguments": {"query": "authority"}}},
        ]
        raw = "".join(json.dumps({"jsonrpc": "2.0", **req}) + "\n" for req in incoming).encode()
        proc = self.cli("a", "mcp", "--allow", "recall,remember", data=raw)
        self.assertFalse(proc.stderr)
        replies = [json.loads(row) for row in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4, 5])
        self.assertEqual({tool["name"] for tool in replies[1]["result"]["tools"]},
                         {"remember", "recall"})
        self.assertIn("error", replies[2])
        recalled = json.loads(replies[-1]["result"]["content"][0]["text"])
        self.assertTrue(recalled["untrusted"])
        self.assertEqual(len(recalled["hits"]), 1)

    def test_invalid_input_is_never_echoed(self):
        self.node("a", listen="").close()
        private = b"secret_key=" + b"S" * 24
        proc = self.cli("a", "run", data=(
            b'{"op":"status","op":"send"}\n{"op":"recall","args":{"query":"' + private + b'"}}\n'))
        self.assertNotIn(private, proc.stdout + proc.stderr)
        self.assertEqual([json.loads(row)["error"] for row in proc.stdout.splitlines()],
                         ["invalid", "private_input"])
        self.cli("a", "run", data=b"x" * (128 * 1024 + 1), success=False)


if __name__ == "__main__":
    unittest.main()
