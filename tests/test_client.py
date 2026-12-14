"""Client-level work and temporary notes against disposable Vault processes."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from test_protocol import BIN, Vault, VaultError
from vault import Session, Work


class Client(unittest.TestCase):
    def test_session_lifetime(self):
        with Session(BIN) as first, Session(BIN) as other:
            saved = first.remember("蓝色样品", topic="tray", aka="blue")
            self.assertEqual(saved, {"scope": "session", "untrusted": True, "ok": True, "saved": True})
            self.assertEqual(other.recall("blue")["hits"], [])
            self.assertEqual(first.recall("blue")["hits"][0]["text"], "蓝色样品")
            with self.assertRaisesRegex(VaultError, "invalid"):
                first.remember(" ")
            first.remember("绿色样品", topic="tray")
            self.assertEqual(first.recall("blue")["hits"], [])
            self.assertEqual(first.recall("样品")["hits"][0]["text"], "绿色样品")
        with self.assertRaisesRegex(VaultError, "unavailable"):
            first.recall("样品")
        with Session(BIN) as fresh:
            self.assertEqual(fresh.recall("样品")["hits"], [])

    def test_approval_uses_reviewed_text_and_original_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = [(BIN, root / n, root / "keys" / (n + ".key")) for n in ("a", "b")]
            alice, bob = Vault.init(*a), Vault.init(*b)
            options = {"admin": True, "listen": "127.0.0.1:0"}
            with Vault(*a, **options) as sender, Vault(*b, **options) as reader:
                for local, remote, peer in ((sender, reader, bob), (reader, sender, alice)):
                    local.call("trust", expected=peer, card=remote.call("card"),
                               allow={"send": True, "receive": True})
                work: Work = {"v": 1, "kind": "proposal"}
                terms = "使用七号托盘"
                packet = sender.call("send", request="proposal-1", to=bob, text=terms, work=work)["id"]
                self.assertEqual(sender.call("retry", id=packet)["state"], "saved")
                self.assertEqual(sender.call("agreement", id=packet)["state"], "pending")
                msg, = reader.call("receive")
                self.assertEqual((msg["work"], msg["text"], msg["id"]), (work, terms, packet))
                reply = dict(request="decision-1", to=alice, reply_to=packet, work={"v": 1, "kind": "agree"})
                with self.assertRaises(VaultError):
                    reader.call("send", **reply, terms_sha256="0" * 64)
                digest = hashlib.sha256(terms.encode()).hexdigest()
                decision = reader.call("send", **reply, terms_sha256=digest)
                self.assertEqual(reader.call("retry", id=decision["id"])["state"], "saved")
                self.assertEqual(sender.call("receive")[0]["reply_to"], packet)
                agreement = sender.call("agreement", id=packet)
                self.assertEqual((agreement["state"], agreement["executable"]), ("agreed", False))
