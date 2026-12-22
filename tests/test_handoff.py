"""Fresh direct answers between paired identities, no user data or public listener."""
import json
import unittest
import test_pairing as pairing
from vault_handoff import draft_if_current


class Handoff(unittest.TestCase):
    cli, host, live = pairing.Pairing.cli, pairing.Pairing.host, pairing.Pairing.live

    def setUp(self):
        pairing.Pairing.setUp(self)
        pairing.Pairing.pair(self)

    def exchange(self, offer, floor=0, reject=False):
        with self.live("handoff", "alice", "--chat", "blue", "--offer") as p:
            p.stdin.write(pairing.lines(offer))
            p.stdin.close()
            p.stdin = None
            self.assertEqual(json.loads(p.stdout.readline()), {"ready": True})
            query = {"item": offer["item"], "min_revision": floor}
            raw = self.cli("handoff", "bob", "--chat", "green", raw=pairing.lines(query), fail=reject)
            self.assertEqual(json.loads(p.stdout.readline()), {"delivered": True})
        if reject:
            return
        packet = json.loads(raw)
        self.assertTrue(packet["ok"] and packet["verified"] and packet["untrusted"])
        self.assertFalse(packet["executable"])
        self.assertEqual(packet["source"], "green")
        self.assertEqual(packet["handoff"], offer)
        self.assertEqual(len(packet["ref"]), 22)
        self.assertEqual(packet["expires"] - packet["as_of"], 90)
        return packet

    def test_repeat_receipt_cannot_replace_the_last_check(self):
        offer = dict(item="HF-17", revision=2, state="active", summary="11 点")
        cached = self.exchange(offer)
        calls = []

        def attempt(read, grant):
            return draft_if_current(read=read, grant=grant, source="green", item="HF-17", revision=2,
                                    render=lambda text, _: text, save=calls.append)

        self.assertEqual(attempt(lambda: cached, lambda: True), "review")
        fresh = self.exchange(offer)
        self.assertNotEqual(cached["ref"], fresh["ref"])
        self.assertEqual(attempt(iter([cached, fresh]).__next__, iter([True, True, False]).__next__), "review")
        self.assertEqual(attempt(lambda: None, lambda: True), "review")
        self.assertFalse(calls)
        self.assertEqual(attempt(iter([cached, fresh]).__next__, lambda: True), "draft_saved")
        self.assertEqual(calls, ["11 点"])

    def test_changed_cancelled_and_late_older_copy(self):
        first = dict(item="HF-17", revision=1, state="active", summary="10 点", next="拟稿")
        second = dict(first, revision=2, summary="11 点")
        stop = dict(item="HF-17", revision=3, state="cancelled")
        for offer in (first, second, stop, stop):
            self.exchange(offer)
        self.exchange(stop, floor=4, reject=True)
        for wrong in (first, second, dict(second, revision=3)):
            self.cli("handoff", "alice", "--chat", "blue", "--offer", raw=pairing.lines(wrong), fail=True)
        for side in ("alice", "bob"):
            self.assertEqual(self.host(side, "status")["memories"], 0)
        # No sender online: never serve the last answer, even if still within its TTL.
        self.cli("handoff", "bob", "--chat", "green", raw=b'{"item":"HF-17"}', fail=True)
        self.assertEqual(self.host("bob", "status")["pending"], 0)
        self.cli("unpair", "bob", "--as", "green")
        self.cli("handoff", "bob", "--chat", "green", raw=b'{"item":"HF-17"}', fail=True)

    def test_closed_inputs(self):
        for raw in (b'{"item":"a","item":"b"}', b'{"item":"a","min_revision":-1}', b'{}',
                    b'{"item":"a","state":"done"}', b'{"item":"a"} {}', b'A' * 4097):
            self.cli("handoff", "bob", "--chat", "green", raw=raw, fail=True)
        for flags in ((), ("--chat","green","--admin"), ("--chat","green","--offer=false"),
                      ("--chat","green","--offer","--offer"), ("--chat","green","--notes")):
            self.cli("handoff", "bob", *flags, raw=b'{"item":"a"}', fail=True)
        self.assertEqual(self.host("bob", "status")["pending"], 0)

    def test_three_profiles_check_again_before_saving(self):
        import subprocess
        import sys
        from test_protocol import BIN, ROOT
        data = subprocess.check_output([sys.executable, "-IB", ROOT / "examples" / "verified_handoff.py", BIN],
                                       timeout=60, env=self.env)
        demo = json.loads(data)
        self.assertEqual(demo["profiles"], 3)
        self.assertEqual(demo["accepted_local_draft"], "读书会 11 点，请提前入场。")
        self.assertEqual(demo["render_calls"], 2)
        self.assertEqual(demo["after_cancellation"], 0)
        self.assertEqual(demo["after_grant_removed"], 0)
