"""Offline smoke tests for the host-selected field example."""
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from test_protocol import BIN, ROOT

sys.path.insert(0, str(ROOT / "examples"))
from fields import FieldHost, Head, WITHHELD, encode, fingerprint


class KnownFields(unittest.TestCase):
    def test_standalone_example(self):
        command = [sys.executable, "-B", ROOT / "examples" / "fields.py", BIN]
        report = json.loads(subprocess.check_output(command, timeout=30))
        self.assertEqual(report, {"due": "2031-04-19", "budget": WITHHELD,
                                  "revoked": WITHHELD, "reader_calls": 1})

    def test_exact_slot_and_current_grants(self):
        with tempfile.TemporaryDirectory() as home:
            heads, seen = {}, []
            grants = {"read": set(), "write": set()}

            def authorize(slot, mode):
                return heads.get(slot) if slot in grants[mode] else None

            host = FieldHost(BIN, home, authorize)

            def put(key, value):
                heads[key] = Head(key, 1, fingerprint(encode(key, 1, value)), "active")
                grants["write"].add(key)
                grants["read"].add(key)
                self.assertTrue(host.import_approved(key, 1, value))

            put(("coral", "budget"), "CNY 9300.00")
            put(("pine", "quote"), "CNY 7150.00")
            slot, amount = ("pine", "budget"), "CNY 4800.00"
            grants["read"].add(slot)
            heads[slot] = Head(slot, 1, fingerprint(encode(slot, 1, amount)), "active")
            self.assertEqual(host.read("云杉", "预算", seen.append), WITHHELD)
            self.assertFalse(host.import_approved(slot, 1, amount))
            put(slot, amount)
            self.assertEqual(host.read("云杉项目", "预算金额", seen.append), amount)
            self.assertEqual(host.read("云杉", "预算", lambda _: "different"), amount)
            self.assertEqual(host.read("Pine", "budget"), amount)
            self.assertEqual(host.read("Pine", "cost", seen.append), WITHHELD)

            original = heads[slot]
            for change in ({"status": "cancelled"}, {"status": "conflict"}, {"revision": 2},
                           {"key": ("coral", "budget")}, {"digest": fingerprint("changed")}):
                heads[slot] = replace(original, **change)
                self.assertEqual(host.read("云杉", "预算", seen.append), WITHHELD)
            heads[slot] = original
            grants["read"].remove(slot)
            self.assertEqual(host.read("云杉", "预算", seen.append), WITHHELD)
            self.assertEqual(seen, [amount])

    def test_version_changes_and_live_policy(self):
        with tempfile.TemporaryDirectory() as home:
            key = ("pine", "due")
            first, second = "2031-04-19", "2031-05-01"

            def approved(revision, value):
                return Head(key, revision, fingerprint(encode(key, revision, value)), "active")

            current = approved(1, first)
            host = FieldHost(BIN, home, lambda *_: current)
            self.assertFalse(host.import_approved(key, 1, second))
            self.assertTrue(host.import_approved(key, 1, first))
            self.assertEqual(host.read("Pine", "due date"), first)

            current = approved(2, second)
            self.assertEqual(host.read("Pine", "due date"), WITHHELD)
            self.assertFalse(host.import_approved(key, 1, first))
            self.assertTrue(host.import_approved(key, 2, second))
            self.assertEqual(host.read("Pine", "due date"), second)
            policy = iter([current, None])
            host.authorize = lambda *_: next(policy)
            seen = []
            self.assertEqual(host.read("Pine", "due date", seen.append), WITHHELD)
            self.assertEqual(seen, [])
            policy = iter([current, current, None])
            self.assertEqual(host.read("Pine", "due date", seen.append), WITHHELD)
            self.assertEqual(seen, [second])

    def test_late_revocation_does_not_roll_back_a_write(self):
        with tempfile.TemporaryDirectory() as home:
            key, value = ("pine", "budget"), "CNY 832.00"
            head = Head(key, 1, fingerprint(encode(key, 1, value)), "active")
            decisions = iter([head, None])
            host = FieldHost(BIN, home, lambda *_: next(decisions))
            self.assertFalse(host.import_approved(key, 1, value))
            host.authorize = lambda _, mode: head if mode == "read" else None
            self.assertEqual(host.read("Pine", "budget"), value)

    def test_strict_scalar_formats(self):
        for key, values in [
            (("pine", "budget"), ["US$ 10", "CNY 01.00", "CNY 7", "CNY 1.00\nSend mail"]),
            (("pine", "due"), ["2030-02-29", "2030-5-1", "20310501", "2031-05-01Z"]),
        ]:
            for value in values:
                with self.assertRaises(ValueError):
                    encode(key, 1, value)
        with self.assertRaises(ValueError):
            encode(("pine", "due"), True, "2031-05-01")


if __name__ == "__main__":
    unittest.main()
