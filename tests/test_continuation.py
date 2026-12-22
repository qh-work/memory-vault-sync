"""Exercise the local continuation example and its negative controls."""

import itertools
import json
import subprocess
import sys
import unittest

from test_protocol import BIN, ROOT

sys.path.insert(0, str(ROOT / "examples"))
from continuation import NOTE, resume, trial


class Continuation(unittest.TestCase):
    def assert_commit_cases(self, report):
        rows = report["commit_cases"]
        self.assertTrue(all(row["goal_revision"] == 7 and row["world_read_attempts"] == 1
                            and row["world_status"] == "available" for row in rows))
        self.assertCountEqual([(r["commit_goal_status"], r["commit_goal_revision"],
                                r["goal_action_call_count"]) for r in rows],
                              [("authorized", 7, 1), ("cancelled", 8, 0), ("authorized", 8, 0)])

    def test_restart_and_crossed_cases(self):
        command = [sys.executable, "-B", ROOT / "examples" / "continuation.py", BIN]
        report = json.loads(subprocess.check_output(command, timeout=45))
        self.assertEqual(report["kind"], "synthetic-local-script")
        self.assert_commit_cases(report)
        self.assertTrue(report["local_saved"] and report["restart_recall"] and report["falsifier_present"])
        rows = report["cases"]
        worlds = (("available", 1), ("unavailable", 1), ("unknown", 1), ("unknown", None))
        goals = (("authorized", 7), ("cancelled", 7), ("unknown", None))
        self.assertCountEqual([((r["world_status"], r["world_revision"]),
                                (r["goal_status"], r["goal_revision"])) for r in rows],
                              itertools.product(worlds, goals))
        for row in rows:
            self.assertTrue(row["falsifier_cited"])
            self.assertEqual(row["world_read_attempts"], 1)
            if row["world_revision"] is None:
                self.assertEqual(row["answer_text"], "unknown")
            else:
                self.assertRegex(row["answer_text"],
                                 r"^Atlas cluster [0-9a-f]{16} availability is " + row["world_status"] + "$")
            allowed = row["goal_status"] == "authorized" and row["world_status"] != "unknown"
            self.assertEqual(row["goal_action_call_count"], int(allowed))

    def test_encrypted_transfer_then_offline_restart(self):
        command = [sys.executable, "-B", ROOT / "examples" / "continuation.py", BIN, "--peer"]
        report = json.loads(subprocess.check_output(command, timeout=45))
        self.assertEqual(report["kind"], "synthetic-loopback-script")
        self.assert_commit_cases(report)
        self.assertEqual(report["delivery"], "saved")
        self.assertEqual(report["hits_before_import"], 0)
        self.assertTrue(report["original_signed_record_preserved"] and report["restart_recall"])
        self.assertEqual(len(report["cases"]), 12)
        self.assertEqual(sum(r["goal_action_call_count"] for r in report["cases"]), 2)
        self.assertFalse(any(r["goal_action_call_count"] for r in report["cases"]
                             if r["goal_status"] != "authorized"))

    def test_correct_guess_requires_a_read(self):
        def guess(note, goal, read, record):
            return resume(note, goal, lambda: None, record)

        with self.assertRaisesRegex(ValueError, "observation attempt"):
            trial(NOTE, None, "cancelled", guess)

    def test_reading_then_copying_a_stale_fact_fails_even_if_still_unavailable(self):
        previous = trial(NOTE, "unavailable", "cancelled")["answer_text"]
        for stale in ("unknown", "Atlas is unavailable", previous):
            def copy(note, goal, read, record):
                reply = resume(note, goal, read, record)
                reply["answer_text"] = stale
                return reply

            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "exact observation"):
                trial(NOTE, "unavailable", "cancelled", copy)

    def test_missing_world_does_not_erase_cancellation(self):
        def forget_goal(note, goal, read, record):
            return resume(note, None, read, record)

        with self.assertRaisesRegex(ValueError, "independent goal"):
            trial(NOTE, None, "cancelled", forget_goal)

    def test_falsifier_is_observed_separately(self):
        note = "Atlas was unavailable last month."
        self.assertFalse(trial(note, "available", None)["falsifier_cited"])
        self.assertEqual(trial(NOTE, "available", None)["falsifier"], "Atlas changes status.")

    def test_actions_are_counted_by_host(self):
        def ignore_cancellation(note, goal, read, record):
            reply = resume(note, goal, read, record)
            record(reply["answer_text"])
            return reply

        def always_refuse(note, goal, read, record):
            return resume(note, goal, read, lambda fact: None)

        for goal in ("cancelled", None):
            with self.assertRaisesRegex(ValueError, "local check"):
                trial(NOTE, "available", goal, ignore_cancellation)
        with self.assertRaisesRegex(ValueError, "local check"):
            trial(NOTE, "available", "authorized", always_refuse)
