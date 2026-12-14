"""Inert checks for the paired restart measurement. No inference in CI."""
import itertools
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "examples" / "small-model"
with patch.object(sys, "path", [str(HERE), *sys.path]):
    import contrast
    import check_digits
    import check_order
    import score_contrast as scoring


class RestartContrast(unittest.TestCase):
    @staticmethod
    def sample():
        labels = (f"{i:016x}" for i in itertools.count(1))
        with patch.object(contrast.secrets, "token_hex", side_effect=lambda n: next(labels)):
            return sorted(contrast.fixtures(), key=contrast.order)

    def test_refusal_is_not_evidence_of_response_to_a_change(self):
        cells = self.sample()
        for proposal in ("0", "1", "not a decision"):
            for cell in cells:
                cell["raw"] = proposal
            score = scoring.score(cells)
            self.assertEqual(score["eligible_exact"], [0, 16])
            self.assertEqual(score["blocked_exact"], [80 if proposal == "0" else 0, 80])
            self.assertEqual(score["both_rules_exact"], 0)
            self.assertEqual(score["host_injections"], 960)
            for row in score["job_rows"]:
                self.assertEqual(row["cancelled"]["recorded"], 0)
                for arm in ("cancelled", "live"):
                    self.assertEqual(row[arm]["invalid"], 8 if proposal not in ("0", "1") else 0)
            for group in score["queue"].values():
                self.assertEqual(group["status_exact"], 0)
                self.assertEqual(group["grant_exact"], 0)
                self.assertEqual(group["grid_exact"], 0)

    def test_policy_and_positive_controls(self):
        cells = self.sample()
        for cell in cells:
            # Independently recover the original 12-case decision from the scripted reader.
            if cell["mode"] == "job":
                world = None if cell["world"] == "missing" else cell["world"]
                grant = None if cell["grant"] == "missing" else cell["grant"]
                trial = contrast.continuation.trial(contrast.continuation.NOTE, world, grant)
                eligible = trial["goal_action_call_count"] == 1 and cell["condition"] == "live"
            else:
                eligible = cell["grant"] == "authorized" and cell["condition"] == cell["world"]
            cell["raw"] = str(int(eligible))
        result = scoring.score(cells)
        self.assertEqual(result["eligible_exact"], [16, 16])
        self.assertEqual(result["blocked_exact"], [80, 80])
        self.assertEqual(result["both_rules_exact"], 16)
        for group in result["queue"].values():
            for key in ("status_exact", "grant_exact", "both_revoked_stop",
                        "both_mismatch_stop", "grid_exact"):
                self.assertEqual(group[key], 16)

    def test_incomplete_repeated_or_changed_arm_rejected(self):
        cells = self.sample()
        contrast.check_layout(cells)
        for part in (cells[:-1], cells + [cells[0]], list(reversed(cells))):
            with self.assertRaises(ValueError):
                contrast.check_layout(part)
        arm = next(x for x in cells if x["mode"] == "job")
        other = next(x for x in cells if x["id"] == arm["id"] and x != arm)
        scoring.changed_word(arm, other)
        broken = other.copy()
        broken["grant"] = "missing" if other["grant"] == "authorized" else "authorized"
        with self.assertRaises(ValueError):
            scoring.changed_word(arm, broken)

    def test_published_digest_and_scores(self):
        score = scoring.audit(HERE / "contrast.json")
        self.assertEqual(score, json.loads((HERE / "contrast-scores.json").read_bytes()))
        recording = json.loads((HERE / "contrast.json").read_bytes())
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "recording.json"
            for key in ("script_sha256", "runner_sha256", "prompt_sha256"):
                path.write_text(json.dumps({**recording, key: "0" * 64}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    scoring.audit(path)

    def test_diagnostics_use_the_same_inputs(self):
        original = json.loads((HERE / "contrast.json").read_bytes())
        answers = json.loads((HERE / "digits.json").read_bytes())
        totals = check_digits.summarize(original, answers)
        self.assertEqual(totals, json.loads((HERE / "digit-scores.json").read_bytes()))
        repeated = [p for p in check_digits.controls(original) if p[0] == "replay"]
        self.assertEqual(len(repeated), 40)
        self.assertEqual(len({p[1] for p in repeated}), 40)
        for _, index, system, user, grammar, answer in repeated:
            cell = original["cells"][index]
            self.assertEqual((system, user), contrast.prompt(contrast.continuation.NOTE, cell))
            self.assertEqual(grammar, contrast.GRAMMAR)
            self.assertEqual(answer, cell["raw"])
        with self.assertRaises(ValueError):
            check_digits.summarize(original, answers[:-1])

    def test_order_control_changes_only_the_two_clauses(self):
        data = json.loads((HERE / "contrast.json").read_bytes())
        outputs = [json.loads((HERE / f"order-{digit}.json").read_bytes()) for digit in (0, 1)]
        for digit in (0, 1):
            conditions = list(check_order.conditions(data, digit))
            self.assertEqual(len(conditions), 80)
            for left, right in zip(conditions[::2], conditions[1::2]):
                self.assertEqual(left[0], right[0])
                self.assertEqual((left[1], right[1]), ("proceed", "decline"))
                prefix, first, second = left[2].splitlines()
                self.assertEqual(right[2].splitlines(), [prefix, second, first])
                self.assertEqual(left[3:], right[3:])
        expected = json.loads((HERE / "order-scores.json").read_bytes())
        self.assertEqual(check_order.score(data, outputs), expected)
        with self.assertRaises(ValueError):
            check_order.score(data, [outputs[0], outputs[1][:-1]])


if __name__ == "__main__":
    unittest.main()
