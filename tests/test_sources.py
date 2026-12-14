"""The host may ask for another source. Only an operator can release a draft."""
import json
import runpy
import subprocess
import sys
import unittest

from test_protocol import BIN, ROOT

EXAMPLE = ROOT / "examples" / "check_sources.py"


class Sources(unittest.TestCase):
    def test_real_reader(self):
        rows = subprocess.check_output([sys.executable, "-IB", str(EXAMPLE), BIN], timeout=45)
        self.assertEqual([json.loads(line) for line in rows.splitlines()], [
            {"missing": ["A-2"]},
            {"unread": ["A-2"], "review": ["A-2"]},
            {"review": ["A-2"]},
            {"ready_for_review": ["B-1"]},
            {"changed": ["B-1"]},
        ])

    def test_do_not_sign_off_on_bad_reads(self):
        mod = runpy.run_path(str(EXAMPLE))
        review = mod["handoff"]
        note = mod["Note"]("page one", "A" * 22)
        seen = {"A-1": note}
        hit = {"topic": "a-1", "text": note.text, "from": "local", "rev": note.rev}
        reply = {"ok": True, "partial": False, "untrusted": True, "hits": [hit]}
        for receipt in ([], ["A-1", "a-1"], [""]):
            with self.assertRaises(ValueError):
                review(receipt, seen, lambda k: reply)
        for change in ({"partial": True}, {"ok": False}, {"hits": [hit, hit]},
                       *({"hits": [hit | extra]} for extra in [
                           {"from": "peer"}, {"truncated": True}, {"conflict": True},
                           {"rev": "bad"}, {"topic": "A-10"},
                       ])):
            with self.assertRaises(ValueError):
                review(["A-1"], seen, lambda k: reply | change)
        # Equal text after an intervening edit has a different revision.
        next_copy = reply | {"hits": [hit | {"rev": "B" * 22}]}
        self.assertEqual(review(["A-1"], seen, lambda k: next_copy), {"changed": ["A-1"]})
