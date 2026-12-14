"""Check the one-artifact example with genuine, disposable signed reports."""
import json
import subprocess
import sys
import unittest
from base64 import b64decode, b64encode

from test_protocol import BIN, ROOT

sys.path.insert(0, str(ROOT / "examples"))
from a2a_answer import answer_artifact, verify_task
from answer import demo_reports


class PrivateReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        records, _, notices = demo_reports(BIN)
        cls.pin = records["current"]
        cls.old = records["old"]
        # Test cases only. The example checks the actual signatures before selecting a report.
        cls.proof, = [n["answer"] for n in notices if n["answer"]["statement"] == "run=current total=38"]
        cls.wrong_run, = [n["answer"] for n in notices if n["answer"]["reply_to"] == cls.pin["reply_to"]
                          and n["answer"] != cls.proof]

    def setUp(self):
        self.task = {"id": "t", "contextId": "c", "artifacts": [answer_artifact(self.proof)],
                     "status": {"state": "TASK_STATE_COMPLETED", "timestamp": "2000-01-01T00:00:00Z"}}
        self.options = {"task_id": "t", "context_id": "c", "expected": self.pin}

    def read(self, **changes):
        return verify_task(BIN, json.dumps({**self.task, **changes}).encode(), **self.options)

    def test_private_export(self):
        part, = self.task["artifacts"][0]["parts"]
        self.assertEqual(set(part), {"mediaType", "raw"})
        self.assertEqual(part["mediaType"], "application/json")
        raw = b64decode(part["raw"], validate=True)
        self.assertTrue(json.loads(raw) == self.proof and self.pin["question"].encode() not in raw)
        for unsafe in ({"answer": self.proof}, dict(self.proof, expected=self.pin),
                       dict(self.proof, statement=self.pin), dict(self.proof, as_of=True)):
            with self.assertRaises(ValueError):
                answer_artifact(unsafe)

    def test_binding_and_meaning(self):
        result = self.read()
        self.assertEqual(result["statement"], "run=current total=38")
        self.assertIs(result["untrusted"], True)
        self.assertIs(result["executable"], False)
        self.assertEqual(result["authority"], "untrusted_evidence_only")
        other = self.read(artifacts=[answer_artifact(self.wrong_run)])
        self.assertEqual(other["statement"], "run=old total=38")
        changed = dict(self.proof, statement="run=current total=39")
        self.assertIsNone(self.read(artifacts=[answer_artifact(changed)]))
        for field in ("reply_to", "question"):
            self.options["expected"] = dict(self.pin, **{field: self.old[field]})
            self.assertIsNone(self.read())

    def test_task_must_be_unambiguous(self):
        items = self.task["artifacts"]
        self.assertIsNone(self.read(artifacts=[dict(items[0], artifactId="other")]))
        self.assertIsNone(self.read(artifacts=[dict(items[0], name="answer-v1", artifactId="other")]))
        self.assertIsNone(self.read(status={"state": "TASK_STATE_COMPLETED", "timestamp": None}))
        for change in ({"id": "other"}, {"contextId": "other"}, {"history": []}, {"expected": self.pin},
                       {"status": {"state": "TASK_STATE_WORKING"}}, {"artifacts": items * 2}):
            self.assertIsNone(self.read(**change))
        wire = json.dumps(self.task).encode()
        for bad in (wire.replace(b'"id":', b'"id":"prior","id":'), wire + b" " * 65536,
                    wire.replace(b'"raw":', b'"url":'), wire.replace(b'"raw":', b'"text":')):
            self.assertIsNone(verify_task(BIN, bad, **self.options))
        # Even a completed task with a timestamp cannot supply a missing signed observation.
        missing = dict(self.proof)
        del missing["as_of"]
        for raw in (json.dumps(missing).encode(), b'{"v":1,' + json.dumps(self.proof).encode()[1:]):
            items[0]["parts"][0]["raw"] = b64encode(raw).decode()
            self.assertIsNone(self.read())

    def test_demo_discloses_only_summary(self):
        script = ROOT / "examples/a2a_answer.py"
        out = subprocess.check_output([sys.executable, "-B", "-Werror", script, BIN], timeout=60)
        self.assertEqual(json.loads(out), {"total": 38, "artifacts": 1, "untrusted": True, "executable": False})
