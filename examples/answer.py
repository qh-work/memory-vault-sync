"""Two reports total 38. Only one belongs to this run. Loopback, no accounts."""

import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from agreement import Host, check

RULE = "report/sum-v1"


def demo_reports(binary):
    binary = Path(binary).resolve()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        reader, writer = (Host(stack, binary, Path(tmp), name) for name in ("reader", "writer"))
        for local, remote in ((reader, writer), (writer, reader)):
            local.call("trust", expected=remote.id, card=remote.call("card"),
                       allow={"send": True, "receive": True})

        # The reader pins context before any reply. Use unique run IDs in a real job.
        expected = {}
        inputs = {"old": [18, 20], "current": [8, 10, 20]}
        for run_id, values in inputs.items():
            question = f"Sum for {run_id} {values}?"
            packet = reader.deliver(writer, text=question, work={"v": 1, "kind": "request"})
            expected[run_id] = {"from": writer.id, "to": reader.id, "reply_to": packet,
                                "question": question, "rule": RULE, "max_age": 90}

        old, current = writer.call("receive")
        for request, task, report in ((current, "current", "current"), (old, "old", "old"),
                                      (current, "current", "old")):
            # The third reply deliberately signs the old report under a live question.
            check(request["from"] == reader.id and request["work"] == {"v": 1, "kind": "request"}
                  and request["text"] == expected[task]["question"], "unexpected question")
            now = int(time.time())
            deadline = min(now + 300, request["expires"])
            check(deadline >= now + 60, "request too close to expiry")
            args = dict(request=secrets.token_hex(16), to=reader.id, reply_to=request["id"],
                        question=request["text"], rule=RULE, as_of=now, expires=deadline,
                        statement=f"run={report} total={sum(inputs[report])}")
            job = writer.call("answer", **args)
            check(writer.call("answer", **args)["id"] == job["id"], "retry changed identity")
            check(writer.call("retry", id=job["id"])["state"] == "saved", "delivery failed")

        replies = reader.call("receive")
        check(len(replies) == 3 and replies == reader.call("receive"), "read-back mismatch")
    return expected, inputs, replies


def run(binary):
    binary = Path(binary).resolve()
    expected, inputs, replies = demo_reports(binary)

    # Both profiles and their private keys are gone. Only the recipient's own
    # expectations and a private copy of each answer are needed below.
    def verify(proof, task):
        wire = json.dumps({"answer": proof, "expected": expected[task]}).encode()
        proc = subprocess.run([binary, "verify-answer"], input=wire, capture_output=True, timeout=10)
        if proc.returncode:
            check(not proc.stdout and proc.stderr.strip() == b"vault: unauthorized", "verification failed")
            return None
        data = json.loads(proc.stdout)
        check(data["ok"] is True and data["executable"] is False and data["untrusted"] is True,
              "unexpected verification result")
        return data["statement"]

    def inspect(proof):
        statement = verify(proof, "current")
        if statement is None:
            # A generic authentication failure alone cannot identify the cause.
            check(verify(proof, "old") == "run=old total=38", "unknown or invalid reply")
            return "wrong_request"
        fields = re.fullmatch(r"run=(old|current) total=([0-9]{1,9})", statement)
        check(fields and int(fields[2]) == sum(inputs["current"]), "unexpected total")
        return "matches" if fields[1] == "current" else "wrong_run"

    outcomes = [inspect(item["answer"]) for item in replies]
    check(outcomes == ["matches", "wrong_request", "wrong_run"], "unsafe report selection")
    return {"total": sum(inputs["current"]), "checks": outcomes, "executable": False}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 examples/answer.py ./vault")
    print(json.dumps(run(sys.argv[1])))
