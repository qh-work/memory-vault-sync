"""One approved report in a private A2A 1.0 Task. Python 3.10+, no SDK required."""

import json
import subprocess
import sys
from base64 import b64decode, b64encode
from pathlib import Path

LIMIT = 64 * 1024  # This example's Task limit.
NUMBERS = {"v", "as_of", "expires"}
STRINGS = {"from", "to", "reply_to", "question_sha256", "rule", "statement", "signature"}


def _encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _decode(wire):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate member")
        return obj

    if not isinstance(wire, bytes) or len(wire) > LIMIT:
        raise ValueError("expected bounded JSON bytes")
    return json.loads(wire.decode("utf-8"), object_pairs_hook=unique)


def _artifact(raw):
    proof = _decode(raw)
    if (len(raw) > LIMIT // 2 or not isinstance(proof, dict) or set(proof) != NUMBERS | STRINGS
            or any(type(proof[k]) is not int for k in NUMBERS) or proof["v"] != 1
            or any(not isinstance(proof[k], str) for k in STRINGS)):
        raise ValueError("expected a single v1 answer")
    part = {"mediaType": "application/json", "raw": b64encode(raw).decode("ascii")}
    return {"artifactId": "answer-v1", "parts": [part]}


def answer_artifact(approved_answer):
    """Export only the locally approved notice['answer']. Base64 does not hide its contents."""
    return _artifact(_encode(approved_answer))


def _task(task_id, artifact, context_id=None):
    task = {"id": task_id, "status": {"state": "TASK_STATE_COMPLETED"}, "artifacts": [artifact]}
    if context_id is not None:
        task["contextId"] = context_id
    return task


def _verify(binary, raw, expected):
    # Only call with a single parsed JSON object. Preserve the exact proof bytes.
    wire = b'{"answer":' + raw + b',"expected":' + _encode(expected) + b'}'
    proc = subprocess.run([Path(binary).resolve(), "verify-answer"], input=wire, capture_output=True, timeout=10)
    if proc.returncode:
        rejected = {b"vault: invalid", b"vault: undated", b"vault: expired", b"vault: unauthorized"}
        if proc.stdout or proc.returncode != 1 or proc.stderr.strip() not in rejected:
            raise RuntimeError("unexpected verifier failure")
        return None
    result = _decode(proc.stdout)
    if (result["ok"] is not True or result["executable"] is not False
            or result["untrusted"] is not True or result["authority"] != "untrusted_evidence_only"):
        raise RuntimeError("unexpected verification result")
    return result


def verify_task(binary, task_json, *, task_id, expected, context_id=None):
    """Check one complete Task against recipient-owned pins. Rejected data returns None."""
    if not isinstance(task_id, str) or not task_id:
        raise ValueError("missing local task ID")
    if context_id is not None and (not isinstance(context_id, str) or not context_id):
        raise ValueError("invalid local context ID")
    try:
        task = _decode(task_json)
        status = task["status"]
        if isinstance(status, dict) and "timestamp" in status:
            stamp = status.pop("timestamp")  # SDK completion time has no bearing on signed as_of.
            if not isinstance(stamp, str) or not 0 < len(stamp) <= 64:
                return None
        raw = b64decode(task["artifacts"][0]["parts"][0]["raw"], validate=True)
        # Require exactly one agreed artifact and part. No URLs, history or extra fields.
        if task != _task(task_id, _artifact(raw), context_id):
            return None
    except (KeyError, TypeError, IndexError, ValueError, RecursionError):
        return None
    return _verify(binary, raw, expected)


def _read_report(binary, wire, task_id, local, values):
    result = verify_task(binary, wire, task_id=task_id, expected=local)
    if not result or result["statement"] != f"run=current total={sum(values)}":
        raise RuntimeError("wrong report")
    return {"total": sum(values), "artifacts": 1, "untrusted": result["untrusted"],
            "executable": result["executable"]}


def run(binary):
    from concurrent.futures import ProcessPoolExecutor
    from multiprocessing import get_context
    from answer import demo_reports

    task_id = "current-report"  # A real host pins its own task before requesting the report.
    expected, inputs, replies = demo_reports(binary)  # Temporary profiles have closed.
    local = expected["current"]
    wanted = f"run=current total={sum(inputs['current'])}"
    approved = []
    for notice in replies:
        proof = notice["answer"]
        checked = _verify(binary, _encode(proof), local)
        if checked and checked["statement"] == wanted:
            approved.append(proof)
    if len(approved) != 1:
        raise RuntimeError("no unique current report")

    wire = _encode(_task(task_id, answer_artifact(approved[0])))
    # One owner controls both demo processes. Pass the original pins separately from the Task.
    with ProcessPoolExecutor(1, mp_context=get_context("spawn")) as reader:
        return reader.submit(_read_report, binary, wire, task_id, local, inputs["current"]).result()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 examples/a2a_answer.py ./vault")
    print(json.dumps(run(sys.argv[1])))
