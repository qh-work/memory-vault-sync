"""Read named local sources again just before a handoff. Never send or approve."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import NamedTuple


class Note(NamedTuple):
    text: str
    rev: str | None  # Host metadata. Missing on a change that needs review.


def exact(query, key):
    """query starts recall --for-edit in the workspace selected by the host."""
    reply = query(key)
    if reply["ok"] is not True or reply["partial"] is not False or reply["untrusted"] is not True:
        raise ValueError("incomplete result")
    if reply["hits"] == []:
        return None
    hit, = reply["hits"]
    if (hit["from"] != "local" or hit["topic"].lower() != key.lower()
            or not isinstance(hit["text"], str) or not hit["text"].strip()
            or hit.get("truncated") or hit.get("conflict")):
        raise ValueError("unexpected source")
    rev = hit.get("rev")
    if rev is not None and not re.fullmatch(r"[A-Za-z0-9_-]{22}", rev):
        raise ValueError("invalid revision")
    return Note(hit["text"], None if hit.get("check") else rev)


def handoff(receipt, seen, query):
    """Only the host supplies required source IDs and the notes actually shown.

    On any error keep the draft. A successful check still needs review of
    the actual deliverable. Sequential reads do not make an atomic snapshot.
    """
    if not receipt or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", k) for k in receipt):
        raise ValueError("bad receipt")
    if len({k.lower() for k in receipt}) != len(receipt):
        raise ValueError("duplicate source")
    problems = {"missing": [], "unread": [], "changed": sorted(set(seen) - set(receipt)), "review": []}
    for key in receipt:
        current = exact(query, key)
        if current is None:
            problems["missing"].append(key)
            continue
        if key not in seen:
            problems["unread"].append(key)
        elif current != seen[key]:
            problems["changed"].append(key)
        if current.rev is None:
            problems["review"].append(key)
    return {k: v for k, v in problems.items() if v} or {"ready_for_review": list(receipt)}


def demo(vault, home):
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
    env.update(HOME=home, USERPROFILE=home, TMPDIR=home, TMP=home, TEMP=home)

    def run(op, text, *flags):
        raw = subprocess.check_output([vault, op, "--profile", "screening", *flags],
                                      cwd=home, env=env, input=text.encode(), timeout=15)
        return json.loads(raw)

    # Only the fixture producer writes. The editor receives a read-only query.
    def seed(key, text, rev="new"):
        if not rev:
            raise ValueError("missing precondition")
        reply = run("remember", text, "--topic", key, "--if-rev=" + rev)
        if reply["ok"] is not True or reply["saved"] is not True:
            raise ValueError("fixture write failed")

    def query(key):
        return run("recall", key, "--for-edit")

    a, b = ("A-1", "A-2"), ("B-1",)
    seed("A-1", "片单 A 第七章用第一版，末行不动。")
    seed("B-1", "片单 B 第七章仍用第一版。")
    seed("A-20", "这张制作单提到了 A-2。")
    seen_a = {"A-1": exact(query, "A-1")}
    yield handoff(a, seen_a, query)

    seed("A-2", "仅片单 A 第七章改用第二版，末行照旧，另附修改说明。")
    yield handoff(a, seen_a, query)
    seen_a["A-2"] = exact(query, "A-2")
    yield handoff(a, seen_a, query)

    seen_b = {"B-1": exact(query, "B-1")}
    yield handoff(b, seen_b, query)
    seed("B-1", "片单 B 第七章用第一版，另附校样。", seen_b["B-1"].rev)
    yield handoff(b, seen_b, query)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB examples/check_sources.py PATH_TO_VERIFIED_VAULT")
    try:
        with tempfile.TemporaryDirectory() as home:
            for row in demo(Path(sys.argv[1]).resolve(strict=True), home):
                print(json.dumps(row))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit("Could not verify the sources. Keep the draft.")
