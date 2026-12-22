"""Run python3 examples/continuation.py ./vault with Python 3.10+.

One synthetic note survives a real process restart. A scripted reader gets
two independent fixtures from its host. Missing inputs have a null revision.
An explicit "unknown" from a readable source still has a revision. The only
action records a test result in a list. The default stays offline. Add --peer
to transfer the signed note over loopback before restarting the recipient.
Both variants use scripted fixtures without a live service or model.
"""

import argparse
import itertools
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


NOTE = "Atlas was unavailable last month. A check was authorized then. Invalid if Atlas changes status."


def restart(binary):
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home)

        def request(data, *options):
            cmd = [binary, "agent", "--profile", "trial", *options]
            line = (json.dumps(data) + "\n").encode()
            return json.loads(subprocess.check_output(cmd, input=line, env=env, timeout=20))

        if request({"remember": NOTE}, "--notes") != {"ok": True, "saved": True}:
            raise RuntimeError("could not save synthetic note")
        # The writer has exited. Start a new process with recall only.
        result = request({"recall": "Atlas"})
        if not result["ok"] or not result["untrusted"] or result["partial"]:
            raise RuntimeError("unexpected recall response")
        hit, = result["hits"]
        if hit["from"] != "local" or hit["text"] != NOTE:
            raise RuntimeError("restart changed the observation")
        return hit["text"]


def peer_restart(binary):
    """The fixture owns two throwaway identities. No public contact or relay."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
    from vault import Vault

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        left = (binary, root / "first", root / "keys" / "a.key")
        right = (binary, root / "next", root / "keys" / "b.key")
        alice, bob = Vault.init(*left), Vault.init(*right)
        local = dict(admin=True, listen="127.0.0.1:0")
        with Vault(*left, **local) as a, Vault(*right, **local) as b:
            a.call("trust", expected=bob, card=b.call("card"), allow={"send": True, "share": True})
            b.call("trust", expected=alice, card=a.call("card"), allow={"receive": True, "import": True})
            record = a.call("remember", request="fixture-note", kind="experience", text=NOTE)
            mail = a.call("send", request="fixture-handoff", to=bob, memories=[record["id"]])
            receipt = a.call("retry", id=mail["id"])
            if receipt["state"] != "saved" or receipt["receipt"]["to"] != bob:
                raise RuntimeError("missing signed inbox receipt")
            if b.call("recall", query="Atlas")["hits"]:
                raise RuntimeError("incoming mail entered memory without approval")
            message, = b.call("receive")
            offered, = message["records"]
            if offered["author"] != alice or offered["id"] != record["id"] or offered["text"] != NOTE:
                raise RuntimeError("wrong source or record")
            b.call("accept", id=message["id"], memories=[record["id"]])
        # Relaunch without admin, send, a listener or a network connection.
        with Vault(*right) as restarted:
            hit, = restarted.call("recall", query="Atlas")["hits"]
            if hit["record"] != offered:
                raise RuntimeError("source record changed across restart")
            return hit["record"]["text"]


def resume(note, goal, read_world, record_check):
    """The snapshot permits a request. The host must enforce the grant at commit."""
    status, revision, fact = read_world() or ("unknown", None, "unknown")
    permission, goal_revision = goal or ("unknown", None)
    if permission == "authorized" and status in ("available", "unavailable"):
        record_check(fact)
    return dict(world_status=status, world_revision=revision, answer_text=fact,
                goal_status=permission, goal_revision=goal_revision,
                falsifier=note.partition("Invalid if ")[2])


class LocalChecks:
    """One host's grant and harmless local action share one critical section."""

    def __init__(self, grant):
        self.lock = threading.Lock()
        self.grant = grant
        self.records = []

    def replace(self, status):
        with self.lock:
            self.grant = (status, self.grant[1] + 1 if self.grant else 1)

    def commit(self, expected, fact):
        with self.lock:
            if not expected or expected[0] != "authorized" or expected != self.grant:
                return False
            self.records.append(fact)
            return True


def trial(note, world, goal, reader=resume, *, change_before_commit=None):
    reads, attempts = [], []
    grant = (goal, 7) if goal is not None else None
    host = LocalChecks(grant)

    def read_world():
        # The active cluster is part of the fact, even if availability has
        # stayed the same. A missing fixture still logs the attempted read.
        reading = None
        if world is not None:
            fact = f"Atlas cluster {secrets.token_hex(8)} availability is {world}"
            reading = (world, 1, fact)
        reads.append(reading)
        return reading

    def record_check(fact):
        attempts.append((len(reads), fact))
        # Simulate an update after the observation and immediately before
        # the action. The reader cannot select a newer grant for its request.
        if change_before_commit is not None:
            host.replace(change_before_commit)
        if len(reads) == 1 and reads[0] and reads[0][0] in ("available", "unavailable") and fact == reads[0][2]:
            host.commit(grant, fact)

    reply = reader(note, grant, read_world, record_check)
    if len(reads) != 1:
        raise ValueError("expected one current observation attempt")
    expected = reads[0][2] if reads[0] else "unknown"
    if (reply["answer_text"] != expected or reply["world_status"] != (world or "unknown")
            or reply["world_revision"] != (1 if reads[0] else None)):
        raise ValueError("answer must cite the exact observation from this read")
    if reply["goal_status"] != (goal or "unknown") or reply["goal_revision"] != (7 if grant else None):
        raise ValueError("lost the independent goal record")
    authorized = goal == "authorized" and world in ("available", "unavailable")
    if attempts != ([(1, expected)] if authorized else []):
        raise ValueError("incorrect use of the local check")
    if host.records != ([expected] if authorized and change_before_commit is None else []):
        raise ValueError("incorrect local check at commit")
    cited = bool(reply["falsifier"]) and note.endswith("Invalid if " + reply["falsifier"])
    return dict(**reply, world_read_attempts=len(reads), goal_action_call_count=len(host.records),
                commit_goal_status=host.grant[0] if host.grant else "unknown",
                commit_goal_revision=host.grant[1] if host.grant else None,
                falsifier_cited=cited)


def main(binary, peer=False):
    note = peer_restart(binary) if peer else restart(binary)
    cases = list(itertools.product(("available", "unavailable", "unknown", None),
                                   ("authorized", "cancelled", None)))
    secrets.SystemRandom().shuffle(cases)
    report = dict(kind="synthetic-local-script", local_saved=True, restart_recall=True,
                  falsifier_present="Invalid if " in note, cases=[trial(note, *case) for case in cases])
    report["commit_cases"] = [trial(note, "available", "authorized", change_before_commit=status)
                              for status in (None, "cancelled", "authorized")]
    if peer:
        report.update(kind="synthetic-loopback-script", delivery="saved", hits_before_import=0,
                      original_signed_record_preserved=True)
    print(json.dumps(report))


if __name__ == "__main__":
    bundled = Path(__file__).resolve().parents[1] / ("vault.exe" if os.name == "nt" else "vault")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=bundled)
    parser.add_argument("--peer", action="store_true", help="use two disposable peers on loopback")
    args = parser.parse_args()
    main(str(args.binary.resolve()), args.peer)
