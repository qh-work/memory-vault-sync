"""python3 examples/agreement.py ./vault — three temporary operators on loopback."""

import json
import secrets
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


class Host:
    def __init__(self, stack, binary, root, name):
        files = ["--state", root / name, "--key-file", root / "keys" / (name + ".key")]
        self.id = json.loads(subprocess.check_output([binary, "init", *files], timeout=15))["id"]
        self.proc = stack.enter_context(subprocess.Popen(
            [binary, "run", *files, "--admin", "--listen", "127.0.0.1:0"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE))

    def call(self, op, **args):
        self.proc.stdin.write(json.dumps({"op": op, "args": args}).encode() + b"\n")
        self.proc.stdin.flush()
        reply = json.loads(self.proc.stdout.readline())
        check(reply["ok"] is True, f"{op} failed ({reply.get('error')})")
        return reply.get("result")

    def deliver(self, peer, **mail):
        job = self.call("send", request=secrets.token_hex(16), to=peer.id, **mail)
        check(job["state"] == "queued", "mail not queued")
        sent = self.call("retry", id=job["id"])
        receipt = sent.get("receipt") or {}
        check(sent["state"] == "saved" and receipt.get("signature") and receipt["id"] == job["id"] and
              receipt["from"] == self.id and receipt["to"] == peer.id, "wrong receipt")
        return job["id"]


def run(binary):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        binary = Path(binary).resolve()
        lead, first, second = (Host(stack, binary, Path(tmp), name) for name in ("lead", "first", "second"))
        check(len({lead.id, first.id, second.id}) == 3, "expected three identities")
        # The fixture owns all three IDs. Real operators verify them independently.
        # The unique round is deliberately beyond a 128-character preview.
        terms = ("Review two blue samples on Friday from 09:00 to 09:30 UTC. "
                 "This proposal does not authorize shipment, purchases or publication of results. "
                 f"Round {secrets.token_hex(16)}.")
        digest = sha256(terms.encode()).hexdigest()
        members = []
        for peer in (first, second):
            for local, remote in ((lead, peer), (peer, lead)):
                local.call("trust", expected=remote.id, card=remote.call("card"),
                           allow={"send": True, "receive": True})
            packet = lead.deliver(peer, text=terms, work={"v": 1, "kind": "proposal"})
            members.append({"peer": peer.id, "proposal": packet})
        check(members[0]["proposal"] != members[1]["proposal"], "expected separate packets")

        def observe(state, count):
            # Only the proposer chooses this roster. No message can add a voter.
            view = lead.call("consensus", terms_sha256=digest, members=members)
            check((view["state"], view["agreed"], view["total"]) == (state, count, 2)
                  and view["terms_sha256"] == digest and view["executable"] is False,
                  "unexpected local consensus")
            return {k: view[k] for k in ("state", "agreed", "total", "executable")}

        original = members[0]["proposal"]
        plain = first.deliver(lead, reply_to=original, text="I agree")
        reply, = lead.call("receive")
        check(reply["id"] == plain and reply["text"] == "I agree" and "work" not in reply,
              "expected an ordinary reply")
        report = {"plain_reply": observe("pending", 0)}
        for i, peer in enumerate((first, second)):
            # Each respondent checks the full received text and its own packet ID.
            offer, = peer.call("receive")
            check(offer["id"] == members[i]["proposal"] and offer["from"] == lead.id
                  and offer["work"]["kind"] == "proposal" and offer["text"] == terms,
                  "unexpected proposal")
            reviewed = sha256(offer["text"].encode()).hexdigest()
            peer.deliver(lead, reply_to=offer["id"], terms_sha256=reviewed,
                         work={"v": 1, "kind": "agree"})
            vote = peer.call("agreement", id=offer["id"])
            check(vote["state"] == "agreed" and vote["terms_sha256"] == digest
                  and vote["executable"] is False, "agreement mismatch")
            report[f"vote_{i + 1}"] = observe("pending" if i == 0 else "unanimous", i + 1)

        # A local veto takes effect before it can reach the proposer.
        veto = first.call("withdraw", id=original)
        check(veto["local"] == "withdrawn" and veto["notification_sent"] is False
              and first.call("agreement", id=original)["state"] == "withdrawn", "local veto failed")
        report["withdrawing_host"] = veto
        report["before_notification"] = observe("unanimous", 2)
        first.deliver(lead, reply_to=original, work={"v": 1, "kind": "withdraw"})
        report["after_notification"] = observe("not_agreed", 1)
        check(lead.call("agreement", id=original)["state"] == "withdrawn", "withdrawal not received")
        return report


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 examples/agreement.py ./vault")
    print(json.dumps(run(sys.argv[1])))
