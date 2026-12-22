"""A handoff with an independent last check. Python 3.10+, no packages.

Uses temporary homes and direct loopback only. These scripts represent hosts,
not language models. The only side effect in the example is a disposable
local draft. No credentials, real mail, existing profiles or outside services.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path


def require(condition):
    if not condition:
        raise RuntimeError("Unconfirmed handoff; leave the draft untouched.")


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from vault_handoff import allow_draft, draft_if_current


class Trial:
    """The fixture knows the IDs it created. Each profile is in a separate home."""
    def __init__(self, binary, folder, names=("owner", "editor", "reviewer")):
        self.binary = str(Path(binary).resolve(strict=True))
        self.homes, self.ids = {}, {}
        for name in names:
            home = Path(folder) / name
            home.mkdir(mode=0o700)
            env = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "WINDIR")}
            self.homes[name] = dict(env, HOME=str(home), USERPROFILE=str(home),
                                    TMPDIR=str(home), TEMP=str(home), TMP=str(home))
            self.ids[name] = self.single(name, "init")["id"]

    def command(self, op, *flags):
        return [self.binary, op, "--profile", "trial", *flags]

    def single(self, name, op, *flags, data=None, read=None):
        proc = subprocess.run(self.command(op, *flags), input=data, stdin=read,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35,
                              env=self.homes[name])
        require(proc.returncode == 0)
        return json.loads(proc.stdout)

    @contextmanager
    def process(self, name, op, *flags):
        with subprocess.Popen(self.command(op, *flags), env=self.homes[name],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            timer = threading.Timer(40, p.kill)
            timer.start()
            try:
                yield p
                require(p.wait(timeout=7) == 0)
            finally:
                timer.cancel()
                timer.join()
                if p.poll() is None:
                    p.kill()

    def pair(self, a, b):
        with self.process(a, "invite", "--as", b, "--expect", self.ids[b]) as issuer:
            # The one-use invitation passes through the pipe, not a model or a log.
            reply = self.single(b, "pair", "--as", a, "--expect", self.ids[a], read=issuer.stdout)
            require(reply["id"] == self.ids[a] and json.loads(issuer.stdout.readline())["id"] == self.ids[b])

    def transfer(self, a, b, snapshot, minimum=1):
        query = {"item": snapshot["item"], "min_revision": minimum}
        with self.process(a, "handoff", "--chat", b, "--offer") as writer:
            writer.stdin.write(wire(snapshot))
            writer.stdin.close()
            require(json.loads(writer.stdout.readline()) == {"ready": True})
            checked = self.single(b, "handoff", "--chat", a, data=wire(query))
            require(json.loads(writer.stdout.readline()) == {"delivered": True})
        require(checked["source"] == a and checked["verified"] is True and
                checked["handoff"] == snapshot and checked["executable"] is False)
        return checked


def demo(binary):
    with tempfile.TemporaryDirectory() as folder:
        peers = Trial(binary, folder)
        for a, b in (("owner", "editor"), ("editor", "reviewer"), ("owner", "reviewer")):
            peers.pair(a, b)
        item = "HF-17"
        first = dict(item=item, revision=1, state="active", summary="读书会 10 点", next="拟提醒草稿")
        changed = dict(first, revision=2, summary="读书会 11 点")
        peers.transfer("owner", "editor", first)
        updated = peers.transfer("owner", "editor", changed, minimum=2)
        draft = updated["handoff"]["summary"] + "，请提前入场。"
        proposal = dict(item="draft-17", revision=1, state="active", summary=draft)
        copy = peers.transfer("editor", "reviewer", proposal)
        calls, renders = [], []
        cancelled = dict(item=item, revision=3, state="cancelled")

        def draft_for(sequence, granted):
            def render(summary, _):
                renders.append("called")
                text = copy["handoff"]["summary"]
                return text if text == summary + "，请提前入场。" else ""

            snapshots = iter(sequence)
            return draft_if_current(
                read=lambda: peers.transfer("owner", "reviewer", next(snapshots), minimum=2),
                grant=lambda: granted, render=render, save=calls.append, source="owner",
                item=item, revision=2)

        require(draft_for([changed, changed], True) == "draft_saved")
        require(calls == ["读书会 11 点，请提前入场。"])
        prior_count = len(calls)
        require(draft_for([], False) == "review")
        after_revocation = len(calls) - prior_count
        require(draft_for([changed, cancelled], True) == "review")
        require(draft_for([cancelled], True) == "review")
        require(len(calls) == 1 and len(renders) == 2)
        # A previous receipt and a live signature do not make the old draft current.
        final = peers.transfer("owner", "editor", cancelled)
        require("next" not in final["handoff"] and "summary" not in final["handoff"])
        return {"profiles": 3, "accepted_local_draft": calls[0], "after_grant_removed": after_revocation,
                "after_cancellation": len(calls)-1, "render_calls": len(renders), "last_state": final["handoff"]["state"], "external_sends": 0}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("python3 -IB examples/verified_handoff.py PATH_TO_VAULT")
    print(json.dumps(demo(sys.argv[1]), ensure_ascii=False))
