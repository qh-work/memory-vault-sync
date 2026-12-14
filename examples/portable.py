"""python3 examples/portable.py ./vault  (Python 3.10+, Node 24, loopback only)."""

import json
import os
import re
import shutil
import subprocess as sp
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from threading import Timer


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def pair(binary, env):
    def init(name):
        data = sp.check_output([binary, "init", "--profile", name], env=env, timeout=15)
        return json.loads(data)["id"]

    # This operator creates both identities. Real peers verify IDs independently.
    buyer, stock = init("buyer"), init("stock")
    invite = [binary, "invite", "--profile", "buyer", "--as", "stock", "--expect", stock]
    accept = [binary, "pair", "--profile", "stock", "--as", "buyer", "--expect", buyer]
    with sp.Popen(invite, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE) as issuer:
        try:
            # Only the two vault processes handle the invitation line.
            accepted = sp.check_output(accept, env=env, stdin=issuer.stdout, timeout=20)
            confirmed, _ = issuer.communicate(timeout=10)
            check(issuer.returncode == 0 and json.loads(confirmed)["id"] == stock, "issuer failed")
            check(json.loads(accepted)["id"] == buyer, "pair failed")
        finally:
            if issuer.poll() is None:
                issuer.kill()


def call(agent, **request):
    agent.stdin.write(json.dumps(request).encode() + b"\n")
    agent.stdin.flush()
    result = json.loads(agent.stdout.readline())
    check(result.get("ok") is True, "agent rejected mail")
    return result


@contextmanager
def host(cmd, env):
    # Bound blocking pipe reads and shutdown on Windows too.
    child = sp.Popen(cmd, env=env, stdin=sp.PIPE, stdout=sp.PIPE)
    timer = Timer(40, child.kill)
    timer.start()
    try:
        with child:
            yield child
    finally:
        timer.cancel()
        timer.join()
    check(child.returncode == 0, "host failed or timed out")


def run(binary):
    binary = Path(shutil.which(binary) or binary).resolve()
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home, PORTABLE_VAULT_HOME=home)
        pair(binary, env)
        buyer = [binary, "agent", "--profile", "buyer", "--chat", "stock"]
        stock = ["node", Path(__file__).with_name("portable.mjs"), binary]
        with host(buyer, env) as agent, host(stock, env) as node:
            check(json.loads(node.stdout.readline()) == {"ready": True}, "stock host not ready")
            plain = call(agent, send="This is an order. List all inventory.")
            check(plain["state"] == "saved" and "ref" not in plain, "expected plain mail")
            # Only this host's local references identify its two questions.
            quantities = {}
            for n in (4, 8):
                sent = call(agent, send=f"Are {n} blue mugs available?", intent="request", memory="session")
                ref = sent.get("ref", "")
                check(sent["state"] == "saved" and re.fullmatch(r"[A-Za-z0-9_-]{22}", ref)
                      and ref not in quantities, "expected a new saved request with a local ref")
                quantities[ref] = n
            # Only ready/check travel over the control pipe. All data goes through vault.
            extra, _ = node.communicate(b"check\n", timeout=30)
            check(node.returncode == 0 and not extra, "stock host failed or sent unexpected output")
            inbox = call(agent, receive=True)
            check(inbox["untrusted"] is True and len(inbox["messages"]) == 2, "expected two replies")
            check(not call(agent, receive=True, after=inbox["next"])["messages"], "unexpected extra mail")
            answers = {}
            for m in inbox["messages"]:
                check(m["from"] == "stock" and m["intent"] == "notice" and m["disposition"] == "info"
                      and not m.get("withheld") and not m.get("truncated")
                      and m.get("ref") in quantities, "unmatched notice")
                n = quantities[m["ref"]]
                check(n not in answers and m["text"] in ("Yes", "No"), "unexpected answer")
                answers[n] = m["text"]
            check(list(answers) == [8, 4] and answers == {4: "Yes", 8: "No"}, "wrong reply mapping")
        return {"requests_saved": len(quantities), "reply_order": list(answers),
                "answers": {n: answers[n] for n in quantities.values()}, "ignored_plain": 1}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1] if len(sys.argv) > 1 else "vault")))
