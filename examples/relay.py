"""A disposable relay, two outbound-only peers, and a signed inbox receipt.

Run with Python 3.10+ and a trusted binary. All sockets stay on loopback.
Only this test operator handles setup. Real operators verify IDs independently.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from vault import Vault


def check(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def command(peer, op, *args):
    binary, state, key = peer
    return [binary, op, "--state", state, "--key-file", key, *args]


def pair(a, b, alice, bob, relay):
    # The private invitation goes straight into the other host's standard input.
    invite = command(a, "invite", "--as", "blue", "--expect", bob, "--via", relay)
    accept = command(b, "pair", "--as", "green", "--expect", alice, "--via", relay)
    with subprocess.Popen(invite, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as issuer:
        try:
            accepted = subprocess.check_output(accept, stdin=issuer.stdout, timeout=20)
            confirmation, _ = issuer.communicate(timeout=10)
            check(issuer.returncode == 0 and json.loads(confirmation)["id"] == bob, "issuer failed")
            check(json.loads(accepted)["id"] == alice, "responder failed")
        finally:
            if issuer.poll() is None:
                issuer.kill()


def run(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        a, b, bridge = [(binary, root / name, root / "keys" / (name + ".key"))
                        for name in ("a", "b", "bridge")]
        alice, bob, relay = (Vault.init(*peer) for peer in (a, b, bridge))
        message, request = "Sample delivered to bay 7", "delivery-17"

        with Vault(*bridge, admin=True, listen="127.0.0.1:0") as server:
            card = server.call("card")
            # Trust just the relay. The invitation will create the text grants.
            for peer in (a, b):
                with Vault(*peer, admin=True) as host:
                    host.call("trust", expected=relay, card=card, allow={"relay": True})
            for src, dst in ((alice, bob), (bob, alice)):
                server.call("lane", **{"from": src, "to": dst, "until": int(time.time()) + 172800,
                                       "items": 16, "bytes": 65536})
            pair(a, b, alice, bob, relay)

            # B is offline. The relay can confirm storage only.
            send = command(a, "send", "--chat", "blue", "--request", request)
            before = json.loads(subprocess.check_output(send, input=message.encode(), timeout=10))
            check(before["state"] == "stored", "expected temporary storage")

        # Restart with the original address and state. Only the relay listens.
        with Vault(*bridge, admin=True, listen=card["endpoints"][0]) as server:
            check(server.call("status")["relay_entries"] >= 1, "lost stored mail")
            receive = command(b, "receive", "--chat", "green")
            page = json.loads(subprocess.check_output(receive, timeout=10))
            check(page["messages"] == [{"from": "green", "text": message}], "unexpected delivery")

            # Same key, text and recipient select the existing job. Ask immediately
            # for its signed receipt without waiting for the scheduled retry.
            with Vault(*a, send=True, network=True) as host:
                job = host.call("send", request=request, to=bob, text=message)
                after = host.call("retry", id=job["id"])
                check(after["state"] == "saved" and after["receipt"]["to"] == bob, "no signed receipt")
            again = json.loads(subprocess.check_output(receive, timeout=10))
            check(again["messages"] == page["messages"], "duplicate inbox entry")

        return {"before_receive": before["state"], "after_receive": after["state"],
                "relay_restarted": True, "inbox_items": len(again["messages"])}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1] if len(sys.argv) > 1 else "vault")))
