"""Two outbound-only peers, two authorized relays and one temporary outage.

Run python3 examples/two_relay.py ./vault with Python 3.10+ and a trusted binary.
Only the relays listen, both on loopback. The operator owns all four test IDs.
"""

import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from vault import Vault


def check(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def authorize(a, b, alice, bob, relays):
    # Multi-relay delivery uses explicit operator grants. An invitation selects one relay.
    via = []
    for identity, relay in relays:
        card = relay.call("card")
        for peer in (a, b):
            peer.call("trust", expected=identity, card=card, allow={"relay": True})
        relay.call("lane", **{"from": alice, "to": bob, "until": int(time.time()) + 3600,
                              "items": 4, "bytes": 65536})
        via.append(identity)
    left, right = a.call("card"), b.call("card")
    check(not left["endpoints"] and not right["endpoints"], "unexpected direct route")
    a.call("trust", expected=bob, card=right, allow={"send": True}, via=via, replicas=2)
    b.call("trust", expected=alice, card=left, allow={"receive": True}, via=via)


def store(sender, job, *relays):
    result = sender.call("retry", id=job["id"])
    check(result["state"] == "stored" and not result.get("receipt"), "expected storage only")
    check(sorted(result["copies"]) == sorted(relays), "wrong relay copies")
    return result


def saved(sender, job, alice):
    # The sender verifies both signatures. Check which packet and peers the receipt names.
    result = sender.call("retry", id=job["id"])
    receipt = result.get("receipt") or {}
    check(result["state"] == "saved" and receipt.get("signature") and receipt["id"] == job["id"]
          and receipt["from"] == alice and receipt["to"] == job["to"], "missing or wrong receipt")
    return result


def poll(receiver, *, received, duplicates, failures):
    report = receiver.call("sync")
    check(report["mailboxes"] == 2 and not report["interrupted"], "incomplete mailbox poll")
    check((report["received"], report["duplicates"], report["failures"])
          == (received, duplicates, failures), "unexpected delivery counts")
    return report


def run(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        a, b, r1, r2 = [(binary, root / name, root / "keys" / (name + ".key"))
                        for name in ("a", "b", "r1", "r2")]
        alice, bob, primary, backup = (Vault.init(*peer) for peer in (a, b, r1, r2))
        one = dict(request="sample-01", to=bob, text="First parcel", ttl=900)
        two = dict(request="sample-02", to=bob, text="Second parcel", ttl=900)

        with Vault(*r2, admin=True, listen="127.0.0.1:0") as live:
            with Vault(*a, admin=True, network=True) as sender:
                with Vault(*r1, admin=True, listen="127.0.0.1:0") as other:
                    address, = other.call("card")["endpoints"]
                    with Vault(*b, admin=True) as receiver:
                        authorize(sender, receiver, alice, bob, [(primary, other), (backup, live)])

                    # B is offline. Submitting the same request twice creates one job.
                    first = sender.call("send", **one)
                    check(first["state"] == "queued" and sender.call("send", **one) == first,
                          "repeated request created a new job")
                    both = store(sender, first, primary, backup)

                # Only the second relay is running. One mailbox poll should fail.
                with Vault(*b, network=True) as receiver:
                    outage = poll(receiver, received=1, duplicates=0, failures=1)
                    item, = receiver.call("receive")
                    check(item["id"] == first["id"] and item["text"] == one["text"], "wrong parcel")
                ack1 = saved(sender, first, alice)
                second = sender.call("send", **two)
                check(second["state"] == "queued" and second["id"] != first["id"], "missing second job")
                single = store(sender, second, backup)

            # Restart the first relay at its original address. Retry the unfinished job.
            with (Vault(*r1, admin=True, listen=address) as restored,
                  Vault(*a, send=True, network=True) as sender):
                check(restored.call("status")["relay_entries"] == 1, "lost the first copy")
                check(sender.call("send", **two) == single, "lost sender progress on restart")
                repaired = store(sender, second, primary, backup)
                with Vault(*b, network=True) as receiver:
                    # One late copy of parcel one, plus two copies of parcel two.
                    recovery = poll(receiver, received=1, duplicates=2, failures=0)
                    poll(receiver, received=0, duplicates=0, failures=0)
                    mail = receiver.call("receive")
                    expected = {first["id"]: one["text"], second["id"]: two["text"]}
                    check(receiver.call("status")["inbox"] == len(mail) == 2 and
                          {m["id"]: m["text"] for m in mail} == expected,
                          "missing or duplicated inbox item")
                ack2 = saved(sender, second, alice)
                check(sender.call("progress", id=first["id"]) == ack1, "first receipt changed")
                check(sender.call("status")["pending"] == 0, "unfinished delivery")

        return {"first": [first["state"], both["state"], ack1["state"]],
                "second": [second["state"], single["state"], repaired["state"], ack2["state"]],
                "first_copies": len(both["copies"]),
                "second_copies": [len(single["copies"]), len(repaired["copies"])],
                "signed_receipts": len({ack1["receipt"]["id"], ack2["receipt"]["id"]}),
                "outage_poll_failures": outage["failures"], "duplicate_copies": recovery["duplicates"],
                "inbox_items": len(mail), "duplicate_inbox_items": len(mail) - len(expected)}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1] if len(sys.argv) > 1 else "vault")))
