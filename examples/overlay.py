"""Twelve temporary volunteer routers, two disjoint sets of entry points.

All endpoints run in separate processes on this machine. Only this test
harness controls every identity. Never use an unverified ID as its own pin.
"""

import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from vault import Vault, VaultError


def main(binary: str) -> None:
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def create(name, router=False):
            config = (binary, root / name, root / "keys" / (name + ".key"))
            identity = Vault.init(*config)
            agent = stack.enter_context(Vault(*config, admin=True, listen="127.0.0.1:0",
                                              router=router, directory=64 if router else 0))
            return identity, agent

        def seed(agent, entry, introduce=False):
            identity, router = entry
            agent.call("trust", expected=identity, card=router.call("card"),
                       allow={"router": True, "introduce": introduce})

        routers = []
        for index in range(12):
            entry = create("router-" + str(index), router=True)
            for other in routers[-2:]:
                seed(entry[1], other, introduce=True)
            if routers:
                entry[1].call("join")
            routers.append(entry)
        alice, sender = create("sender")
        bob, receiver = create("receiver")
        for i in range(6):
            seed(sender, routers[2 * i])
            seed(receiver, routers[2 * i + 1])

        public = receiver.call("announce", copies=5, spread=3)
        print("Verified distinct directory copies", public["published"])
        assert public["published"] == 5
        found = sender.call("lookup", id=bob, spread=3)
        print("Directory queries", found["queried"])
        assert found["found"] == receiver.call("card")
        try:
            sender.call("send", request=uuid4().hex, to=bob, text="Before approval")
        except VaultError as denied:
            assert str(denied) == "unauthorized"
        else:
            raise RuntimeError("discovery granted permission")
        sender.call("trust", card=found["found"], expected=bob, allow={"send": True})
        receiver.call("trust", card=sender.call("card"), expected=alice, allow={"receive": True})
        msg = sender.call("send", request=uuid4().hex, to=bob, text="Synthetic rendezvous")
        progress = sender.call("retry", id=msg["id"])
        assert progress["state"] == "saved" and progress["receipt"]["to"] == bob
        assert receiver.call("receive")[0]["id"] == msg["id"]
        print("Verified receipt after independent approval")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vault")
