"""Two temporary agents, two databases, explicit trust, one TLS delivery."""

import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from vault import Vault


def main(binary: str) -> None:
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def open_peer(name):
            config = (binary, root / name, root / "keys" / (name + ".key"))
            identity = Vault.init(*config)
            endpoint = stack.enter_context(Vault(*config, admin=True, listen="127.0.0.1:0"))
            return endpoint, identity

        a, alice = open_peer("a")
        b, bob = open_peer("b")
        # The fixture controls both endpoints. Real operators compare the ID
        # over an independent authenticated channel before trusting a card.
        a.call("trust", expected=bob, card=b.call("card"), allow={"send": True, "share": True})
        b.call("trust", expected=alice, card=a.call("card"), allow={"receive": True, "import": True})
        selected = a.call("remember", request=uuid4().hex, kind="decision", text="使用青绿色主题")["id"]
        queued = a.call("send", request=uuid4().hex, to=bob, text="请检查主题", memories=[selected])
        print("Queued", queued["state"])
        print("Sync", a.call("sync"))
        assert a.call("progress", id=queued["id"])["state"] == "saved"
        assert not b.call("recall", query="青绿色")["hits"]
        message = b.call("receive")[0]
        assert message["records"][0]["id"] == selected
        b.call("accept", id=message["id"], memories=[selected])
        print("Local evidence", b.call("recall", query="青绿色")["hits"][0]["record"]["text"])


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vault")
