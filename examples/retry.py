"""python3 -B examples/retry.py ./vault  (Python 3.10+, loopback only)."""

import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

from portable import call, check, host, pair


def run(binary):
    binary = Path(shutil.which(binary) or binary).resolve()
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
        env.update(HOME=home, USERPROFILE=home, TMPDIR=home, TMP=home, TEMP=home)
        pair(binary, env)
        # In production, save a unique key and the approved arguments before dispatch.
        key, text = "event-0001", "How many blue mugs?"

        def send(event=key, body=text, drop_result=False):
            cmd = [binary, "send", "--profile", "buyer", "--chat", "stock",
                   "--intent", "request", "--request", event]
            proc = sp.run(cmd, env=env, input=body.encode(), timeout=15, check=drop_result,
                          stdout=sp.DEVNULL if drop_result else sp.PIPE, stderr=sp.PIPE)
            if not drop_result:
                reply = json.loads(proc.stdout)
                check(reply["ok"] is (proc.returncode == 0), "unexpected command status")
                return reply

        with host([binary, "agent", "--profile", "stock", "--inbox", "buyer"], env) as reader:
            def inbox():
                page = call(reader, receive=True)
                # The first preview can contain at most two items. Check for overflow.
                if "next" in page:
                    check(not call(reader, receive=True, after=page["next"])["messages"], "extra delivery")
                return page["messages"]

            check(not inbox(), "expected an empty inbox")
            send(drop_result=True)  # A normal exit, with no usable result for the caller.
            initial = inbox()
            check(len(initial) == 1, "first message missing")
            recovered = send()  # New processes, same profile and request key.
            check(recovered["state"] == "saved" and send() == recovered, "retry changed result")
            after_retry = inbox()
            check(after_retry == initial, "retry changed inbox")
            changed = send(body="How many red mugs?")
            check(not changed["ok"] and changed["error"] == "conflict", "changed request accepted")
            check(inbox() == initial, "conflict changed inbox")
            other = send(event="event-0002")
            final = inbox()
            check(other["state"] == "saved" and other["ref"] != recovered["ref"], "expected new request")
            check(final[:1] == initial and [m["text"] for m in final] == [text, text]
                  and final[0]["ref"] != final[1]["ref"], "expected two distinct requests")
            return {"after_retry": len(after_retry), "changed_input": changed["error"],
                    "after_new_request": len(final), "retry_state": recovered["state"]}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1] if len(sys.argv) > 1 else "vault")))
