"""A local decision travels between two MCP clients without a transcript."""

import asyncio
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def check(value, reason):
    if not value:
        raise RuntimeError(reason)


def env(home):
    return dict(HOME=home, USERPROFILE=home, TMPDIR=home, LANG="C.UTF-8",
                GOMAXPROCS="2", OPENAI_AGENTS_DISABLE_TRACING="1")


async def handoff(binary, node):
    from agents.mcp import MCPServerStdio

    reader = Path(__file__).resolve().with_name("reader.mjs")

    def read(home, profile, mode):
        raw = subprocess.check_output([node, reader, binary, profile, mode], cwd=home,
                                      env=dict(env(home), VAULT_TRIAL_HOME=home), timeout=20)
        return json.loads(raw)

    results = {}
    for profile in ("mcpb-notes", "readerdemo"):
        with tempfile.TemporaryDirectory() as home:
            params = dict(command=binary, args=["mcp", "--profile", profile, "--notes"],
                          env=env(home), cwd=home)
            async with MCPServerStdio(params=params, client_session_timeout_seconds=15,
                                      max_retry_attempts=0) as writer:
                tools = {t.name: t for t in await writer.list_tools()}
                check(sorted(tools) == ["recall", "remember"], "unexpected grant")
                fields = tools["remember"].input_schema["properties"]
                check("topic" in fields, "cannot target a correction")
                revision = None
                for room in ("B12", "C14"):
                    args = {"topic": "atlas", "text": "Atlas room " + room}
                    if revision is not None:
                        args["if_rev"] = revision
                    reply = await writer.call_tool("remember", args)
                    check(not reply.is_error and len(reply.content) == 1 and reply.content[0].type == "text",
                          "tool failed")
                    saved = json.loads(reply.content[0].text)
                    check(saved.get("ok") is True and saved.get("saved") is True, "write failed")
                    if "if_rev" in fields:
                        # Carry the version of this decision. Never silently
                        # substitute a newer hit after a competing edit.
                        revision = saved.get("rev")
                        check(isinstance(revision, str) and re.fullmatch(r"[\w-]{22}", revision, re.ASCII),
                              "missing topic revision")

            # Close the writer before the independent client opens this profile.
            results[profile] = read(home, profile, "notes" if profile == "mcpb-notes" else "read")
    with tempfile.TemporaryDirectory() as other:
        results["different_home"] = read(other, "mcpb-notes", "empty")
    return results


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: handoff.py /path/to/vault")
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    node = shutil.which("node")
    check(node, "Node 24 is required")
    with tempfile.TemporaryDirectory() as root:
        os.environ.clear()
        os.environ.update(env(root), PATH=os.defpath)
        print(json.dumps(asyncio.run(handoff(binary, node)), indent=2))
