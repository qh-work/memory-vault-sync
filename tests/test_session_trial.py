"""Replay the public first-run example without executing shell text from a guide."""

import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_compact import lines
from test_protocol import BIN, ROOT


class SessionTrial(unittest.TestCase):
    def test_client_examples_start_the_same_temporary_server(self):
        data = json.loads((ROOT / ".well-known/agent-memory.json").read_bytes())
        args = data["host_examples"]["temporary_mcp_args"]
        self.assertEqual(args, ["mcp", "--session"])
        guide = (ROOT / "docs/QUICKSTART.md").read_text(encoding="utf-8")
        command, = (shlex.split(line) for line in guide.splitlines() if line.startswith("codex mcp add "))
        self.assertEqual(command[:6], ["codex", "mcp", "add", "memory-vault", "--", "/absolute/path/to/vault"])
        self.assertEqual(command[6:], args)
        section = guide.split("### Codex and VS Code", 1)[1].split("\n### ", 1)[0]
        configs = [json.loads(block.split("```", 1)[0]) for block in section.split("```json\n")[1:]]
        editor, = (block for block in configs if "servers" in block)
        copilot, = (block for block in configs if "mcpServers" in block)
        server = {"type": "stdio", "command": command[5], "args": args}
        self.assertEqual(editor, {"servers": {"memoryVault": server}})
        self.assertEqual(copilot, {"mcpServers": {"memoryVault": {
            **server, "tools": ["recall", "remember"]}}})

    def test_discovery_and_quickstarts(self):
        data = json.loads((ROOT / ".well-known" / "agent-memory.json").read_bytes())
        trial = data["session_trial"]
        self.assertEqual(trial["args"], ["agent", "--session"])
        self.assertEqual(trial["args"], data["host_examples"]["temporary_notes_args"])
        self.assertEqual(trial["transport"], "stdio-json-lines")
        first, restart = trial["processes"]
        self.assertEqual(restart["requests"], [first["requests"][-1]])
        self.assertEqual(restart["expect_fields"][0]["hits"], [])

        for guide in ("README.md", "docs/QUICKSTART.md"):
            text = (ROOT / guide).read_text(encoding="utf-8")
            text = text.replace("\\\n", "")
            commands = [shlex.split(row) for row in text.splitlines() if row.endswith("| ./vault agent --session")]
            for command, process in zip(commands, trial["processes"], strict=True):
                self.assertEqual(command[:2], ["printf", r"%s\n"])
                self.assertEqual(command[-4:], ["|", "./vault", "agent", "--session"])
                self.assertEqual([json.loads(arg) for arg in command[2:-4]], process["requests"])

        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
            env.update(HOME=home, USERPROFILE=home, TMPDIR=home, TMP=home, TEMP=home)
            for process in trial["processes"]:
                output = subprocess.check_output([Path(BIN).resolve(), "agent", "--session"],
                                                 input=lines(*process["requests"]), cwd=home, env=env, timeout=15)
                replies = [json.loads(row) for row in output.splitlines()]
                self.assertEqual(len(replies), len(process["requests"]))
                for reply, expected in zip(replies, process["expect_fields"], strict=True):
                    self.assertIs(reply["ok"], True)
                    self.assertEqual({key: reply[key] for key in expected}, expected)
                self.assertFalse(list(Path(home).iterdir()))
