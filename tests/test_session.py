"""Exercise temporary notes through two real transports, without a user profile."""

import json
import os
import signal
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from test_compact import lines
from test_protocol import BIN, ROOT


class Session(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exe = Path(BIN).resolve()
        # No HOME, USERPROFILE or inherited application settings.
        self.env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
        self.env.update(TMPDIR=temp.name, TMP=temp.name, TEMP=temp.name)

    def tearDown(self):
        self.assertFalse(list(self.root.iterdir()), "session left files behind")

    def test_discovery_needs_no_home_or_profile(self):
        raw = subprocess.check_output([self.exe, "capabilities"], input=b"", env=self.env,
                                      cwd=self.root, timeout=15)
        self.assertLessEqual(len(raw), 1024)
        caps = json.loads(raw)
        data = json.loads((ROOT / ".well-known" / "agent-memory.json").read_bytes())
        self.assertEqual((caps["version"], caps["protocol"]), (data["version"], data["protocol"]))
        self.assertEqual(caps["default_tools"], data["agent"]["default_tools"])
        self.assertEqual(caps["mcp_stdio"], data["mcp_stdio"])
        self.assertEqual(caps["mcp_stdio"]["per_request"], "2026-07-28")
        self.assertEqual(caps["offline_named_notes"], data["offline_named_notes"])
        self.assertTrue(caps["offline_named_notes"]["multiple_clients"])
        self.assertEqual(caps["offline_named_notes"]["conditional_edit"],
                         {"read": "--for-edit", "write": "--if-rev", "create": "new", "exact_topic": True})
        for field in ("v", "agent_send", "memory_hints", "reply_by_ref", "auto_execute", "signed_answer"):
            self.assertEqual(caps["work"][field], data["agent"]["work"][field])
        for field, value in caps["session"].items():
            self.assertEqual(value, data["agent"]["presets"]["--session"][field])
        self.assertFalse(caps["security"]["automatic_downgrade"] or caps["mail"]["auto_import"])
        self.assertTrue(caps["mail"]["mixed_notes_requires_bridge"])
        for name in ("mail", "session", "offline_named_notes", "work", "mcp_stdio", "security"):
            raw = subprocess.check_output([self.exe, "capabilities", name], input=b"", env=self.env,
                                          cwd=self.root, timeout=15)
            self.assertLessEqual(len(raw), 512)
            section = json.loads(raw)
            if name == "mail":
                self.assertEqual(section.pop("paired_jsonl_wait_ms_max"), data["agent"]["paired_jsonl_wait_ms_max"])
                self.assertIs(section.pop("starts_model_turn"), False)
            self.assertEqual(section, caps[name])
        for args in ([""], ["version"], ["unknown"], ["mail", "work"], ["--profile", "home"]):
            failed = subprocess.run([self.exe, "capabilities", *args], input=b"", env=self.env,
                                    cwd=self.root, capture_output=True, timeout=15)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, b"")

    def invoke(self, mode, *flags, raw=b"", reject=False):
        proc = subprocess.run([self.exe, mode, "--session", *flags], env=self.env, cwd=self.root,
                              input=raw, capture_output=True, timeout=15)
        if reject:
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(proc.stdout)
            self.assertEqual(proc.stderr.strip(), b"vault: invalid")
            return
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(proc.stderr)
        if mode == "agent":
            self.assertTrue(all(len(row) <= 1024 for row in proc.stdout.splitlines()))
        return [json.loads(row) for row in proc.stdout.splitlines()]

    def test_agent_live_isolation_and_exit(self):
        query = {"recall": "样品"}
        with subprocess.Popen([self.exe, "agent", "--session"], cwd=self.root, env=self.env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            # Bound readline even on platforms without select on pipes.
            watchdog = threading.Timer(30, first.kill)
            watchdog.start()
            try:
                first.stdin.write(lines({"remember": "蓝色样品"}))
                first.stdin.flush()
                self.assertEqual(json.loads(first.stdout.readline(1025)),
                                 {"ok": True, "saved": True, "scope": "session", "untrusted": True})
                empty, _, read = self.invoke("agent", raw=lines(query, {"remember": "绿色样品"}, query))
                self.assertEqual(empty["hits"], [])
                self.assertEqual(read["hits"], [{"from": "session", "text": "绿色样品"}])
                self.assertFalse(list(self.root.iterdir()))
                out, err = first.communicate(lines(query), timeout=10)
                self.assertEqual(first.returncode, 0, err)
                self.assertEqual(json.loads(out)["hits"], [{"from": "session", "text": "蓝色样品"}])
            finally:
                watchdog.cancel()
                watchdog.join()
                if first.poll() is None:
                    first.kill()
        self.assertEqual(self.invoke("agent", raw=lines(query))[0]["hits"], [])

    @unittest.skipUnless(os.name == "posix", "requires POSIX signals")
    def test_session_interrupt_without_stdin_eof(self):
        initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25"}}
        for mode, request in (("agent", {"remember": "synthetic"}), ("mcp", initialize)):
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(mode=mode, signal=sig.name), subprocess.Popen(
                        [self.exe, mode, "--session"], cwd=self.root, env=self.env,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                    watchdog = threading.Timer(15, proc.kill)
                    watchdog.start()
                    try:
                        proc.stdin.write(lines(request))
                        proc.stdin.flush()
                        ready = json.loads(proc.stdout.readline(4096))
                        if mode == "agent":
                            self.assertTrue(ready["saved"])
                        else:
                            self.assertIn("capabilities", ready["result"])
                        # Keep stdin open. Only the signal should end the idle session.
                        proc.send_signal(sig)
                        self.assertEqual(proc.wait(timeout=5), 0)
                    finally:
                        watchdog.cancel()
                        watchdog.join()
                        if proc.poll() is None:
                            try:
                                proc.communicate(timeout=2)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait()

    def test_agent_update_and_limits(self):
        calls = [{"remember": "样品周一到", "topic": "Atlas", "aka": "旧别名"},
                 {"remember": "样品周五到", "topic": "atlas", "aka": "Arrival"},
                 {"recall": "旧别名"}, {"recall": "arrival"}]
        calls += [{"remember": "样品" + "文" * 200 + str(i)} for i in range(15)]
        calls += [{"remember": "overflow"}, {"recall": "样品"}, {"send": "x"}, {"receive": True},
                  {"remember": "bad", "request": "persistent-id"}]
        first, update, old, current, *filled, full, read, send, receive, bad = self.invoke("agent", raw=lines(*calls))
        self.assertTrue(first["saved"] and update["saved"])
        self.assertEqual(old["hits"], [])
        self.assertEqual(current["hits"][0]["text"], "样品周五到")
        self.assertEqual(len(filled), 15)
        self.assertTrue(all(r["saved"] for r in filled))
        self.assertEqual(full["error"], "capacity")
        self.assertTrue(read["ambiguous"] and read["partial"] and read["untrusted"])
        self.assertEqual(len(read["hits"]), 2)
        self.assertTrue(all(h["truncated"] and h["check"] for h in read["hits"]))
        self.assertEqual([r["error"] for r in (send, receive, bad)], ["unauthorized", "unauthorized", "invalid"])

    def test_mcp_tools_and_restart(self):
        start = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-11-25"}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"}]

        def call(n, op, **args):
            return {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": op, "arguments": args}}

        def payload(row):
            self.assertFalse(row["result"]["isError"])
            return json.loads(row["result"]["content"][0]["text"])

        find = call(4, "recall", query="arrival")
        replies = self.invoke("mcp", raw=lines(
            *start, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            call(3, "remember", text="样品周五到", topic="Atlas", aka="Arrival"), find,
            call(5, "remember", text="bad", request="persistent-id"), call(6, "send", text="x")))
        tools = {t["name"]: set(t["inputSchema"]["properties"]) for t in replies[1]["result"]["tools"]}
        self.assertEqual(tools, {"recall": {"query"}, "remember": {"text", "topic", "aka"}})
        self.assertEqual(payload(replies[2])["scope"], "session")
        read = payload(replies[3])
        self.assertTrue(read["untrusted"])
        self.assertEqual(read["hits"], [{"from": "session", "topic": "Atlas", "text": "样品周五到"}])
        self.assertTrue(replies[4]["result"]["isError"])
        self.assertIn("error", replies[5])
        self.assertEqual(payload(self.invoke("mcp", raw=lines(*start, find))[1])["hits"], [])

    def test_session_rejects_mixed_flags(self):
        # A valid home makes sure missing configuration cannot mask an accepted flag.
        self.env.update(HOME=str(self.root), USERPROFILE=str(self.root))
        for mode in ("agent", "mcp"):
            for flags in (("--profile", "trial", "--notes"), ("--state", "trial", "--key-file", "key"),
                          ("--chat", "blue"), ("--inbox", "blue"), ("--network",), ("--listen", "127.0.0.1:0"),
                          ("--allow", "recall"), ("--bridge-notes",), ("--brief",), ("--admin",),
                          ("--notes",), ("--session",), ("--session=false",)):
                with self.subTest(mode=mode, flags=flags):
                    self.invoke(mode, *flags, reject=True)

    def test_other_commands_reject_session(self):
        for mode in ("init", "remember", "recall", "send", "receive", "invite", "pair", "unpair",
                     "run", "serve", "backup", "restore", "help", "version", "capabilities", "demo", "verify-answer"):
            with self.subTest(mode=mode):
                self.invoke(mode, reject=True)
