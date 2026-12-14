"""MCP 2026-07-28 clients can invoke tools on the first frame of any process."""

import json
import unittest
from itertools import count

import test_overlap


PREFIX = "io.modelcontextprotocol/"
VERSION = PREFIX + "protocolVersion"
CAPS = PREFIX + "clientCapabilities"
FORMAT = "2026-07-28"
META = {VERSION: FORMAT, CAPS: {}}


class PerRequest(unittest.TestCase):
    live = test_overlap.Overlap.live
    exchange = test_overlap.Overlap.exchange
    mcp_writer = test_overlap.Overlap.mcp_writer

    def setUp(self):
        test_overlap.Overlap.setUp(self)
        self.ids = count(100)

    def rpc(self, client, method, meta=META, *, error=None, **params):
        rid = "q" + str(next(self.ids))
        if meta is not None:
            params["_meta"] = meta
        got = self.exchange(client, {"jsonrpc": "2.0", "method": method, "id": rid, "params": params})
        self.assertEqual((got["jsonrpc"], got["id"]), ("2.0", rid))
        if error is not None:
            self.assertNotIn("result", got)
            self.assertEqual(got["error"]["code"], error)
            return got["error"]
        r = got["result"]
        self.assertEqual(r["resultType"], "complete")
        self.assertEqual(r["_meta"][PREFIX + "serverInfo"]["name"], "memory-vault")
        if method == "tools/call":
            self.assertNotIn("ttlMs", r)
            payload = json.loads(r["content"][0]["text"])
            self.assertEqual(r["isError"], not payload["ok"])
            return payload
        self.assertEqual((r["cacheScope"], r["ttlMs"]), ("private", 0))
        return r

    def tool(self, client, name, **args):
        return self.rpc(client, "tools/call", name=name, arguments=args)

    def test_optional_discovery_required_metadata_and_fixed_grants(self):
        with self.live("mcp", "one", "--notes") as client:
            tools = self.rpc(client, "tools/list")["tools"]
            self.assertEqual([t["name"] for t in tools], ["recall", "remember"])
            self.assertIn("if_rev", tools[1]["inputSchema"]["properties"])
            info = self.rpc(client, "server/discover")
            self.assertEqual(info["supportedVersions"], [FORMAT])
            self.assertEqual(info["capabilities"], {"tools": {}})
            for bad in (None, {}, {CAPS: {}}, {VERSION: FORMAT}, {**META, CAPS: []},
                        {**META, CAPS: None}, {**META, VERSION: 2},
                        {**META, PREFIX + "clientInfo": {"name": "missing"}}):
                self.rpc(client, "tools/list", bad, error=-32602)
            for method in ("server/discover", "tools/list", "tools/call"):
                bad = self.rpc(client, method, {**META, VERSION: "2099-01-01"}, error=-32022)
                self.assertEqual(bad["data"], {"requested": "2099-01-01", "supported": [FORMAT]})
            self.rpc(client, "tools/list", cursor="unknown", error=-32602)
            self.rpc(client, "ping", error=-32601)
            self.rpc(client, "run", error=-32601)
            for bad in (None, [], 1, ""):
                self.rpc(client, "tools/call", name="remember", arguments=bad, error=-32602)
            for name in ("send", "trust", "forget", "answer", "receive"):
                self.rpc(client, "tools/call", name=name, arguments={}, error=-32602)
            self.assertEqual(self.rpc(client, "tools/list")["tools"], tools)
        with self.live("mcp", "one") as reader:
            claim = {**META, CAPS: {"admin": True, "send": {}},
                     PREFIX + "clientInfo": {"name": "operator", "version": "1"}}
            self.assertEqual([t["name"] for t in self.rpc(reader, "tools/list", claim)["tools"]], ["recall"])
            self.rpc(reader, "tools/call", claim, name="remember", arguments={"text": "x"}, error=-32602)
        with self.live("mcp", "one", "--allow", "remember") as writer:
            tool, = self.rpc(writer, "tools/list")["tools"]
            self.assertEqual(set(tool["inputSchema"]["properties"]), {"text", "aka"})
            self.assertFalse(self.tool(writer, "remember", text="x", topic="a", if_rev="A"*22)["ok"])

    def test_revisions_survive_process_boundaries_and_block_stale_changes(self):
        change = {"text": "Atlas C14", "topic": "atlas"}
        with self.live("mcp", "one", "--notes") as first:
            start = self.tool(first, "remember", topic="Atlas", text="Atlas B12")["rev"]
            self.assertRegex(start, r"^[a-zA-Z0-9_-]{22}$")
            self.assertNotIn("rev", self.tool(first, "remember", text="Unlabelled"))
        with self.live("mcp", "one", "--notes") as writer, self.live("mcp", "one", "--notes") as other:
            hit, = self.tool(other, "recall", query="atlas")["hits"]
            self.assertEqual(hit["rev"], start)
            for malformed in ("", " ", start[:-1], start + "=", "/"*22, None, 0):
                self.assertEqual(self.tool(writer, "remember", **change, if_rev=malformed)["error"], "invalid")
            self.assertFalse(self.tool(writer, "remember", text="x", if_rev=start)["ok"])
            self.assertEqual(self.tool(writer, "remember", topic="else", text="x", if_rev=start)["error"], "conflict")
            now = self.tool(writer, "remember", **change, if_rev=start)["rev"]
            self.assertNotEqual(now, start)
            for params in ({}, {"if_rev": start}):
                failed = self.tool(other, "remember", text="stale", topic="atlas", **params)
                self.assertEqual(failed["error"], "conflict")
                self.assertIn("if_rev", failed["next"])
                self.assertNotIn(now, str(failed))
            current, = self.tool(other, "recall", query="atlas")["hits"]
            self.assertEqual((current["text"], current["rev"]), ("Atlas C14", now))
            again = self.tool(other, "remember", topic="atlas", text="Atlas B12", if_rev=now)["rev"]
            self.assertNotIn(again, [start, now])
            self.assertEqual(self.tool(writer, "remember", **change, if_rev=start)["error"], "conflict")
            with self.live("mcp", "one") as reader:
                item, = self.tool(reader, "recall", query="atlas")["hits"]
                self.assertNotIn("rev", item)
                self.assertEqual(item["text"], "Atlas B12")

    def test_new_and_old_requests_do_not_prime_each_other(self):
        with self.live("mcp", "one", "--notes") as client:
            legacy = self.mcp_writer(client)
            args = {"text": "Atlas B12", "topic": "atlas"}
            self.tool(client, "remember", **args)
            self.tool(client, "recall", query="Atlas")
            self.assertEqual(legacy("remember", **args)["error"], "conflict")
            legacy("recall", query="Atlas")
            self.assertEqual(self.tool(client, "remember", **args)["error"], "conflict")
            self.assertEqual(legacy("remember", **args, if_rev="A"*22)["error"], "invalid")
            self.assertTrue(legacy("remember", text="Atlas C14", topic="atlas")["saved"])
            self.rpc(client, "tools/call", {CAPS: {}}, name="remember", arguments=args, error=-32602)
            self.assertEqual(self.tool(client, "recall", query="Atlas")["hits"][0]["text"], "Atlas C14")

    def test_brief_retired_alias_never_returns_a_revision(self):
        with self.live("mcp", "one", "--notes") as writer:
            old = self.tool(writer, "remember", text="展厅 B12", topic="展厅", aka="风铃展")
            current = self.tool(writer, "remember", text="展厅 C14", topic="展厅", if_rev=old["rev"])
        with self.live("mcp", "one", "--notes", "--brief") as client:
            self.assertEqual(self.tool(client, "recall", query="风铃展"),
                             {"ok": True, "untrusted": True, "status": "review"})
            self.assertEqual(self.tool(client, "recall", query="展厅")["rev"], current["rev"])

    def test_revision_only_on_visible_complete_hits(self):
        with self.live("mcp", "one", "--notes") as writer:
            self.tool(writer, "remember", topic="long", text="Atlas " + "x"*180)
            hit, = self.tool(writer, "recall", query="long")["hits"]
            self.assertTrue(hit["truncated"])
            self.assertNotIn("rev", hit)
            initial = self.tool(writer, "remember", topic="short", text="Mica B12")
        with self.live("mcp", "one", "--notes", "--brief") as client:
            brief = self.tool(client, "recall", query="long")
            self.assertEqual(brief["status"], "review")
            self.assertNotIn("rev", brief)
            brief = self.tool(client, "recall", query="short")
            self.assertEqual((brief["status"], brief["topic"], brief["rev"]), ("evidence", "short", initial["rev"]))
