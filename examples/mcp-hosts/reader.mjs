// Launched by handoff.py in an isolated test home.
import assert from "node:assert/strict";
import { realpathSync } from "node:fs";
import { createMCPClient } from "@ai-sdk/mcp";
import { StdioMCPTransport } from "@ai-sdk/mcp/mcp-stdio";

const [command, profile, mode] = process.argv.slice(2);
const home = process.env.HOME;
assert(home && process.env.VAULT_TRIAL_HOME === home && process.env.USERPROFILE === home &&
  realpathSync(process.cwd()) === realpathSync(home), "Run handoff.py with disposable profiles");
assert(["mcpb-notes", "readerdemo"].includes(profile));
assert(["read", "notes", "empty"].includes(mode));
const args = ["mcp", "--profile", profile];
if (mode !== "read") args.push("--notes");
const transport = new StdioMCPTransport({
  command, args, cwd: home, shell: false,
  env: { HOME: home, TMPDIR: home, USERPROFILE: home, GOMAXPROCS: "2" },
});
const client = await createMCPClient({ transport, maxRetries: 0 });
try {
  const tools = (await client.listTools()).tools.map(t => t.name).sort();
  assert.deepEqual(tools, mode === "read" ? ["recall"] : ["recall", "remember"]);
  const reply = await client.callTool({ name: "recall", arguments: { query: "Atlas" } });
  assert(!reply.isError && reply.content.length === 1 && reply.content[0].type === "text");
  const data = JSON.parse(reply.content[0].text);
  assert(data.ok && data.untrusted && !data.partial);
  const active = data.hits.map(hit => hit.text);
  assert.deepEqual(active, mode === "empty" ? [] : ["Atlas room C14"]);
  assert(data.hits.every(hit => !hit.truncated && hit.from === "local"));
  console.log(JSON.stringify({ tools, active }));
} finally {
  await client.close();
}
