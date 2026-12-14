// Start with buyer.py. Only a one-bit readiness signal uses standard output.
import assert from "node:assert/strict";
import { createMCPClient } from "@ai-sdk/mcp";
import { StdioMCPTransport } from "@ai-sdk/mcp/mcp-stdio";
import { createInterface } from "node:readline";
import { realpathSync } from "node:fs";

const home = process.env.HOME;
assert(home && process.env.VAULT_TRIAL_HOME === home && process.env.USERPROFILE === home &&
  realpathSync(process.cwd()) === realpathSync(home), "Run buyer.py with disposable profiles");
const transport = new StdioMCPTransport({
  command: process.argv[2], args: ["mcp", "--profile", "stock", "--chat", "buyer"],
  env: { HOME: home, TMPDIR: home, USERPROFILE: home, GOMAXPROCS: "2" },
  cwd: home, stderr: "inherit", shell: false,
});
// A reply reference links the message to a question. It cannot deduplicate retries.
const client = await createMCPClient({ transport, maxRetries: 0 });
const events = createInterface({ input: process.stdin });
const lines = events[Symbol.asyncIterator]();

async function call(name, args) {
  const r = await client.callTool({ name, arguments: args });
  assert(!r.isError && r.content.length === 1 && r.content[0].type === "text");
  const data = JSON.parse(r.content[0].text);
  assert(data.ok === true);
  return data;
}

try {
  const tools = (await client.listTools()).tools.map(t => t.name).sort();
  assert.deepEqual(tools, ["receive", "send"]);
  assert.equal((await call("receive", {})).messages.length, 0);
  console.log("ready");
  assert.equal((await lines.next()).value, "check");
  let messages = [];
  let after;
  for (let page = 0; page < 4; page++) {
    const m = await call("receive", after ? { after } : {});
    assert.equal(m.untrusted, true);
    if (m.messages.length === 0) break;
    if (m.messages.some(msg => msg.intent)) assert.equal(m.advisory, true);
    assert(m.next > (after ?? 0));
    messages.push(...m.messages);
    after = m.next;
  }
  assert.equal(messages.length, 4);
  const allowed = new Map([["蓝杯够四个吗？🍵", 4], ["هل تتوفر ثمانية أكواب زرقاء؟", 8]]);
  const usable = messages.filter(m => m.from === "buyer" && m.intent === "request" &&
    m.disposition === "review" && !m.withheld && !m.truncated && m.memory === "session" && allowed.has(m.text) &&
    typeof m.ref === "string" && /^[a-zA-Z0-9_-]{22}$/.test(m.ref));
  assert.equal(usable.length, 2);
  assert.equal(new Set(usable.map(m => m.ref)).size, 2);
  assert.equal(new Set(usable.map(m => m.text)).size, 2);
  assert.equal(messages.filter(m => !m.intent && !m.ref).length, 1);
  assert.equal(messages.filter(m => m.truncated === true && m.text === "藍".repeat(93)).length, 1);
  const available = 6;
  for (const m of usable.reverse()) {
    const result = await call("send", { text: allowed.get(m.text) <= available ? "Yes" : "No", reply: m.ref });
    assert.equal(result.state, "saved");
  }
} finally {
  events.close();
  await client.close();
}
