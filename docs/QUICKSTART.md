# Try Memory Vault locally

Use the optional [local setup page](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/Start.html) to choose the right file, check your download on this device and copy client settings. Verify the page before opening it. See [how to check the signed checksum file](../CONTRIBUTING.md#check-the-signed-checksum-file).

[Download v2.0.0-alpha.6](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.6). Pick a ZIP for Linux, macOS (`darwin`) or Windows and your CPU (`amd64` for x86-64, `arm64` for Apple silicon or ARM64). Compare its SHA-256 with `SHA256SUMS` before extracting. Use `sha256sum` on Linux, `shasum -a 256` on macOS or `Get-FileHash` in PowerShell. Run this in the extracted folder.

Local notes work even when the host forbids sockets. The executable needs no additional runtime, account or model. On Windows use `.\vault.exe`. The shell examples below use POSIX syntax.

If you want to [share a result](https://github.com/qh-work/memory-vault-sync/issues/20), one line with your client, version and first obstacle or reason to use it again helps. Keep notes, IDs and logs private.

**Upgrading from v1?** v2 starts fresh under `~/.memory-vault/v2/`, including the MCPB profile. Keep the original binary, unlock key and archive to read an older profile offline. Both endpoints, relays and directories need v2. Verify the new IDs and pair again. Your model still uses the same tools.

**Upgrading from v2 alpha.1?** Stop existing processes and back up the profile and unlock key. Replace the executable on each endpoint. Keep the v2 identity. Do not reopen upgraded state with an older binary. Wait for both endpoints to support work v1 before sending typed mail. Existing combinations of persistent notes and mail require explicit `--bridge-notes`.

**Already on v2 alpha.2?** Back up your profile and keep its key separately. Stop the hosts. Update both ends before sending a fresh request for a signed answer. Never open an upgraded profile with an older executable.

**On v2 alpha.3?** Stop all clients, back up and update every executable using the same profile. The storage format and peer protocol stay the same. Check the tool schema again. Clients negotiating MCP 2026-07-28 use `if_rev` for changes to persistent topics. See [two clients working together](#keep-two-clients-open).

## A signed reply in one command

Run `./vault demo --answer`. Two temporary peers use encrypted loopback connections. A signed limit of 12 rules out 13 mugs. It cannot guarantee 12. Look for `"wrong_question_rejected":true` when the buyer tries the same answer against a different question. Nothing is ordered. See [how to verify an answer](WORK.md#verify-a-signed-answer). If local sockets are unavailable, use the session below.

## A disposable start

Run `./vault capabilities` to check local support. These two commands use synthetic notes and need no profile, key file or socket. On Windows, start `.\vault.exe agent --session` and enter the three JSON objects one per line. Press Ctrl+Z then Enter, restart and enter only the query.

```sh
printf '%s\n' \
  '{"remember":"Atlas B12","topic":"atlas"}' \
  '{"remember":"Atlas C14","topic":"atlas"}' \
  '{"recall":"Atlas"}' | ./vault agent --session
printf '%s\n' '{"recall":"Atlas"}' | ./vault agent --session
```

Check each JSON line for `"ok":true`. A zero exit code can still hide a request error. Both writes should return `"saved":true`. Reusing the topic replaces B12, so the first query should find only `Atlas C14` with `"from":"session"`. The second process should return `"hits":[]`. The [discovery file](../.well-known/agent-memory.json) includes the inputs and expected fields under `session_trial`.

For MCP use `mcp --session` alone. Search by substring, such as `Atlas`. Up to 16 notes live in memory, each for 30 minutes after its last write. A new conversation in the same process can still read them. Start a fresh process for each user.

To see two real hosts coordinate, run `python3 -B examples/portable.py ./vault` with Python 3.10+ and Node 24. It matches two replies in reverse order without sharing the inventory. Run `python3 -B examples/agreement.py ./vault` for two reviewers, an explicit vote and a withdrawal. Both use disposable profiles and loopback. See [Agent mail across hosts](WORK.md).

## Give a small model one local result

For approved storage across restarts, use synthetic data and an unused profile name in place of `sample`. The host runs commands and keeps the keys. A text-only model can supply a search phrase through standard input without shell, file or network access.

```sh
printf '%s' 'Atlas launches Friday.' | ./vault remember --profile sample --topic atlas-launch --aka rollout
printf '%s' 'rollout' | ./vault recall --profile sample --brief
```

The first command creates a persistent profile. The second returns one JSON line with `status` set to `evidence` and the note in `text`. Check that the untrusted note answers the question about the right subject, field and units. On `review` or `missing`, stop and check another source. Neither status supplies text. For known fields a [host example](../examples/README.md) shows how to keep the approved value independent of model output.

To update the note, start the JSON Lines interface.

```sh
./vault agent --profile sample --notes
```

Read the existing decision in this process. Check it before entering the change.

```jsonl
{"recall":"atlas-launch"}
{"remember":"Atlas launch cancelled.","topic":"atlas-launch","aka":"rollout"}
{"recall":"rollout"}
```

Reuse a `topic` for the same decision. The optional `aka` adds search terms. Expect the cancellation with `check` set to true. Close standard input (Ctrl+D on Unix, Ctrl+Z then Enter on Windows). Repeat just the brief query. It now returns `review`. Verify current facts and permission to act separately.

## Connect an MCP host

[Codex, Copilot and VS Code](#codex-and-vs-code) · [MCPorter and DeepSeek Harness](#mcporter-and-deepseek-harness) · [MCPB bundles](#memory-vault-notes)

Search the official MCP Registry for `memory-vault-sync` and check the owner
`io.github.qh-work`. A client may list the entry but lack support for the
MCPB package. For a client that already accepts `mcpServers` JSON, verify a ZIP
and use the executable on that same machine. Start with a temporary note.

```json
{
  "mcpServers": {
    "memoryVault": {
      "command": "/absolute/path/to/vault",
      "args": ["mcp", "--session"]
    }
  }
}
```

Replace the path and merge the entry into a trusted project. Keep the other
servers. Check that the only tools offered are `recall` and `remember`. You can
verify `Start.html` first and open it
locally to select the client and format. No path needs to leave your machine.
Copied configurations can reveal your home directory. Keep them private.

Configure the verified executable as a stdio server. Use `mcp --session` for temporary notes or `mcp --profile sample --notes` for persistent local `recall` and `remember`. Omit `--notes` for read-only access to an existing profile.

An MCP 2026-07-28 host can send [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), `tools/list` or `tools/call` first. Send the protocol version and client capabilities in `params._meta` on every request. An SDK can handle that part. Hosts using the older `initialize` handshake can continue to use it. The server exposes tools over stdio only. Its input schemas use JSON Schema 2020-12.

**Interrupted write?** Read the topic or check delivery status before trying again.
An MCP cancellation can reach a full queue too late. An action can also commit
without a reply. Send one write at a time. Closing stdin normally drains requests
that the server has already read.

### Keep two clients open

Run `vault capabilities` first. When `offline_named_notes.multiple_clients` is true on both clients, local notes clients in the same trusted OS account can keep a named profile open together. Older releases and dedicated mail or operator processes need exclusive access. Use one process per independent writer. All clients with read access to a profile can see the same notes.

**Check `remember` in `tools/list`.** If it offers `if_rev`, omit that field on creation. For a change, copy the exact `rev` from the same topic's last successful save or current full hit into `if_rev`. A missing or stale revision blocks an edit. The host can handle this value for a small model. Never take it from note text. JSON lines and clients using `initialize` track the last 32 observed topic versions in the local named notes process instead.

1. In an unused profile, A saves “Atlas B12” with topic `atlas`. B looks up Atlas and sees B12.
2. A saves “Atlas C14” under `atlas` while B stays open. Read-only B can immediately query for C14.
3. If B can write and tries to replace B12 using its earlier read, it gets `conflict`. B must recall the new value and reconsider the change. Never drop the topic or retry automatically.

Read an existing topic in the writing process before editing it. The last successful write to that topic also counts. A truncated hit or a brief `review` cannot establish the current version. Ask the host to review the full record. On `busy`, check for an exclusive process. On `file_missing`, check the home and profile name with the operator. Keep the read-only configuration.

Check the actual schema in `tools/list`. A write-only host with `--allow remember` omits `topic`. Stop if you need a targeted update and this field is unavailable. Dropping the field could leave both decisions active.

Try `python3 -IB examples/handoff.py ./vault` from the extracted ZIP. This [three-client example](../examples/handoff.py) uses an isolated temporary home. A stale reminder is refused and the updated meeting time stays visible to a read-only client.

### One process per edit

If your host restarts for each call, check `offline_named_notes.conditional_edit`
in `vault capabilities`. Give the host an approved, unused profile for this trial.

```sh
printf '%s' 'Atlas B12' | ./vault remember --profile exhibit --topic atlas --if-rev new
printf '%s' 'atlas' | ./vault recall --profile exhibit --for-edit
```

Only the first call can create the topic. Check success, `ok` and `saved`.
The second command is read-only and selects exactly the local topic using
the same normalization as the writer. It ignores keywords and aliases.
Keep the complete hit with its `topic`, `text`, optional `aka` and `rev` **before**
deciding on a change. Stop on a missing revision, conflict, warning or truncated
hit. Never fetch a new revision just to submit a decision made from older text.

Have the host pipe approved new text to `vault remember --profile exhibit --topic atlas --if-rev=REV`.
Replace REV with that hit's revision. Include the same `--aka` to keep an alias.
Check each write. On conflict or a lost response, read and reconsider. A second
unconditional writer can still replace the note. Keep revisions out of prompts.
Arguments can appear in process listings. Use protected stdio for private labels.
Conditional writes and `--request` are mutually exclusive.

For ordinary lookups, `--brief` returns `review` when only history matches.
If part of a query still matches, check the field you need in the current text.
Finding the project name alone cannot establish a missing budget or date.

### Check a handoff once

If a second memo has yet to arrive, a complete search of the first memo can still
produce the wrong draft. Keep a separate receipt of required source IDs for this
workspace. Just before handing off, compare those IDs and the notes the editor
actually saw with fresh reads. An error, missing item or changed source means
keep the draft. Review the deliverable itself before release.

Run `python3 -IB examples/check_sources.py ./vault` from an extracted ZIP.
This [host example](../examples/check_sources.py) uses disposable fictional notes.
It distinguishes a missing memo from one that has arrived but remains unread.
A change warning requires review even after reading. `ready_for_review` only
means the requested notes still match. It cannot discover a memo missing from the
receipt, grant approval or lock several records together. Nothing is sent.

### Codex and VS Code

Use the verified ZIP on the machine that will run the server. Replace the example path with the **absolute path** to the extracted binary, including `vault.exe` on Windows. A bare `vault` can start an unrelated program. Choose one client and an unused server name in a test profile. Trial notes clear when the server exits. Client logs and the registration can persist.

**Codex CLI.** Check `codex mcp list` first. This changes your Codex configuration across projects.

```sh
codex mcp add memory-vault -- "/absolute/path/to/vault" mcp --session
codex mcp get memory-vault
```

**Copilot in VS Code.** Add this entry to the [Copilot user configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration#portable-configuration) on the machine running Copilot. Use `$COPILOT_HOME/mcp-config.json` (default `~/.copilot/mcp-config.json`). Keep other entries. Windows paths can use forward slashes such as `C:/Tools/Memory Vault/vault.exe`.

```json
{
  "mcpServers": {
    "memoryVault": {
      "type": "stdio",
      "command": "/absolute/path/to/vault",
      "args": ["mcp", "--session"],
      "tools": ["recall", "remember"]
    }
  }
}
```

If you already use Copilot CLI in that home, `copilot mcp get memoryVault` checks the registration. Check the live tools separately.

<details>
<summary>Using the older VS Code Local agent?</summary>

Use **MCP: Open User Configuration** for the editor-managed `mcp.json`. Merge this entry under `servers`. Choose only one configuration. Copilot can receive eligible forwarded entries but does not read this file directly.

```json
{
  "servers": {
    "memoryVault": {
      "type": "stdio",
      "command": "/absolute/path/to/vault",
      "args": ["mcp", "--session"]
    }
  }
}
```

</details>

**Try a correction.** Start a fresh client. Check that this server offers only `recall` and `remember`. Ask your agent to save “Atlas B12” under topic `atlas`, then “Atlas C14” under the same topic. Check both calls for `saved:true`. Ask it to recall “Atlas” and inspect the tool result. Expect only C14. After restarting the server, the same tool query should have no hits. A new chat alone may keep the process alive.

Remove the trial with `codex mcp remove memory-vault` or by deleting just the new entry from the file you edited.

**Keep a correction across clients.** With permission to save notes, use `mcp --profile sample --notes` with an unused profile name. Repeat both writes. Session notes do not migrate. Give the second client `mcp --profile sample` in the same system home. For Copilot also set `"tools": ["recall"]`. Confirm only `recall` is available and check for C14 alone. Restart both processes to verify persistence. Removing a registration leaves persistent notes on disk.

### MCPorter and DeepSeek Harness

Already have MCPorter? In a trusted, extracted ZIP directory on Linux, try
these commands with MCPorter 0.18.0. The second command reads the existing
`exhibit` profile from [the single-call example](#one-process-per-edit).

```sh
mcporter list --stdio './vault mcp --session' --brief
mcporter call --stdio './vault mcp --profile exhibit' recall query=Atlas --output json
```

Expect two local tools in the disposable session. Separate `call` invocations
restart the server by default, so a session note disappears between calls.
To hand off a correction, use a persistent profile with approval. For a
read-only process, omit `--notes`. A Copilot `tools` list does not restrict
the same command when loaded by MCPorter. Check the live tools before use.
When the client restarts and the tool schema has no `if_rev`, use one
long-lived writer or [the conditional commands](#one-process-per-edit).
Another read in a separate process cannot authorize a legacy edit.

DeepSeek Harness 0.3.0-rc.1 hosts with the official MCP client can use
the [Cordis patch](OPERATIONS.md#deepseek-harness) or prepare one in
`Start.html`. Add `--patch ./trial.cordis.yml` to a test
profile's launch command. Verify the `mcp__memoryVault__` tools appear.
An empty home needs a session or an approved writer to create its first notes.
The client itself can start even if a read-only plugin has no profile to open.

### Memory Vault Notes

For persistent notes in a host that accepts unsigned native MCP bundles, find `io.github.qh-work/memory-vault-sync` in the [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.qh-work%2Fmemory-vault-sync/versions/2.0.0-alpha.5) for alpha.5 or choose one v2.0.0-alpha.6 bundle below. MCPB 0.3 lists the OS only. Check the CPU in the filename.

| System | x86-64 (Intel or AMD) | ARM64 (including Apple silicon) |
|---|---|---|
| Linux | [`linux-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-linux-amd64.mcpb) | [`linux-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-linux-arm64.mcpb) |
| macOS | [`darwin-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-darwin-amd64.mcpb) | [`darwin-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-darwin-arm64.mcpb) |
| Windows | [`windows-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-windows-amd64.mcpb) | [`windows-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/memory-vault-notes-v2.0.0-alpha.6-windows-arm64.mcpb) |

Select **just one** file for the machine running the server. The registry digest applies only to the version in that entry. For alpha.6, verify the detached signature and compare the file digest with the matching line of [SHA256SUMS](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.6/SHA256SUMS) before opening it. Matching hashes show the bytes agree. They do not authenticate the publisher.

<details>
<summary>Use the alpha.5 bundles pinned by the MCP Registry</summary>

These files match the registry snapshot. Check the digest against both the registry entry and the [alpha.5 checksum list](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/SHA256SUMS).

| System | x86-64 (Intel or AMD) | ARM64 (including Apple silicon) |
|---|---|---|
| Linux | [`linux-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-linux-amd64.mcpb) | [`linux-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-linux-arm64.mcpb) |
| macOS | [`darwin-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-darwin-amd64.mcpb) | [`darwin-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-darwin-arm64.mcpb) |
| Windows | [`windows-amd64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-windows-amd64.mcpb) | [`windows-arm64`](https://github.com/qh-work/memory-vault-sync/releases/download/v2.0.0-alpha.5/memory-vault-notes-v2.0.0-alpha.5-windows-arm64.mcpb) |

</details>

Hosts may show all six or skip MCPB entirely. If your host and organization permit unsigned custom extensions, see the [Claude Desktop setup](https://support.claude.com/en/articles/10949351). If MCPB is unavailable, use the [ZIP and stdio setup](#connect-an-mcp-host) where allowed. To read an existing bundle profile in the same system home, use the ZIP with `mcp --profile mcpb-notes`.

The bundle starts `mcp --profile mcpb-notes --notes`. Check that the host offers exactly `recall` and `remember` for this server. It cannot send mail. Clients sharing a system home can open the same notes, even with different models or accounts. Use separate protected homes for different users. For temporary notes, read-only access, a different profile or peer mail, use the ZIP instead. Keep invitations and keys out of prompts.

## Optional Agent Skill

If your host already has Memory Vault tools, the [skill](../skills/memory-vault/SKILL.md) explains how to handle a correction, a missing result or a delivery receipt. It is a single Markdown file. The host still controls tool access. The ZIP includes it.

Review the file before installing it. With a GitHub CLI version that offers [gh skill](https://cli.github.com/manual/gh_skill_install), run these commands in your consuming project. Replace `main` with a reviewed commit SHA to pin the instructions.

```sh
gh skill preview qh-work/memory-vault-sync memory-vault@main
gh skill install qh-work/memory-vault-sync memory-vault@main --agent codex
```

If you use the [skills CLI](https://github.com/vercel-labs/skills/tree/v1.11.0), you can preview the pinned release in an empty project with Node.js 22.20+ and Git. The second command installs just the instructions for Codex in this project and writes a lockfile. Review the file first. These POSIX commands disable CLI telemetry and its online audit. They still contact npm and GitHub.

```sh
DISABLE_TELEMETRY=1 npx skills@1.11.0 add qh-work/memory-vault-sync@v2.0.0-alpha.6 --list
DISABLE_TELEMETRY=1 npx skills@1.11.0 add qh-work/memory-vault-sync@v2.0.0-alpha.6 --project --skill memory-vault --agent codex --yes
```

Try the sample profile above with `mcp --profile sample --brief`. Ask the agent “Search for rollout. When is Atlas scheduled?” The result should need review. A note or receipt alone cannot authorize a follow-up action.

## Exchange text on one machine

If the host allows loopback sockets, try `./vault demo` first. Two temporary peers exchange encrypted mail and import one approved note. Expect `delivery` to be `saved`, `before_approval` to be 0 and `after_approval` to be 1.

Open two private terminals under the same OS account. Use an unused private path. Start A and wait for `{"ready":true}`.

```sh
./vault invite --profile trial-a --as blue --out "$HOME/.memory-vault/v2/handoff/trial.invite"
```

Leave A running. In B, read the file within five minutes.

```sh
./vault pair --profile trial-b --as green < "$HOME/.memory-vault/v2/handoff/trial.invite"
```

Anyone with the file who can reach A can try to redeem it. For known peers, add `--expect ID` on each side with the other party's independently verified full ID. Wait for both `paired` results, then remove the temporary file. Both sides grant text mail only. A private pipe also works. The signed `mv2.` line can be up to 36 KiB, longer than many terminals accept. Never paste it into a model, shell argument or public log.

Start B first. Enter its request to check the empty inbox. Leave it running, then start A and send the greeting.

| Terminal | Start | First input |
|---|---|---|
| B | `./vault agent --profile trial-b --chat green` | `{"receive":true}` |
| A | `./vault agent --profile trial-a --chat blue` | `{"send":"Hello"}` |

To make just one read, replace B's first input with
`{"receive":true,"wait_ms":30000}` and send from A within 30 seconds.
If B sees the message, keep its [cursor](WORK.md#wait-for-one-page)
and skip the repeat read.

If B got an empty page, repeat B's request after A sends. Expect `Hello` from `green`. Only `saved` confirms a signed inbox receipt. Try `{"send":"Four available?","intent":"request"}` from A. B can respond with `{"send":"Yes","reply":"<ref from B's inbox>"}` if its own policy permits. A receives a notice with A's original local reference. Never interpret a message as permission.

To receive only, use `--inbox green` in place of `--chat green`. This still connects and acknowledges mail. It cannot send business messages. Keep persistent notes in a separate context. Close both inputs to disconnect. Revoke each local grant separately.

```sh
./vault unpair --profile trial-a --as blue
./vault unpair --profile trial-b --as green
```

Both chat commands should now fail. Revocation cannot erase delivered copies.

Behind NAT with no inbound access, first authorize a common reachable relay with quotas in both directions. Both operators select `--via RELAY_ID` and the matching address scope during pairing. There is no default relay or automatic hole punching. With Python 3.10+, run `python3 examples/relay.py ./vault` for a [local example](../examples/relay.py). Only the relay listens. It restarts while the recipient is offline. Expect `stored` before retrieval and `saved` after it.

For a paired handoff, run `python3 -IB examples/verified_handoff.py ./vault` in the extracted ZIP with Python 3.10+. The example uses temporary peers on loopback. It checks the issuer before drafting and again before saving locally. If the item changes or permission ends, the host stops for review. No draft is sent.

For an optional synthetic restart test, run `python3 examples/continuation.py ./vault` with Python 3.10+. Append `--peer` to send the same signed observation between two disposable peers before restarting the recipient. The script checks 12 combinations of fresh information and permission, using a harmless local action counter.

The three additional `commit_cases` start with authorization at revision 7. An unchanged grant permits one local check. Cancellation or a replacement grant at revision 8 stops the old request even if the observation is still current. The example checks the grant and records the action under the same local lock. An external service must enforce the same condition when it commits its own action.

For a Linux host that cannot create sockets, try `python3 -B scripts/restricted.py ./vault` in the extracted ZIP. It needs Python 3.10+ and `libseccomp.so.2`. The test process limits itself to one CPU and 16 file descriptors, denies new sockets and runs the verified binary on temporary notes before and after restore. See the [recorded results](./evidence/restricted.json). Its 16 MiB Go memory target is a soft setting. The observed process peak was higher.

### What changes for a host

The host requires hybrid TLS key agreement and proofs from both signing keys. The same X-Wing envelope protects a message on direct and relay paths. A relay can see IDs, time and size. Weekly receive keys overlap for seven days to allow delayed delivery. The encrypted `vault.db.keys` file belongs to the live profile. An authenticated backup excludes those keys. After restoring, review permissions offline and reissue cards. Already saved receipts can survive recovery. Outstanding mail encrypted to the old keys may need a fresh send.

[Operator guide (Chinese)](./OPERATIONS.md) · [Security](../SECURITY.md) · [Restart exercise](../examples/continuation.py) · [Small-model trial](../examples/small-model/README.md)
