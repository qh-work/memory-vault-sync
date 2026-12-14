# Host examples for Memory Vault v2

以下例子使用合成数据和独立临时库。需要 Python 3.10+ 标准库和已核验的 v2 程序。跨语言示例还需 Node 24。模型不用安装任何组件。正式接入时请在宿主的可信代码里管理权限。

Use Python 3.10+ and a verified [v2 binary](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.4). Run in the extracted ZIP or repository root. Substitute your executable for `./vault`. Keep the layout so the relay example can import [the client](../clients/python/vault.py).

## Verify after the sender disconnects

Run `./vault demo --answer` using just the binary. A signed upper bound of 12 rules out 13 items. The host rejects the answer when the question changes.

Run `python3 -B examples/answer.py ./vault` to check two reports with the same total. The [host](answer.py) reuses [the loopback helper](agreement.py). It checks one correct reply, one bound to a different question, and one signed for the correct question with stale data inside. Expect `["matches","wrong_request","wrong_run"]`. The third case needs your own application check. See [signed answers](../docs/WORK.md#verify-a-signed-answer).

## Let another client take over offline

Run `python3 -IB examples/handoff.py ./vault` for [three clients in one temporary home](handoff.py). An editor moves a reading club from 10 to 11. A stale draft adds a reminder to the old time, hits `conflict` and stops. The read-only desk still sees 11 and no reminder. This uses the JSON lines interface and needs no sockets.

The [two-client handoff](https://github.com/qh-work/memory-vault-sync/tree/main/examples/mcp-hosts#hand-off-a-revised-decision-offline) changes a meeting room, closes the writer, then opens the same test profile in another MCP client. The reader sees only the new room. A read-only client can do this too. An empty system home returns no entries.

## Match two replies across hosts

Run `python3 -B examples/portable.py ./vault` with Node 24 on PATH. The [Python buyer](portable.py) sends a plain order and two typed questions. The [Node stock host](portable.mjs) checks a fixed local policy and responds in reverse order. Expect `"4":"Yes"` and `"8":"No"`. The plain order is ignored. Both hosts use the native transport over loopback. Only the trusted host chooses the approved questions. Neither free text nor the sender's intent can grant access.

The optional [OpenAI Agents SDK and Vercel AI SDK example](https://github.com/qh-work/memory-vault-sync/tree/main/examples/mcp-hosts) uses two real MCP clients and multilingual input. Its SDK dependencies stay in the source example. Neither the native product nor the standard-library exercises above require those packages.

## Recover a lost send result

Can a restart accidentally deliver the same request twice? The [source-only retry example](https://github.com/qh-work/memory-vault-sync/blob/main/examples/retry.py) discards the first response and reopens the same profile. It needs Python 3.10+, a verified binary and loopback. See [how to keep a stable event key](../docs/WORK.md#recover-a-send-after-losing-the-result).

## Collect and withdraw an explicit vote

Run `python3 -B examples/agreement.py ./vault`. Three independent profiles exchange signed packets. [The proposer](agreement.py) counts zero votes for ordinary text, two for matching approvals and one after a withdrawal reaches it. The withdrawing host stops locally first. The other host may be stale. See [work v1](../docs/WORK.md) for the exact semantics and limits.

## Ask for a budget without getting a date

```sh
python3 -B examples/fields.py ./vault
```

```json
{"due":"2031-04-19","budget":"withheld","revoked":"withheld","reader_calls":1}
```

云杉项目有截止日，没给预算。宿主只传一次核准的日期。查询预算或撤权后再问日期，模型都看不到内容。这个例子适合业务系统已明确项目和字段的场景，无需联网或加载模型。

In [fields.py](fields.py), a trusted form selects the project and field. A separate source supplies current read or write permission, revision, status and a digest of the approved record. The example uses a dictionary for that source. The vault stores a separate topic for each field. A local callback receives only a validated date or amount. The host returns the approved value directly, ignoring generated text. The script uses a list to stand in for a tool-free reader.

- Use an independent, authenticated source for the current revision and permissions. A digest alone cannot show freshness. Rolling both sources back together defeats this check.
- The reader runs only after a second authorization check. A later revocation can suppress the return value but cannot erase a value already seen. If a write loses authorization or its reply, `import_approved` can return `False` even after durable storage. Reconcile before retrying.
- This example does not identify fields in free text. It grants no authority to send, pay or act. For natural-language retrieval and its limitations see the [small-model trial](small-model/README.md).

## Deliver mail while one relay is down

```sh
python3 -B examples/two_relay.py ./vault
```

收发两端只出站。两个中继都只监听本机回环。第一封信有两份副本，一个中继停机后仍能签收。第二封在停机期间只有一份，中继恢复后由发送端显式重试补齐。两次重复投递都被识别，最终收件箱里只有两封信。

[two_relay.py](two_relay.py) uses the operator API to grant one-way quotas on two relays. Neither endpoint listens. An invitation and `--chat` support a single relay. For that simpler path see [relay.py](relay.py).

| Output | Expected observation |
|---|---|
| `first` | `queued` locally, `stored` on both relays, `saved` after the live relay returns the recipient's signed receipt |
| `outage_poll_failures` | 1 expected failure reaching the stopped relay |
| `second_copies` | 1 while the relay is down, 2 after restart and retry |
| `signed_receipts` | 2 distinct deliveries confirmed by the recipient |
| `duplicate_copies` and `duplicate_inbox_items` | 2 duplicate copies recognized, 0 repeated inbox entries |

This is a loopback test with a controlled shutdown. It cannot establish public internet availability. Relays observe metadata. A receipt confirms inbox storage only. For recovery, expiry and transport constraints see the [operator guide](../docs/OPERATIONS.md).
