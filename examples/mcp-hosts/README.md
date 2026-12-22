# OpenAI Agents SDK and Vercel AI SDK over local MCP

**把同一件事交给下一个客户端。** Python 客户端把 Atlas 的房间从 B12 改为 C14 后退出。Node 客户端用同一配置接手时只看到 C14，只有查询权限也能接手。换一个空主目录则查不到记录。无需向另一个模型复制对话。

**真实框架，合成业务。** Python 采购端和 Node 仓库端分别管理自己的身份，各自只开放一位联系人的 `receive` 和 `send`。采购用中文和阿拉伯文询问蓝杯数量。仓库按本地规则倒序回复。普通来信索要完整库存，一条超长来信在预览中被截断，两条都不答。全程不调用模型、不需要 API 密钥。

Try this when you want two different host frameworks to exchange messages. Each SDK starts its own verified native executable over MCP stdio. The executables carry the mail directly over loopback. The hosts make deterministic decisions without model inference. For the same basic exercise using only the Python and Node standard libraries see [portable.py](../portable.py).

## Reproduce on Linux

Use a source checkout containing this directory and a verified [v2 alpha.6 native ZIP](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.6). Check the archive digest before extraction. This optional SDK example is available in the source tree. The scripts assume a trusted executable and do not verify its provenance.

The steps below use Python 3.12, Node 24 and npm. Dependency installation needs package access or a populated cache. From this directory, install the optional clients once.

```sh
python3.12 -m venv .venv
.venv/bin/python -I -m pip install --only-binary=:all: -r requirements.txt
npm ci --ignore-scripts --no-audit --no-fund
```

### Hand off a revised decision offline

```sh
.venv/bin/python -IB handoff.py /path/to/vault
```

The [writer](handoff.py) saves two versions of the same topic and exits. When the tool offers `if_rev`, the Python host passes the first save's `rev` with the correction. A conflict stops the example. The [reader](reader.mjs) starts a fresh process without receiving the conversation. The hosts have the same protected system home for each handoff. All profiles are temporary.

| Reader | Expected tools | Active result |
|---|---|---|
| Same home and MCPB launch arguments | recall, remember | Atlas room C14 |
| Same home, custom profile with read-only access | recall | Atlas room C14 |
| Different empty home, MCPB arguments | recall, remember | Empty |

This checks the bundle's arguments with the native executable. The host must still verify the download and approve storage. Never share a home between untrusted users. Use the [first handoff issue](https://github.com/qh-work/memory-vault-sync/issues/3) for a short report without logs or notes.

### Exchange mail on loopback

```sh
.venv/bin/python -IB buyer.py /path/to/vault
```

The buyer checks the tool list, sends four messages, waits for two answers and checks the next page. Look for `"answers_in_order": [[8, "No"], [4, "Yes"]]`, six saved messages and two ignored inputs. A failed check stops the script. The tested clients were OpenAI Agents SDK 0.27.0 with Python MCP 2.3.0 and Vercel `@ai-sdk/mcp` 2.0.115.

## If a tool result is lost

The first send may already have reached the inbox. With the SDK versions above, simulating a lost response after delivery and allowing one automatic retry produced two inbox items on each stack. Both clients defaulted to zero retries. The example sets this explicitly with `max_retry_attempts=0` and `maxRetries: 0`. Keep retries off in any wrapping tool runner too.

Check the host's delivery state before doing anything else. For restartable sends, use a [stable request key](../../docs/WORK.md#recover-a-send-after-losing-the-result) from the first attempt. Alpha.3 ignores MCP metadata for this purpose. Switching to a keyed send after an unkeyed attempt can still create a second message.

## What crosses each boundary

| Path | Contents |
| --- | --- |
| [Buyer](buyer.py) to [stock](stock.mjs) | Two approved questions, one ordinary demand and one deliberately long test string. |
| Stock to buyer | Two notices with a reply link and a Yes or No. The answers constrain the stock count. Repeated questions could disclose more. |
| Test coordinator to hosts | Disposable pairing with checked IDs. The process control pipes carry readiness and completion signals. |
| Each host to its local program | Only the paired contact's MCP tools. No note or operator tools are exposed. |

The stock host checks the authenticated alias, intent, review status, completeness and exact local allowlist. It ignores the 94-character test string whose tool preview contains just 93 characters. The buyer uses its own `ref` to recover the two original questions. A receipt confirms inbox delivery. No inventory is reserved.

This smoke test trusts one OS user and one coordinator. Temporary homes prevent accidental profile reuse. Run mutually untrusted hosts under separately isolated accounts. Verify identities independently on real devices, bound repeat queries, and keep an explicit policy for approvals and retention. With MCP there is no caller-supplied retry key. Check delivery before retrying an uncertain send.

[Mail protocol](../../docs/WORK.md) · [Trust and recovery](../../SECURITY.md)
