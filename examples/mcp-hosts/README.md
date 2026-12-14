# OpenAI Agents SDK and Vercel AI SDK over local MCP

**真实框架，合成业务。** Python 采购端和 Node 仓库端分别管理自己的身份，各自只开放一位联系人的 `receive` 和 `send`。采购用中文和阿拉伯文询问蓝杯数量。仓库按本地规则倒序回复。普通来信索要完整库存，一条超长来信在预览中被截断，两条都不答。全程不调用模型、不需要 API 密钥。

Try this when you want two different host frameworks to exchange messages. Each SDK starts its own verified native executable over MCP stdio. The executables carry the mail directly over loopback. The hosts make deterministic decisions without model inference. For the same basic exercise using only the Python and Node standard libraries see [portable.py](../portable.py).

## Reproduce on Linux

Use a source checkout containing this directory and a verified [v2 alpha.3 native ZIP](https://github.com/qh-work/memory-vault-sync/releases/tag/v2.0.0-alpha.3). Check the archive digest before extraction. This optional SDK example is available in the source tree. The scripts assume a trusted executable and do not verify its provenance.

The steps below use Python 3.12, Node 24 and npm. Dependency installation needs package access or a populated cache. Running the example needs loopback only. From this directory, substitute the path to your extracted binary.

```sh
python3.12 -m venv .venv
.venv/bin/python -I -m pip install --only-binary=:all: -r requirements.txt
npm ci --ignore-scripts --no-audit --no-fund
.venv/bin/python -IB buyer.py /path/to/vault
```

The buyer checks the tool list, sends four messages, waits for two answers and checks the next page. Look for `"answers_in_order": [[8, "No"], [4, "Yes"]]`, six saved messages and two ignored inputs. A failed check stops the script. The tested clients were OpenAI Agents SDK 0.27.0 with Python MCP 2.3.0 and Vercel `@ai-sdk/mcp` 2.0.115.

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
