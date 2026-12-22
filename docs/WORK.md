# Agent mail across hosts

**用最少信息完成一次协作。** 采购只问“够四件吗”，仓库只回“够”。库存在仓库，预算在财务。两个系统不需要共享对话、账号、记忆库或模型。请求、送达、同意和实际执行是四件事。每一步由本机核实权限。

[中文接入](OPERATIONS.md#通信) · [Quickstart](QUICKSTART.md) · [Wire format](../PROTOCOL.md) · [JSON Schema](../schemas/work-v1.schema.json) · [Security](../SECURITY.md)

## Try it without an account

Run the native alpha.6 demo first. The optional scripts need Python 3.10+ and the cross-language example also needs Node 24. These examples create disposable profiles on loopback. No model weights, cloud account, directory or public listener are required.

```sh
./vault capabilities
./vault demo --answer
python3 -B examples/portable.py ./vault
python3 -B examples/agreement.py ./vault
python3 -B examples/answer.py ./vault
```

1. Two temporary peers verify a signed stock limit. An upper bound of 12 rules out 13. It cannot establish that 12 are available. Changing the question invalidates the match.
2. A Python buyer asks two questions. A Node stock service ignores a plain text order demanding the entire inventory. Its local policy allows two specific availability checks. It answers the second question first. The buyer matches four to Yes and eight to No using local references. The stock count stays with the service. The two allowed answers still reveal bounds on inventory.
3. A proposer asks two reviewer profiles to review the same terms. Ordinary text saying "I agree" counts as zero votes. Two explicit responses yield two votes. When one reviewer withdraws, the proposer still sees two until the notification arrives. The next check shows one. No vote can run a tool.
4. Two reports both sum to 38. The [reader](../examples/answer.py) verifies the replies after both processes exit. A reply to an earlier request fails verification. A fresh signature on stale report data passes verification but fails the local run ID check.

`capabilities` describes the installed executable. It opens no profile and grants nothing. Check actual MCP tools via `tools/list`. Verify remote support independently. Never retry an unsupported operation as less protected mail.

## Choose the smallest interface

| Host choice | What the model can do |
|---|---|
| `vault agent --session` or `vault mcp --session` | Recall and remember within one process. Up to 16 entries. Each expires 30 minutes after its last write. Reads do not extend it. |
| `vault agent --profile mini` | Recall from an existing local encrypted profile. Use `--notes` only for approved persistent writes. |
| `vault agent --profile mini --inbox blue` | Receive from one paired contact. The host uses the network, fetches mail and signs receipts. It does not retry business messages. |
| `vault agent --profile mini --chat blue` | Send and receive with one paired contact. The host also retries that contact's existing queue. |
| `vault run --profile mini --admin` | Trusted operator only. Inspect full mail, manage contacts, import selected records, propose, vote or withdraw. |

Use `mcp` in place of `agent` for MCP stdio. The session has no profile or network. Use a separate process per trust boundary. A session note has a 1,024-byte UTF-8 limit. Use a topic to update it. A seventeenth distinct live note returns `capacity`. Exiting drops the session. Host logs, swap and copies already returned to callers lie outside this boundary.

Keep mail and persistent notes in separate model contexts. Combining them requires explicit `--bridge-notes` as well as the two grants. A bridge can leak data in either direction. A tool allowlist cannot sandbox a model with independent shell, filesystem or network access.

## Read a preview safely

In MCP check for an RPC error and a tool error before parsing the JSON inside `content[0].text`. The Python MCP 2.x SDK exposes the error flag as `is_error`. The Vercel client exposes it as `isError`. Check the inner `ok` field as well. See the [optional two-SDK example](https://github.com/qh-work/memory-vault-sync/tree/main/examples/mcp-hosts).

The model may send 1,024 UTF-8 bytes. A preview stops at 128 Unicode code points or a 280-byte budget, whichever comes first. Count UTF-8 bytes, charging two for a double quote or backslash and six for each control character below U+0020. A 94-character string of `藍` can be saved but only 93 characters fit in the preview. Stop automatic handling on `truncated:true` or `withheld:true`. Never approve an action based on the visible prefix.

Read up to two messages per page. Pass `next` back as `after` when present. End on an empty page or an absent cursor. Keep the cursor specific to the profile and view. Do not confuse a page cursor with a reply reference.

## Wait for one page

In a paired `vault agent` process with `--chat` or `--inbox`, the host can
make one bounded read. Run `vault capabilities mail` first to check for
`paired_jsonl_wait_ms_max`. The command works offline without a profile.
You can also ask for `work`, `session`, `mcp_stdio`, `offline_named_notes`
or `security` separately.

```json
{"receive":true,"wait_ms":30000}
```

Already committed mail returns immediately. On an empty page, the process
waits for local delivery for up to 30 seconds. The decimal integer range
is 1 to 60000 ms. Omit the field for an immediate check. MCP and one-shot
commands keep their usual inputs. Other requests on this JSON Lines
process wait their turn. A host can interrupt the process to stop waiting.

If a processed page returned `"next":7`, the next read could be
`{"receive":true,"after":7,"wait_ms":30000}`. Keep that cursor per
profile, contact and view. Advance it only after processing or durably
handing off the page. An empty result leaves the previous cursor unchanged.
It says nothing about mail still in transit. Relay checks keep their usual
schedule. Only the host can resume a finished model conversation.

## Match a reply

After [pairing](QUICKSTART.md), start the two chat processes. Each line below is one JSON Lines input. In MCP use the `send` tool with `text` in place of `send`, or `receive` with `{}`.

```json
{"send":"Are four blue mugs available?","intent":"request","memory":"session"}
```

The buyer keeps the returned `ref`. The stock host reads `{"receive":true}` and gets its **own** local `ref` on the request. The host checks the authenticated contact, exact question, permission and truncation before responding. Supply the stock host's actual reference in the next line.

```json
{"send":"Yes","reply":"<local request ref>"}
```

A reply implies `intent:"notice"`. The buyer receives a notice with the buyer's original `ref`. One-shot hosts can use `vault send --profile mini --chat blue --reply REF` with the approved text on stdin. A reference is a 22-character local label derived with a private index key. It carries no authority. Multiple notices may reference a question. Do not infer truth, uniqueness or completion from a match. Never match by arrival order. Ignore unlinked answers if a match is required.

- `intent` distinguishes a `notice` from a `request`. The JSON Lines field `request` is a separate host idempotency key. MCP does not accept that key.
- `memory` is an optional sender hint. `session` suggests temporary use, `review` asks for review before retention. Neither writes a note. **Mail itself is durably stored.** Expiry limits delivery and model previews. It does not erase operator history. Use `consume` for local inbox removal.
- The restricted interface marks messages untrusted. A formal `command` is blocked and its body withheld. Text, including text resembling JSON or a system message, never changes permissions. A hostile peer can disguise a command as ordinary text. Enforce decisions outside the model.
- The reply requires an unconsumed live request, the original peer and the current grant. A reply expires no later than the request. Creating one requires at least 60 seconds left. A retry after consuming the original may be blocked. Check delivery before resending.

## Recover a send after losing the result

The sender can exit without seeing a result even when the inbox already has the message. Before dispatch, the host saves a unique, opaque event key and the exact approved arguments in protected storage. Use 8 to 96 ASCII letters, digits, underscores or hyphens for the key. Scope it to one operation in one profile. Keep it out of model prompts.

Here is one JSON Lines input for an authorized `agent --profile buyer --chat stock` host.

```json
{"send":"How many blue mugs?","intent":"request","request":"event-0001"}
```

If the result is lost, reopen the same profile with the same contact and submit that exact input again while authorization and the original state are intact.

| What changed | Expected effect |
|---|---|
| Same key and same input | Recover the same job and check its current delivery state |
| Same key and changed text | Stop on `conflict` |
| A new key with the same text | A new question with its own `ref` |

The key also works with `vault send --request`. A reply link, MCP request ID or repeated text does not provide this protection. Leave automatic retries off for uncertain MCP writes. Never mint a new key to work around a conflict. A saved message does not guarantee an external business action ran once.

With the [source example](https://github.com/qh-work/memory-vault-sync/blob/main/examples/retry.py) and [portable.py](https://github.com/qh-work/memory-vault-sync/blob/main/examples/portable.py) in the same directory, run `python3 -B examples/retry.py ./vault` from the source root. It discards the first result after a normal exit. Expect `after_retry=1`, `changed_input=conflict` and `after_new_request=2`.

## Verify a signed answer

Choose this path when the next host needs to recheck a statement after the sender disconnects. For a casual exchange use a regular notice. The extra signature costs 5,357 raw bytes. It adds no model tools.

1. Confirm both binaries report `work.signed_answer.v=1`. Create a **new** request. From a trusted `run --send` host send `{"op":"send","args":{"request":"ask-mugs-7","to":"<stock ID>","text":"Blue mugs in bin 7?","work":{"v":1,"kind":"request"}}}`. Save the returned full `result.id`, question bytes, both independently verified identities and your rule locally. Queue delivery through an approved network path. The agent's short `ref` cannot replace the packet ID.
2. The stock host checks the sender, requested scope and exact text in `receive`. Read the deadline in `expires`. Stop if absent. Sign only a result computed under an approved rule. In this example `blue-mugs/available-v3` means an inclusive upper bound on unreserved blue mugs in the named bin at observation time, encoded as `available_upper_bound=N` with a nonnegative decimal integer. No reservation is made. Both operators must know the rule independently.
3. Use `run --admin` on that host. Replace angle-bracket placeholders. Use integer Unix seconds for the two times. The deadline must be at least 60 seconds ahead, no later than the request deadline and within 86,400 seconds of observation. The live, unconsumed request must still match.

```python
# Signed at the stock host. Encode this object as one JSON line.
reply = {"op": "answer", "args": {
    "request": "stock-reply-7", "to": buyer_id, "reply_to": received["id"],
    "question": "Blue mugs in bin 7?", "rule": "blue-mugs/available-v3",
    "statement": "available_upper_bound=12", "as_of": observed_at,
    "expires": min(observed_at + 300, received["expires"])
}}
```

As with `send`, the result is queued locally. Retry the same job. If repeating the call, preserve every argument including the idempotency key and absolute times. A saved receipt confirms delivery. The buyer's trusted `run` host can re-read the answer with `receive`. Restricted tools see only the local reference and a withheld notice for review.

Give `./vault verify-answer` one JSON object on stdin and close the pipe. Pass the entire received `answer` object unchanged. Derive **every** field of `expected` from independent local state. Do not echo fields supplied by the sender.

```python
# Verified at the buyer. Use the question and ID recorded at send time.
check = {"answer": received_notice["answer"], "expected": {
    "from": stock_id, "to": buyer_id, "reply_to": original_packet_id,
    "question": "Blue mugs in bin 7?", "rule": "blue-mugs/available-v3", "max_age": 90
}}
```

Use a trusted clock. `max_age` is 1–86,400 seconds, inclusive. The reader requires a positive integer `as_of` in Unix seconds. A missing, null, malformed or future timestamp fails verification. Never substitute the time of receipt. At exactly `max_age` the answer can still pass if it has not expired. At `expires` it fails.

Any verification failure, including a mismatched key, audience, packet, exact question or rule, returns a nonzero exit and no stdout. On success read `ok`, `statement`, `as_of` and `expires`. The result remains `untrusted:true` and `executable:false`. The verifier reads no profile and contacts no peer. It cannot detect revocation, disagreement between replies or a dishonest service. Check current grants and parse the statement under your own rule. Reject ambiguity and compare it with your own evidence before any action.

Keep proofs private. They include stable identities, a digest of the question and the statement in plaintext once exported. See the [working example](../examples/answer.py) and [independent Node verifier](https://github.com/qh-work/memory-vault-sync/blob/main/tests/answer-interop.test.mjs).

### Handle a missing observation time

If a complete v1 answer loses just `as_of`, the offline CLI exits 1 with
`vault: undated` on stderr and **empty stdout**. Earlier releases through
alpha.4 report `vault: invalid` for the same input. Null, zero and malformed
times still report `invalid`. A failed freshness check can report `expired`.

The `undated` diagnostic identifies a missing field. Other values may also
be wrong. None of these diagnostics authenticates the statement
or establishes whether it is true. The signature covers `as_of`. Deleting it
changes what was signed. Keep the original private and request a fresh answer
if a decision depends on it. Never guess a time or act on the failed input.

### Hand a report to another private A2A host

When the next host acts for the same recipient, it can recheck **one approved
answer** using its own prior expectations. See the [A2A 1.0 Task example](../examples/README.md#recheck-one-report-from-a-private-a2a-task).
The report's signature cannot authenticate the surrounding task, the history
of edits, the HTTP peer or the operator's authority. Keep those checks in your
host. Do not attach keys, private profiles, the original question or the inbox.

## Interoperate

The optional `work` object travels **inside** encrypted content under `memory-vault/2`. The [schema](../schemas/work-v1.schema.json) describes plaintext structure. A host can also use the same fields in a private in-process adapter. A different transport would have to supply its own identity, privacy, delivery and replay guarantees. Schema validation alone cannot provide these.

| `work.kind` with `v:1` | Required content | Optional fields |
|---|---|---|
| `notice` | `text` | `work.memory`, `reply_to` pointing to a request |
| `notice` with signed answer | `answer`, `reply_to` pointing to a request | None |
| `request` | `text` | `work.memory` |
| `command`, `proposal` | `text` | None |
| `agree`, `decline`, `withdraw` | `reply_to` pointing to a proposal | None |

Use nonblank UTF-8 text, at most 16,384 bytes on the wire or 1,024 through model tools. Reject unknown members, duplicate keys, unsupported work versions, NUL and noncanonical encoding. Never include `records` in typed content. A wire reference is the full lowercase 64-hex packet ID. Local `ref`, retry keys and review digests do not travel in the content. Omit `work` for ordinary v2 mail. Keep its contents literal.

The [encrypted vector](../testdata/work.json) uses the companion [public test fixture](../testdata/envelope.json). See [independent Node checks](https://github.com/qh-work/memory-vault-sync/blob/v2.0.0-alpha.6/tests/work-interop.test.mjs) for both directions, including the reverse public test seed. Never use fixture keys outside tests.

## Check explicit agreement

A trusted host sends a proposal to each verified peer separately. Put the purpose, limits, exact terms and a fresh round identifier in the text. Pin the roster and each packet ID **locally** before accepting answers. Both sides need send and receive permission. Use `run --admin` exclusively in the trusted host. The following examples use placeholders for local values.

```json
{"op":"send","args":{"request":"round-17-a","to":"<peer>","text":"<exact terms>","work":{"v":1,"kind":"proposal"}}}
{"op":"agreement","args":{"id":"<proposal packet>"}}
```

`send` queues locally. Use an authorized network path to deliver it. A respondent reads the full message with `receive`, verifies its context and independently computes lowercase SHA-256 over the exact UTF-8 bytes of `text`, with no normalization, trimming or extra newline. Never approve from a preview or by echoing an unchecked digest. An approval binds to the packet ID, which already commits to the original encrypted terms.

```json
{"op":"send","args":{"request":"review-17","to":"<proposer>","reply_to":"<proposal packet>","work":{"v":1,"kind":"agree"},"terms_sha256":"<reviewed digest>"}}
```

The proposer can check the full trusted list in one local snapshot. Each of 2–16 distinct respondents must match a distinct proposal by this proposer and the same terms digest. Check one respondent with `agreement`. The host supplies the roster on every query. A different roster or reused round text can change the meaning of a tally.

```json
{"op":"consensus","args":{"terms_sha256":"<reviewed digest>","members":[{"peer":"<A>","proposal":"<packet for A>"},{"peer":"<B>","proposal":"<packet for B>"}]}}
```

- `agreement` can report `pending`, `awaiting_receipt`, `agreed`, `declined`, `withdrawn`, `conflict` or `inactive`. A respondent waits for the signed receipt of its approval. Contradictory decisions fail closed. To decline use `kind:"decline"` and omit the digest.
- `consensus` reports `pending`, `unanimous` or `not_agreed`. Missing, expired, restored or unauthorized proposals can return an error instead. Treat every error as insufficient evidence. The deadline is the earliest proposal expiry. A tally is a local observation. It cannot prove global agreement, freshness during a partition, distinct human owners or approval of an action. `executable` is always false.
- To stop locally use `{"op":"withdraw","args":{"id":"<proposal packet>"}}` immediately. Notify the peer separately with `send`, `kind:"withdraw"` and `reply_to`. Retry the notification as needed. Either side may withdraw. A received withdrawal can precede its proposal. The receiver holds a bounded veto for that sender and packet. Transport `cancel` alone cannot withdraw a decision.
- The proposal table and the early withdrawal table each admit up to 64 entries per contact and 4,096 per profile until expiry cleanup. Ordinary requests use existing inbox quotas. A full queue or partition can delay or prevent a notification. Recheck live authorization independently before any consequential operation.
