# Changelog

## v2.0.0-alpha.6

- Ask a paired peer for one current item with `vault handoff`. The host
  example checks the issuer twice and requires a local grant for the exact
  revision before saving a draft. It stops on changes, cancellation or
  missing confirmation. Both peers must be online and directly reachable.
- The continuation example now checks the grant revision under the same
  lock as its local action. Cancellation and a replacement grant both
  stop a pending request. External services must enforce their own checks.
- Return `review` from brief recall when a replacement note for a numbered
  item would leave an old match on its own. No index migration is required.
- Use `verify-answer --reason-code` for a JSON rejection on stderr.
  The default text and exit status are unchanged.
- Document how long a previously shared receive key can still be used.
  This release retains the MIT + NO CLAUDE terms adopted on main.

## v2.0.0-alpha.5

**If you parse stderr from `vault verify-answer`, update your matcher.** For
an otherwise valid answer with only `answer.as_of` removed, stderr changes
from `vault: invalid` in alpha.4 to `vault: undated`. The exit code stays 1
and stdout stays empty. Null, zero and non-time values still report
`vault: invalid`. A valid answer outside the allowed age reports
`vault: expired`. An absent time leaves the statement unverified. This
diagnostic says nothing about the truth of the claim or validity of other fields.

- Choose a local setup in the standalone English and Chinese `Start.html`.
  It checks the downloaded package on this device, prepares client settings
  and shows how to switch to read-only access. A separate reader leaves
  existing writers enabled.
- Check the detached Sigstore bundle for `SHA256SUMS` before trusting
  the page and downloads. Native extensions remain unsigned.
- Hosts that start a fresh process per call can use `recall --for-edit` with
  an exact topic and `remember --if-rev` to refuse stale edits. Use
  `--if-rev new` only for creation. Plain single-writer commands remain available.
- `--brief` now returns `review` without text when only a previous version
  matches. Ordinary search can still find a current note by an old name.
- Stop dispatching queued MCP calls after transport shutdown. Check actual
  state after an interruption. An in-flight write may commit without a reply.
- Optional Python host examples check an independent source list before
  handing off a draft and verify a signed report from a private A2A task.
- Wait for one local inbox page on a paired JSON Lines process with
  `{"receive":true,"wait_ms":30000}`. Keep the last cursor on an empty page.
  Use `vault capabilities mail` for the limit. No model turn starts on arrival.
- Give an authenticated delivery a short window to finish writing its
  receipt when a waiting reader exits. A disconnect can still lose a receipt.
- Use decimal integers for JSON Lines `after` and `wait_ms`. Reject fractional
  or exponential spellings such as `1.0` or `1e0` before normalization.

Back up first. Stop clients using the profile before replacing the executable.
The v2 storage format, identities and peer protocol are unchanged.

## v2.0.0-alpha.4

- Keep local notes open in several clients. Each offline `mcp` or `agent` process using a named notes profile takes the file lock only for a call or local key maintenance. There is no background service to install. Session notes remain private to a process.
- Edit an existing topic after reading or saving the current entry. On `conflict`, read again and reconsider. [Try a stale edit](examples/handoff.py) with two writers and a read-only desk.
- Use MCP 2026-07-28 over stdio. Start with discovery, a tool list or a direct tool call. For persistent topic changes, pass the returned `rev` as `if_rev`. Clients using the earlier `initialize` handshake keep their existing tool inputs. Both paths limit tool calls and handle in-flight cancellation.
- Check the identity, file and restore generation when reopening a profile. A lock timeout reports `busy` and the client can resume after an exclusive host exits. Losing the binding requires a restart.

Stop all clients before upgrading. Back up the database and protect its key separately. This release keeps the v2 storage format and peer protocol. Use separate processes for independent writers. See [the handoff example](docs/QUICKSTART.md#keep-two-clients-open).

## v2.0.0-alpha.3

- Run `vault demo --answer` with no account or extra runtime. Two disposable peers check a signed upper bound over loopback.
- A trusted host can sign a time-limited statement for a live request with `answer`. The recipient can check it offline with `verify-answer`, independent local expectations and both signatures. The [report example](examples/answer.py) shows how stale data can still carry a valid signature. Model tools withhold the statement.
- Discover an offline, disposable [first-run trial](.well-known/agent-memory.json) and check every reply. Run two sessions to verify that temporary notes disappear on restart.

Back up v2 profiles and protect their keys separately. Update both endpoints and create a new request before using signed answers. Ordinary replies still work for existing requests. Keep older binaries away from upgraded profiles.

## v2.0.0-alpha.2

- Exchange typed notices and requests with local reply references. Match answers across reordered delivery. Commands stay off the model's execution path. Publish the [work v1 schema](schemas/work-v1.schema.json) and [Python and Node exercise](examples/portable.py).
- Add `--inbox` for a single paired sender and `--session` for 16 temporary notes with a 30-minute write lifetime. Require `--bridge-notes` to expose mail and persistent notes in one model context. Keep the default recall-only tools.
- Bind explicit agreements to a packet, parties, reviewed text and deadline. Check a trusted list of 2–16 responders in one local snapshot. Local withdrawal is immediate. Notification is a separate action. A unanimous tally never executes anything.
- Filter revoked, expired, restored typed and withdrawn work in model previews. Keep operator history. Add `capabilities`, Python and Node session clients and an offline, digest-pinned installer for native ZIPs.

Keep v2 alpha.1 profiles and signing identities. Update both endpoints for typed mail. Avoid reopening upgraded profiles with older binaries. Review mixed permissions before restarting. See [upgrade instructions](docs/OPERATIONS.md#升级到-v2) and [security boundaries](SECURITY.md).

## v2.0.0-alpha.1

Breaking peer and storage release. Upgrade both endpoints, relays and directories together. Named profiles live in a separate v2 directory. Existing v1 profiles, keys, backups, packets and contacts stay on their original version. There is no in-place conversion. Verify new IDs and pair again.

- Require TLS 1.3 X25519MLKEM768 and mutual Ed25519 + ML-DSA-65 proofs bound to each connection. Reject classical-only sessions and v1 negotiation. Refresh TLS certificates on long-running hosts without changing the peer ID.
- Use hybrid X-Wing HPKE for direct and relayed envelopes, including relay pairing. Require both signatures on records, cards, invitations, packets and saved receipts. Content-based IDs keep retries stable across re-signing.
- Schedule independent weekly receive keys on 30-day contact cards, with seven days of overlap for delayed mail. Exclude those keys from backups. Restore keeps the signing ID and saved receipts. Publish a higher card and renew before resuming communication.
- Keep the model-facing tools and permissions unchanged. Add host-only `invite --out NEW_FILE` for terminals that truncate long private invitations. Charge the larger signatures against mailbox quotas and include updated capacity measurements.
- Publish complete authenticated backups with no overwrite. The local admin can request a fresh card revision after restoring an older snapshot. A Linux test exercises offline notes and recovery with socket creation denied.
- Publish a synthetic cross-language vector and negative tests for wrong keys, downgrade, replay, window boundaries, failure to persist keys, restore, and invalid hybrid components.

Use only low-risk data. See [security limits](SECURITY.md) and [operator instructions](docs/OPERATIONS.md).

## v1.0.0-alpha.2

- Hosts can start with `vault mcp --profile mini --notes`, a local-notes MCPB package or one literal standard-input operation. `--brief` returns a single complete local candidate or withholds the body for review or a miss. The model needs no shell, keys or network access.
- Local Chinese and English phrase expansion and private `aka` labels support different wording. Reusing a `topic` advances the current note. Short previews hide flagged older text. Unlinked change detection is heuristic and never edits the source record.
- A five-minute operator invitation establishes one named, two-way text contact. `--chat` limits delivery, retry and inbox previews to that contact. Pinned renewal and revocation work without copying public IDs into model prompts. An existing permitted relay can carry pairing and mail when neither side accepts inbound connections.
- The release includes a [small-model trial](examples/small-model/README.md) and a [restart exercise](examples/continuation.py) that varies current facts and authorization independently. The [routing experiments](docs/SCALING.md) retain unsuccessful searches.
- ZIP and MCPB executables are built from the same source for six targets. No additional runtime service, model weights or Go dependencies are required.

### Before installing

Use fresh test profiles for this experimental release. Old v0 storage and clients do not interoperate. Historical unlabelled notes have no automatic backfill of the new change index. Back up the database and key separately before replacing an older experimental binary. Both hosts need the new release for invitation pairing. Read the [English quickstart](docs/QUICKSTART.md) and [security boundaries](SECURITY.md).

## v1.0.0-alpha.1

This release starts a new protocol, storage format, key hierarchy and client interface. Create fresh profiles. Earlier tags and history remain available. There is no automatic migration, old-wire fallback, or shared write access to previous databases.

- One native endpoint for encrypted local memory, Chinese and multilingual lexical search, provenance, corrections, conflicts and logical deletion.
- Read-only compact JSON and MCP defaults. The host may add short note writes, bounded inbox previews and named text destinations. Python and Node standard-library clients control the native endpoint.
- Direct mutual TLS, recipient-encrypted mail, signed saved receipts, explicit record import, optional encrypted relay queues, restart-safe retry and bounded cleanup.
- Opt-in volunteer routing, signed contact discovery, distributed placement with a shared work limit, finite refresh and local revocation.
- Authenticated backup and no-replace restore. Reproducible logical models, loopback experiments and an offline capacity calculator.

### Operator notes

The earlier HTTP, plugin, bundle, Python/TypeScript storage and legacy replica workflows are retired on this line. The new wrappers use the native binary. The previous independent receipt-source workflow has no equivalent separate service here. Loss of every remaining receipt path can end in an unconfirmed state. See [limits and evidence](docs/SCALING.md).

[Previous published line](https://github.com/qh-work/memory-vault-sync/releases/tag/v0.28.0-alpha.0.40)
