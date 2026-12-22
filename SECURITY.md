# Security and privacy

This is an experimental release. Use synthetic or low-risk data until the implementation and your deployment have been independently reviewed. Report sensitive issues through [GitHub private security advisories](https://github.com/qh-work/memory-vault-sync/security/advisories/new). Include a release, a minimal synthetic reproduction and the observed impact. Exclude real keys, memory content, contact cards, endpoints, diagnostics and local paths.

## Trust boundaries

- The operating system, host application, local operator and process holding an unlocked database are trusted. A model should receive only its assigned tool channel. Standard input has no additional authentication. Never expose the host or operator interface as an unprotected socket.
- A profile is an isolation unit. Use distinct private directories, keys and OS identities for different trust boundaries. Granting recall exposes searchable content across that profile. Granting send alongside recall can allow the caller to copy retrieved text to an authorized recipient.
- Default `agent` and MCP expose local recall alone. The host can grant note creation, inbox previews or text to a short list of peers. The host controls network flags. Local `run --admin` can authorize sharing, import, deletion, routing and delivery. A peer can never invoke that interface.
- Treat records and messages as untrusted evidence, including signed claims. A signature identifies the author. The host remains responsible for truth, authorization and safe rendering. Never execute recalled text or turn a peer message into a tool call. Secret-pattern checks are best-effort. They can miss secrets and reject public strings that resemble them.
- Verify full public IDs outside the overlay. A newcomer needs at least one authentic reachable entry point for discovery. A forged or old directory reply cannot overwrite a newer pinned card. A first lookup can return a still-valid older revision. Discovery has no power to create a trusted contact.

## A host's smallest grants

- `--session` has no profile and no peer transport. It keeps short-lived notes in process memory. Exit and expiry release references. The OS, embedding host, logs or model context may retain copies. Isolate untrusted peers at the OS boundary.
- `--notes` creates a missing local profile and authorizes reading and writing that profile. The MCPB package starts only this preset, using the shared per-OS-user name `mcpb-notes`. Use separate profiles and OS accounts between trust boundaries. Unsigned packages need independent verification. Do not bypass client policies on unsigned extensions.
- For a text-only model, bind the exact operation in the host and pass literal text through standard input. `--brief` withholds text on ambiguity, detected cancellation, conflict, incomplete search or truncation. It cannot certify relevance, safety, current status or authority. An unrecognized change may be missed. Model-shaped JSON and even a valid tool call may select the wrong action. Keep authorization outside the model.
- A `topic` is a local write capability within the read/write profile. It provides no access isolation. Granting it allows a model to supersede ordinary notes in another task using that name. Keep unrelated tasks separate. A later write can restore an old value. Do not blindly retry an uncertain write. Encrypted topic labels, aliases and inferred change markers stay local even when an original record is shared. Index group sizes, order and activity patterns can still be observable.
- `invite` and `pair` are operator actions. Send the one-use bearer invitation over a private authenticated channel. It contains public contact data and may name a relay and a recipient. A stolen invitation can be redeemed first unless the issuing operator pinned the recipient with `--expect`. A substituted invitation could direct a responder to a different host within the enabled scope. Verify both public IDs independently when possible. Never put the line or its digest in an argument, note, public issue or prompt.
- `--chat NAME` enables automatic networking for one preapproved contact. It restricts the inbox, direct listener and retries to this contact. The relay serves a shared mailbox and may return unrelated ciphertext. Only selected traffic is processed and confirmed. Receipt of a message does not grant authority to execute it. Mixing notes and chat in one model session may disclose notes through ordinary outbound text.
- `--inbox NAME` connects, accepts delivery and signs receipts for one contact. It does not send queued business messages. `--chat NAME` retries previously authorized jobs for that contact, including operator mail. Mixing mail and persistent note tools also requires `--bridge-notes`. Leave it off unless you trust the same context with both capabilities.
- Outside the single-contact presets, `--to` limits new sends only. A general `receive` can preview all currently admitted contacts. Model interfaces withhold expired or revoked mail, invalidated agreements and restored typed mail. Cursors still reveal occupied slots. The general `--sync-every` worker processes the profile's queues and mailboxes. Avoid sensitive aliases. **Even without `--admin`, `run` can read historical bodies.** Reserve it for trusted hosts.
- Stop the profile process before `unpair`. It revokes local future delivery and reserves the short name. It cannot retract earlier packets or revoke the other party's copy. If one side loses confirmation, check both IDs before a pinned renewal.

## Mail, agreements and upgrades

An authenticated sender can still lie, try to manipulate a model or mislabel a command as a request. Typed commands have no executable path and their bodies are withheld from model interfaces. Plain text can still contain malicious instructions. Check exact scope, identity, freshness, outbound disclosure and permission in the host. Keep unrelated tools and private notes away from mail readers. A sender's `memory` hint does not control retention. Inbox storage is durable even for a session hint.

`ref` links replies locally. Idempotent retries may return a historical status without a new send. The [agreement checks](docs/WORK.md#check-explicit-agreement) use the caller's roster and exact packet IDs. Freeze these locally and use unique round text. A compromised host could change the list, mix rounds or control multiple identities. A local withdrawal cannot recall an in-flight message. A partition can delay a veto indefinitely. Neither a unanimous tally nor an authentic receipt grants execution rights.

A [signed answer](docs/WORK.md#verify-a-signed-answer) binds a statement to the expected signer, recipient, packet, question bytes, rule name and time window. A trusted `run` process, even without `--admin`, can read the complete inbox. Never expose it to a model. An exported answer is transferable plaintext. It exposes both identities, a correlatable packet ID, a potentially guessable question digest and the statement. Keep it out of prompts, logs and public examples.

An offline check depends on the host clock and independently pinned inputs. It cannot check revocation, uniqueness, truthful observation time, rule implementation or changes since signing. Restoring a profile or revoking a contact does not invalidate previously exported copies. Recheck live permission and business evidence. Rate-limit repeated queries that could reveal a private value by narrowing bounds.

The supported `restore` operation changes the work generation, withholding earlier typed previews and stopping old typed retries and approvals. Restoring an entire filesystem can roll back that protection. Recheck legacy mail, trust, tasks and revocations independently.

The optional offline [installer](scripts/upgrade.py) trusts the script, host, private installation directory and independently approved ZIP digest. It opens no profile and runs no downloaded code. Its local receipt detects older or conflicting alpha builds while retained. It cannot defend against a compromised distributor, deleted state, a full disk rollback or a hostile local administrator. Future protocol changes may require new identities and migration.

## Protection and residual exposure

| Layer | Protection | Observable data and limits |
|---|---|---|
| Device | Private files, random 32-byte key, per-database salt, HKDF-derived keys, per-value XChaCha20-Poly1305, keyed term indexes | Bucket names, equality and access patterns, order, approximate volume and timing. File loss, rollback and malicious removal of rows remain possible. |
| Link | TLS 1.3 with required X25519MLKEM768, dual signatures bound to each session, outbound ID pinning, explicit address scope | The remote party sees a network address and peer identity. Traffic observers can infer size and timing. No anonymity or cover traffic. |
| Message | Fresh hybrid HPKE encapsulation, two signatures on the header and ciphertext digest, 1 KiB padding buckets | A relay sees sender, recipient, validity window, approximate size, retries and receipts. Possession of a receive seed exposes recorded ciphertext for its window. |
| Directory | Owner-signed, expiring contact cards, independent read-back after publication | Operators can observe lookups, keep old cards, return partial views or collude. Publishing reveals an address and a persistent identity. |
| Delivery | Durable queue, admission quotas, recipient-signed saved receipt, replay markers and bounded retries | An authorized peer can lie about its own storage, copy data or refuse service. A valid receipt does not imply reading, approval or execution. |
| Backup | HMAC-SHA-256 authenticates the file before installation, encrypted database values remain encrypted | A previously valid snapshot can restore old authorization, undo deletion or lose replay markers. Check freshness outside the database. |

The service does not provide Sybil resistance, global consensus, anonymous routing, per-message forward secrecy, secure hardware isolation or guaranteed delivery during a partition. Finite work and quotas can reject legitimate traffic. Select independently operated entry points and relays. Put firewalls, connection limits and resource monitoring around a public service. A public router checks the source IP of a volunteer, with no third-party dial-back. Access to a permitted IP range is still a network capability. Treat suggested endpoints as untrusted.

## Post-quantum readiness

Memory Vault v2 requires both classical and post-quantum components. Every network participant, including a relay or directory, must support the same suite. An old client cannot negotiate the protections away. Use synthetic or low-risk data in this alpha.

- **Transport.** Each link uses TLS 1.3 with [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html). The TLS certificate uses Ed25519. After the handshake each peer signs a TLS exporter, both peer IDs and a role with Ed25519 and ML-DSA-65. The server verifies the caller’s proof and sends its own before dispatch. The caller verifies the server’s proof before sending an RPC.
- **End-to-end encryption.** Each [envelope](PROTOCOL.md#envelope-construction) uses ML-KEM-768 with X25519 (X-Wing), HKDF-SHA256 and AES-256-GCM. This holds across direct delivery and relay storage. The relay sees the outer packet, identities and traffic pattern. It has no endpoint decryption key.
- **Identity.** The peer ID commits to both public signing keys. Both signatures must verify on invitations, cards, packets, records and receipts. Substituting either key changes the ID. Authenticate the ID through an independent channel.
- **Standards and review.** [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specify ML-KEM and ML-DSA. [NIST recommends accelerating migration](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security). The HPKE integration uses an [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/). The identity format, two-signature policy, channel proofs and receive key schedule are project designs. They have no independent audit or FIPS validation. Release archives have no embedded signatures. For alpha.6, [verify the detached Sigstore bundle](CONTRIBUTING.md#check-the-signed-checksum-file) for `SHA256SUMS` before relying on its digests. This verifies a signing identity and file integrity. It does not establish that the code is safe.

### What a later compromise exposes

Consider an observer who copied an encrypted envelope from a relay.

| Material acquired later | Effect |
|---|---|
| Only the long-term signing seed | Can impersonate the endpoint and issue new cards. Cannot derive any receive seed. |
| Unlock key, database and live `vault.db.keys` | Can read local stored history and decrypt envelopes for all retained windows, including keys already advertised for future use. |
| Unlock key and a normal authenticated backup | Can read its stored local history, reconstruct signing identity, grants and queued work. The archive omits the independent receive seeds. |
| An old receive seed or a disk snapshot containing the encrypted seed and its unlock material | Can decrypt recorded packets from that window even after the live endpoint retires the key. |

The endpoint moves to a new random receive key every seven days without an online key lookup. Keep the old key for up to seven more days for delayed mail. Keys become eligible for removal at the end of this overlap. An online host checks on startup and during maintenance, normally within a minute. A stopped host cannot clean up until it runs again. A wrong clock can delay cleanup or destroy needed keys early. Protect the host clock.

This limits historical exposure by window. It does not provide immediate erasure after a receipt, recovery from ongoing endpoint compromise, or protection for copies saved by recipients. File replacement and clearing buffers cannot guarantee physical erasure from SSDs, swap, snapshots, crash dumps, process memory or backups. Previously recorded v1 traffic gains no protection from a v2 upgrade.

### Who can still read a message?

Mail is addressed to individual recipients. There is no shared room key or group removal protocol. Removing a contact on one device cannot recall delivered plaintext or ciphertext the recipient already has keys for. For a team handoff, verify the current recipient list before sending, review queued work and exclude former recipients on every sending host.

A normal card renewal reuses keys for overlapping windows. An old copy of the receive schedule can include keys for future dates. A genuinely fresh schedule protects new mail **only once senders use the verified replacement card**. It does not revoke a copied signing identity. If the signing secret may be compromised, replace the identity and verify the new ID independently.

**Card expiry can precede the last shared key boundary by almost seven days.** In the synthetic UTC example below the first card was issued on 2026-12-10 and renewed on 2027-01-07, both at midnight. The sender used the renewed card throughout the test. The current recipient opened every packet.

| Packet creation time (UTC) | Can a sender still use the first card? | Can a copy of the initial private receive keys open this renewed-card packet? |
|---|---|---|
| Jan 7 to Jan 9, 2027 | Yes | Yes |
| Jan 9 to Jan 14, 2027 | No | Yes |
| Jan 14, 2027 at 00:00 | No | No |

Intervals start at midnight and exclude the end date. Run `go test ./internal/protocol -run '^TestRenewalOverlapPastCardExpiry$' -v -count=1` to check the boundary. For a real handoff, record the old expiry, the end of the last shared [key window](PROTOCOL.md#receive-key-schedule) and each sender's verified switch separately. The creation time alone cannot establish which card a sender used. Retrying a queued packet keeps its original ciphertext.

Run `go test ./internal/protocol -run '^TestFreshScheduleSeparatesCiphertextsWithinWindow$' -count=1` on the source tree containing this test. It uses one synthetic signing identity and two fresh receive schedules at the same timestamp. Each ciphertext opens with its own key and fails authentication with the other. Both keys stay available. This checks the cryptographic boundary directly. The separate inbox recovery test checks receipt replay.

## Local client isolation

Multiple offline `agent` and `mcp` processes in one trusted OS account may share a named notes profile on a local filesystem with reliable file locking. Each call takes an exclusive lock and checks the open file, local identity and restore generation. The write transaction rechecks the current record. With JSON lines or the MCP `initialize` handshake, this process tracks up to 32 topic versions read in full or saved successfully. Conversations using one process share its observed versions. Serialize each read, decision and edit together in that case.

MCP 2026-07-28 requests carry their own protocol metadata. Client claims grant no permissions. For persistent notes, a writer with read access supplies the current `rev` as `if_rev` to edit an existing topic. This 128-bit keyed comparison value binds the local record and restore generation. It cannot fetch a record or authorize a tool. Keep it with the observed hit. A fresh read can still lead to a bad decision. Cancelling a request cannot roll back a committed transaction or prove a message was never sent.

Run one writer process per independent client. Profile names and topics do not isolate users. Mail, operator interfaces, explicit paths and one-shot commands have their own locking and update semantics. Stop clients before maintenance. File and generation checks cannot detect all same-file snapshot rollbacks. See [overlapping clients](docs/QUICKSTART.md#keep-two-clients-open).

## Key custody and recovery

Keep the 32-byte unlock file and the authenticated database archive in separate protected locations. The original key and database salt both contribute to the identity. Named profiles use a separate `.memory-vault/v2` directory in the same OS account. Keep the entire live state directory private. On Unix the reference checks ownership, mode and single-link status of sensitive files. Windows requires operator-controlled ACLs. The operator must control every ancestor directory. Protect the machine running the unlocked profile.

A profile that advertises a card has an extra encrypted `vault.db.keys` file. It uses XChaCha20-Poly1305 with a separate HKDF key, a fresh 24-byte nonce and the identity in the associated data. Updates stage and sync the file before publication. Unix hosts also sync the directory. Opening a live profile that previously advertised a card fails if its key state is missing or corrupt. An already running host can retain keys in memory. Do not copy just a live database to move it. A full disk image may preserve retired keys. Use `vault backup` for an archive without receive keys. This read-only operation verifies the profile using the unlock key and never loads, repairs or retires receive keys. With an intact database and unlock file it can recover local notes even if `vault.db.keys` is lost.

Restore to an unused private path. Verify the restored ID and snapshot date, then review grants, revocations and outgoing jobs offline. Stop the original instance. Reconcile any later permission changes and cancellations with independent records before starting chat or network sync. Keep the restored profile offline if uncertain. Restoring a previous snapshot can reverse prior deletions and permission changes. Reissue the contact card, renew pairings, update pinned cards and republish any public routes. The restored ID can return receipts already in the archive. Undelivered old mail cannot be recovered by restoring the signing identity alone. Coordinate a fresh send only after checking for earlier delivery.

After suspected compromise, pause network activity, create a fresh identity, verify it with contacts, revoke the old identity at peers and relays, and reconcile outstanding deliveries. Changing the unlock file in place makes the database inaccessible. There is no automatic signing-key replacement or remote erasure.

This document covers v2.0.0-alpha.6. See the [operator guide](docs/OPERATIONS.md) and [protocol](PROTOCOL.md) for implementation details.
