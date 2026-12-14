# Memory Vault peer protocol 2

This document defines version 2 of the experimental peer wire protocol. The [compact agent interface](AI_START_HERE.md) and the [local operator API](docs/OPERATIONS.md) use separate dispatchers. Ordinary peer listeners have no endpoint for memory search, trust changes, file access, command execution, queue control or record approval. Only a foreground host invitation can add the text contact selected by the operator.

## Encoding and identities

The only suite in this version is hybrid. A peer that cannot verify both keys closes the connection. There is no version negotiation or v1 fallback.

Use RFC 8785 canonicalization, UTF-8, exact lower-case member names as specified, standard padded Base64 for binary values and integer seconds since the Unix epoch. IDs, signatures and binary values retain exact case. Reject invalid UTF-8, duplicate keys, unknown fields, aliases, noncanonical bytes and trailing objects. Construct typed objects before canonicalization. Omit absent optional fields, empty optionals, false optional booleans and zero optional integers. Required empty arrays such as `endpoints` are encoded as `[]`. Wire sequence and revision numbers are at most 2^53−1. Hashes are SHA-256 in 64 lower-case hex characters.

Define `domain(role, value)` as ASCII `memory-vault/2`, a zero byte, the ASCII role, another zero byte and the canonical JSON bytes of `value`. A signature is a single 5,357-byte value, with this fixed layout before Base64 encoding.

| Offset | Length | Bytes |
|---|---:|---|
| 0 | 32 | Ed25519 public key |
| 32 | 1,952 | ML-DSA-65 public key |
| 1,984 | 64 | Pure Ed25519 signature |
| 2,048 | 3,309 | ML-DSA-65 signature with empty context |

The ID is the lowercase hex SHA-256 of ASCII `memory-vault/2`, a zero byte, ASCII `identity`, another zero byte and the first 1,984 bytes. Verify the exact length and ID commitment, then require **both** signatures over the identical `domain(role, value)` bytes. Neither algorithm signs the other signature. Reject extra bytes. A change to either signing key requires a new identity and explicit trust. The reference uses randomized ML-DSA signing. Compare verified content when checking duplicate claims and equal revisions. Packet and record IDs are independent of fresh signature randomness.

For the reference profile, HKDF-SHA256 derives a 32-byte identity seed from the unlock key, database salt and info `peer-vault-db/2/identity`. Two independent HKDF-SHA256 derivations (Extract then Expand), each with this seed as input key material, empty salt and output length 32, use info `memory-vault/2/ed25519` and `memory-vault/2/ml-dsa-65` respectively. Receive keys use fresh independent randomness. They cannot be derived from these signing keys.

### Connection authentication

One peer call uses one TCP connection. The reference host presents a one-year self-signed certificate. During a new handshake it refreshes certificates that have less than a day left or are ahead of the local clock. This preserves both signing keys and the peer ID. The following steps finish before a peer accepts or sends an application request.

1. Require TLS 1.3 with group [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html) and ALPN `memory-vault/2`. Disable tickets and reject resumed sessions. Each peer proves possession of its Ed25519 certificate key in the TLS handshake.
2. Require exactly one currently valid self-signed Ed25519 certificate, with a valid signature, no unhandled critical extensions and one noncritical `subjectAltPublicKeyInfo` extension (OID `2.5.29.72`). Its value is the canonical 1,974-byte DER SubjectPublicKeyInfo of the ML-DSA-65 public key (OID `2.16.840.1.101.3.4.3.18`, parameters absent). Compute the claimed ID from both raw keys. The caller pins the expected ID. No DNS, CA or IP ownership establishes identity.
3. Both sides derive 32 bytes from the TLS exporter with label `EXPORTER-memory-vault/2` and empty context. Form the canonical object `{"client":clientID,"exporter":base64(exporter),"server":serverID}` using the IDs from this connection. The exporter stays local.
4. First the client sends a proof with role `tls-client` over this object. The server verifies it before returning a proof with role `tls-server`. The client verifies that proof before sending a request. Each proof is a four-byte unsigned big-endian length equal to 5,357 followed by the raw signature value above. A wrong proof, unexpected key or wrong length fails authentication. An interrupted proof exchange cannot establish a session.
5. Only then send one request and one response. Each direction uses one unsigned 32-bit big-endian length followed by a canonical JSON object of 1 through 1,048,576 bytes without a newline.

The second proof layer binds both identities to this TLS connection, including their roles. It is a Memory Vault protocol step outside TLS CertificateVerify.

## Signed objects

| Object | Required unsigned fields | Optional unsigned fields | Construction |
|---|---|---|---|
| Contact card | `id,box,endpoints,revision,expires` | `router` | Add `signature` with role `contact` over the unsigned address. `box` is the public key schedule below. |
| Invitation | `card,nonce,until` | `expect,via` | Add `signature` with role `invite` over the offer. Use a freshly signed contact card, a 32-byte random nonce in lowercase hex and a deadline 300 seconds from issuance. |
| Memory record | `author,nonce,created,kind,text` | `tags` | Sign the claim with role `memory`. Add `signature` and `id` equal to the hash of `domain("memory", claim)`. The nonce is 32 random bytes in lower-case hex. |
| Signed answer | `v,from,to,reply_to,question_sha256,rule,statement,as_of,expires` | none | Sign the claim with role `answer-v1` and add `signature`. Only inside an encrypted notice. |
| Packet | `from,to,created,expires,cipher` | none | Sign the four header fields plus `digest` of the raw ciphertext with role `packet`. Send `cipher` in place of `digest` plus `signature`. The packet ID is the hash of `domain("packet", commitment)`, where the commitment contains `from,to,created,expires,digest`. |
| Receipt | `id,from,to,at` | none | The destination signs the packet ID, original direction and save time with role `saved`. Add `signature`. |

A card lists up to three unique canonical IP:port strings. Use square brackets around IPv6, a nonzero port, no scope zone, no IPv4-mapped IPv6, no hostname and no wildcard. A volunteer router advertises exactly one endpoint. Revision is positive. The reference host chooses `max(previous + 1, unix_seconds * 1024)` so it can publish a higher revision after restoring an older archive when its clock has advanced. At equal revisions require identical addresses, including the exact key schedule. A higher authenticated revision may rotate the schedule. The local operator controls contact replacement. Cards expire within 30 days plus 120 seconds of allowed skew. The default host scope permits loopback alone. LAN and Internet scopes require explicit selection and are separate.

A claim carries 1 through 8,192 UTF-8 bytes of text, up to 12 distinct nonempty tags of at most 64 bytes each and one kind from `note, fact, decision, preference, goal, progress, correction, experience`. Only the original author may send the record. A claim cannot carry local relevance scores, graph links, private annotations or rights. Reject timestamps more than 120 seconds in the future, NUL, whitespace-only text and locally prohibited inputs.

### Receive key schedule

A card lasts 2,592,000 seconds (30 days). Divide Unix seconds into 604,800-second windows anchored at zero. For a card expiring at `E`, calculate inclusive window indices as follows.

```text
first = floor(max(0, E - 2592000 - 120) / 604800)
last  = floor((E - 1) / 604800)
slot  = floor(packet.created / 604800) - first
```

Concatenate one 1,216-byte X-Wing public key per window in increasing index order, then Base64 encode once as `box`. Expect five or six keys at current dates. Reject incorrect lengths, invalid keys, duplicate keys, expired cards and out-of-range slots. The 120-second allowance lets a sender with a slightly slower clock use a newly issued card near a boundary. Sender and receiver select the same window from the authenticated creation time, even if a relay delivers the packet next week.

The reference generates an independent random 32-byte X-Wing seed for each window. It commits private state before releasing the card and reuses overlapping windows on renewal. Keep a key for window `w` until `(w + 1) * 604800 + 604800` so the last possible packet can complete its lifetime. The host retains up to seven seeds. The saved lower bound prevents regenerating retired windows on clock rollback while current key state is intact. Restoring earlier key files or disk images can roll back that bound. See the [recovery limits](SECURITY.md#key-custody-and-recovery) for snapshots, inactive profiles and endpoint compromise.

## Envelope construction

1. Construct `header` from `from,to,created,expires`. Sender and recipient differ. Lifetime is 60 through 604,800 seconds. Reject a future creation time beyond 120 seconds and an expiration time at or before the current second.
2. Encode ordinary or typed content. Ordinary content has optional `text` of at most 16,384 UTF-8 bytes, optional `records` of at most four distinct verified records signed by `from` and optional `reply_to` containing a packet ID. Include text or at least one record. Typed content has `work` and obeys the rules below.
3. Prefix the canonical content bytes with their four-byte unsigned big-endian length. Append zero bytes to the next multiple of 1,024 bytes, with zero through 1,023 padding bytes.
4. Use [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) base mode with [MLKEM768-X25519 (X-Wing)](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) `0x647a`, HKDF-SHA256 `0x0001` and AES-256-GCM `0x0002`. The KEM integration is an IETF draft. Use the selected public key, `domain("hpke", header)` as info, empty additional authenticated data and one seal at sequence zero with fresh encapsulation. Concatenate the 1,120-byte encapsulation and AEAD output including its 16-byte tag. Require a nonempty multiple of 1,024 plaintext bytes and a total ciphertext length of at most 122,880 bytes. This aggregate limit also applies when JSON escapes expand input.
5. Compute and sign the commitment. A relay verifies both outer signatures, timing and admission rules without opening the ciphertext. On first delivery, verify identity, authorization, length, timestamps, both signatures, authenticated decryption, canonical padding and all enclosed claims before accepting. A duplicate may return the previously committed receipt after verifying the current grant, original path restrictions, signed packet and stored receipt.

The [synthetic vector](testdata/envelope.json) contains a signed card, packet, plaintext, receipt and a deliberately public test-only `seed`. It is valid at Unix second 1800000001. The recipient's identity seed is SHA-256 of UTF-8 `Memory Vault public fixture recipient`. The Base64 `seed` is the separate raw 32-byte X-Wing private seed for slot 2 (zero-based). Use the KEM's private-key decoder directly. X-Wing expands that seed with SHAKE256 into the 64-byte ML-KEM seed and 32-byte X25519 seed. Never use this fixture for real traffic. The [Node reader](https://github.com/qh-work/memory-vault-sync/blob/main/tests/envelope.test.mjs) independently verifies the signatures, key selection, KEM, HPKE, padding, records and receipt.

### Work v1

`work` is an encrypted object with exactly `v:1`, `kind` and an optional `memory`. Unknown members or versions fail closed. An ordinary `notice` or `request` requires nonblank `text` and may carry a `memory` hint of `session` or `review`. A `notice` may include `reply_to` at the content level naming a current request sent to this responder. A reply expires by the request deadline. The [signed answer](#signed-answers) variant carries a separate claim in place of text. A `command` or `proposal` requires text and no hint. An `agree`, `decline` or `withdraw` requires only `work` and `reply_to` naming the proposal. Other combinations and all typed attachments are invalid. See the [schema](schemas/work-v1.schema.json) and [interoperability guide](docs/WORK.md).

Bind each reply to the exact original packet ID, direction, participants, current authorization epoch and local restore generation. Require both mail grants for agreements. Only the respondent can agree or decline. Either party can withdraw. Verify the agreed text at the host before signing an approval. The packet commitment covers those terms. The local digest check is lowercase SHA-256 over the original UTF-8 text bytes. Only the packet reference travels in a vote. A peer can sign without honestly reviewing content.

An approval cannot outlive its proposal in transit. A decline or withdrawal may use the 60-second minimum packet lifetime during the final minute. The proposal's deadline always limits its effect. Contradictory choices invalidate positive agreement. Withdrawal takes precedence regardless of arrival order. A recipient can hold an authenticated early withdrawal keyed by the sender and referenced packet for the maximum packet lifetime plus clock skew. No early approval is accepted.

For a request, the reference host derives an opaque local `ref` from a keyed index over its packet ID. These handles stay local. An untyped `reply_to` remains ordinary mail. Never promote text into typed content or infer a decision from a receipt. An older endpoint can reject the new field. No retry strips it. The cryptographic protocol and relay header remain unchanged.

### Signed answers

The encrypted content has exactly `work:{"v":1,"kind":"notice"}`, `reply_to` and `answer`. No text, memory hint or records accompany it. The `answer` object consists of the fields below and the standard hybrid `signature` over `domain("answer-v1", claim)`. The claim omits only the signature. Never accept a valid packet signature as a substitute for either answer signature.

| Claim field | Required check |
|---|---|
| `v` | Integer 1 |
| `from`, `to` | Distinct signer and recipient IDs matching the enclosing packet and the pinned peers |
| `reply_to` | Full original request packet ID, identical to the content reference |
| `question_sha256` | Lowercase hex SHA-256 of the nonblank request text encoded as exact UTF-8 without normalization |
| `rule` | Case-sensitive local rule identifier matching `[A-Za-z0-9][A-Za-z0-9._/-]{0,95}` in full. Never resolve it as a path or URL |
| `statement` | Nonblank UTF-8 text of at most 2,048 bytes. Apply the privacy checks to both statement and rule |
| `as_of`, `expires` | Positive Unix seconds. Require `as_of <= packet.created`, `expires == packet.expires` and `1 <= expires - as_of <= 86400`. Require `as_of <= now < expires` without skew allowance |

Store the question digest in the requester's encrypted job before sending. On receipt verify the packet, both claim signatures, time window, active request, grants, IDs and digest before committing the inbox row. Reject signed replies to jobs without this digest. The responder compares its caller's entire question with the original live inbox record. The original request deadline must be known and the new packet must retain at least the usual 60 seconds at creation. Neither endpoint automatically downgrades a rejected answer to plain text.

For offline verification pin the expected IDs, complete question, rule, maximum age and clock independently. Require `1 <= max_age <= 86400` and `now - as_of <= max_age` in addition to the claim validity window. This verifies a statement under a known key. It cannot prove current grants, original packet delivery, application semantics, truth or consistency with other claims. See the [host guide](docs/WORK.md#verify-a-signed-answer).

## Peer calls

Each request has `op` and only the fields in its row. The authenticated TLS identity is the caller. A success is a JSON object. Empty success is `{}`. An error is `{"error":"code"}`. Treat malformed responses or missing required evidence as failures.

| `op` | Request fields | Success and authority |
|---|---|---|
| `pair` | `card,id` | Only the temporary direct invitation listener. Require the TLS caller to own this contact card and the private invitation. Return `admitted:true` only after committing the text grant. |
| `deliver` | `packet` | The caller must be `from`. The final recipient verifies local receive consent, saves the message and returns `receipt`. |
| `put` | `packet` | Caller is `from`. The relay requires a current lane covering `to` and the full packet lifetime. Returns `stored:true` and an optional saved receipt. |
| `check` | `peer,id` | Caller is the original sender. `peer` is the recipient. The relay returns `stored:true` and the saved receipt when present. |
| `fetch` | optional `after,through` together | Return at most six `items` containing `seq,packet` for the TLS caller across all senders. Check each lane and generation. No caller-supplied mailbox ID. |
| `confirm` | `receipt` | The authenticated destination supplies its signed receipt. The relay replaces the body with the receipt and returns empty success. |
| `find` | `id` and optional `position` | Return optional `found` with the signed card and up to eight contact hints in `closer`. A hint grants no consent. |
| `publish` | `card` | Only the owner can publish their own valid card. Return empty success. |
| `join` | `card` | Both parties must volunteer. The source IP must match the advertised IP. The response includes `router`, optional `admitted:true`, and `find` results for the joining peer. The returned router address must match the address dialed. |

Remote errors are drawn from `invalid, expired, unauthorized, conflict, capacity, not_found, corrupt, busy, unavailable, private_input, internal`. Do not transmit exception text, paths, keys, command output or input fragments. A transport failure cannot prove whether a write committed.

### Operator pairing

A private invitation line is the ASCII prefix `mv2.` followed by the unpadded URL-safe Base64 encoding of the canonical signed invitation. Its length is at most 36,864 bytes before the line ending. Use an authenticated private pipe or a private file. Terminal line limits can truncate a valid invitation. `until` must be in the future and at most 300 seconds ahead plus the 120-second clock allowance. The issuer enforces its own five-minute deadline. Require the card to remain valid through the deadline. Neither card may offer routing. The invitation grants one peer the opportunity to bind a text-only contact. The host chooses the local short name. A model can see that alias, its enabled tools and returned previews. Operators keep private keys, invitation proofs, peer IDs and grant configuration outside tool arguments. Use an alias that is safe to display.

Both operators use an authenticated private channel. A signed self-introduction alone cannot identify someone to a stranger. `expect` pins the intended responder's full identity if known. The receiving host can separately pin the expected inviter. Reject self-pairing, a mismatched pin, a mismatched relay or an address outside the selected scope. Generate a new token for each attempt. Never retain it in the database, prompts, arguments or logs. Remove any temporary handoff file after use. The proof is the lowercase SHA-256 digest of the entire ASCII invitation, including the prefix and excluding the line ending. Protect the proof as carefully as the token.

**Direct.** Each card advertises one reachable address. The responder connects with the inviter's key pinned, using its own selected source IP. It presents its signed card and the proof in `id`. Require the advertised address to match the source IP, verify the card and compare the proof before committing. Exactly one acceptance consumes the active invitation. The listener waits for the response write and then closes. The responder commits after the authenticated positive response.

**Relay.** Both hosts must have explicitly selected the same already trusted `via` ID. Both cards have empty endpoint lists. The relay requires an existing quota in the responder-to-inviter direction covering a 300-second packet. Reserve at least 32 KiB of free logical quota for the signed pairing reply. The payload is canonical `{"card":...,"proof":...}` padded as for mail. Use the separate `hpke-pair` domain instead of `hpke` with the same header, signing and packet format. It cannot be opened as an ordinary message. The relay exposes no pairing API and ordinary messages cannot create contacts.

Before disclosing the invitation, the inviter fetches one page to snapshot the largest of `after` and `through`. Older mail cannot contain a response. During this invitation only, a fresh snapshot can start after that value or the last fully scanned sequence, using `through=2^53−1` when `after` is positive. The relay clamps it to the mailbox high-water mark. Continue within a snapshot using the returned ceiling. The inviter examines at most four pages per batch, checks sender, proof and signed card, commits a single grant, and then confirms just that packet. Other mail stays queued. The responder uses `put` and `check` and commits only after verifying the inviter's signed receipt. The invitation wait has a separate, ephemeral cursor.

A local commit binds the name, ID, local address or relay and exact two-way text grant. No attachment, sharing, import or routing permission follows. The two commits cannot be atomic across failures. For recovery, repeat the exchange using the same names and known identity pins. Renewal requires both new cards to advance their revisions, unchanged identities and an unchanged local route policy. Revocation reserves the name, invalidates queued disclosures and prevents automatic re-pairing.

### Mailbox rotation

The first fetch omits both cursors. The reply's `after` is the last scanned sequence. A nonzero `through` fixes the upper bound for the current rotation. Continue by sending both values unchanged. Require strictly increasing item sequences no larger than `after`, a constant ceiling, the exact destination and a currently authorized sender and relay. If no `through` is returned, restart the next poll from the beginning. Pages can omit entries that are revoked or expired. Declined items never receive confirmation. This lets later authorized traffic progress and gives older entries another opportunity even under ongoing arrivals.

A host using one named contact keeps a separate encrypted polling cursor. Skip and leave unconfirmed any other sender's ciphertext. The reference host can skip up to three unrelated pages before processing a fourth, remembers fully skipped pages on timeout, and never advances beyond a partly handled page on interruption. An empty local preview gives no assurance that every upstream page has been checked. Saved messages keep a per-contact cursor independent of the full inbox.

The sender freezes its packet and relay set before the first attempt. It tries direct delivery first. Approved relay placement uses the highest SHA-256 scores of `vault-placement/1`, one zero byte, the ASCII packet ID and the ASCII relay ID. Use at most three copies from up to 16 eligible relays. Each relay separately admits one directed lane. A stored copy or a TLS reply cannot substitute for a receipt signed by `to` over the exact packet ID, direction and valid save time.

Each occupied slot consumes 1,024 logical metadata bytes and a 5,357-byte signature. Add the raw ciphertext length while queued. A minimal live slot costs 8,541 bytes. Confirmation releases only the ciphertext allocation, leaving 6,381 bytes until expiry. Cap a relay instance at 65,536 slots and 512 MiB of logical charges. Per-lane limits apply too. Base64 expansion, indexes, encrypted rows and database pages can increase disk usage.

### Discovery and routing

The XOR target for position zero is the ID. For positions one and two, hash the concatenation of ASCII `memory-vault/2`, a zero byte, ASCII `position`, a zero byte, the 64 ASCII characters of the ID and one unsigned byte for the position. Each `find` still uses the original ID for the directory row. A holder can answer at any position.

A host can use one to three positions and one to eight copies. Default publication aims for five distinct verified holders across three positions. At each position request the ceiling of remaining copies divided by remaining positions. Never count the same identity twice. A holder is counted only after a separate read-back and verification of the same address and revision. Lookup tries additional positions only on a miss. Positions increase logical separation, with no guarantee of independent operators, physical locations or networks.

The reference table uses 256 shared-prefix buckets, each with at most eight pinned routes and eight learned volunteer routes. Pinned entries are introduced only with separate consent. A join authenticates the volunteer directly. Learning is bounded to two entries per public IPv4 /24 or IPv6 /48 within a bucket. Hints and incoming messages do not silently enroll contacts. Refresh checks at most eight learned entries, rotates persistently, and retires an expired route or one that fails three probes. Manual grants remain independent.

A lookup uses a 32-candidate shortlist, batches of three and the nearest eight responsive peers. In a slow network, another batch may proceed after 250 ms, capped at nine probes in flight. Individual search probes have a 2.5-second timeout. The three positions share 30 seconds and 192 search probes. Divide the unused probe budget by the remaining positions. Publication also uses bounded writes and read-backs against the live frontier. Stop when untried peers no longer improve the frontier or a budget runs out. `incomplete` can accompany a valid result if some probes failed. A miss is inconclusive.

## Persistence and retry

For an idempotency key, the reference endpoint commits the request digest, local effect and any scheduling state together before reporting success. A topic update without a key can restore a previously superseded value if replayed after another update. Reusing a request key for different input returns `conflict`. A destination commits an inbox entry, replay marker and exact saved receipt in one durable transaction. Duplicate packets return that receipt, including after inbox consumption while the packet is valid. A time floor fences off expired packets after cleanup. Restoring a whole older database rolls back this protection.

A v2 backup excludes the rotating receive keys. Restore preserves the identity and the last archived revision but invalidates the local card. Issue a higher card and renew contacts before restarting communications. A peer may have pinned a more recent revision than the one in the archive. A changed address at the same revision remains a conflict. After checking the clock and the pinned revision, an operator can request a fresh revision with `{"op":"card","args":{"renew":true}}` on the local admin interface. A still-valid, authenticated retry of an already saved packet can recover its exact receipt. An unseen pre-restore ciphertext cannot be opened with the restored profile.

Relay status is `stored` until the recipient's receipt can be checked. Only `saved` is positive delivery evidence. `blocked`, `cancelled_unconfirmed` and `expired_unconfirmed` stop retries. A signer can misrepresent its own storage. Exactly-once external effects, global ordering, global revocation and hidden metadata are outside this protocol.

See [security](SECURITY.md) for the threat model and [capacity](docs/SCALING.md) for per-node limits.
