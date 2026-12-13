# Memory Vault peer protocol 1

This document defines version 1 of the experimental peer wire protocol. The [compact agent interface](AI_START_HERE.md) and the [local operator API](docs/OPERATIONS.md) use separate dispatchers. Ordinary peer listeners have no endpoint for memory search, trust changes, file access, command execution, queue control or record approval. Only a foreground host invitation can add the text contact selected by the operator.

## Encoding and identities

One peer call uses one TCP connection, TLS 1.3 and ALPN `memory-vault/1`. Both ends present a single self-signed Ed25519 certificate valid at the time of connection and prove possession in the handshake. The peer ID is the raw 32-byte Ed25519 public key in lowercase hexadecimal. Outbound callers check the exact expected ID. Public CAs, DNS and IP ownership do not identify a peer. TLS session tickets are disabled.

Each direction carries one unsigned 32-bit big-endian byte length followed by a canonical JSON object of 1 through 1,048,576 bytes. There is no newline. Use RFC 8785 canonicalization, UTF-8, exact lower-case member names as specified, standard padded Base64 for binary values and integer seconds since the Unix epoch. IDs, signatures and binary values retain exact case. Reject invalid UTF-8, duplicate keys, unknown fields, aliases, noncanonical bytes and trailing objects. Construct typed objects before canonicalization. Omit absent optional fields, empty optionals, false optional booleans and zero optional integers. Required empty arrays such as `endpoints` are encoded as `[]`. Wire sequence and revision numbers are at most 2^53−1. Hashes are SHA-256 in 64 lower-case hex characters.

Define `domain(role, value)` as ASCII `memory-vault/1`, a zero byte, the ASCII role, another zero byte and the canonical JSON bytes of `value`. All signatures use ordinary Ed25519 on that byte string. Signing and encryption keys are independent. A local implementation may choose its own secure key storage. The reference derives Ed25519 and X25519 HPKE keys from different HKDF domains. A contact changing either public key requires a new trust decision and identity.

## Signed objects

| Object | Required unsigned fields | Optional unsigned fields | Construction |
|---|---|---|---|
| Contact card | `id,box,endpoints,revision,expires` | `router` | Add `signature` with role `contact` over the unsigned address. `box` is the 32-byte X25519 public key. |
| Invitation | `card,nonce,until` | `expect,via` | Add `signature` with role `invite` over the offer. Use a freshly signed contact card, a 32-byte random nonce in lowercase hex and a deadline 300 seconds from issuance. |
| Memory record | `author,nonce,created,kind,text` | `tags` | Sign the claim with role `memory`. Add `signature` and `id` equal to the hash of the raw signature. The nonce is 32 random bytes in lower-case hex. |
| Packet | `from,to,created,expires,cipher` | none | Sign the four header fields plus `digest` of the raw ciphertext with role `packet`. Send `cipher` in place of `digest` plus `signature`. The packet ID is the hash of that signature. |
| Receipt | `id,from,to,at` | none | The destination signs the packet ID, original direction and save time with role `saved`. Add `signature`. |

A card lists up to three unique canonical IP:port strings. Use square brackets around IPv6, a nonzero port, no scope zone, no IPv4-mapped IPv6, no hostname and no wildcard. A volunteer router advertises exactly one endpoint. Revision starts at one. A higher revision for the same ID must retain `box`. At equal revisions only the exact same signed address is accepted. Cards expire within 30 days plus 120 seconds of allowed skew. The default host scope permits loopback alone. LAN and Internet scopes require explicit selection and are separate.

A claim carries 1 through 8,192 UTF-8 bytes of text, up to 12 distinct nonempty tags of at most 64 bytes each and one kind from `note, fact, decision, preference, goal, progress, correction, experience`. Only the original author may send the record. A claim cannot carry local relevance scores, graph links, private annotations or rights. Reject timestamps more than 120 seconds in the future, NUL, whitespace-only text and locally prohibited inputs.

## Envelope construction

1. Construct `header` from `from,to,created,expires`. Sender and recipient differ. Lifetime is 60 through 604,800 seconds. Reject a future creation time beyond 120 seconds and an expiration time at or before the current second.
2. Encode a content object with optional `text` of at most 16,384 UTF-8 bytes, optional `records` of at most four distinct verified records signed by `from` and optional `reply_to` containing a packet ID. Include text or at least one record.
3. Prefix the canonical content bytes with their four-byte unsigned big-endian length. Append zero bytes to the next multiple of 1,024 bytes, with zero through 1,023 padding bytes.
4. Use RFC 9180 HPKE base mode. KEM is DHKEM(X25519, HKDF-SHA256) `0x0020`, KDF is HKDF-SHA256 `0x0001`, AEAD is AES-256-GCM `0x0002`. Use the card's `box`, `domain("hpke", header)` as info, no additional authenticated data, and one seal operation at sequence zero with a fresh encapsulation. Concatenate the 32-byte encapsulation and AEAD output, including its 16-byte tag. Limit the total to 98,304 bytes.
5. Compute and sign the commitment described above. Verify every signature, identity, time, length, padding byte and authority again at the destination. A relay verifies the outer signature and admission rules without access to plaintext.

The [synthetic vector](testdata/envelope.json) includes a signed card, a packet, its expected plaintext and a receipt, valid at second 1800000001. The test recipient seed is SHA-256 of UTF-8 `Memory Vault public fixture recipient`. Apply HKDF-SHA256 with empty salt, info `memory-vault/1/hpke` and length 32, then the KEM's RFC 9180 DeriveKeyPair. The Ed25519 seed uses a separate HKDF with info `memory-vault/1/ed25519`. Never reuse these public fixtures for actual identities. Independent Node checks live in [tests/envelope.test.mjs](https://github.com/qh-work/memory-vault-sync/blob/main/tests/envelope.test.mjs).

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

A private invitation line is the ASCII prefix `mv1.` followed by the unpadded URL-safe Base64 encoding of the canonical signed invitation. Its length is at most 2,048 bytes before the line ending. `until` must be in the future and at most 300 seconds ahead plus the 120-second clock allowance. The issuer enforces its own five-minute deadline. Require the card to remain valid through the deadline. Neither card may offer routing. The invitation grants one peer the opportunity to bind a text-only contact. The host chooses the local short name. A model can see that alias, its enabled tools and returned previews. Operators keep private keys, invitation proofs, peer IDs and grant configuration outside tool arguments. Use an alias that is safe to display.

Both operators use an authenticated private channel. A signed self-introduction alone cannot identify someone to a stranger. `expect` pins the intended responder's full identity if known. The receiving host can separately pin the expected inviter. Reject self-pairing, a mismatched pin, a mismatched relay or an address outside the selected scope. Generate a new token for each attempt and keep it out of persistent state. The proof is the lowercase SHA-256 digest of the entire ASCII invitation, including the prefix and excluding the line ending. Protect the proof as carefully as the token.

**Direct.** Each card advertises one reachable address. The responder connects with the inviter's key pinned, using its own selected source IP. It presents its signed card and the proof in `id`. Require the advertised address to match the source IP, verify the card and compare the proof before committing. Exactly one acceptance consumes the active invitation. The listener waits for the response write and then closes. The responder commits after the authenticated positive response.

**Relay.** Both hosts must have explicitly selected the same already trusted `via` ID. Both cards have empty endpoint lists. The relay requires an existing quota in the responder-to-inviter direction covering a 300-second packet. The payload is canonical `{"card":...,"proof":...}` padded as for mail. Use the separate `hpke-pair` domain instead of `hpke` with the same header, signing and packet format. It cannot be opened as an ordinary message. The relay exposes no pairing API and ordinary messages cannot create contacts.

Before disclosing the invitation, the inviter fetches one page to snapshot the largest of `after` and `through`. Older mail cannot contain a response. During this invitation only, a fresh snapshot can start after that value or the last fully scanned sequence, using `through=2^53−1` when `after` is positive. The relay clamps it to the mailbox high-water mark. Continue within a snapshot using the returned ceiling. The inviter examines at most four pages per batch, checks sender, proof and signed card, commits a single grant, and then confirms just that packet. Other mail stays queued. The responder uses `put` and `check` and commits only after verifying the inviter's signed receipt. The invitation wait has a separate, ephemeral cursor.

A local commit binds the name, ID, local address or relay and exact two-way text grant. No attachment, sharing, import or routing permission follows. The two commits cannot be atomic across failures. For recovery, repeat the exchange using the same names and known identity pins. Renewal requires both new cards to advance their revisions, unchanged identities and an unchanged local route policy. Revocation reserves the name, invalidates queued disclosures and prevents automatic re-pairing.

### Mailbox rotation

The first fetch omits both cursors. The reply's `after` is the last scanned sequence. A nonzero `through` fixes the upper bound for the current rotation. Continue by sending both values unchanged. Require strictly increasing item sequences no larger than `after`, a constant ceiling, the exact destination and a currently authorized sender and relay. If no `through` is returned, restart the next poll from the beginning. Pages can omit entries that are revoked or expired. Declined items never receive confirmation. This lets later authorized traffic progress and gives older entries another opportunity even under ongoing arrivals.

A host using one named contact keeps a separate encrypted polling cursor. Skip and leave unconfirmed any other sender's ciphertext. The reference host can skip up to three unrelated pages before processing a fourth, remembers fully skipped pages on timeout, and never advances beyond a partly handled page on interruption. An empty local preview gives no assurance that every upstream page has been checked. Saved messages keep a per-contact cursor independent of the full inbox.

The sender freezes its packet and relay set before the first attempt. It tries direct delivery first. Approved relay placement uses the highest SHA-256 scores of `vault-placement/1`, one zero byte, the ASCII packet ID and the ASCII relay ID. Use at most three copies from up to 16 eligible relays. Each relay separately admits one directed lane. A stored copy or a TLS reply cannot substitute for a receipt signed by `to` over the exact packet ID, direction and valid save time.

### Discovery and routing

The XOR target for position zero is the ID. For positions one and two, hash the concatenation of ASCII `memory-vault/1`, a zero byte, ASCII `position`, a zero byte, the 64 ASCII characters of the ID and one unsigned byte for the position. Each `find` still uses the original ID for the directory row. A holder can answer at any position.

A host can use one to three positions and one to eight copies. Default publication aims for five distinct verified holders across three positions. At each position request the ceiling of remaining copies divided by remaining positions. Never count the same identity twice. A holder is counted only after a separate read-back of the exact signed card. Lookup tries additional positions only on a miss. Positions increase logical separation, with no guarantee of independent operators, physical locations or networks.

The reference table uses 256 shared-prefix buckets, each with at most eight pinned routes and eight learned volunteer routes. Pinned entries are introduced only with separate consent. A join authenticates the volunteer directly. Learning is bounded to two entries per public IPv4 /24 or IPv6 /48 within a bucket. Hints and incoming messages do not silently enroll contacts. Refresh checks at most eight learned entries, rotates persistently, and retires an expired route or one that fails three probes. Manual grants remain independent.

A lookup uses a 32-candidate shortlist, batches of three and the nearest eight responsive peers. In a slow network, another batch may proceed after 250 ms, capped at nine probes in flight. Individual search probes have a 2.5-second timeout. The three positions share 30 seconds and 192 search probes. Divide the unused probe budget by the remaining positions. Publication also uses bounded writes and read-backs against the live frontier. Stop when untried peers no longer improve the frontier or a budget runs out. `incomplete` can accompany a valid result if some probes failed. A miss is inconclusive.

## Persistence and retry

For an idempotency key, the reference endpoint commits the request digest, local effect and any scheduling state together before reporting success. A topic update without a key can restore a previously superseded value if replayed after another update. Reusing a request key for different input returns `conflict`. A destination commits an inbox entry, replay marker and exact saved receipt in one durable transaction. Duplicate packets return that receipt, including after inbox consumption while the packet is valid. A time floor fences off expired packets after cleanup. Restoring a whole older database rolls back this protection.

Relay status is `stored` until the recipient's receipt can be checked. Only `saved` is positive delivery evidence. `blocked`, `cancelled_unconfirmed` and `expired_unconfirmed` stop retries. A signer can misrepresent its own storage. Exactly-once external effects, global ordering, global revocation and hidden metadata are outside this protocol.

See [security](SECURITY.md) for the threat model and [capacity](docs/SCALING.md) for per-node limits.
