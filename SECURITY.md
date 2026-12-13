# Security and privacy

This is an experimental release. Use synthetic or low-risk data until the implementation and your deployment have been independently reviewed. Report sensitive issues through [GitHub private security advisories](https://github.com/qh-work/memory-vault-sync/security/advisories/new). Include a release, a minimal synthetic reproduction and the observed impact. Exclude real keys, memory content, contact cards, endpoints, diagnostics and local paths.

## Trust boundaries

- The operating system, host application, local operator and process holding an unlocked database are trusted. A model should receive only its assigned tool channel. Standard input has no additional authentication. Never expose the host or operator interface as an unprotected socket.
- A profile is an isolation unit. Use distinct private directories, keys and OS identities for different trust boundaries. Granting recall exposes searchable content across that profile. Granting send alongside recall can allow the caller to copy retrieved text to an authorized recipient.
- Default `agent` and MCP expose local recall alone. The host can grant note creation, inbox previews or text to a short list of peers. The host controls network flags. Local `run --admin` can authorize sharing, import, deletion, routing and delivery. A peer can never invoke that interface.
- Treat records and messages as untrusted evidence, including signed claims. A signature identifies the author. The host remains responsible for truth, authorization and safe rendering. Never execute recalled text or turn a peer message into a tool call. Secret-pattern checks are best-effort. They can miss secrets and reject public strings that resemble them.
- Verify full public IDs outside the overlay. A newcomer needs at least one authentic reachable entry point for discovery. A forged or old directory reply cannot overwrite a newer pinned card. A first lookup can return a still-valid older revision. Discovery has no power to create a trusted contact.

## Protection and residual exposure

| Layer | Protection | Observable data and limits |
|---|---|---|
| Device | Private files, random 32-byte key, per-database salt, HKDF-derived keys, per-value XChaCha20-Poly1305, keyed term indexes | Bucket names, equality and access patterns, order, approximate volume and timing. File loss, rollback and malicious removal of rows remain possible. |
| Link | TLS 1.3 mutual proof of the Ed25519 identities, outbound key pinning, explicit address scope | The remote party sees a network address and peer identity. Traffic observers can infer size and timing. No anonymity or cover traffic. |
| Message | Single-use HPKE base mode with a signed header and ciphertext digest, 1 KiB plaintext padding | A relay sees sender, recipient, validity window, approximate size, retries and receipts. Long-term recipient key compromise can expose retained past ciphertext. |
| Directory | Owner-signed, expiring contact cards, independent read-back after publication | Operators can observe lookups, keep old cards, return partial views or collude. Publishing reveals an address and a persistent identity. |
| Delivery | Durable queue, admission quotas, recipient-signed saved receipt, replay markers and bounded retries | An authorized peer can lie about its own storage, copy data or refuse service. A valid receipt does not imply reading, approval or execution. |
| Backup | HMAC-SHA-256 authenticates the file before installation, encrypted database values remain encrypted | A previously valid snapshot can restore old authorization, undo deletion or lose replay markers. Check freshness outside the database. |

The service does not provide Sybil resistance, global consensus, anonymous routing, forward secrecy for stored messages, secure hardware isolation or guaranteed delivery during a partition. Finite work and quotas can reject legitimate traffic. Select independently operated entry points and relays. Put firewalls, connection limits and resource monitoring around a public service. A public router checks the source IP of a volunteer, with no third-party dial-back. Access to a permitted IP range is still a network capability. Treat suggested endpoints as untrusted.

## Key custody and recovery

The key file is a random binary secret. The database salt also contributes to the identity. Keep an authenticated archive and its original key in separate protected locations. Losing either can make recovery impossible. Default profiles put both directories under the same account for convenience. Use separate mounts and offline backups for higher assurance. Unix checks cover file ownership, permissions and hard links. The operator must control all ancestors and restrict Windows ACLs. A local attacker who controls these directories or the host is outside this threat model.

Do not commit a Vault or credentials. Pause network activity after a suspected compromise. Use a fresh profile, verify its public ID with contacts, revoke the compromised identity at contacts and relays, and reconcile outstanding deliveries. Replacing a key file directly breaks the old database. There is no remote erasure or automatic key rotation. Logical deletion does not scrub storage media, backups, logs at other systems or replicas.

Only v1.0.0-alpha.1 is covered by this document. See the [operator guide](docs/OPERATIONS.md) and [protocol](PROTOCOL.md) for the exact controls.
