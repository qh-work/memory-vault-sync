# Changelog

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
