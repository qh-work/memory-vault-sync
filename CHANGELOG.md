# Changelog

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
