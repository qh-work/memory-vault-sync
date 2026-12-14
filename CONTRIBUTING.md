# Contributing

Use synthetic fixtures and disposable directories. Keep operator authority out of agent tools, mailbox data out of search until explicit import, and network operations out of local recall. Describe who can observe each new field. Bound work by time, bytes and count, and document retry, expiry and rollback behavior. Never upload private databases, keys, identifiable logs or host paths.

## Build and test

The release toolchain is Go 1.27.5. Go module checksums are in `go.sum`. Client checks use Python 3.10+ and current Node 24 LTS (24.8+ with built-in ML-KEM and ML-DSA support). The independent envelope reader uses Node’s cryptography library and a published synthetic test seed. There are no Python or npm runtime packages to install.

```sh
go mod verify
go mod tidy -diff
go vet ./...
go test ./...
go test -race -timeout 3m ./...
go test -fuzz=FuzzWire -fuzztime=15s ./internal/protocol
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o vault ./cmd/vault
./vault demo
python3 -Werror -m unittest discover -v -s tests
node --test tests/agent.test.mjs tests/envelope.test.mjs tests/capacity.test.mjs
python3 examples/exchange.py ./vault
python3 examples/overlay.py ./vault
python3 scripts/compact.py ./vault
```

Run race and fuzz checks on a supported platform with a C compiler. The distributed endpoint is built with CGO disabled. The Windows executable is `vault.exe`. Use `VAULT_BIN` for a binary outside this directory. See [scale evidence](docs/SCALING.md) for additional experiments.

## Release

Run these commands from a trusted source checkout at the intended release commit. The native ZIP contains this guide. The build and verification scripts live in the source repository. Confirm the main branch checks and commit before publishing. Build with default Go architecture settings into an empty directory. A full release build requires a clean checkout.

```sh
python3 scripts/package.py --platform linux-amd64 --out dist/check
python3 scripts/package.py --release --out dist/release --expect-commit "$(git rev-parse HEAD)"
python3 scripts/package.py --release --verify-only --out dist/release --expect-commit "$(git rev-parse HEAD)"
```

For offline verification of a downloaded release, put exactly the six ZIPs, six MCPBs, `Start.html`, `manifest.json` and `SHA256SUMS` in one folder. From the matching trusted source, run the last command with that folder as `--out`. Supplying the independently verified 40-character commit ID directly to `--expect-commit` avoids calling Git. Otherwise full verification uses the local Git HEAD. The verifier uses the Python standard library and runs no downloaded executable. Omit `--release` to check a development build with only the targets listed in its manifest.

The standalone `Start.html` is generated only for a full release. Verification reconstructs its contents from the trusted template and the verified downloads without executing JavaScript.

Full verification checks the source version, commit, names, file types, permissions, fixed timestamps, digests and bundled guides and examples against the source. Each MCPB uses the same executable as its matching ZIP and a deterministic MCPB 0.3 manifest. It starts only `mcp --profile mcpb-notes --notes` for local recall and writing. Neither format is signed. Matching checksums alone cannot authenticate the source. Rebuild independently and compare the per-platform `executable_sha256` values in `manifest.json`. Archive bytes also depend on Python and zlib versions.

## MCP Registry

The repository's `server.json` describes the published local notes bundles. Keep it outside the archives. After full release verification from the matching tag, regenerate it using the downloaded artifacts and an independently verified release commit. Run these commands in a source checkout that contains `scripts/registry.py`.

```sh
python3 scripts/registry.py --out dist/release --expect-commit "$RELEASE_COMMIT" > server.candidate.json
diff -u server.json server.candidate.json
```

The generator rechecks all six pairs, including the exact MCPB tool preset. It does not compare bundled guides to the current working tree. Review differences before replacing the published snapshot. No network access or publication occurs. After publication, compare every URL and digest with the active [registry entry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.qh-work%2Fmemory-vault-sync/versions/latest).

Treat the compact interface as a cost budget. New capabilities need concrete use cases. Measure tool-list and response size and provide an explicit host permission for each independent effect.
