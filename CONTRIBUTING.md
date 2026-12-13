# Contributing

Use synthetic fixtures and disposable directories. Keep operator authority out of agent tools, mailbox data out of search until explicit import, and network operations out of local recall. Describe who can observe each new field. Bound work by time, bytes and count, and document retry, expiry and rollback behavior. Never upload private databases, keys, identifiable logs or host paths.

## Build and test

The release toolchain is Go 1.27.5. Go module checksums are in `go.sum`. Python 3.10+ and Node 24 are used for client checks. There are no Python or npm runtime packages to install.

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

Use an empty output directory outside the checkout or an ignored build directory. Full bundles require a clean source tree. ZIPs include allowlisted regular files, fixed entry timestamps and per-target binaries. Confirm the main branch checks and exact commit before publishing. Build with default Go architecture settings. The manifest records both file and binary digests. ZIP byte reproducibility also depends on Python and zlib.

```sh
python3 scripts/package.py --platform linux-amd64 --out dist/check
python3 scripts/package.py --release --out dist/release --expect-commit "$(git rev-parse HEAD)"
python3 scripts/package.py --verify-only --out dist/release --expect-commit "$(git rev-parse HEAD)"
```

Treat the compact interface as a cost budget. New capabilities need concrete use cases. Measure tool-list and response size and provide an explicit host permission for each independent effect.
