# Run the local MCP server in Docker

The [Dockerfile](../Dockerfile) builds a Linux image from this checkout. It runs the same native executable as the [standalone packages](QUICKSTART.md). No model or external account is required. The image starts an MCP server over standard input and output. It offers only `recall` and `remember`, with no peer, sync, HTTP endpoint or published port.

## Build and check

From the source root use Docker with BuildKit. Building needs access to the Go toolchain image and Go module downloads. A private HTTPS proxy can supply a trusted CA bundle to the module step using `docker build --secret id=ca_bundle,src=/absolute/path/to/ca-bundle.crt -t memory-vault-notes:local .`. Keep certificates outside the build context.

```sh
docker build -t memory-vault-notes:local .
python3 scripts/check_container.py memory-vault-notes:local
```

The optional check uses Python 3.10+ and Docker. It checks access to the license files, writes a synthetic note to a fresh volume, reopens it with read-only MCP access after a restart, checks that disallowed tools are unavailable and tests an empty temporary home. It removes its own test volume. It does not publish an image.

## Give a host persistent local notes

Configure a trusted host with permission to run Docker. Use a new volume name per trust boundary. Docker initializes the named volume from the empty private home in the image on first use. Keep standard input open with `-i` and leave TTY mode off. Disable Docker logging so the configured log driver cannot retain plaintext replies. The MCP client may still log its own traffic.

```json
{
  "mcpServers": {
    "memory-vault": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--pull=never", "--network=none", "--read-only",
        "--log-driver=none",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--mount", "type=volume,src=memory-vault-notes,dst=/home/vault",
        "memory-vault-notes:local"
      ]
    }
  }
}
```

- The image runs as UID and GID 65532. It uses `/home/vault` with mode `0700`. The filesystem can be read-only except for this one mount. Bind mounts must supply the correct ownership and permissions.
- The volume holds **both the database and its decryption key**. Anyone who controls the Docker host or volume can read the data. Give the model only its MCP channel. Avoid mounting your real home, credentials, or the Docker socket. Back up the database and key separately as described in [security and recovery](../SECURITY.md).
- Keep one host per container volume unless the underlying filesystem reliably enforces exclusive file locks across those clients. Use separate protected volumes for untrusted clients. After initialization, append `"mcp", "--profile", "container-notes", "--brief"` after the image name to expose only compact read queries. The process still needs a writable data mount. A topic name does not isolate users.

## Disposable inspection

For a local client that should discard state on exit, replace the two mount arguments with `"--tmpfs", "/home/vault:uid=65532,gid=65532,mode=0700,size=32m,noexec,nosuid,nodev"`. Start the client twice to confirm the second instance cannot recall the first test note.

For a catalog that accepts a Dockerfile, use the repository root as the build context and the included Dockerfile. Keep the image defaults where possible. If the host asks for the complete command, use `/vault mcp --profile container-notes --notes`. If it only replaces Docker CMD, supply `mcp --profile container-notes --notes` since the entrypoint already runs `/vault`. No environment secrets are required. Verify the two tools with `initialize`, `notifications/initialized` and `tools/list` before publishing. Use synthetic data only. A remote host can see the data sent to it. Local container checks do not establish catalog approval.
