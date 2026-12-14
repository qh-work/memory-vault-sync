"""Print a local-only MCP Registry record from six verified release bundles."""

import argparse
import json
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

import package

REPO = "https://github.com/qh-work/memory-vault-sync"


def document(tag: str, hashes: dict[str, str]) -> dict:
    if set(hashes) != set(package.PLATFORMS):
        raise ValueError("expected all six MCPB platforms")
    packages = []
    for target in package.PLATFORMS:
        # Use the same release and target grammar as the native bundles.
        package.mcpb_manifest(tag, target)
        sha = hashes[target]
        if not re.fullmatch("[a-f0-9]{64}", sha):
            raise ValueError("invalid MCPB digest")
        name = f"memory-vault-notes-{tag}-{target}.mcpb"
        packages.append({
            "registryType": "mcpb",
            "identifier": f"{REPO}/releases/download/{tag}/{name}",
            "fileSha256": sha,
            "transport": {"type": "stdio"},
        })
    return {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.github.qh-work/memory-vault-sync",
        "title": "Memory Vault Notes (alpha)",
        "description": "Encrypted local notes over stdio. Recall and remember only. Choose the MCPB for your OS and CPU.",
        "version": tag[1:],
        "repository": {"url": REPO, "source": "github"},
        "websiteUrl": f"{REPO}/blob/{tag}/docs/QUICKSTART.md#connect-an-mcp-host",
        "packages": packages,
    }


def from_release(folder: Path, commit: str) -> dict:
    # The repository may already have newer guides than the published ZIP.
    with redirect_stdout(sys.stderr):
        release = package.verify(folder, commit)
    return document(release["version"], {p["platform"]: p["mcpb"]["sha256"] for p in release["archives"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="verified release folder")
    parser.add_argument("--expect-commit", required=True, help="independently checked release commit ID")
    args = parser.parse_args()
    print(json.dumps(from_release(args.out, args.expect_commit), indent=2))
