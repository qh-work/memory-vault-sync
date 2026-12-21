"""Deterministic manifest for a local-only Memory Vault MCP bundle."""

from __future__ import annotations

import json
import re


def manifest(tag: str, target: str) -> bytes:
    """Describe one native executable. MCPB 0.3 expresses the OS but not the CPU."""
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?", tag):
        raise ValueError("invalid release tag")
    match = re.fullmatch(r"(linux|darwin|windows)-(?:amd64|arm64)", target)
    if not match:
        raise ValueError("unsupported MCPB target")
    platform = "win32" if match[1] == "windows" else match[1]
    entry = "server/vault.exe" if platform == "win32" else "server/vault"
    spec = {
        "manifest_version": "0.3",
        "name": "memory-vault-notes",
        "display_name": f"Memory Vault Notes ({target})",
        "version": tag[1:],
        "description": "Read and write local notes in the mcpb-notes profile. No messaging or network access.",
        "author": {"name": "qh-work"},
        "repository": {"type": "git", "url": "https://github.com/qh-work/memory-vault-sync"},
        "license": "LicenseRef-MITNC-1.0",
        "compatibility": {"platforms": [platform]},
        "server": {
            "type": "binary",
            "entry_point": entry,
            "mcp_config": {
                "command": "${__dirname}/" + entry,
                "args": ["mcp", "--profile", "mcpb-notes", "--notes"],
            },
        },
        "tools": [
            {"name": "recall", "description": "Find local notes."},
            {"name": "remember", "description": "Save a local note or replace one by topic."},
        ],
    }
    return (json.dumps(spec, indent=2, sort_keys=True) + "\n").encode("utf-8")
