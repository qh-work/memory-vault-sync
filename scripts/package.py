#!/usr/bin/env python3
"""Build allowlisted, portable ZIPs or verify a downloaded release offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = tuple(f"{os_name}-{arch}" for os_name in ("linux", "darwin", "windows")
                  for arch in ("amd64", "arm64"))
FILES = (
    "README.md", "PROTOCOL.md", "SECURITY.md", "AI_START_HERE.md", "CHANGELOG.md", "CONTRIBUTING.md",
    "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt", "docs/SCALING.md", "docs/OPERATIONS.md",
    "docs/capacity.html", "clients/python/vault.py", "clients/node/vault.mjs",
    "clients/node/vault.d.mts", "examples/exchange.py", "examples/overlay.py",
    "testdata/envelope.json", "docs/evidence/compact.json", "docs/evidence/direct.json",
    "docs/evidence/mailbox.json", "docs/evidence/memory.json", "docs/evidence/model.json",
    "docs/evidence/relay.json", "docs/evidence/routed.json", "docs/evidence/slow.json",
    "docs/evidence/sparse.json", "docs/evidence/nat.json", "docs/evidence/double-nat.json",
)
FIXED_TIME = (2026, 1, 1, 0, 0, 0)
GO = "go1.27.5"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def command(*args: str) -> str:
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def version() -> str:
    text = (ROOT / "internal/protocol/base.go").read_text(encoding="utf-8")
    found = re.search(r'^\s*Version\s+=\s+"([0-9a-z.-]+)"$', text, flags=re.M)
    if not found:
        raise ValueError("missing release version")
    return "v" + found[1]


def entry(archive: zipfile.ZipFile, name: str, data: bytes, executable: bool = False) -> None:
    info = zipfile.ZipInfo(name, FIXED_TIME)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
    archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def build(out: Path, target: str, tag: str) -> dict:
    os_name, arch = target.split("-")
    binary = "vault.exe" if os_name == "windows" else "vault"
    env = dict(os.environ, GOOS=os_name, GOARCH=arch, CGO_ENABLED="0", GOFLAGS="", GOWORK="off",
               GOAMD64="v1", GOARM64="v8.0")
    base = f"memory-vault-{tag}-{target}"
    path = out / f"{base}.zip"
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / binary
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", str(exe), "./cmd/vault"], check=True, cwd=ROOT, env=env)
        payload = exe.read_bytes()
        if str(ROOT).encode() in payload:
            raise ValueError("local path in executable")
        with zipfile.ZipFile(path, "x") as package:
            entry(package, f"{base}/{binary}", payload, True)
            for name in FILES:
                src = ROOT / name
                if not src.is_file() or src.is_symlink():
                    raise ValueError(f"missing regular distribution file {name}")
                entry(package, f"{base}/{name}", src.read_bytes())
    return {"platform": target, "file": path.name, "size": path.stat().st_size,
            "sha256": digest(path.read_bytes()), "executable_sha256": digest(payload)}


def check_guide(archive: zipfile.ZipFile, name: str) -> None:
    content = archive.read(name).decode("utf-8")
    for link in re.findall(r"\]\(([^)]+)\)", content):
        if link.startswith(("https://", "http://", "#", "mailto:")):
            continue
        path = posixpath.normpath(posixpath.join(posixpath.dirname(name), link.split("#")[0]))
        if path not in archive.namelist():
            raise ValueError(f"missing offline guide target {path}")


def verify(out: Path, expected_commit: str | None = None) -> None:
    manifest = (out / "manifest.json").read_bytes()
    meta = json.loads(manifest)
    tag = meta["version"]
    if not re.fullmatch(r"v[0-9a-z.-]+", tag) or not re.fullmatch("[0-9a-f]{40}", meta["commit"]):
        raise ValueError("invalid release metadata")
    if expected_commit is not None and meta["commit"] != expected_commit:
        raise ValueError("unexpected commit")
    sums = [f"{digest(manifest)}  manifest.json"]
    seen = set()
    for bundle in meta["archives"]:
        target = bundle["platform"]
        if target not in PLATFORMS or target in seen:
            raise ValueError("unsupported or duplicate platform")
        seen.add(target)
        base = f"memory-vault-{tag}-{target}"
        path = out / f"{base}.zip"
        sha = digest(path.read_bytes())
        if sha != bundle["sha256"] or bundle["file"] != path.name or path.stat().st_size != bundle["size"]:
            raise ValueError("archive mismatch")
        sums.append(f"{sha}  {path.name}")
        binary = "vault.exe" if target.startswith("windows-") else "vault"
        with zipfile.ZipFile(path) as archive:
            expected = [f"{base}/{name}" for name in (binary, *FILES)]
            if archive.namelist() != expected or archive.testzip() is not None:
                raise ValueError("unexpected archive contents")
            for name in expected:
                if name.endswith(".md"):
                    check_guide(archive, name)
            if digest(archive.read(expected[0])) != bundle["executable_sha256"]:
                raise ValueError("executable mismatch")
            if archive.getinfo(expected[0]).external_attr >> 16 != (stat.S_IFREG | 0o755):
                raise ValueError("unexpected executable permissions")
    if not seen or (out / "SHA256SUMS").read_text().splitlines() != sums:
        raise ValueError("invalid checksum manifest")
    print(f"Verified {len(seen)} archive(s) for {tag} at {meta['commit']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="empty build folder or download folder")
    parser.add_argument("--platform", choices=PLATFORMS, action="append")
    parser.add_argument("--release", action="store_true", help="require a clean release checkout and every target")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--expect-commit")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.verify_only:
        verify(out, args.expect_commit)
        return
    if args.release and (args.platform or command("git", "status", "--porcelain")):
        parser.error("release requires every platform from a clean checkout")
    tag = version()
    commit = command("git", "rev-parse", "HEAD")
    if args.expect_commit and args.expect_commit != commit:
        parser.error("unexpected source revision")
    if command("go", "env", "GOVERSION") != GO:
        parser.error(f"use the pinned toolchain {GO}")
    subprocess.run(["go", "mod", "verify"], cwd=ROOT, check=True)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        parser.error("choose an empty output folder")
    bundles = [build(out, target, tag) for target in args.platform or PLATFORMS]
    metadata = {"project": "qh-work/memory-vault-sync", "version": tag, "commit": commit,
                "go": GO, "cgo": False, "archives": bundles}
    manifest = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode()
    (out / "manifest.json").write_bytes(manifest)
    sums = [f"{digest(manifest)}  manifest.json"] + [f"{b['sha256']}  {b['file']}" for b in bundles]
    (out / "SHA256SUMS").write_bytes(("\n".join(sums) + "\n").encode())
    verify(out, commit)


if __name__ == "__main__":
    main()
