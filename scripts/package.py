#!/usr/bin/env python3
"""Build allowlisted native ZIPs and local-notes MCPBs, or verify them offline."""

from __future__ import annotations

import argparse
import base64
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

from mcpb import manifest as mcpb_manifest

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = tuple(f"{os_name}-{arch}" for os_name in ("linux", "darwin", "windows")
                  for arch in ("amd64", "arm64"))
NOTICES = ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")
FILES = (
    "llms.txt", ".well-known/agent-memory.json", "docs/QUICKSTART.md", "skills/memory-vault/SKILL.md",
    "examples/README.md", "examples/fields.py", "examples/two_relay.py", "examples/continuation.py", "examples/handoff.py",
    "examples/small-model/README.md", "examples/small-model/check.py",
    "examples/small-model/heldout_domain.py", "examples/small-model/measurement.json",
    "examples/small-model/model.py", "examples/small-model/repeats.json",
    "examples/small-model/proposals.json", "examples/small-model/proposals.py",
    "examples/small-model/CONTRAST.md", "examples/small-model/contrast.py", "examples/small-model/contrast.json",
    "examples/small-model/score_contrast.py", "examples/small-model/contrast-scores.json",
    "examples/small-model/check_digits.py", "examples/small-model/digits.json", "examples/small-model/digit-scores.json",
    "examples/small-model/check_order.py", "examples/small-model/order-0.json", "examples/small-model/order-1.json",
    "examples/small-model/order-scores.json",
    "README.md", "PROTOCOL.md", "SECURITY.md", "AI_START_HERE.md", "CHANGELOG.md", "CONTRIBUTING.md",
    *NOTICES, "docs/SCALING.md", "docs/OPERATIONS.md",
    "docs/capacity.html", "clients/python/vault.py", "clients/node/vault.mjs",
    "clients/node/vault.d.mts", "examples/exchange.py", "examples/overlay.py", "examples/relay.py",
    "examples/portable.py", "examples/portable.mjs", "examples/agreement.py", "examples/answer.py", "examples/a2a_answer.py",
    "examples/check_sources.py", "examples/verified_handoff.py", "clients/python/vault_handoff.py", "scripts/upgrade.py",
    "testdata/work.json", "schemas/work-v1.schema.json", "docs/WORK.md",
    "scripts/restricted.py", "docs/evidence/restricted.json", "docs/evidence/roaming-nat.json",
    "scripts/nat_lab.py", "docs/evidence/work-nat.json",
    "testdata/envelope.json", "docs/evidence/compact.json", "docs/evidence/direct.json",
    "docs/evidence/mailbox.json", "docs/evidence/memory.json", "docs/evidence/model.json",
    "docs/evidence/relay.json", "docs/evidence/routed.json", "docs/evidence/route-trials.json",
    "docs/evidence/slow.json", "docs/evidence/sparse.json", "docs/evidence/nat.json", "docs/evidence/double-nat.json",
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


def source_bytes(name: str) -> bytes:
    src = ROOT / name
    if not src.is_file() or src.is_symlink():
        raise ValueError(f"missing regular distribution file {name}")
    return src.read_bytes()


def start_page(tag: str, archives: list[dict]) -> bytes:
    """An offline chooser for the six verified pairs, outside the ZIPs it checks."""
    page = source_bytes("scripts/start.html.in").decode("utf-8").replace("\r\n", "\n")
    if not re.fullmatch(r"v[0-9a-z.-]+", tag):
        raise ValueError("invalid release version")
    data = json.dumps(archives, sort_keys=True, separators=(",", ":"))
    if "<" in data or "%%" in data or page.count('"%%ASSETS%%"') != 1:
        raise ValueError("invalid installer page input")
    page = page.replace("%%TAG%%", tag).replace('"%%ASSETS%%"', data)
    script = page.split("<script>")[1].split("</script>")[0]
    policy_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode("ascii")
    return page.replace("%%SCRIPT_HASH%%", policy_hash).encode()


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
                entry(package, f"{base}/{name}", source_bytes(name))
    installer = out / f"memory-vault-notes-{tag}-{target}.mcpb"
    with zipfile.ZipFile(installer, "x") as bundle:
        entry(bundle, "manifest.json", mcpb_manifest(tag, target))
        entry(bundle, f"server/{binary}", payload, True)
        for name in NOTICES:
            entry(bundle, name, source_bytes(name))
    return {"platform": target, "file": path.name, "size": path.stat().st_size,
            "sha256": digest(path.read_bytes()), "executable_sha256": digest(payload),
            "mcpb": {"file": installer.name, "size": installer.stat().st_size,
                     "sha256": digest(installer.read_bytes())}}


def check_guide(archive: zipfile.ZipFile, name: str) -> None:
    content = archive.read(name).decode("utf-8")
    for link in re.findall(r"\]\(([^)]+)\)", content):
        if link.startswith(("https://", "http://", "#", "mailto:")):
            continue
        path = posixpath.normpath(posixpath.join(posixpath.dirname(name), link.split("#")[0]))
        if path not in archive.namelist():
            raise ValueError(f"missing offline guide target {path}")


def check_entries(archive: zipfile.ZipFile, names: list[str], executable: str) -> None:
    if archive.namelist() != names or archive.testzip() is not None:
        raise ValueError("unexpected archive contents")
    for item in archive.infolist():
        mode = 0o755 if item.filename == executable else 0o644
        if item.create_system != 3 or item.external_attr >> 16 != (stat.S_IFREG | mode):
            raise ValueError("unexpected archive file permissions")
        if item.date_time != FIXED_TIME:
            raise ValueError("unexpected archive timestamp")


def verify(out: Path, expected_commit: str | None = None, *, release: bool = False) -> dict:
    source_tag = version() if release else None
    if release:
        files = {"manifest.json", "SHA256SUMS", "Start.html"}
        for target in PLATFORMS:
            files.add(f"memory-vault-{source_tag}-{target}.zip")
            files.add(f"memory-vault-notes-{source_tag}-{target}.mcpb")
        if {f.name for f in out.iterdir()} != files or any(
                (out / f).is_symlink() or not (out / f).is_file() for f in files):
            raise ValueError("expected exactly six ZIP and MCPB pairs, Start.html, manifest.json and SHA256SUMS")
        if expected_commit is None:
            expected_commit = command("git", "rev-parse", "HEAD")
    manifest = (out / "manifest.json").read_bytes()
    meta = json.loads(manifest)
    if meta.get("project") != "qh-work/memory-vault-sync" or meta.get("go") != GO or meta.get("cgo") is not False:
        raise ValueError("unexpected project or toolchain")
    tag = meta["version"]
    if release and tag != source_tag:
        raise ValueError("unexpected release version")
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
            check_entries(archive, expected, expected[0])
            for name in FILES:
                member = f"{base}/{name}"
                if release and archive.read(member) != source_bytes(name):
                    raise ValueError(f"archive differs from release source: {name}")
                if name.endswith(".md"):
                    check_guide(archive, member)
            if digest(archive.read(expected[0])) != bundle["executable_sha256"]:
                raise ValueError("executable mismatch")
            installer = out / f"memory-vault-notes-{tag}-{target}.mcpb"
            sha = digest(installer.read_bytes())
            if bundle["mcpb"] != {"sha256": sha, "file": installer.name, "size": installer.stat().st_size}:
                raise ValueError("MCPB mismatch")
            sums.append(f"{sha}  {installer.name}")
            with zipfile.ZipFile(installer) as local:
                exe = f"server/{binary}"
                check_entries(local, ["manifest.json", exe, *NOTICES], exe)
                if local.read("manifest.json") != mcpb_manifest(tag, target):
                    raise ValueError("unexpected tools or permissions")
                if local.read(exe) != archive.read(expected[0]):
                    raise ValueError("MCPB and ZIP executables differ")
                for name in NOTICES:
                    if local.read(name) != archive.read(f"{base}/{name}"):
                        raise ValueError("MCPB and ZIP notices differ")
    if release and seen != set(PLATFORMS):
        raise ValueError("release manifest must list all six platforms")
    page = out / "Start.html"
    if release or page.exists():
        if seen != set(PLATFORMS):
            raise ValueError("installer page requires all six platforms")
        if page.is_symlink() or not page.is_file() or not 0 < page.stat().st_size <= 128 * 1024:
            raise ValueError("invalid installer page")
        content = page.read_bytes()
        # Like the bundled guides, compare to source only at the release
        # revision. The registry tool can recheck a prior release's hashes.
        if release and content != start_page(tag, meta["archives"]):
            raise ValueError("installer page differs from release source or archives")
        sums.append(f"{digest(content)}  Start.html")
    if not seen or (out / "SHA256SUMS").read_text().splitlines() != sums:
        raise ValueError("invalid checksum manifest")
    print(f"Verified {len(seen)} ZIP + MCPB pair(s) for {tag} at {meta['commit']}")
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="empty build folder or download folder")
    parser.add_argument("--platform", choices=PLATFORMS, action="append")
    parser.add_argument("--release", action="store_true", help="require all six targets and matching source files")
    parser.add_argument("--verify-only", action="store_true", help="check existing archives without building")
    parser.add_argument("--expect-commit", help="independently verified full commit ID (release default: Git HEAD)")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.release and args.platform:
        parser.error("release requires every platform")
    if args.verify_only:
        verify(out, args.expect_commit, release=args.release)
        return
    if args.release and command("git", "status", "--porcelain"):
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
    sums = [f"{digest(manifest)}  manifest.json"]
    for bundle in bundles:
        sums.extend(f"{part['sha256']}  {part['file']}" for part in (bundle, bundle["mcpb"]))
    if args.release:
        page = start_page(tag, bundles)
        (out / "Start.html").write_bytes(page)
        sums.append(f"{digest(page)}  Start.html")
    (out / "SHA256SUMS").write_bytes(("\n".join(sums) + "\n").encode())
    verify(out, commit, release=args.release)


if __name__ == "__main__":
    main()
