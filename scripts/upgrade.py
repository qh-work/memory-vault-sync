#!/usr/bin/env python3
"""Install a pinned native ZIP offline. Use a dedicated, private local directory.

Run this trusted script with python -I. Obtain the ZIP's SHA-256 independently.
The parent directory must already be trusted. On Windows the directory must
inherit a private ACL. No vault process is started and no profile is opened.
Recovery covers interrupted processes. Power-loss durability depends on the
filesystem. Downgrade checks require the receipt and executable to be retained.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform
import re
import stat
import struct
import sys
import tempfile
import zipfile
import zlib
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import NamedTuple

LIMIT = 32 << 20
HEX = r"[0-9a-f]{64}"


def host() -> str:
    system = {"linux": "linux", "darwin": "darwin", "win32": "windows"}.get(sys.platform)
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(
        platform.machine().lower())
    if not system or not arch:
        raise ValueError("unsupported host")
    return f"{system}-{arch}"


def release(version: str) -> int:
    match = re.fullmatch(r"v?2\.0\.0-alpha\.([1-9][0-9]{0,8})", version)
    if not match:
        raise ValueError("expected 2.0.0-alpha.N")
    return int(match[1])


def metadata(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("links and reparse points are not supported")
    return info


def local(path: Path) -> Path:
    path = path.absolute()
    if ".." in path.parts or (os.name == "nt" and (
            not re.fullmatch(r"[A-Za-z]:", path.drive) or any(":" in p for p in path.parts[1:]))):
        raise ValueError("use a local path without parent references")
    for parent in reversed(path.parents):
        info = metadata(parent)
        if info is None or not stat.S_ISDIR(info.st_mode):
            raise ValueError("parent directory must exist")
    return path


def private(info: os.stat_result, mode: int) -> None:
    if os.name != "nt" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode):
        raise ValueError(f"expected owner-only permissions {mode:o}")


def regular(info: os.stat_result, limit: int, mode: int = 0, *, links: int = 1) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != links or info.st_size > limit:
        raise ValueError("expected a bounded regular file with one link")
    if mode:
        private(info, mode)


def read(path: Path, limit: int, mode: int = 0, *, links: int = 1) -> bytes:
    info = metadata(path)
    if info is None:
        raise ValueError("missing file")
    regular(info, limit, mode, links=links)
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("file changed")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("file size changed")
    return data


def payload(path: Path, expected: str, binary: str) -> bytes:
    data = read(path, LIMIT)
    if not re.fullmatch(HEX, expected) or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("ZIP SHA-256 mismatch")
    # Cap the central directory before zipfile allocates a Python object per entry.
    if len(data) < 22:
        raise ValueError("truncated ZIP")
    magic, disk, start, count, total, size, offset, comment = struct.unpack_from("<4s4H2IH", data, -22)
    if (magic != b"PK\x05\x06" or disk or start or comment or count != total or not 1 <= count <= 256
            or size > 128 << 10 or offset + size != len(data) - 22 or data[-42:-38] == b"PK\x06\x07"):
        raise ValueError("unsupported ZIP layout")
    wanted = f"{path.stem}/{binary}"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) != count or entries[0].filename != wanted:
            raise ValueError("missing native executable")
        names = set()
        for item in entries:
            name = item.filename
            mode = 0o755 if name == wanted else 0o644
            if (item.orig_filename != name or not name.startswith(path.stem + "/")
                    or any(p in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", p) for p in name.split("/"))
                    or name.lower() in names or item.create_system != 3
                    or item.external_attr >> 16 != stat.S_IFREG | mode or item.flag_bits
                    or item.compress_type != zipfile.ZIP_DEFLATED or item.file_size > LIMIT):
                raise ValueError("unexpected ZIP entry")
            names.add(name.lower())
        with archive.open(entries[0]) as stream:
            body = stream.read(LIMIT + 1)
        if not body or len(body) != entries[0].file_size:
            raise ValueError("invalid executable size")
        return body


@contextmanager
def locked(directory: Path):
    if metadata(directory) is None:
        directory.mkdir(mode=0o700, exist_ok=True)
    info = metadata(directory)
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise ValueError("expected private directory")
    private(info, 0o700)
    lock = directory / ".vault-upgrade.lock"
    info = metadata(lock)
    if info is not None:
        regular(info, 0, 0o600)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(lock, flags, 0o600), "r+b") as stream:
        fd = stream.fileno()
        regular(os.fstat(fd), 0, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError("another installation is in progress") from exc
        yield  # Closing the descriptor also releases the lock after process exit.


@contextmanager
def staged(directory: Path, data: bytes, mode: int):
    fd, name = tempfile.mkstemp(dir=directory, prefix=".vault-stage-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            if os.name != "nt":
                os.fchmod(fd, mode)
            os.fsync(fd)
        yield Path(name)
    finally:
        Path(name).unlink(missing_ok=True)


class Receipt(NamedTuple):
    number: int
    archive: str
    executable: str

    def encode(self, target: str, stage: str = "") -> bytes:
        suffix = f" {stage}" if stage else ""
        return f"vault-install-1 {target} {self.number} {self.archive} {self.executable}{suffix}\n".encode()


def receipt(path: Path, target: str) -> tuple[Receipt | None, str | None]:
    if metadata(path) is None:
        return None, None
    text = read(path, 256, 0o600).decode("ascii")
    match = re.fullmatch(rf"vault-install-1 {target} ([1-9][0-9]{{0,8}}) ({HEX}) ({HEX})"
                         r"(?: (\.vault-stage-[a-z0-9_]{1,32}))?\n", text)
    if not match:
        raise ValueError("invalid installation receipt")
    return Receipt(int(match[1]), match[2], match[3]), match[4]


def installed_digest(exe: Path) -> str:
    return hashlib.sha256(read(exe, LIMIT, 0o700)).hexdigest()


def install(archive: Path, sha256: str, version: str, directory: Path) -> str:
    target, number = host(), release(version)
    binary = "vault.exe" if target.startswith("windows-") else "vault"
    if archive.name != f"memory-vault-v2.0.0-alpha.{number}-{target}.zip":
        raise ValueError("ZIP name must match version and host platform")
    body = payload(local(archive), sha256.lower(), binary)
    new = Receipt(number, sha256.lower(), hashlib.sha256(body).hexdigest())
    directory = local(directory)
    exe = directory / binary
    state, pending = directory / ".vault-installed", directory / ".vault-incoming"
    with locked(directory):
        old, _ = receipt(state, target)
        incoming, stage = receipt(pending, target)
        if old and incoming and (incoming.number <= old.number or incoming.executable == old.executable):
            raise ValueError("inconsistent installation receipts")
        # A crash between the binary swap and receipt rename is recoverable.
        # Only the digest of the executable at the stable path selects a receipt.
        info = metadata(exe)
        if info is not None:
            if not (old or incoming):
                raise ValueError("refusing to replace an unmanaged executable")
            # A first POSIX install can stop between link and unlink. Repair
            # only the exact pair of names recorded by this pending install.
            if os.name != "nt" and not old and incoming and stage and info.st_nlink == 2:
                source = directory / stage
                other = metadata(source)
                if other is None or not os.path.samestat(info, other):
                    raise ValueError("unexpected link to installed executable")
                if hashlib.sha256(read(exe, LIMIT, 0o700, links=2)).hexdigest() != incoming.executable:
                    raise ValueError("installed executable changed")
                source.unlink()
            current = installed_digest(exe)
            if incoming and current == incoming.executable:
                os.replace(pending, state)
                old = incoming
            if not old or old.executable != current:
                raise ValueError("installed executable changed")
        elif old:
            raise ValueError("installed executable missing")
        if old:
            if new.number < old.number:
                raise ValueError("downgrade refused")
            if new == old:
                return "unchanged"
            if new.number == old.number or new.executable == old.executable:
                raise ValueError("conflicting release")
        first_link = not old and os.name != "nt"
        with (staged(directory, body, 0o700) as program,
              staged(directory, new.encode(target, program.name if first_link else ""), 0o600) as record):
            os.replace(record, pending)
            try:
                if old:
                    if installed_digest(exe) != old.executable:
                        raise ValueError("installed executable changed while staging")
                    os.replace(program, exe)
                elif os.name == "nt":
                    os.rename(program, exe)  # Windows rename refuses an existing destination.
                else:
                    os.link(program, exe)  # Never clobber a first-install collision.
            except (OSError, ValueError):
                with suppress(OSError):
                    pending.unlink()
                raise
            if first_link:
                program.unlink()  # Keep the pending receipt until this succeeds.
            # The binary swap commits the upgrade. A busy receipt can be
            # finalized on the next invocation, including on Windows.
            with suppress(OSError):
                os.replace(pending, state)
    return "upgraded" if old else "installed"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path, help="local native release ZIP for this host")
    parser.add_argument("--sha256", required=True, help="independently approved SHA-256 of the entire ZIP")
    parser.add_argument("--version", required=True, help="target version, e.g. 2.0.0-alpha.2")
    parser.add_argument("--dir", required=True, type=Path, help="dedicated private installation directory")
    args = parser.parse_args()
    try:
        result = install(args.archive, args.sha256, args.version, args.dir)
    except (OSError, ValueError, zipfile.BadZipFile, zlib.error, struct.error) as exc:
        parser.error(str(exc))
    print(f"{result} {args.version} {host()}")


if __name__ == "__main__":
    main()
