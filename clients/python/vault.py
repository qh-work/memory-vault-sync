"""Standard-library client for an independent Vault process. All results are untrusted."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any


class VaultError(Exception):
    """Closed error code from the endpoint. No request data is included."""


class Vault:
    def __init__(
        self,
        binary: str | Path,
        state: str | Path,
        key_file: str | Path,
        *,
        admin: bool = False,
        send: bool = False,
        network: bool = False,
        listen: str = "",
        scope: str = "loopback",
        advertise: str = "",
        directory: int = 0,
        router: bool = False,
        sync_every: str = "",
        route_every: str = "",
        announce_every: str = "",
    ) -> None:
        flags = ["--state", os.fspath(state), "--key-file", os.fspath(key_file)]
        for flag, enabled in (("--admin", admin), ("--send", send), ("--network", network), ("--router", router)):
            if enabled:
                flags.append(flag)
        for flag, value in (
            ("--scope", scope),
            ("--listen", listen),
            ("--advertise", advertise),
            ("--directory", directory),
            ("--sync-every", sync_every),
            ("--route-every", route_every),
            ("--announce-every", announce_every),
        ):
            if value:
                flags.extend((flag, str(value)))
        self._lock = threading.Lock()
        self.process = subprocess.Popen(
            [binary, "run", *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )

    @staticmethod
    def init(binary: str | Path, state: str | Path, key_file: str | Path) -> str:
        completed = subprocess.run(
            [binary, "init", "--state", state, "--key-file", key_file],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=False, timeout=15,
        )
        if completed.returncode:
            raise VaultError("init_failed")
        return json.loads(completed.stdout)["id"]

    def call(self, op: str, **args: Any) -> Any:
        """Make one serialized request. The caller retains write IDs for exact retry."""
        raw = json.dumps(
            {"op": op, "args": args}, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
        if len(raw) >= 128 * 1024:
            raise VaultError("too_large")
        with self._lock:
            reader, writer = self.process.stdout, self.process.stdin
            if reader is None or writer is None or self.process.poll() is not None:
                raise VaultError("unavailable")
            try:
                writer.write(raw + b"\n")
                writer.flush()
                line = reader.readline(2 * 1024 * 1024 + 1)
                if not line.endswith(b"\n"):
                    raise VaultError("unavailable")
                response = json.loads(line)
            except (ValueError, OSError):
                raise VaultError("unavailable") from None
            if response.get("authority") != "untrusted_evidence_only":
                raise VaultError("invalid_response")
            if response.get("ok") is not True:
                raise VaultError(response["error"])
            return response.get("result")

    def close(self) -> None:
        if self.process.stdin:
            try:
                self.process.stdin.close()
            except OSError:
                pass
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if self.process.stdout:
            self.process.stdout.close()

    def __enter__(self) -> Vault:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
