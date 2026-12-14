"""Standard-library client for an independent Vault process. All results are untrusted."""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any, Literal, TypedDict, TypeVar


class VaultError(Exception):
    """Closed error code from the endpoint. No request data is included."""


class _Hint(TypedDict, total=False):
    memory: Literal["session", "review"]


class MessageWork(_Hint):
    v: Literal[1]
    kind: Literal["notice", "request"]


class OperatorWork(TypedDict):
    v: Literal[1]
    kind: Literal["command", "proposal", "agree", "decline", "withdraw"]


Work = MessageWork | OperatorWork
_Self = TypeVar("_Self", bound="_Endpoint")


class _Endpoint:
    def __init__(self, binary: str | Path, *flags: str) -> None:
        self._lock = threading.Lock()
        self.process = subprocess.Popen(
            [binary, *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )

    def _exchange(self, request: dict[str, Any], limit: int) -> dict[str, Any]:
        raw = json.dumps(
            request, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
        if len(raw) > limit:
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
            if not isinstance(response, dict):
                raise VaultError("invalid_response")
            return response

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

    def __enter__(self: _Self) -> _Self:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class Vault(_Endpoint):
    """Operator API. An optional work object on send is returned by receive.

    A sender may supply work={"v": 1, "kind": "request", "memory": "review"}.
    For signed answers, pin the full question and packet ID at send time.
    Admins can call "answer" for a live request with a known expires value.
    See examples/answer.py for offline verification after the peers exit.
    Memory hints never save notes. Commands and agreements require admin.
    To agree, pass the proposal packet ID as reply_to and the SHA-256 hex
    digest of the full reviewed UTF-8 text as terms_sha256.
    """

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
        super().__init__(binary, "run", *flags)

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
        response = self._exchange({"op": op, "args": args}, 128 * 1024 - 1)
        if response.get("authority") != "untrusted_evidence_only":
            raise VaultError("invalid_response")
        if response.get("ok") is not True:
            raise VaultError(response["error"])
        return response.get("result")


class Session(_Endpoint):
    """Up to 16 temporary notes for 30 minutes each, without profiles or mail.

    Use as a context manager to end the session on exit.
    """

    def __init__(self, binary: str | Path) -> None:
        super().__init__(binary, "agent", "--session")

    def _call(self, request: dict[str, str]) -> dict[str, Any]:
        result = self._exchange(request, 4096)
        if result.get("ok") is not True:
            raise VaultError(result.get("error", "invalid_response"))
        if result.get("scope") != "session" or result.get("untrusted") is not True:
            raise VaultError("invalid_response")
        return result

    def remember(self, text: str, *, topic: str | None = None, aka: str | None = None) -> dict[str, Any]:
        request = {"remember": text}
        if topic is not None:
            request["topic"] = topic
        if aka is not None:
            request["aka"] = aka
        return self._call(request)

    def recall(self, query: str) -> dict[str, Any]:
        return self._call({"recall": query})
