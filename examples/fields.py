"""Run python3 examples/fields.py ./vault with Python 3.10+.
A trusted form selects a field. A list stands in for the tool-free reader.
The offline demo uses a fresh temporary profile.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path

WITHHELD = "withheld"
PROJECT = {"云杉": "pine", "云杉项目": "pine", "Pine": "pine", "海棠": "coral", "Coral": "coral"}
FIELD = {"截止日期": "due", "截止日": "due", "交付日期": "delivery", "due date": "due",
         "预算": "budget", "预算金额": "budget", "报价": "quote", "budget": "budget"}
TOPIC = {("pine", "due"): "pinedue", ("pine", "delivery"): "pinedelivery",
         ("pine", "budget"): "pinebudget", ("pine", "quote"): "pinequote",
         ("coral", "due"): "coraldue", ("coral", "budget"): "coralbudget"}


@dataclass(frozen=True)
class Head:
    """Provided by the current business source, independent of vault snapshots."""
    key: tuple[str, str]
    revision: int
    digest: bytes
    status: str


def encode(key, revision, value):
    if (key not in TOPIC or type(revision) is not int or not 1 <= revision < 2**53
            or type(value) is not str or len(value) > 32):
        raise ValueError
    if key[1] in ("due", "delivery"):
        if date.fromisoformat(value).isoformat() != value:
            raise ValueError
    elif not re.fullmatch(r"CNY (0|[1-9][0-9]{0,11})\.[0-9]{2}", value):
        raise ValueError
    return json.dumps([*key, revision, value], separators=(",", ":"))


def fingerprint(text):
    return hashlib.sha256(text.encode()).digest()


class FieldHost:
    """The trusted caller supplies a private, dedicated profile and a live policy lookup."""

    def __init__(self, binary, home, authorize):
        self.binary, self.home, self.authorize = Path(binary).resolve(), home, authorize

    def _vault(self, operation, text, *flags):
        env = {"HOME": str(self.home), "USERPROFILE": str(self.home), "TMPDIR": str(self.home)}
        if os.name == "nt":
            env.update(SystemRoot=os.environ["SystemRoot"], TEMP=str(self.home), TMP=str(self.home))
        run = subprocess.run([self.binary, operation, "--profile", "knownfields", *flags],
                             input=text, encoding="utf-8", capture_output=True,
                             cwd=self.home, env=env, check=True, timeout=10)
        return json.loads(run.stdout)

    def _head(self, key, mode):
        if key in TOPIC:
            head = self.authorize(key, mode)
            if (isinstance(head, Head) and head.key == key and head.status == "active"
                    and type(head.revision) is int and 1 <= head.revision < 2**53
                    and type(head.digest) is bytes and len(head.digest) == 32):
                return head
        return None

    def import_approved(self, key, revision, value):
        """Separate host operation. Never dispatch a model proposal here."""
        try:
            head = self._head(key, "write")
            body = encode(key, revision, value)
            if head != Head(key, revision, fingerprint(body), "active"):
                return False
            saved = self._vault("remember", body, "--topic", TOPIC[key],
                                "--request", f"field-{TOPIC[key]}-{revision}")
            return (set(saved) == {"ok", "saved"} and saved["ok"] is True and saved["saved"] is True
                    and self._head(key, "write") == head)
        except Exception:
            return False

    def read(self, project, field, consume=None):
        """The trusted local reader gets one value. Its output has no authority."""
        try:
            key = PROJECT[project], FIELD[field]
            head = self._head(key, "read")
            if head is None:
                return WITHHELD
            result = self._vault("recall", TOPIC[key], "--brief")
            if (set(result) != {"ok", "untrusted", "status", "text"} or
                    result["ok"] is not True or result["untrusted"] is not True or
                    result["status"] != "evidence"):
                return WITHHELD
            text = result["text"]
            if fingerprint(text) != head.digest:
                return WITHHELD
            value = json.loads(text)[3]
            if text != encode(key, head.revision, value) or self._head(key, "read") != head:
                return WITHHELD
            if consume is not None:
                # A later revocation can withhold the return value, never recall a disclosure.
                consume(value)
                if self._head(key, "read") != head:
                    return WITHHELD
            return value
        except Exception:
            return WITHHELD


def demo(binary):
    key, value = ("pine", "due"), "2031-04-19"
    heads = {key: Head(key, 1, fingerprint(encode(key, 1, value)), "active")}
    grants = {"write": {key}, "read": {key, ("pine", "budget")}}

    with tempfile.TemporaryDirectory() as home:
        host = FieldHost(binary, home, lambda slot, mode: heads.get(slot) if slot in grants[mode] else None)
        if not host.import_approved(key, 1, value):
            raise RuntimeError("Synthetic write failed")
        seen = []
        due = host.read("云杉", "截止日", seen.append)
        budget = host.read("云杉", "预算", seen.append)
        grants["read"].clear()
        revoked = host.read("云杉", "截止日", seen.append)
        return dict(due=due, budget=budget, revoked=revoked, reader_calls=len(seen))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("vault", type=Path)
    print(json.dumps(demo(parser.parse_args().vault.resolve())))
