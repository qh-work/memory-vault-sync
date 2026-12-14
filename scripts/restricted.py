"""Exercise a verified local binary without socket creation on Linux.

Run in a fresh Python 3.10+ process with libseccomp.so.2 available.

All limits affect only this temporary process and the test programs it starts.
GOMEMLIMIT sets a soft Go runtime target. Read peak RSS from /proc for each active agent.
This tests ordinary local use. It does not sandbox an untrusted executable.
"""
import collections
import ctypes as c
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
from threading import Timer

if sys.platform == "linux":
    import resource


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def restrict():
    # Install an additional syscall filter for this fresh, single-threaded test.
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    sec = c.CDLL("libseccomp.so.2")
    for name, args, result in [
        ("seccomp_init", [c.c_uint32], c.c_void_p),
        ("seccomp_syscall_resolve_name", [c.c_char_p], c.c_int),
        ("seccomp_rule_add", [c.c_void_p, c.c_uint32, c.c_int, c.c_uint], c.c_int),
        ("seccomp_load", [c.c_void_p], c.c_int),
        ("seccomp_release", [c.c_void_p], None),
    ]:
        call = getattr(sec, name)
        call.argtypes, call.restype = args, result
    ctx = sec.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW for unrelated calls
    check(ctx, "could not initialize filter")
    try:
        for name in (b"socket", b"socketpair"):
            call = sec.seccomp_syscall_resolve_name(name)
            check(call >= 0 and sec.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, call, 0) == 0,
                  "could not add socket restriction")
        check(sec.seccomp_load(ctx) == 0, "filter not installed")
    finally:
        sec.seccomp_release(ctx)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        try:
            socket.socket(family).close()
        except OSError as e:
            check(e.errno == errno.EPERM, "unexpected network response")
        else:
            raise RuntimeError("socket restriction inactive")


def tag(i):
    return "key" + hashlib.sha256(f"synthetic-{i}".encode()).hexdigest()[:12]


def simulate(binary, home):
    env = dict(HOME=str(home), TMPDIR=str(home), GOMEMLIMIT="16MiB", GOMAXPROCS="1")
    profile = ["--profile", "tiny"]
    marker = "MarigoldLetterbox"
    prefix = "林间图书馆的试验编号为"
    version = subprocess.check_output([binary, "version"], cwd=home, env=env, text=True, timeout=10).strip()
    writes, lookups, statuses = [], [], collections.Counter()
    for i in range(128):
        label, alias = tag(i), tag(700 + i)
        old = f"{prefix} A{i:03d} {marker}."
        current = f"{prefix} B{i:03d} {marker}."
        writes.append(dict(remember=old, topic=label, aka=alias))
        writes.append(dict(remember=current, topic=label))
        if i % 4 == 0:
            writes.append(dict(remember="林间图书馆试验已取消。", topic=label))
            current = None
        lookups.append(({"recall": alias}, "review" if current is None else "evidence", current))
        lookups.append(({"recall": label}, "review" if current is None else "evidence", current))
    lookups.extend(({"recall": tag(i)}, "missing", None) for i in range(300, 332))

    peaks = []

    def call(args, requests):
        if not requests:
            proc = subprocess.run([binary, *args], input=b"", capture_output=True,
                                  env=env, cwd=home, timeout=45)
            check(proc.returncode == 0 and not proc.stderr, args[0] + " failed")
            return
        data = [(json.dumps(req, ensure_ascii=False) + "\n").encode() for req in requests]
        replies = []
        start = time.monotonic()
        with subprocess.Popen([binary, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, cwd=home, env=env) as proc:
            guard = Timer(45, proc.kill)
            guard.start()
            try:
                for line in data:
                    proc.stdin.write(line)
                    proc.stdin.flush()
                    reply = proc.stdout.readline(1024)
                    check(reply.endswith(b"\n"), "missing or oversized agent response")
                    replies.append(reply)
                # Read while the child is alive. RUSAGE_CHILDREN can also
                # include the parent's memory before exec on Linux.
                status = (Path("/proc") / str(proc.pid) / "status").read_text()
                high = next(row for row in status.splitlines() if row.startswith("VmHWM:"))
                peaks.append(int(high.split()[1]))
                proc.stdin.close()
                check(proc.wait(timeout=10) == 0 and not proc.stdout.read(), "unexpected exit")
            finally:
                guard.cancel()
                guard.join()
                if proc.poll() is None:
                    proc.kill()
        return replies, time.monotonic() - start

    saved, write_time = call(["agent", *profile, "--notes"], writes)
    check(len(saved) == len(writes) and all(json.loads(row) == {"ok": True, "saved": True} for row in saved),
          "note not saved")
    out = home / "snapshot.vault"
    call(["backup", *profile, "--out", out], [])
    dest = home / "snapshot"
    key = home / ".memory-vault" / "v2" / "keys" / "v-tiny.key"
    database = home / ".memory-vault" / "v2" / "data" / "v-tiny" / "vault.db"
    restored = ["--state", dest, "--key-file", key]
    call(["restore", *restored, "--from", out], [])
    scans = [marker, prefix, tag(0), tag(700)]
    for file in [key, database, out, dest / "vault.db"]:
        check(stat.S_IMODE(file.stat().st_mode) & 0o077 == 0, "file permissions")
        if file != key:
            raw = file.read_bytes()
            check(all(t.encode() not in raw for t in scans), "unexpected plaintext marker")
    elapsed, response_sizes = [], set()
    for args in (profile, restored):
        for _ in range(2):
            queries = [q for q, _, _ in lookups]
            answers, duration = call(["agent", *args, "--brief"], [*queries, {"remember": "forbidden"}])
            check(len(answers) == len(queries) + 1, "response count")
            check(json.loads(answers.pop()) == {
                "ok": False, "error": "unauthorized", "authority": "untrusted_evidence_only"
            }, "read-only grant")
            elapsed.append(round(duration * 1000, 2))
            for line, (_, status, text) in zip(answers, lookups, strict=True):
                r = json.loads(line)
                expected = dict(ok=True, untrusted=True, status=status)
                if text:
                    expected["text"] = text
                check(r == expected, "unexpected lookup result, wanted " + status + ", got " + r.get("status", "error"))
                statuses[status] += 1
                response_sizes.add(len(line))
    return dict(scope="Linux synthetic, single CPU affinity, socket/socketpair denied, no model",
                version=version,
                executable_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                affinity_count=len(os.sched_getaffinity(0)),
                open_file_limit=resource.getrlimit(resource.RLIMIT_NOFILE)[0],
                sockets_denied=True, go_soft_memory_target=env["GOMEMLIMIT"],
                topics=128, writes=len(saved), write_batch_seconds=round(write_time, 3),
                read_only_restarts=4, read_only_writes_denied=4,
                recall_queries=sum(statuses.values()), matched=dict(sorted(statuses.items())),
                query_batch_size=len(lookups),
                query_batch_ms_including_startup_and_denied_write=elapsed,
                agent_write_peak_rss_kib=peaks[0], agent_read_peak_rss_kib=peaks[1:],
                restored_queries=sum(statuses.values()) // 2, largest_successful_recall_bytes_with_lf=max(response_sizes),
                private_file_permissions_checked=4, plaintext_markers_checked_per_file=len(scans),
                files_without_literal_markers=3)


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.platform == "linux", "expected Linux and path to verified vault")
    binary = Path(sys.argv[1]).resolve(strict=True)
    restrict()
    with tempfile.TemporaryDirectory() as scratch:
        print(json.dumps(simulate(binary, Path(scratch)), indent=2))
