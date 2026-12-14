#!/usr/bin/env python3
"""Measure the restricted agent's actual wire size with synthetic local notes."""

import argparse
import json
import platform
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter_ns


def line(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def exercise(binary):
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        paths = ["--state", root / "notes", "--key-file", root / "keys" / "notes.key"]
        current = subprocess.check_output([binary, "version"], timeout=15).decode().strip()
        identity = json.loads(subprocess.check_output([binary, "init", *paths], timeout=15))["id"]

        def tool_list(*args):
            requests = [
                {"jsonrpc": "2.0", "method": "initialize", "id": 1, "params": {"protocolVersion": "2025-11-25"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "method": "tools/list", "id": 2},
            ]
            replies = subprocess.check_output([binary, "mcp", *paths, *args],
                                              input=b"".join(map(line, requests)), timeout=15)
            row = replies.splitlines(keepends=True)[-1]
            if identity.encode() in row:
                raise ValueError("identity exposed")
            return len(row)

        lists = {
            "read_only": tool_list(),
            "read_only_brief": tool_list("--brief"),
            "notes": tool_list("--allow", "recall,remember"),
            "four_tools_one_alias": tool_list("--bridge-notes", "--allow", "recall,remember,receive,send", "--to", "blue=" + identity),
        }
        brief = subprocess.check_output([binary, "recall", *paths, "--brief"],
                                        input="配色".encode(), timeout=15)
        if json.loads(brief) != {"ok": True, "status": "missing", "untrusted": True}:
            raise ValueError("brief guard failed")
        elapsed = []
        peak = None
        query = line({"recall": "配色"})
        with subprocess.Popen([binary, "agent", *paths, "--allow", "recall,remember"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as endpoint:
            def call(request):
                endpoint.stdin.write(request)
                endpoint.stdin.flush()
                data = endpoint.stdout.readline(1025)
                if len(data) > 1024 or not json.loads(data)["ok"] or identity.encode() in data:
                    raise ValueError("bad compact result")
                return data

            call(line({"remember": "默认配色为青绿色"}))
            first = call(query)
            for n in range(100):
                call(line({"remember": f"配色 {n} " + "青蓝绿" * 100}))
            for _ in range(1000):
                start = perf_counter_ns()
                answer = call(query)
                elapsed.append(perf_counter_ns() - start)
            if len(json.loads(answer)["hits"]) != 2:
                raise ValueError("missing notes")
            status = Path("/proc") / str(endpoint.pid) / "status"
            if platform.system() == "Linux" and status.is_file():
                for row in status.read_text().splitlines():
                    if row.startswith("VmHWM:"):
                        peak = int(row.split()[1])
            endpoint.stdin.close()
            if endpoint.wait(timeout=15):
                raise ValueError("unexpected exit")
        ambiguous = subprocess.check_output([binary, "recall", *paths, "--brief"],
                                            input="配色".encode(), timeout=15)
        if json.loads(ambiguous) != {"ok": True, "status": "review", "untrusted": True}:
            raise ValueError("ambiguous results passed to the model")
        elapsed.sort()
        return {"scope": "single_host_synthetic_compact", "version": current,
                "system": platform.system(), "architecture": platform.machine(),
                "executable_bytes": binary.stat().st_size, "mcp_list_bytes_with_lf": lists,
                "brief_missing_bytes_with_lf": len(brief), "brief_review_bytes_with_lf": len(ambiguous),
                "recall_request_bytes_with_lf": len(query), "one_short_hit_bytes_with_lf": len(first),
                "two_long_previews_bytes_with_lf": len(answer), "recalls": len(elapsed), "notes": 101,
                "recall_roundtrip_p50_ms": round(elapsed[499] / 1e6, 3),
                "recall_roundtrip_p95_ms": round(elapsed[949] / 1e6, 3),
                "agent_process_peak_rss_kib": peak}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    print(json.dumps(exercise(parser.parse_args().binary.resolve()), indent=2))
