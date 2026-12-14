"""Two editors and one read-only desk. Python 3.10+, no packages or network."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit("Usage: python3 -IB handoff.py PATH_TO_VERIFIED_VAULT")
sys.stdout.reconfigure(encoding="utf-8")
vault = Path(sys.argv[1]).resolve(strict=True)
old, new = "海风读书会 10 点", "海风读书会 11 点"


@contextmanager
def assistant(env, writable=False):
    flags = ["agent", "--profile", "readingclub"] + (["--notes"] if writable else [])
    proc = subprocess.Popen([vault, *flags], cwd=env["HOME"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    timer = threading.Timer(20, proc.kill)
    timer.start()
    try:
        with proc:
            yield proc
        if proc.returncode:
            sys.exit("服务未正常退出。")
    finally:
        timer.cancel()
        timer.join()


def step(proc, who, expected, **request):
    proc.stdin.write(json.dumps(request, ensure_ascii=False).encode() + b"\n")
    proc.stdin.flush()
    raw = proc.stdout.readline(4096)
    if not raw.endswith(b"\n"):
        sys.exit(f"{who}没有收到完整回复。停止试验。")
    reply = json.loads(raw)
    if expected in ("conflict", "unauthorized"):
        valid = reply.get("ok") is False and reply.get("error") == expected
    elif expected == "saved":
        valid = reply.get("ok") is True and reply.get("saved") is True
    else:
        hit = {"from": "local", "topic": "club", "text": expected}
        valid = (reply.get("ok") is True and reply.get("untrusted") is True
                 and reply.get("partial") is False and reply.get("hits") == [hit])
    if not valid:
        sys.exit(f"{who}收到意外结果，停止试验，不重试。")
    print(who, json.dumps(request, ensure_ascii=False, separators=(",", ":")), "→", expected)


with tempfile.TemporaryDirectory() as home:
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
    env.update(HOME=home, USERPROFILE=home, TMPDIR=home, TMP=home, TEMP=home)
    raw = subprocess.check_output([vault, "capabilities"], cwd=home, env=env, timeout=10)
    local = json.loads(raw).get("offline_named_notes", {})
    if not local.get("multiple_clients") or local.get("agent_or_legacy_topic_update") != "read_or_write_current_in_this_process":
        sys.exit("此版本的笔记接口与示例不符，请先核对版本。")
    with assistant(env, writable=True) as editor:
        step(editor, "主编", "saved", remember=old, topic="club")
        with assistant(env) as desk, assistant(env, writable=True) as helper:
            step(desk, "前台", old, recall="海风")
            step(helper, "排版", old, recall="海风")
            step(editor, "主编", "saved", remember=new, topic="club")
            step(desk, "前台", new, recall="海风")
            step(helper, "排版", "conflict", remember=old + "，请带笔", topic="club")
            step(helper, "排版", new, recall="海风")
            step(desk, "前台", "unauthorized", remember=old, topic="club")
            step(desk, "前台", new, recall="海风")
print("保留 11 点，未添加带笔提醒。临时试用库已清理。")
