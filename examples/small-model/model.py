"""Optional local CPU inference. No downloads. Linux x86-64, Python 3.12, bubblewrap."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager

GGUF = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
TGZ = "9dfd06783e12d2d03db426fa77497f380acea847b8b3ce1c24b9d6b11b401e9b"


def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def add_options(parser):
    parser.add_argument("--model", type=Path, help="pinned local Qwen GGUF file")
    parser.add_argument("--llama", type=Path, help="pinned local llama.cpp Linux x86-64 archive")


@contextmanager
def offline(args):
    if args.model is None and args.llama is None:
        yield None
        return
    if not args.model or not args.llama or sha(args.model) != GGUF or sha(args.llama) != TGZ:
        raise SystemExit("Supply both pinned files with the documented SHA-256 digests.")
    with tempfile.TemporaryDirectory() as root:
        with tarfile.open(args.llama, "r:gz") as archive:
            archive.extractall(root, filter="data")
        cpus = sorted(os.sched_getaffinity(0))[-2:]
        if len(cpus) != 2:
            raise SystemExit("This measurement uses two CPU threads.")
        # Private namespaces, no host home, no network access or vault executable.
        command = [
            "taskset", "-c", ",".join(map(str, cpus)), "prlimit", "--as=3221225472", "--cpu=45", "--",
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind", "/usr/lib64", "/usr/lib64",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", str(Path(root) / "llama-b13171"), "/llm",
            "--ro-bind", str(args.model.resolve()), "/model.gguf",
            "--setenv", "HOME", "/tmp", "--setenv", "LD_LIBRARY_PATH", "/llm",
            "/llm/llama-completion", "--offline", "--no-display-prompt", "--no-escape",
            "-t", "2", "-tb", "2", "-c", "1024", "-ngl", "0", "--temp", "0", "-s", "42",
            "--no-conversation", "--no-warmup", "-m", "/model.gguf",
        ]

        def complete(system, user, maximum=32, grammar=""):
            prompt = (f"<|im_start|>system\n{system}<|im_end|>\n"
                      f"<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n")
            cmd = command + ["-n", str(maximum), "-p", prompt]
            if grammar:
                cmd.extend(["--grammar", grammar])
            r = subprocess.run(cmd, env={"PATH": os.defpath}, stdin=subprocess.DEVNULL, check=True,
                               timeout=60, capture_output=True, encoding="utf-8")
            tokens = re.search(r"prompt eval time.*?/\s*(\d+) tokens", r.stderr)
            return r.stdout.rstrip().removesuffix(" [end of text]").strip(), int(tokens[1]) if tokens else None

        yield complete
