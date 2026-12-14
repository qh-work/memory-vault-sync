"""Run against a trusted, locally built image. No shell, registry or real profiles."""
import argparse
import io
import json
import subprocess
import tarfile
import uuid
from contextlib import contextmanager
from threading import Timer


def check(condition, step):
    if not condition:
        raise RuntimeError(step)


def docker(*args):
    return subprocess.check_output(["docker", *args], timeout=30, encoding="utf-8").strip()


def check_licenses(cid):
    # A readable directory also needs the search bit to open its files as the image user.
    data = subprocess.check_output(["docker", "cp", f"{cid}:/licenses", "-"], timeout=30)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        directory = archive.getmember("licenses")
        check(directory.isdir() and directory.mode & 0o007 == 0o005, "license directory access")
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"):
            entry = archive.getmember(f"licenses/{name}")
            check(entry.isfile() and entry.size and entry.mode & 0o007 == 0o004, name)


@contextmanager
def running(image, mount, args):
    # Keep the exact ID so that a stalled server can be removed even if the CLI times out.
    cid = docker("create", "--pull=never", "-i", "--network=none", "--log-driver=none",
                 "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                 *mount, image, *args)
    try:
        check_licenses(cid)
        with subprocess.Popen(["docker", "start", "-ai", cid], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, encoding="utf-8") as process:
            guard = Timer(30, process.kill)
            guard.start()
            try:
                yield process
                process.stdin.close()
                check(process.wait(timeout=10) == 0, "server exit")
            finally:
                if process.poll() is None:
                    process.kill()
                guard.cancel()
                guard.join()
    finally:
        docker("container", "rm", "--force", cid)


@contextmanager
def session(image, mount, *args):
    with running(image, mount, args) as process:
        counter = 0

        def rpc(method, params=None):
            nonlocal counter
            message = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                counter += 1
                message.update(id=counter, params=params)
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()
            if params is not None:
                result = json.loads(process.stdout.readline(65536))
                check(result["id"] == counter and result["jsonrpc"] == "2.0", method)
                return result

        hello = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                    "clientInfo": {"name": "check-container", "version": "1"}})
        check(hello["result"]["serverInfo"]["name"] == "memory-vault", "wrong server")
        check(hello["result"]["protocolVersion"] == "2025-11-25", "protocol version")
        rpc("notifications/initialized")
        names = sorted(t["name"] for t in rpc("tools/list", {})["result"]["tools"])
        check(names == (["recall"] if args else ["recall", "remember"]), "unexpected tools")

        def call(name, denied=False, **arguments):
            response = rpc("tools/call", {"name": name, "arguments": arguments})
            if denied:
                check(response.get("error", {}).get("code") == -32602, "expected unavailable tool")
                return
            result = response["result"]
            check(not result.get("isError"), name)
            data = json.loads(result["content"][0]["text"])
            check(data["ok"], name)
            return data

        yield call


def main(image):
    config = json.loads(docker("image", "inspect", "--format", "{{json .Config}}", image))
    check(config["User"] == "65532:65532" and not config.get("ExposedPorts"), "image config")
    home = "/home/vault"
    volume = "memory-vault-check-" + uuid.uuid4().hex
    docker("volume", "create", volume)
    try:
        mount = ["--mount", f"type=volume,src={volume},dst={home}"]
        tmp = ["--tmpfs", f"{home}:uid=65532,gid=65532,mode=0700,size=32m,noexec,nosuid,nodev"]
        text = "Amber rehearsal uses studio K17."
        with session(image, mount) as call:
            check(call("remember", text=text, topic="amber", aka="juniper")["saved"], "save")
            for name in ("send", "receive", "trust", "accept"):
                call(name, denied=True)
        with session(image, mount, "mcp", "--profile", "container-notes") as call:
            call("remember", denied=True, text="replacement", topic="amber")
            data = call("recall", query="juniper")
            check(data["untrusted"] and not data["partial"] and
                  data["hits"] == [{"from": "local", "topic": "amber", "text": text}], "restart")
        with session(image, tmp) as call:
            check(call("recall", query="juniper")["hits"] == [], "fresh profile")
    finally:
        docker("volume", "rm", volume)
    print("Passed local MCP tools, restart, read-only access and isolated temporary storage.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="Local image tag or image ID")
    main(parser.parse_args().image)
