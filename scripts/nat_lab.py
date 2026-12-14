#!/usr/bin/env python3
"""Linux-only isolated TCP lab. Neither endpoint has a listening socket.

The outer and nested network namespaces have no external interfaces. All
routing and packet-filter settings are scoped to those disposable namespaces.
Requires unprivileged user namespaces, iproute2, util-linux and iptables.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

GATEWAY = "10.64.0.1"
PRIVATE = "192.168.50.2"
HOST = []


def run(ns, *args):
    return subprocess.check_output([*ns, *args], text=True, timeout=15).strip()


def must(value, check):
    if not value:
        raise RuntimeError(check)


def namespace(stack):
    proc = stack.enter_context(subprocess.Popen(
        ["unshare", "--net", "--", "sh", "-c", "echo ready; exec cat >/dev/null"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
    stack.callback(proc.stdin.close)
    must(proc.stdout.readline().strip() == "ready", "cannot create private network namespace")
    ns = ["nsenter", "--net", "--target", str(proc.pid), "--"]
    run(ns, "ip", "link", "set", "lo", "up")
    return ns


def connect(left, a, right, b):
    run(HOST, "ip", "link", "add", "labA", "type", "veth", "peer", "name", "labB")
    for ns, dev, name in ((left, "labA", a), (right, "labB", b)):
        if ns:
            run(HOST, "ip", "link", "set", dev, "netns", ns[-2])
        run(ns, "ip", "link", "set", dev, "name", name)
        run(ns, "ip", "link", "set", name, "up")


def address(ns, name, cidr):
    run(ns, "ip", "address", "add", cidr, "dev", name)


def gateway(ns, inside, outside, default):
    address(ns, "inside", inside)
    address(ns, "outside", outside)
    run(ns, "ip", "route", "add", "default", "via", default)
    run(ns, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
    run(ns, "iptables", "-P", "FORWARD", "DROP")
    run(ns, "iptables", "-A", "FORWARD", "-i", "inside", "-o", "outside", "-j", "ACCEPT")
    run(ns, "iptables", "-A", "FORWARD", "-i", "outside", "-o", "inside",
        "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
    run(ns, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "outside", "-j", "MASQUERADE")


def edge(stack, number, layers):
    agent = namespace(stack)
    home = namespace(stack)
    carrier = namespace(stack) if layers == 2 else None
    connect(agent, "client", home, "inside")
    address(agent, "client", PRIVATE + "/24")
    run(agent, "ip", "route", "add", "default", "via", "192.168.50.1")
    if carrier:
        connect(home, "outside", carrier, "inside")
    port = f"edge{number}"
    connect(carrier or home, "outside", HOST, port)
    run(HOST, "ip", "link", "set", port, "master", "fabric")
    uplink = f"10.64.0.{number}/24"
    if carrier:
        gateway(home, "192.168.50.1/24", "100.64.0.2/30", "100.64.0.1")
        gateway(carrier, "100.64.0.1/30", uplink, GATEWAY)
    else:
        gateway(home, "192.168.50.1/24", uplink, GATEWAY)
    return agent, [home] + ([carrier] if carrier else [])


def move_uplink(chain, old, subnet):
    """Move only the outer gateway of this private lab to a new uplink subnet."""
    ns = chain[-1]
    before = translated(ns)
    original = f"10.64.0.{old}"
    target = f"10.{subnet}.0.{old}"
    gateway = f"10.{subnet}.0.1"
    address(HOST, "fabric", gateway + "/24")
    run(ns, "ip", "address", "del", original + "/24", "dev", "outside")
    address(ns, "outside", target + "/24")
    run(ns, "ip", "route", "replace", "default", "via", gateway)
    route, = json.loads(run(ns, "ip", "-json", "route", "get", GATEWAY))
    must(route.get("prefsrc") == target and route.get("gateway") == gateway,
         "new uplink route not in use")
    return before


def translated(ns):
    counters = run(ns, "iptables", "-t", "nat", "-n", "-v", "-x", "-L", "POSTROUTING")
    return sum(int(line.split()[0]) for line in counters.splitlines() if "MASQUERADE" in line)


class Peer:
    def __init__(self, stack, ns, root, binary, name):
        self.ns = ns
        self.cmd = [*ns, binary]
        self.paths = ["--state", root / name, "--key-file", root / "keys" / (name + ".key")]
        self.id = json.loads(run([], *self.cmd, "init", *self.paths))["id"]
        self.proc = None
        stack.callback(self.close)

    def open(self, *options, mode="run"):
        self.close()
        scope = [] if "--chat" in options else ["--scope", "lan"]
        self.proc = subprocess.Popen([*self.cmd, mode, *self.paths, *scope, *options],
                                     text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def call(self, op, **args):
        result = self.raw({"op": op, "args": args})
        return result.get("result")

    def raw(self, data):
        self.proc.stdin.write(json.dumps(data) + "\n")
        self.proc.stdin.flush()
        must(select.select([self.proc.stdout], [], [], 40)[0], "local command timed out")
        result = json.loads(self.proc.stdout.readline())
        must(result.get("ok"), result.get("error", "unexpected command failure"))
        return result

    def close(self):
        if self.proc is None:
            return
        proc, self.proc = self.proc, None
        proc.stdin.close()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        must(proc.returncode == 0, "endpoint exited abnormally")


def pair_by_relay(a, b, relay):
    """One operator invitation. No callback, model, second paste or inbound socket."""
    a.close()
    b.close()
    policy = ["--scope", "lan", "--via", relay.id]
    with subprocess.Popen([*a.cmd, "invite", *a.paths, "--as", "blue", "--expect", b.id, *policy],
                          stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as issuer:
        try:
            must(select.select([issuer.stdout], [], [], 10)[0], "invitation timed out")
            token = issuer.stdout.readline(36 * 1024 + 2)
            must(token.startswith(b"mv2.") and token.endswith(b"\n"), "no invitation")
            must(not run(a.ns, "ss", "-H", "-lnt"), "inviter opened a listener")
            reply = subprocess.check_output([*b.cmd, "pair", *b.paths, "--as", "green",
                                             "--expect", a.id, *policy], input=token, timeout=30)
            must(json.loads(reply)["id"] == a.id, "wrong inviter")
            must(issuer.wait(timeout=10) == 0 and json.loads(issuer.stdout.readline())["id"] == b.id,
                 "invitation unconfirmed")
        finally:
            if issuer.poll() is None:
                issuer.kill()


def lab(binary, layers, parent_namespace, roam, work=False):
    must(os.geteuid() == 0 and os.stat("/proc/self/ns/net").st_ino != parent_namespace,
         "refusing to run in the caller network")
    links = json.loads(run(HOST, "ip", "-json", "link", "show"))
    must([item["ifname"] for item in links] == ["lo"], "expected a fresh isolated namespace")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        os.environ["XTABLES_LOCKFILE"] = str(root / "private.lock")
        run(HOST, "ip", "link", "set", "lo", "up")
        run(HOST, "ip", "link", "add", "fabric", "type", "bridge")
        address(HOST, "fabric", GATEWAY + "/24")
        run(HOST, "ip", "link", "set", "fabric", "up")
        left, g1 = edge(stack, 11, layers)
        right, g2 = edge(stack, 12, layers)
        a, b, relay = [Peer(stack, ns, root, binary, name)
                       for ns, name in [(left, "a"), (right, "b"), (HOST, "relay")]]
        relay.open("--admin", "--listen", GATEWAY + ":0")
        relay_card = relay.call("card")
        for peer in (a, b):
            peer.open("--admin", "--network")
            must(not peer.call("card")["endpoints"], "unexpected advertised endpoint")
            peer.call("trust", card=relay_card, expected=relay.id, allow={"relay": True})
        for sender, receiver in [(a, b), (b, a)]:
            relay.call("lane", **{"from": sender.id, "to": receiver.id,
                                  "until": int(time.time()) + 172800, "items": 16, "bytes": 65536})
        pair_by_relay(a, b, relay)
        if roam:
            relay.close()
        a.open("--chat", "blue", mode="agent")
        text = "Synthetic NAT message"
        request = "gateway-outgoing"
        fields = {"intent": "request", "memory": "session"} if work else {}
        emitted = a.raw({"send": text, "request": request, **fields})
        initial = emitted["state"]
        must(initial == ("queued" if roam else "stored"), "incorrect initial delivery state")
        must(not run(a.ns, "ss", "-H", "-lnt"), "chat sender unexpected listener")
        a.close()
        if roam:
            relay.open("--admin", "--listen", relay_card["endpoints"][0])
            must(relay.call("status")["relay_entries"] == 1,
                 "relay not ready or mail unexpectedly stored during outage")
        a.open("--admin", "--network")
        typed = {"work": {"v": 1, "kind": "request", "memory": "session"}} if work else {}
        first = a.call("send", request=request, to=b.id, text=text, **typed)
        must(first["state"] == initial, "repeated submission lost the prior delivery state")
        must(a.call("retry", id=first["id"])["state"] == "stored", "offline storage failed")
        a.close()
        relay.open("--admin", "--listen", relay_card["endpoints"][0])
        # The short-lived sealed pairing reply has its own retained receipt.
        must(relay.call("status")["relay_entries"] == 2, "relay lost durable packet")
        if roam:
            # Offline recipients change source address before collecting mail.
            before_b = move_uplink(g2, 12, 65)
        b.open("--chat", "green", mode="agent")
        preview = b.raw({"receive": True})["messages"]
        if work:
            ref = preview[0]["ref"]
            must(len(ref) == len(emitted["ref"]) == 22 and ref != emitted["ref"], "local ref mismatch")
            must(preview == [{"from": "green", "text": text, **fields, "ref": ref,
                              "disposition": "review"}], "wrong scoped request")
            notice = b.raw({"send": "Synthetic NAT response", "reply": ref, "request": "gateway-response"})
            must(notice["state"] == "stored", "reply storage failed")
        else:
            must(preview == [{"from": "green", "text": text}], "wrong scoped mailbox")
        must(not run(b.ns, "ss", "-H", "-lnt"), "chat recipient unexpected listener")
        b.open("--admin", "--network")
        must(b.call("sync")["received"] == 0, "duplicate recipient delivery")
        mail = b.call("receive")
        must(len(mail) == 1 and mail[0]["text"] == text, "message mismatch")
        answer = b.call("send", request="gateway-response", to=a.id, reply_to=mail[0]["id"],
                        text="Synthetic NAT response", **({"work": {"v": 1, "kind": "notice"}} if work else {}))
        must(b.call("retry", id=answer["id"])["state"] == "stored", "return storage failed")
        if roam:
            before_a = move_uplink(g1, 11, 66)
        if work:
            a.open("--chat", "blue", mode="agent")
            must(a.raw({"receive": True})["messages"] == [
                {"from": "blue", "text": "Synthetic NAT response", "intent": "notice",
                 "ref": emitted["ref"], "disposition": "info"}], "missing linked response")
        a.open("--admin", "--network")
        must(a.call("sync")["received"] == (0 if work else 1), "unexpected reply count")
        must(a.call("receive")[0]["reply_to"] == first["id"], "reply correlation failed")
        for sender, dest, msg in [(a, b, first), (b, a, answer)]:
            result = sender.call("retry", id=msg["id"])
            must(result["state"] == "saved" and result["receipt"]["to"] == dest.id,
                 "missing recipient-signed receipt")
            must(sender.call("sync")["received"] == 0, "duplicate delivery")
            status = sender.call("status")
            must(status["memories"] == status["pending"] == 0 and status["inbox"] == 1, "unexpected state")
            must(not run(sender.ns, "ss", "-H", "-lnt"), "unexpected TCP listener at endpoint")
        nat_counts = [[translated(g) for g in side] for side in (g1, g2)]
        must(all(count > 0 for side in nat_counts for count in side), "missing NAT counters")
        for ns in g1 + g2:
            must("DNAT" not in run(ns, "iptables", "-t", "nat", "-S"), "inbound forwarding enabled")
        if roam:
            must(nat_counts[0][-1] > before_a and nat_counts[1][-1] > before_b,
                 "missing post-move traffic at the outer gateways")
        return {"scope": "isolated_linux_kernel_nat", "version": run([], binary, "version"),
                **({"work_v": 1, "profile_local_refs": 2, "matched_replies": 1, "notes": 0} if work else {}),
                "layers_per_endpoint": layers, "overlapping_private_subnets": True,
                "agent_tcp_listeners": 0, "inbound_port_forwards": 0, "reachable_relays": 1,
                "single_invitation": True, "scoped_chat": True,
                "nat_rules_with_traffic": sum(len(side) for side in nat_counts),
                "relay_restarts": 2 if roam else 1, "outbound_only_agents": 2, "messages": 2,
                "initial_send_state": initial, "outer_uplink_subnet_changes": 2 if roam else 0,
                "signed_receipts": 2, "duplicates": 0, "external_network_interfaces": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--layers", type=int, choices=(1, 2), default=2)
    parser.add_argument("--work", action="store_true", help="exchange a typed request and a linked notice")
    parser.add_argument("--roam", action="store_true",
                        help="take the relay offline at submission, then change both uplink subnets")
    parser.add_argument("--isolated-from", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated_from is None:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                        __file__, args.binary.resolve(), "--layers", str(args.layers),
                        *(["--roam"] if args.roam else []),
                        *(["--work"] if args.work else []),
                        "--isolated-from", str(os.stat("/proc/self/ns/net").st_ino)], check=True)
    else:
        print(json.dumps(lab(args.binary.resolve(), args.layers, args.isolated_from, args.roam, args.work), indent=2))
