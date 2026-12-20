#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconcile MPTCP chord endpoints and source-policy routes. Never flush endpoints."""

import fcntl
import ipaddress
import json
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_RING_SUBNET = "198.51.100.0/24"
DEFAULT_MGMT_SUBNET = "192.0.2.0/24"
DEFAULT_MGMT_GATEWAY = "192.0.2.1"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True).strip()


def endpoint_plan(config, current):
    four = "ports" in config
    ring_net = ipaddress.IPv4Network(config.get("ring_subnet", DEFAULT_RING_SUBNET))
    desired = (
        dict(enumerate(config["ports"], 1))
        if four
        else {2: (config["dev"], config["cidr"].split("/")[0])}
    )
    flags = ["signal", "subflow"] if four else ["signal"]
    remove, add = [], []
    for ep in current:
        ident, dev, addr = ep["id"], ep.get("dev"), ep["address"]
        if ident not in desired and not any(addr == a for _, a in desired.values()):
            continue
        if (
            ident in desired
            and tuple(desired[ident]) == (dev, addr)
            and all(ep.get(flag) for flag in flags)
            and not ep.get("backup")
        ):
            del desired[ident]
            continue
        if (
            not four
            and ident == 2
            and dev == "sl0"
            and ipaddress.IPv4Address(addr) in ring_net
            and ep.get("signal")
            and set(ep) == {"dev", "id", "address", "signal"}
            and not any(e["id"] == 4 for e in current)
        ):
            add.append(["add", addr, "dev", dev, "id", "4", "signal"])
        elif not (four and [dev, addr] in config["ports"] and ident in range(1, 5)):
            raise ValueError(f"unmanaged MPTCP conflict: {ep}")
        remove.append(["delete", "id", str(ident)])
    for ident, (dev, addr) in desired.items():
        add.append(["add", addr, "dev", dev, "id", str(ident), *flags])
    return remove, add


def endpoints(config):
    current = json.loads(ip("-j", "mptcp", "endpoint"))
    remove, add = endpoint_plan(config, current)
    if "ports" in config:
        ip("mptcp", "limits", "set", "subflow", "8", "add_addr_accepted", "8")
    # Roll back displaced signals if the kernel rejects a replacement.
    done = []
    try:
        for command in remove + add:
            ip("mptcp", "endpoint", *command)
            done.append(command)
    except subprocess.CalledProcessError:
        for command in reversed(done):
            if command[0] == "add":
                ip(
                    "mptcp",
                    "endpoint",
                    "delete",
                    "id",
                    command[command.index("id") + 1],
                )
            else:
                ep = next(e for e in current if str(e["id"]) == command[-1])
                flags = [
                    k for k in ("signal", "subflow", "backup", "fullmesh") if ep.get(k)
                ]
                ip(
                    "mptcp",
                    "endpoint",
                    "add",
                    ep["address"],
                    "dev",
                    ep["dev"],
                    "id",
                    command[-1],
                    *flags,
                )
        raise


def policy(ports, mgmt_subnet=DEFAULT_MGMT_SUBNET, mgmt_gateway=DEFAULT_MGMT_GATEWAY):
    rules = json.loads(ip("-j", "-4", "rule", "show"))
    sources = {addr for _, addr in ports}
    commands = []
    for number, (dev, addr) in enumerate(ports, 101):
        table = str(number)
        via_dev = ["dev", dev, "src", addr, "table", table]
        commands.extend(
            [
                ["route", "replace", mgmt_subnet, *via_dev],
                ["route", "replace", "default", "via", mgmt_gateway, *via_dev],
            ]
        )
        found = False
        for rule in rules:
            if rule.get("priority") != number:
                continue
            old = str(rule["table"])
            if old == table and rule["src"] == addr and not found:
                found = True
            elif rule["src"] in sources and old in (table, str(number + 100)):
                commands.append(
                    ["rule", "del", "pref", table, "from", rule["src"], "table", old]
                )
            else:
                raise ValueError(f"unexpected policy rule: {rule}")
        if not found:
            commands.append(
                ["rule", "add", "pref", table, "from", addr + "/32", "table", table]
            )
    # Validate ownership of all four priorities before changing any route.
    for command in commands:
        ip("-4", *command)


def ready(config):
    links = {link["ifname"]: link for link in json.loads(ip("-j", "-4", "addr"))}
    ports = config.get("ports")
    if not ports:
        link = links.get(config["dev"], {})
        if (
            link.get("mtu") != 9000
            or Path("/sys/class/net", config["dev"], "address").read_text().strip()
            != config["mac"]
        ):
            return False
        ports = [(config["dev"], config["cidr"].split("/")[0])]
    return all(
        any(
            a["local"] == addr and a["prefixlen"] == (24 if "ports" in config else 30)
            for a in links.get(dev, {}).get("addr_info", [])
        )
        for dev, addr in ports
    )


def main():
    config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    deadline = time.monotonic() + (90 if "--wait-for-addresses" in sys.argv else 0)
    while not ready(config):
        if time.monotonic() >= deadline:
            sys.exit("chord interface/address mismatch or link not ready")
        time.sleep(2)
    if "--wait-for-addresses" in sys.argv:
        return
    with open("/run/multipath-fabric.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if "ports" in config:
            policy(
                config["ports"],
                mgmt_subnet=config.get("mgmt_subnet", DEFAULT_MGMT_SUBNET),
                mgmt_gateway=config.get("mgmt_gateway", DEFAULT_MGMT_GATEWAY),
            )
        endpoints(config)


if __name__ == "__main__":
    main()
