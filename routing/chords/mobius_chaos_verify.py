#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Möbius chord ring graph proof & offline verifier. Never changes network state.

--simulate runs the graph diameter & single-failure proof for an 8-node ring
  with 4 antipodal chords (default chord cost 35 demonstrates the diameter-2
  shortcut topology; pass --chord-cost 100 for backup-only chords).
--live reads via existing SSH access (requires --inventory JSON).
--offline FILE (or - for stdin) takes a JSON object keyed by ring hostname.
  Each value contains raw command stdout strings: ospf, bfd, links, sl0, sl1.
Exit 0 on success, 1 for measured drift, 2 for incomplete evidence.
"""

import argparse
import json
import re
import subprocess
import sys
from ipaddress import IPv4Address
from math import inf
from pathlib import Path

RING = {(i, (i + 1) % 8): 10 for i in range(8)}
CHORDS = {(i, i + 4): 35 for i in range(4)}
EDGES = RING | CHORDS
COMMANDS = {
    "ospf": "sudo -n vtysh -c 'show ip ospf neighbor'",
    "bfd": "sudo -n vtysh -c 'show bfd peers'",
    "links": "ip -j link show",
    "sl0": "ethtool -k sl0",
    "sl1": "ethtool -k sl1",
}


def load_inventory(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    nodes = data.get("nodes")
    if not isinstance(nodes, dict) or len(nodes) != 8:
        raise ValueError("inventory must define exactly 8 nodes")
    order = tuple(data.get("order") or nodes.keys())
    if len(order) != 8 or set(order) != set(nodes):
        raise ValueError("inventory order must list all 8 unique nodes")
    ring_prefix = str(data.get("ring_prefix", "198.51.100"))
    return order, nodes, ring_prefix


def paths(cut=None, removed=None, unit=False):
    """Floyd-Warshall, retaining unreachable pairs and breaking ties by hops."""
    nodes = [i for i in range(8) if i != removed]
    d = {(i, j): (0, 0) if i == j else (inf, inf) for i in nodes for j in nodes}
    for (i, j), cost in EDGES.items():
        if (i, j) != cut and removed not in (i, j):
            d[i, j] = d[j, i] = (1 if unit else cost, 1)
    for k in nodes:
        for (i, j), current in d.items():
            a, b = d[i, k], d[k, j]
            d[i, j] = min(current, (a[0] + b[0], a[1] + b[1]))
    return d


def simulate():
    diameter = max(paths(unit=True).values())[0]
    normal = paths()
    for (i, j), route in normal.items():
        gap = min(abs(i - j), 8 - abs(i - j))
        if diameter != 2 or route != ((35, 1) if gap == 4 else (10 * gap, gap)):
            raise ValueError("normal topology")
    maxima = {}
    for group, scenarios, bound in (
        ("usb", [paths(cut=e) for e in RING], 65),
        ("chord", [paths(cut=e) for e in CHORDS], 40),
        ("node", [paths(removed=i) for i in range(8)], 55),
    ):
        maxima[group] = max(cost for case in scenarios for cost, _ in case.values())
        if maxima[group] > bound:
            raise ValueError(group)
    return {
        "diameter": diameter,
        "ospf_max_hops": max(h for _, h in normal.values()),
        "single_failure_max_cost": maxima,
        "connected_cases": len(EDGES) + 8,
    }


def collect(order):
    snapshot = {}
    for host in order:
        row = snapshot[host] = {}
        for field, command in COMMANDS.items():
            try:
                row[field] = subprocess.check_output(
                    [
                        "ssh",
                        "-n",
                        "-oBatchMode=yes",
                        "-oStrictHostKeyChecking=yes",
                        "-oUpdateHostKeys=no",
                        host,
                        command,
                    ],
                    text=True,
                    timeout=10,
                    stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError, UnicodeError):
                break
    return snapshot


def ospf_rows(raw):
    # Neighbor ID  Pri State  [Up Time]  Dead Time  Address  Interface  RXmtL ...
    rows = {}
    for line in raw.splitlines():
        fields = line.split()
        if not fields or not fields[0][0].isdigit():
            continue
        if len(fields) >= 4 and fields[2].endswith("/") and fields[3] == "-":
            fields[2:4] = [fields[2] + "-"]
        if len(fields) not in (9, 10) or not all(n.isdecimal() for n in fields[-3:]):
            raise ValueError
        router, priority, state = fields[:3]
        if not priority.isdecimal() or not re.fullmatch(r"[^/]+/(?:-|DR|Backup|DROther)", state):
            raise ValueError
        peer, interface = fields[-5:-3]
        IPv4Address(router)
        IPv4Address(peer)
        dev = interface.partition(":")[0]
        if dev in rows or router in [r for r, _, _ in rows.values()]:
            raise ValueError
        rows[dev] = (router, peer, state.partition("/")[0])
    return rows


def bfd_rows(raw):
    rows = {}
    for block in re.split(r"(?m)^[ \t]*peer[ \t]+", raw)[1:]:
        peer = block.split()[0]
        IPv4Address(peer)
        (status,) = re.findall(r"(?im)^\s*status:[ \t]*(\S+)[ \t]*$", block)
        if peer in rows:
            raise ValueError
        interfaces = re.findall(r"\binterface[ \t]+(\S+)", block.splitlines()[0])
        if len(interfaces) > 1:
            raise ValueError
        rows[peer] = (status.lower(), interfaces[0] if interfaces else None)
    return rows


def check_node(host, row, order, inventory, ring_prefix):
    if not isinstance(row, dict) or not all(
        isinstance(row.get(k), str) for k in COMMANDS
    ):
        raise ValueError
    node_cfg = inventory[host]
    dev = node_cfg["dev"]
    usb_peers = node_cfg["usb_peers"]
    if not isinstance(usb_peers, list) or len(usb_peers) != 2:
        raise ValueError
    opposite = order[(order.index(host) + 4) % 8]
    expected = {f"sl{i}": f"{ring_prefix}.{n}" for i, n in enumerate(usb_peers)}
    cidr = inventory[opposite]["cidr"]
    if not isinstance(cidr, str):
        raise TypeError
    expected[dev] = cidr.split("/")[0]
    ospf = ospf_rows(row["ospf"])
    bfd = bfd_rows(row["bfd"])
    if not expected.keys() <= ospf.keys() or not set(expected.values()) <= bfd.keys():
        raise ValueError
    full = sum(ospf[d][1:] == (ip, "Full") for d, ip in expected.items())
    up = sum(
        bfd[ip][0] == "up" and bfd[ip][1] in (None, dev_name)
        for dev_name, ip in expected.items()
    )
    links = json.loads(row["links"])
    (mtu,) = [link["mtu"] for link in links if link["ifname"] == dev]
    if type(mtu) is not int:
        raise ValueError
    off = 0
    for interface in ("sl0", "sl1"):
        raw = row[interface]
        if not raw.startswith(f"Features for {interface}:"):
            raise ValueError
        (state,) = re.findall(
            r"(?m)^tx-checksumming:[ \t]*(on|off)(?: \[fixed\])?[ \t]*$", raw
        )
        off += state == "off"
    return full, up, int(mtu == 9000), off


def verify(snapshot, inventory_path):
    order, inventory, ring_prefix = load_inventory(inventory_path)
    targets = {"ospf_full": 3, "bfd_up": 3, "mtu_9000": 1, "tx_off": 2}
    counts = dict.fromkeys(targets, 0)
    unknown, drift = [], {}
    for host in order:
        try:
            values = check_node(host, snapshot[host], order, inventory, ring_prefix)
        except (KeyError, IndexError, TypeError, ValueError, RecursionError):
            unknown.append(host)
            continue
        for key, value in zip(targets, values, strict=True):
            counts[key] += value
            if value != targets[key]:
                drift.setdefault(host, []).append(key)
    status = (
        "COULD NOT LOOK"
        if unknown
        else f"FOUND {len(drift)}"
        if drift
        else "FOUND NONE"
    )
    return {
        "status": status,
        "unknown": unknown,
        "drift": drift,
        "verified": {k: f"{v}/{8 * targets[k]}" for k, v in counts.items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--simulate", action="store_true")
    modes.add_argument("--live", action="store_true")
    modes.add_argument("--offline", metavar="FILE")
    parser.add_argument(
        "--inventory",
        metavar="FILE",
        help="Path to 8-node Möbius topology inventory JSON (see examples/mobius-hosts.example.json)",
    )
    args = parser.parse_args(argv)
    try:
        report = simulate()
    except ValueError:
        print("FOUND 1 topology violation")
        return 1
    if args.simulate:
        print(json.dumps(report))
        return 0
    if not args.inventory:
        print("COULD NOT LOOK")
        return 2
    try:
        if args.live:
            order, _, _ = load_inventory(args.inventory)
            data = collect(order)
        else:
            data = (
                json.load(sys.stdin)
                if args.offline == "-"
                else json.loads(Path(args.offline).read_text(encoding="utf-8"))
            )
        report.update(verify(data, args.inventory))
    except (OSError, ValueError, RecursionError):
        print("COULD NOT LOOK")
        return 2
    print(json.dumps(report))
    return 2 if report["unknown"] else int(bool(report["drift"]))


if __name__ == "__main__":
    sys.exit(main())
