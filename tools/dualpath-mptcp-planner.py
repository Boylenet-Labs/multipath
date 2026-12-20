#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dual-path (CW + CCW) single-flow MPTCP planner and offline verifier.

One MPTCP connection carries two subflows over opposite ring halves
(clockwise and counter-clockwise), scheduled by ``usbc_blest``
``mptcp_sched_ops`` (``CONFIG_MPTCP_SCHED_USBC_BLEST``).  Antipodal pairs get
native OSPF ECMP; every other pair needs source-policy routing for the longer
half.  Backup 1GbE Möbius chords must carry OSPF cost at least
``max(chord_cost_floor, (N-1) * ring_cost + 1)`` so no chord ever steals even
the longest ring half.

Modes (all read-only; the tool never changes live state):
  --plan             (default) render the CW/CCW plan for --src/--dst
  --verify-dualpath  check evidence: MPTCP scheduler, FRR OSPF interface
                     costs, FRR route next hops, and a BFD mid-flow failover
                     evidence file (0 socket drops, reroute < 50 ms)

Exit codes: 0 PASS, 1 FAIL, 2 USAGE, 3 COULD_NOT_LOOK (fail closed).
"""

from __future__ import annotations

import argparse
import heapq
import ipaddress
import json
import math
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "dualpath-mptcp-v1"

RC_PASS = 0
RC_FAIL = 1
RC_USAGE = 2
RC_COULD_NOT_LOOK = 3

PASS = "PASS"
FAIL = "FAIL"
COULD_NOT_LOOK = "COULD_NOT_LOOK"

SCHEDULER = "usbc_blest"
KCONFIG = "CONFIG_MPTCP_SCHED_USBC_BLEST"

DEFAULT_TOPOLOGY_PATH = (
    Path(__file__).resolve().parents[1] / "examples" / "topology.example.json"
)

CW_TABLE = 201
CCW_TABLE = 202

BFD_INTERVAL_MS = 50
MAX_CONVERGENCE_MS = 50.0
DROP_COUNTERS: tuple[str, ...] = (
    "TcpEstabResets",
    "TcpExtTCPAbortOnTimeout",
    "TcpExtTCPAbortOnData",
    "TcpExtTCPAbortOnLinger",
    "MPTcpExtMPFastcloseTx",
    "MPTcpExtMPRstTx",
)
ESTAB_COUNTER = "MPTcpExtMPCurrEstab"


@dataclass(frozen=True)
class Topology:
    nodes: tuple[str, ...]
    loopbacks: dict[str, str]
    platforms: dict[str, str]
    chords: tuple[tuple[str, str], ...]
    ring_supernet: ipaddress.IPv4Network
    chord_supernet: ipaddress.IPv4Network
    ring_ifaces: frozenset[str]
    ring_ospf_cost: int = 10
    chord_cost_floor: int = 100

    def min_chord_cost(self, n_nodes: int | None = None) -> int:
        """Lowest chord cost that can never beat the longest ring half."""
        n = len(self.nodes) if n_nodes is None else n_nodes
        return max(self.chord_cost_floor, (n - 1) * self.ring_ospf_cost + 1)


def load_topology(path: Path | None = None) -> Topology:
    """Load ring + chord topology JSON (defaults to examples/topology.example.json)."""
    src = path or DEFAULT_TOPOLOGY_PATH
    data = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("topology must be a JSON object")
    raw_nodes = data.get("nodes")
    if not isinstance(raw_nodes, list) or len(raw_nodes) < 3:
        raise ValueError("topology must list at least 3 nodes")

    names: list[str] = []
    loopbacks: dict[str, str] = {}
    platforms: dict[str, str] = {}
    for entry in raw_nodes:
        if not isinstance(entry, dict):
            raise TypeError("each node entry must be an object")
        name = str(entry["name"])
        lo = str(ipaddress.IPv4Address(str(entry["loopback"])))
        plat = str(entry.get("platform", "dual-nic-chord"))
        if name in loopbacks:
            raise ValueError(f"duplicate node: {name}")
        names.append(name)
        loopbacks[name] = lo
        platforms[name] = plat

    chords: list[tuple[str, str]] = []
    for pair in data.get("chords", []):
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError(f"invalid chord entry: {pair!r}")
        a, b = str(pair[0]), str(pair[1])
        if a not in loopbacks or b not in loopbacks or a == b:
            raise ValueError(f"invalid chord endpoints: {pair!r}")
        chords.append((a, b))

    ring_ifaces = frozenset(str(i) for i in data.get("ring_ifaces", ["sl0", "sl1", "dbc0"]))
    return Topology(
        nodes=tuple(names),
        loopbacks=loopbacks,
        platforms=platforms,
        chords=tuple(chords),
        ring_supernet=ipaddress.IPv4Network(str(data["ring_supernet"])),
        chord_supernet=ipaddress.IPv4Network(str(data["chord_supernet"])),
        ring_ifaces=ring_ifaces,
        ring_ospf_cost=int(data.get("ring_ospf_cost", 10)),
        chord_cost_floor=int(data.get("chord_cost_floor", 100)),
    )


DEFAULT_TOPOLOGY = load_topology()


def min_chord_cost(
    n_nodes: int | None = None,
    ring_cost: int | None = None,
    topology: Topology = DEFAULT_TOPOLOGY,
) -> int:
    """Lowest chord cost that can never beat the longest ring half."""
    n = len(topology.nodes) if n_nodes is None else n_nodes
    rc = topology.ring_ospf_cost if ring_cost is None else ring_cost
    return max(topology.chord_cost_floor, (n - 1) * rc + 1)


def ring_halves(
    src: str, dst: str, topology: Topology = DEFAULT_TOPOLOGY
) -> tuple[list[str], list[str]]:
    """Return (clockwise, counter-clockwise) node paths from src to dst."""
    if src not in topology.loopbacks or dst not in topology.loopbacks:
        bad = src if src not in topology.loopbacks else dst
        raise ValueError(f"unknown ring node: {bad}")
    if src == dst:
        raise ValueError("src and dst must differ")
    n = len(topology.nodes)
    i, j = topology.nodes.index(src), topology.nodes.index(dst)
    cw = [topology.nodes[(i + k) % n] for k in range((j - i) % n + 1)]
    ccw = [topology.nodes[(i - k) % n] for k in range((i - j) % n + 1)]
    return cw, ccw


def shortest_path(
    src: str, dst: str, chord_cost: int, topology: Topology = DEFAULT_TOPOLOGY
) -> tuple[int, list[str], bool]:
    """Dijkstra over ring + chords; returns (cost, path, uses_chord)."""
    adj: dict[str, list[tuple[str, int, bool]]] = {n: [] for n in topology.nodes}
    n = len(topology.nodes)
    for k in range(n):
        a, b = topology.nodes[k], topology.nodes[(k + 1) % n]
        adj[a].append((b, topology.ring_ospf_cost, False))
        adj[b].append((a, topology.ring_ospf_cost, False))
    for a, b in topology.chords:
        adj[a].append((b, chord_cost, True))
        adj[b].append((a, chord_cost, True))
    heap: list[tuple[int, int, str, list[str], bool]] = [(0, 0, src, [src], False)]
    seen: set[str] = set()
    while heap:
        cost, _, node, path, chord = heapq.heappop(heap)
        if node in seen:
            continue
        seen.add(node)
        if node == dst:
            return cost, path, chord
        for nxt, w, is_chord in adj[node]:
            if nxt not in seen:
                heapq.heappush(
                    heap,
                    (
                        cost + w,
                        int(chord or is_chord),
                        nxt,
                        path + [nxt],
                        chord or is_chord,
                    ),
                )
    raise ValueError(f"no path {src} -> {dst}")


def build_plan(
    src: str,
    dst: str,
    *,
    chord_cost: int | None = None,
    topology: Topology = DEFAULT_TOPOLOGY,
) -> dict[str, Any]:
    """Pure CW/CCW dual-path plan; commands are rendered but never executed."""
    floor = topology.min_chord_cost()
    effective_chord_cost = floor if chord_cost is None else chord_cost
    cw, ccw = ring_halves(src, dst, topology=topology)
    cw_cost = (len(cw) - 1) * topology.ring_ospf_cost
    ccw_cost = (len(ccw) - 1) * topology.ring_ospf_cost
    disjoint = not (set(cw[1:-1]) & set(ccw[1:-1]))
    sp_cost, sp_path, sp_chord = shortest_path(
        src, dst, effective_chord_cost, topology=topology
    )
    dst_lo = topology.loopbacks[dst]
    findings: list[dict[str, Any]] = []
    if not disjoint:
        findings.append({"code": "HALVES_NOT_DISJOINT"})
    if effective_chord_cost < floor:
        findings.append(
            {
                "code": "CHORD_COST_LEAK",
                "chord_cost": effective_chord_cost,
                "min_chord_cost": floor,
            }
        )
    if sp_chord:
        findings.append(
            {"code": "CHORD_STEALS_ROUTE", "path": sp_path, "cost": sp_cost}
        )
    commands = [
        "sysctl -w net.mptcp.enabled=1",
        f"sysctl -w net.mptcp.scheduler={SCHEDULER}",
        "ip mptcp limits set subflow 2 add_addr_accepted 2",
        "ip mptcp endpoint add $CW_SRC dev $CW_IFACE subflow",
        "ip mptcp endpoint add $CCW_SRC dev $CCW_IFACE subflow",
        f"ip rule add from $CW_SRC lookup {CW_TABLE}",
        f"ip route replace {dst_lo}/32 via $CW_NEXTHOP dev $CW_IFACE table {CW_TABLE}",
        f"ip rule add from $CCW_SRC lookup {CCW_TABLE}",
        f"ip route replace {dst_lo}/32 via $CCW_NEXTHOP dev $CCW_IFACE table {CCW_TABLE}",
        "vtysh -c 'conf t' -c 'router ospf' -c 'maximum-paths 4'",
        f"vtysh -c 'conf t' -c 'interface $CHORD_IFACE' -c 'ip ospf cost {floor}'",
    ]
    return {
        "schema": SCHEMA,
        "dry_run": True,
        "src": src,
        "dst": dst,
        "dst_loopback": dst_lo,
        "scheduler": SCHEDULER,
        "kconfig": KCONFIG,
        "cw": {
            "path": cw,
            "hops": len(cw) - 1,
            "cost": cw_cost,
            "next_hop": cw[1],
            "table": CW_TABLE,
        },
        "ccw": {
            "path": ccw,
            "hops": len(ccw) - 1,
            "cost": ccw_cost,
            "next_hop": ccw[1],
            "table": CCW_TABLE,
        },
        "halves_disjoint": disjoint,
        "ecmp_native": cw_cost == ccw_cost,
        "source_policy_required": cw_cost != ccw_cost,
        "chord_cost": effective_chord_cost,
        "min_chord_cost": floor,
        "ospf_shortest": {"cost": sp_cost, "path": sp_path, "uses_chord": sp_chord},
        "commands": commands,
        "findings": findings,
    }


def antipode(node: str, topology: Topology = DEFAULT_TOPOLOGY) -> str:
    n = len(topology.nodes)
    return topology.nodes[(topology.nodes.index(node) + n // 2) % n]


def _check(status: str, **kw: Any) -> dict[str, Any]:
    return {"status": status, **kw}


def check_scheduler(text: str | None) -> dict[str, Any]:
    """net.mptcp.scheduler must be usbc_blest."""
    if text is None:
        return _check(COULD_NOT_LOOK, reason="UNREADABLE_MPTCP_SCHEDULER")
    value = text.strip()
    if value != SCHEDULER:
        return _check(FAIL, code="SCHED_NOT_BLEST", found=value, expected=SCHEDULER)
    return _check(PASS, found=value)


def _ospf_interfaces(doc: Any) -> dict[str, dict[str, Any]]:
    if isinstance(doc, dict) and isinstance(doc.get("interfaces"), dict):
        doc = doc["interfaces"]
    if not isinstance(doc, dict):
        return {}
    return {k: v for k, v in doc.items() if isinstance(v, dict)}


def _iface_net(entry: dict[str, Any]) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(entry.get("ipAddress", "")))
    except ValueError:
        return None


def check_ospf_costs(
    doc: Any,
    *,
    node: str | None = None,
    chord_floor: int | None = None,
    topology: Topology = DEFAULT_TOPOLOGY,
) -> dict[str, Any]:
    """Classify FRR ``show ip ospf interface json`` by subnet; chord cost < floor = leak."""
    floor = chord_floor if chord_floor is not None else topology.min_chord_cost()
    ring: list[str] = []
    chords: list[dict[str, Any]] = []
    leaks: list[dict[str, Any]] = []
    for name, entry in sorted(_ospf_interfaces(doc).items()):
        addr = _iface_net(entry)
        if addr is None:
            continue
        if addr in topology.ring_supernet:
            ring.append(name)
        elif addr in topology.chord_supernet:
            try:
                raw_cost = entry.get("cost")
                if isinstance(raw_cost, bool) or not isinstance(raw_cost, (int, str)):
                    raise TypeError(f"cost is {type(raw_cost).__name__}")
                cost = int(raw_cost)
            except (TypeError, ValueError):
                return _check(
                    COULD_NOT_LOOK, reason="CHORD_COST_UNREADABLE", iface=name
                )
            chords.append({"iface": name, "cost": cost})
            if cost < floor:
                leaks.append({"iface": name, "cost": cost, "min_chord_cost": floor})
    if not ring:
        return _check(
            COULD_NOT_LOOK, reason="NO_RING_INTERFACES_PARSED", found="FOUND NONE"
        )
    if leaks:
        return _check(
            FAIL, code="CHORD_COST_LEAK", leaks=leaks, ring=ring, chords=chords
        )
    if not chords:
        if node is not None and topology.platforms.get(node) == "ring-only":
            return _check(
                PASS,
                found="FOUND NONE",
                note="Ring-only node carries no chord",
                ring=ring,
            )
        return _check(
            COULD_NOT_LOOK,
            reason="NO_CHORD_INTERFACES_PARSED",
            found="FOUND NONE",
            ring=ring,
        )
    return _check(
        PASS,
        found=f"FOUND {len(chords)}",
        ring=ring,
        chords=chords,
        min_chord_cost=floor,
    )


def _finite_ts(value: Any) -> float | None:
    """Event timestamp as a finite float; None for bool, non-numeric, NaN or inf."""
    if isinstance(value, bool):
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _counter(value: Any) -> int | None:
    """nstat counter as a non-negative int; None when unreadable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def check_route(
    doc: Any, ospf_doc: Any, topology: Topology = DEFAULT_TOPOLOGY
) -> dict[str, Any]:
    """FRR ``show ip route <dst> json``: PASS only on >=2 distinct active ring next hops."""
    ring_ifaces: set[str] = set()
    chord_ifaces: set[str] = set()
    for name, e in _ospf_interfaces(ospf_doc).items():
        a = _iface_net(e)
        if a is None:
            if (
                name in topology.ring_ifaces
                and e.get("ipAddress") is None
                and e.get("ospfEnabled") is not False
            ):
                ring_ifaces.add(name)
            continue
        if a in topology.ring_supernet:
            ring_ifaces.add(name)
        elif a in topology.chord_supernet:
            chord_ifaces.add(name)
    hops: list[dict[str, Any]] = []
    if isinstance(doc, dict):
        for routes in doc.values():
            for route in routes if isinstance(routes, list) else []:
                if not isinstance(route, dict) or route.get("selected") is not True:
                    continue
                nexthops = route.get("nexthops", [])
                for nh in nexthops if isinstance(nexthops, list) else []:
                    if isinstance(nh, dict) and nh.get("active") is True:
                        raw_ip = nh.get("ip")
                        if raw_ip is None:
                            raw_ip = nh.get("ipAddress")
                        hops.append({"ip": raw_ip, "iface": nh.get("interfaceName")})
    if not hops:
        return _check(COULD_NOT_LOOK, reason="NO_SELECTED_NEXTHOP")
    stolen: list[dict[str, Any]] = []
    off_ring: list[dict[str, Any]] = []
    unclassified: list[dict[str, Any]] = []
    ring_paths: set[str] = set()
    for h in hops:
        iface = h["iface"] if isinstance(h["iface"], str) and h["iface"] else None
        raw_ip = h["ip"]
        invalid_ip = False
        ip: ipaddress.IPv4Address | None = None
        if raw_ip is not None:
            if not isinstance(raw_ip, str):
                invalid_ip = True
            else:
                try:
                    ip = ipaddress.IPv4Address(raw_ip)
                except ValueError:
                    invalid_ip = True
        if iface is None and ip is None and not invalid_ip:
            unclassified.append(h)
        elif (iface is not None and iface in chord_ifaces) or (
            ip is not None and ip in topology.chord_supernet
        ):
            stolen.append(h)
        elif (
            iface is not None
            and iface in ring_ifaces
            and not invalid_ip
            and (ip is None or ip in topology.ring_supernet)
        ) or (iface is None and ip is not None and ip in topology.ring_supernet):
            ring_paths.add(iface if iface is not None else str(ip))
        else:
            off_ring.append(h)
    if stolen:
        return _check(FAIL, code="CHORD_STEALS_ROUTE", nexthops=hops, via_chord=stolen)
    if off_ring:
        return _check(FAIL, code="ROUTE_NOT_ON_RING", nexthops=hops, off_ring=off_ring)
    if unclassified:
        return _check(
            COULD_NOT_LOOK, reason="UNCLASSIFIABLE_NEXTHOP", nexthops=unclassified
        )
    if not ring_ifaces and not ring_paths:
        return _check(COULD_NOT_LOOK, reason="NO_RING_INTERFACES_PARSED")
    if len(ring_paths) < 2:
        return _check(
            FAIL,
            code="NO_DUAL_RING_PATH",
            nexthops=hops,
            ring_paths=sorted(ring_paths),
            ecmp=False,
        )
    return _check(PASS, nexthops=hops, ring_paths=sorted(ring_paths), ecmp=True)


def check_failover(evidence: Any) -> dict[str, Any]:
    """BFD mid-flow failover evidence: 0 socket drops and reroute < 50 ms."""
    if not isinstance(evidence, dict):
        return _check(COULD_NOT_LOOK, reason="UNREADABLE_FAILOVER_EVIDENCE")
    raw_events = evidence.get("events", [])
    events = [
        e
        for e in (raw_events if isinstance(raw_events, list) else [])
        if isinstance(e, dict)
    ]
    downs: list[float] = []
    changes: list[float] = []
    for e in events:
        kind = e.get("kind")
        if kind not in ("bfd_down", "route_change"):
            continue
        ts = _finite_ts(e.get("ts_ms"))
        if ts is None:
            return _check(
                COULD_NOT_LOOK,
                reason="UNREADABLE_EVENT_TS",
                kind=kind,
                raw=repr(e.get("ts_ms")),
            )
        (downs if kind == "bfd_down" else changes).append(ts)
    downs.sort()
    if not downs:
        return _check(
            COULD_NOT_LOOK,
            reason="NO_BFD_DOWN_EVENT",
            detail="no failover was exercised",
        )
    raw_before = evidence.get("counters_before")
    raw_after = evidence.get("counters_after")
    if (
        not isinstance(raw_before, dict)
        or not isinstance(raw_after, dict)
        or ESTAB_COUNTER not in raw_before
        or ESTAB_COUNTER not in raw_after
    ):
        return _check(COULD_NOT_LOOK, reason="MISSING_COUNTERS")
    tracked = (ESTAB_COUNTER, *DROP_COUNTERS)
    before: dict[str, int] = {}
    after: dict[str, int] = {}
    for src, dst in ((raw_before, before), (raw_after, after)):
        for name in tracked:
            if name not in src:
                continue
            val = _counter(src[name])
            if val is None:
                return _check(
                    COULD_NOT_LOOK,
                    reason="UNREADABLE_COUNTER",
                    counter=name,
                    raw=repr(src[name]),
                )
            dst[name] = val
    if before[ESTAB_COUNTER] <= 0:
        return _check(
            COULD_NOT_LOOK,
            reason="NO_ESTABLISHED_MPTCP",
            detail=f"{ESTAB_COUNTER}={before[ESTAB_COUNTER]} before failover",
        )
    one_sided = sorted(n for n in DROP_COUNTERS if (n in before) != (n in after))
    if one_sided:
        return _check(
            COULD_NOT_LOOK, reason="DROP_COUNTER_VANISHED", counters=one_sided
        )
    common = [n for n in DROP_COUNTERS if n in before and n in after]
    if not common:
        return _check(COULD_NOT_LOOK, reason="NO_DROP_COUNTERS", found="FOUND NONE")
    regressed = sorted(n for n in common if after[n] < before[n])
    if regressed:
        return _check(
            COULD_NOT_LOOK, reason="DROP_COUNTER_REGRESSED", counters=regressed
        )
    findings: list[dict[str, Any]] = []
    t_down = downs[0]
    reroutes = sorted(t for t in changes if t >= t_down)
    convergence: float | None = None
    if not reroutes:
        findings.append({"code": "NO_REROUTE", "bfd_down_ts_ms": t_down})
    else:
        convergence = reroutes[0] - t_down
        if convergence >= MAX_CONVERGENCE_MS:
            findings.append(
                {
                    "code": "SLOW_CONVERGENCE",
                    "convergence_ms": convergence,
                    "max_ms": MAX_CONVERGENCE_MS,
                }
            )
    drops: dict[str, int] = {}
    for name in common:
        delta = after[name] - before[name]
        if delta > 0:
            drops[name] = delta
    estab_delta = after[ESTAB_COUNTER] - before[ESTAB_COUNTER]
    if estab_delta < 0:
        drops[ESTAB_COUNTER] = estab_delta
    if drops:
        findings.append({"code": "FAILOVER_SOCKET_DROP", "drops": drops})
    flow = evidence.get("flow")
    if not (
        isinstance(flow, dict) and "bytes_before" in flow and "bytes_after" in flow
    ):
        return _check(
            COULD_NOT_LOOK, reason="MISSING_FLOW_PROGRESS", convergence_ms=convergence
        )
    b0, b1 = _counter(flow["bytes_before"]), _counter(flow["bytes_after"])
    if b0 is None or b1 is None:
        return _check(COULD_NOT_LOOK, reason="UNREADABLE_FLOW_PROGRESS", flow=flow)
    if b1 <= b0:
        findings.append({"code": "FLOW_STALLED", "flow": flow})
    if findings:
        return _check(
            FAIL,
            code=findings[0]["code"],
            findings=findings,
            convergence_ms=convergence,
        )
    return _check(
        PASS,
        convergence_ms=convergence,
        socket_drops=0,
        mptcp_established=before[ESTAB_COUNTER],
        drop_counters_checked=common,
    )


def run_positive_controls(topology: Topology = DEFAULT_TOPOLOGY) -> dict[str, bool]:
    ring_ip_a = str(next(topology.ring_supernet.hosts()))
    ring_ip_b = str(list(topology.ring_supernet.hosts())[1])
    chord_hosts = list(topology.chord_supernet.hosts())
    chord_ip_a = str(chord_hosts[0])
    chord_ip_b = str(chord_hosts[1])
    dst_prefix = f"{topology.loopbacks[topology.nodes[-1]]}/32"

    ring_if = {"dbc0": {"ipAddress": ring_ip_a, "cost": topology.ring_ospf_cost}}
    leak_doc = {**ring_if, "eth1": {"ipAddress": chord_ip_a, "cost": 35}}
    ok_doc = {
        **ring_if,
        "eth1": {"ipAddress": chord_ip_a, "cost": topology.min_chord_cost()},
    }
    drop_ev = {
        "events": [
            {"ts_ms": 0, "kind": "bfd_down"},
            {"ts_ms": 20, "kind": "route_change"},
        ],
        "counters_before": {ESTAB_COUNTER: 1, "TcpEstabResets": 0},
        "counters_after": {ESTAB_COUNTER: 1, "TcpEstabResets": 1},
        "flow": {"bytes_before": 1, "bytes_after": 2},
    }
    route_doc = {
        dst_prefix: [
            {
                "selected": True,
                "nexthops": [
                    {"ip": chord_ip_b, "interfaceName": "eth1", "active": True}
                ],
            }
        ]
    }
    single_ring = {
        dst_prefix: [
            {
                "selected": True,
                "nexthops": [
                    {"ip": ring_ip_b, "interfaceName": "dbc0", "active": True}
                ],
            }
        ]
    }
    mgmt_route = {
        dst_prefix: [
            {
                "selected": True,
                "nexthops": [
                    {"ip": "192.0.2.1", "interfaceName": "eth0", "active": True}
                ],
            }
        ]
    }
    no_estab_ev = {
        **drop_ev,
        "counters_before": {ESTAB_COUNTER: 0, "TcpEstabResets": 0},
        "counters_after": {ESTAB_COUNTER: 0, "TcpEstabResets": 0},
    }
    return {
        "chord_leak_probe_fires": check_ospf_costs(
            leak_doc, topology=topology
        ).get("code")
        == "CHORD_COST_LEAK",
        "chord_leak_probe_quiet_on_clean": check_ospf_costs(
            ok_doc, topology=topology
        )["status"]
        == PASS,
        "failover_drop_probe_fires": check_failover(drop_ev).get("code")
        == "FAILOVER_SOCKET_DROP",
        "chord_route_probe_fires": check_route(
            route_doc, leak_doc, topology=topology
        ).get("code")
        == "CHORD_STEALS_ROUTE",
        "scheduler_probe_fires": check_scheduler("default").get("code")
        == "SCHED_NOT_BLEST",
        "single_ring_path_probe_fires": check_route(
            single_ring, leak_doc, topology=topology
        ).get("code")
        == "NO_DUAL_RING_PATH",
        "offring_route_probe_fires": check_route(
            mgmt_route, leak_doc, topology=topology
        ).get("code")
        == "ROUTE_NOT_ON_RING",
        "no_estab_probe_fires": check_failover(no_estab_ev).get("reason")
        == "NO_ESTABLISHED_MPTCP",
    }


def _load_json(path: str | None) -> tuple[Any, str | None]:
    if path is None:
        return None, None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")), None
    except (OSError, json.JSONDecodeError) as exc:
        return None, str(exc)


def _vtysh_json(cmd: str) -> Any:
    try:
        proc = subprocess.run(
            ["vtysh", "-c", cmd],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def verify_dualpath(
    *,
    scheduler_text: str | None,
    ospf_doc: Any,
    route_doc: Any,
    failover_doc: Any,
    node: str | None = None,
    chord_floor: int | None = None,
    topology: Topology = DEFAULT_TOPOLOGY,
) -> dict[str, Any]:
    """Aggregate every check; any FAIL -> FAIL, else any COULD_NOT_LOOK -> COULD_NOT_LOOK."""
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "dry_run": True,
        "mode": "verify-dualpath",
        "node": node,
    }
    controls = run_positive_controls(topology=topology)
    report["positive_controls"] = controls
    if not all(controls.values()):
        report.update(
            verdict=COULD_NOT_LOOK,
            reason="POSITIVE_CONTROL_FAILED",
            rc=RC_COULD_NOT_LOOK,
        )
        return report
    checks: dict[str, dict[str, Any]] = {
        "scheduler": check_scheduler(scheduler_text),
        "ospf_chord_cost": (
            check_ospf_costs(
                ospf_doc, node=node, chord_floor=chord_floor, topology=topology
            )
            if ospf_doc is not None
            else _check(COULD_NOT_LOOK, reason="NO_OSPF_INTERFACE_EVIDENCE")
        ),
        "route": (
            check_route(route_doc, ospf_doc or {}, topology=topology)
            if route_doc is not None
            else _check(COULD_NOT_LOOK, reason="NO_ROUTE_EVIDENCE")
        ),
        "bfd_failover": (
            check_failover(failover_doc)
            if failover_doc is not None
            else _check(COULD_NOT_LOOK, reason="NO_FAILOVER_EVIDENCE")
        ),
    }
    report["checks"] = checks
    statuses = {c["status"] for c in checks.values()}
    if FAIL in statuses:
        report.update(verdict=FAIL, rc=RC_FAIL)
    elif COULD_NOT_LOOK in statuses:
        report.update(verdict=COULD_NOT_LOOK, rc=RC_COULD_NOT_LOOK)
    else:
        report.update(verdict=PASS, rc=RC_PASS)
    return report


def _human(report: dict[str, Any]) -> str:
    lines = [
        f"VERDICT {report['verdict']} (rc={report['rc']}) schema={SCHEMA} dry_run=True"
    ]
    if report.get("mode") == "plan":
        p = report["plan"]
        lines.append(
            f"{p['src']} -> {p['dst']} ({p['dst_loopback']}) scheduler={SCHEDULER}"
        )
        lines.append(
            f"  CW  {p['cw']['hops']} hops cost {p['cw']['cost']}: "
            + " > ".join(p["cw"]["path"])
        )
        lines.append(
            f"  CCW {p['ccw']['hops']} hops cost {p['ccw']['cost']}: "
            + " > ".join(p["ccw"]["path"])
        )
        lines.append(
            f"  ecmp_native={p['ecmp_native']} source_policy_required={p['source_policy_required']}"
            f" chord_cost={p['chord_cost']} min={p['min_chord_cost']}"
        )
        lines.extend(f"  # {c}" for c in p["commands"])
        for f in p["findings"]:
            lines.append(
                f"  {f['code']}: "
                + json.dumps({k: v for k, v in f.items() if k != "code"})
            )
    for name, c in report.get("checks", {}).items():
        lines.append(
            f"  {name}: {c['status']} {c.get('code') or c.get('reason') or c.get('found') or ''}".rstrip()
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__.split("\n", 1)[0] if __doc__ else None
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--plan", action="store_true", help="render the dual-path plan (default)"
    )
    mode.add_argument(
        "--verify-dualpath", action="store_true", help="verify evidence (read-only)"
    )
    ap.add_argument(
        "--topology",
        default=str(DEFAULT_TOPOLOGY_PATH),
        help="path to topology JSON (default: examples/topology.example.json)",
    )
    ap.add_argument("--src", help="source ring node (default: first node in topology)")
    ap.add_argument("--dst", help="destination ring node (default: antipode of --src)")
    ap.add_argument(
        "--chord-cost",
        type=int,
        help="chord OSPF cost to model in --plan (default: topology chord_cost_floor)",
    )
    ap.add_argument("--node", help="ring node whose evidence is being verified")
    ap.add_argument(
        "--proc-root", default="/proc", help="root for sys/net/mptcp/scheduler"
    )
    ap.add_argument("--ospf-json", help="vtysh 'show ip ospf interface json' capture")
    ap.add_argument("--route-json", help="vtysh 'show ip route <dst> json' capture")
    ap.add_argument("--failover-json", help="BFD mid-flow failover evidence JSON")
    ap.add_argument(
        "--live-vtysh",
        action="store_true",
        help="read OSPF/route JSON via read-only vtysh show",
    )
    ap.add_argument("--json", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return RC_USAGE if exc.code else RC_PASS

    try:
        topology = load_topology(Path(args.topology))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"invalid topology: {exc}", file=sys.stderr)
        return RC_USAGE

    src = args.src or topology.nodes[0]
    if src not in topology.loopbacks or (
        args.dst is not None and args.dst not in topology.loopbacks
    ):
        print(
            f"unknown ring node; valid: {', '.join(topology.nodes)}", file=sys.stderr
        )
        return RC_USAGE
    if args.node is not None and args.node not in topology.loopbacks:
        print(
            f"unknown --node; valid: {', '.join(topology.nodes)}", file=sys.stderr
        )
        return RC_USAGE
    dst = args.dst or antipode(src, topology=topology)
    report: dict[str, Any]
    if args.verify_dualpath:
        try:
            sched: str | None = (
                Path(args.proc_root) / "sys/net/mptcp/scheduler"
            ).read_text(encoding="utf-8")
        except OSError:
            sched = None
        ospf_doc, ospf_err = _load_json(args.ospf_json)
        route_doc, route_err = _load_json(args.route_json)
        fail_doc, fail_err = _load_json(args.failover_json)
        errors = {
            k: v
            for k, v in (
                ("ospf", ospf_err),
                ("route", route_err),
                ("failover", fail_err),
            )
            if v
        }
        if args.live_vtysh:
            if ospf_doc is None and not args.ospf_json:
                ospf_doc = _vtysh_json("show ip ospf interface json")
            if route_doc is None and not args.route_json:
                route_doc = _vtysh_json(
                    f"show ip route {topology.loopbacks[dst]}/32 json"
                )
        report = verify_dualpath(
            scheduler_text=sched,
            ospf_doc=ospf_doc,
            route_doc=route_doc,
            failover_doc=fail_doc,
            node=args.node,
            topology=topology,
        )
        if errors:
            report["evidence_errors"] = errors
    else:
        if src == dst:
            print("src and dst must differ", file=sys.stderr)
            return RC_USAGE
        chord_cost = (
            topology.min_chord_cost() if args.chord_cost is None else args.chord_cost
        )
        if chord_cost <= 0:
            print("chord-cost must be > 0", file=sys.stderr)
            return RC_USAGE
        plan = build_plan(src, dst, chord_cost=chord_cost, topology=topology)
        report = {"schema": SCHEMA, "dry_run": True, "mode": "plan", "plan": plan}
        if plan["findings"]:
            report.update(verdict=FAIL, rc=RC_FAIL)
        else:
            report.update(verdict=PASS, rc=RC_PASS)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else _human(report))
    return int(report["rc"])


if __name__ == "__main__":
    sys.exit(main())
