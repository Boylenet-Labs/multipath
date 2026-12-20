#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproducible Linux netns + veth + tc (tbf/netem) asymmetric MPTCP benchmark harness.

Compares MPTCP schedulers (default: ``default,usbc_blest``) across a 3-namespace
topology (``h1 <-> r1 <-> h2``) using strictly RFC 5737 documentation addresses:

  - Path A (emulated USB-C 1-hop): 3.4 Gbps forward / 2.2 Gbps reverse,
    0.15 ms one-way delay (0.30 ms RTT), MTU 16384 (198.51.100.0/30, .4/30)
  - Path B (emulated 1GbE):        1.0 Gbps symmetric, 0.12 ms one-way delay
    (0.24 ms RTT), configurable MTU 1500-9000 (192.0.2.0/30, .4/30)
  - Path C (emulated USB-C 3-hop): 3.4 Gbps forward / 2.2 Gbps reverse,
    0.45 ms one-way delay (0.90 ms RTT), MTU 16384 with optional mid-flow
    link-flap injection (198.51.100.8/30, .12/30)
  - Endpoints: h1 loopback 203.0.113.129/32, h2 loopback 203.0.113.130/32

Modes:
  --dry-run   (default) print topology command plan and emit non-measured
              JSON + Markdown receipt stubs (safe unprivileged / in CI).
  --execute   create isolated netns topology (requires root / CAP_NET_ADMIN),
              run bulk iperf3 + <64 KiB RPC RTT + optional flap tests, tear
              down namespaces in ``finally``, and emit JSON + Markdown receipts.

Honesty contract: dry-run receipts always set ``"measured": false`` and never
fabricate throughput or latency figures.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "netns-asym-bench-v1"
DEFAULT_SCHEDULERS = ("default", "usbc_blest")
DEFAULT_SCENARIOS = ("asym", "flap", "mixed-eth-usbc")
VALID_SCENARIOS = frozenset(DEFAULT_SCENARIOS)

H1_LOOPBACK = "203.0.113.129"
H2_LOOPBACK = "203.0.113.130"


@dataclass(frozen=True)
class LinkProfile:
    """One emulated bidirectional link passing through router namespace r1."""

    key: str
    description: str
    h1_if: str
    r1_h1_if: str
    r1_h2_if: str
    h2_if: str
    h1_ip: str
    r1_h1_ip: str
    r1_h2_ip: str
    h2_ip: str
    prefix_len: int
    mtu: int
    fwd_rate_mbit: int
    rev_rate_mbit: int
    one_way_delay_ms: float
    table_id: int
    mptcp_id: int


def build_link_profiles(eth_mtu: int = 1500) -> dict[str, LinkProfile]:
    """Return RFC 5737 link profiles for Paths A, B, and C."""
    if not 1500 <= eth_mtu <= 9000:
        raise ValueError(f"eth_mtu must be in 1500..9000, got {eth_mtu}")
    return {
        "path_a": LinkProfile(
            key="path_a",
            description="Emulated USB-C 1-hop (3.4G fwd / 2.2G rev, MTU 16384)",
            h1_if="va_h1",
            r1_h1_if="va_r1a",
            r1_h2_if="va_r1b",
            h2_if="va_h2",
            h1_ip="198.51.100.1",
            r1_h1_ip="198.51.100.2",
            r1_h2_ip="198.51.100.5",
            h2_ip="198.51.100.6",
            prefix_len=30,
            mtu=16384,
            fwd_rate_mbit=3400,
            rev_rate_mbit=2200,
            one_way_delay_ms=0.15,
            table_id=201,
            mptcp_id=1,
        ),
        "path_b": LinkProfile(
            key="path_b",
            description=f"Emulated Ethernet 1GbE (1.0G sym, MTU {eth_mtu})",
            h1_if="vb_h1",
            r1_h1_if="vb_r1a",
            r1_h2_if="vb_r1b",
            h2_if="vb_h2",
            h1_ip="192.0.2.1",
            r1_h1_ip="192.0.2.2",
            r1_h2_ip="192.0.2.5",
            h2_ip="192.0.2.6",
            prefix_len=30,
            mtu=eth_mtu,
            fwd_rate_mbit=1000,
            rev_rate_mbit=1000,
            one_way_delay_ms=0.12,
            table_id=202,
            mptcp_id=2,
        ),
        "path_c": LinkProfile(
            key="path_c",
            description="Emulated USB-C 3-hop (3.4G fwd / 2.2G rev, MTU 16384, flap leg)",
            h1_if="vc_h1",
            r1_h1_if="vc_r1a",
            r1_h2_if="vc_r1b",
            h2_if="vc_h2",
            h1_ip="198.51.100.9",
            r1_h1_ip="198.51.100.10",
            r1_h2_ip="198.51.100.13",
            h2_ip="198.51.100.14",
            prefix_len=30,
            mtu=16384,
            fwd_rate_mbit=3400,
            rev_rate_mbit=2200,
            one_way_delay_ms=0.45,
            table_id=203,
            mptcp_id=3,
        ),
    }


def scenario_links(scenario: str, profiles: dict[str, LinkProfile]) -> list[LinkProfile]:
    """Select active link profiles for a scenario."""
    if scenario == "asym":
        return [profiles["path_a"], profiles["path_b"]]
    if scenario == "flap":
        return [profiles["path_a"], profiles["path_c"]]
    if scenario == "mixed-eth-usbc":
        return [profiles["path_a"], profiles["path_b"], profiles["path_c"]]
    raise ValueError(f"unknown scenario: {scenario}")


def _tc_cmds(ns: str, iface: str, rate_mbit: int, delay_ms: float) -> list[list[str]]:
    """Return tc commands applying TBF rate cap + netem one-way delay."""
    half_delay = max(0.01, delay_ms / 2.0)
    return [
        [
            "ip", "netns", "exec", ns, "tc", "qdisc", "replace", "dev", iface,
            "root", "handle", "1:", "tbf", "rate", f"{rate_mbit}mbit",
            "burst", "256kbit", "latency", "20ms",
        ],
        [
            "ip", "netns", "exec", ns, "tc", "qdisc", "replace", "dev", iface,
            "parent", "1:1", "handle", "10:", "netem", "delay", f"{half_delay:.3f}ms",
        ],
    ]


def build_setup_commands(
    prefix: str,
    scheduler: str,
    links: list[LinkProfile],
) -> list[list[str]]:
    """Generate deterministic ip/sysctl/tc commands to build h1 <-> r1 <-> h2."""
    ns_h1, ns_r1, ns_h2 = f"{prefix}-h1", f"{prefix}-r1", f"{prefix}-h2"
    cmds: list[list[str]] = [
        ["ip", "netns", "add", ns_h1],
        ["ip", "netns", "add", ns_r1],
        ["ip", "netns", "add", ns_h2],
    ]
    for ns in (ns_h1, ns_r1, ns_h2):
        cmds.append(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"])

    cmds.extend([
        ["ip", "netns", "exec", ns_r1, "sysctl", "-qw", "net.ipv4.ip_forward=1"],
        ["ip", "netns", "exec", ns_r1, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"],
        ["ip", "netns", "exec", ns_r1, "sysctl", "-qw", "net.ipv4.conf.default.rp_filter=2"],
        ["ip", "netns", "exec", ns_h1, "ip", "addr", "add", f"{H1_LOOPBACK}/32", "dev", "lo"],
        ["ip", "netns", "exec", ns_h2, "ip", "addr", "add", f"{H2_LOOPBACK}/32", "dev", "lo"],
        ["ip", "netns", "exec", ns_h1, "sysctl", "-qw", "net.mptcp.enabled=1"],
        ["ip", "netns", "exec", ns_h2, "sysctl", "-qw", "net.mptcp.enabled=1"],
        ["ip", "netns", "exec", ns_h1, "sysctl", "-qw", f"net.mptcp.scheduler={scheduler}"],
        ["ip", "netns", "exec", ns_h2, "sysctl", "-qw", f"net.mptcp.scheduler={scheduler}"],
        ["ip", "netns", "exec", ns_h1, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"],
        ["ip", "netns", "exec", ns_h2, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"],
        [
            "ip", "netns", "exec", ns_h1, "ip", "mptcp", "limits", "set",
            "subflow", str(len(links)), "add_addr_accepted", str(len(links)),
        ],
        [
            "ip", "netns", "exec", ns_h2, "ip", "mptcp", "limits", "set",
            "subflow", str(len(links)), "add_addr_accepted", str(len(links)),
        ],
    ])

    for lp in links:
        cmds.extend([
            ["ip", "link", "add", lp.h1_if, "type", "veth", "peer", "name", lp.r1_h1_if],
            ["ip", "link", "set", lp.h1_if, "netns", ns_h1],
            ["ip", "link", "set", lp.r1_h1_if, "netns", ns_r1],
            ["ip", "link", "add", lp.r1_h2_if, "type", "veth", "peer", "name", lp.h2_if],
            ["ip", "link", "set", lp.r1_h2_if, "netns", ns_r1],
            ["ip", "link", "set", lp.h2_if, "netns", ns_h2],
        ])
        for ns, iface, ip_addr in (
            (ns_h1, lp.h1_if, lp.h1_ip),
            (ns_r1, lp.r1_h1_if, lp.r1_h1_ip),
            (ns_r1, lp.r1_h2_if, lp.r1_h2_ip),
            (ns_h2, lp.h2_if, lp.h2_ip),
        ):
            cmds.extend([
                ["ip", "netns", "exec", ns, "ip", "link", "set", iface, "mtu", str(lp.mtu), "up"],
                ["ip", "netns", "exec", ns, "ip", "addr", "add", f"{ip_addr}/{lp.prefix_len}", "dev", iface],
            ])

        # Source-policy routes so each subflow stays pinned to its physical link leg
        cmds.extend([
            ["ip", "netns", "exec", ns_h1, "ip", "rule", "add", "pref", str(lp.table_id), "from", f"{lp.h1_ip}/32", "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h1, "ip", "route", "replace", f"{H2_LOOPBACK}/32", "via", lp.r1_h1_ip, "dev", lp.h1_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h1, "ip", "route", "replace", f"{lp.h2_ip}/32", "via", lp.r1_h1_ip, "dev", lp.h1_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h1, "ip", "route", "replace", f"{lp.h2_ip}/32", "via", lp.r1_h1_ip, "dev", lp.h1_if, "src", lp.h1_ip],
            ["ip", "netns", "exec", ns_h2, "ip", "rule", "add", "pref", str(lp.table_id), "from", f"{lp.h2_ip}/32", "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h2, "ip", "route", "replace", f"{H1_LOOPBACK}/32", "via", lp.r1_h2_ip, "dev", lp.h2_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h2, "ip", "route", "replace", f"{lp.h1_ip}/32", "via", lp.r1_h2_ip, "dev", lp.h2_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_h2, "ip", "route", "replace", f"{lp.h1_ip}/32", "via", lp.r1_h2_ip, "dev", lp.h2_if, "src", lp.h2_ip],
            # Router-side ingress policy routing so each subflow stays pinned end-to-end
            ["ip", "netns", "exec", ns_r1, "ip", "rule", "add", "pref", str(lp.table_id), "iif", lp.r1_h1_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_r1, "ip", "route", "replace", f"{H2_LOOPBACK}/32", "via", lp.h2_ip, "dev", lp.r1_h2_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_r1, "ip", "route", "replace", f"{lp.h2_ip}/32", "dev", lp.r1_h2_if, "table", str(lp.table_id)],
            ["ip", "netns", "exec", ns_r1, "ip", "rule", "add", "pref", str(lp.table_id + 10), "iif", lp.r1_h2_if, "table", str(lp.table_id + 10)],
            ["ip", "netns", "exec", ns_r1, "ip", "route", "replace", f"{H1_LOOPBACK}/32", "via", lp.h1_ip, "dev", lp.r1_h1_if, "table", str(lp.table_id + 10)],
            ["ip", "netns", "exec", ns_r1, "ip", "route", "replace", f"{lp.h1_ip}/32", "dev", lp.r1_h1_if, "table", str(lp.table_id + 10)],
            ["ip", "netns", "exec", ns_h1, "ip", "mptcp", "endpoint", "add", lp.h1_ip, "dev", lp.h1_if, "id", str(lp.mptcp_id), "subflow"],
            ["ip", "netns", "exec", ns_h2, "ip", "mptcp", "endpoint", "add", lp.h2_ip, "dev", lp.h2_if, "id", str(lp.mptcp_id), "signal"],
        ])

        # Forward shaping (h1 -> r1 -> h2) and reverse shaping (h2 -> r1 -> h1)
        cmds.extend(_tc_cmds(ns_h1, lp.h1_if, lp.fwd_rate_mbit, lp.one_way_delay_ms))
        cmds.extend(_tc_cmds(ns_r1, lp.r1_h2_if, lp.fwd_rate_mbit, lp.one_way_delay_ms))
        cmds.extend(_tc_cmds(ns_h2, lp.h2_if, lp.rev_rate_mbit, lp.one_way_delay_ms))
        cmds.extend(_tc_cmds(ns_r1, lp.r1_h1_if, lp.rev_rate_mbit, lp.one_way_delay_ms))

    # Default routes on h1/h2 via the primary USB-C leg (path_a)
    primary = links[0]
    cmds.extend([
        ["ip", "netns", "exec", ns_h1, "ip", "route", "replace", f"{H2_LOOPBACK}/32", "via", primary.r1_h1_ip, "dev", primary.h1_if, "src", primary.h1_ip],
        ["ip", "netns", "exec", ns_h2, "ip", "route", "replace", f"{H1_LOOPBACK}/32", "via", primary.r1_h2_ip, "dev", primary.h2_if, "src", primary.h2_ip],
    ])
    return cmds


def build_teardown_commands(prefix: str) -> list[list[str]]:
    """Return commands deleting the three isolated benchmark namespaces."""
    return [
        ["ip", "netns", "del", f"{prefix}-h1"],
        ["ip", "netns", "del", f"{prefix}-r1"],
        ["ip", "netns", "del", f"{prefix}-h2"],
    ]


def build_flap_commands(prefix: str, link: LinkProfile) -> tuple[list[str], list[str]]:
    """Return (down_cmd, up_cmd) targeting the router leg of a link profile."""
    ns_r1 = f"{prefix}-r1"
    return (
        ["ip", "netns", "exec", ns_r1, "ip", "link", "set", "dev", link.r1_h2_if, "down"],
        ["ip", "netns", "exec", ns_r1, "ip", "link", "set", "dev", link.r1_h2_if, "up"],
    )


def parse_ss_spillover_bytes(ss_output: str, eth_ips: set[str]) -> dict[str, Any]:
    """Summarize bytes_sent / bytes_acked seen on 1GbE subflows from ``ss -tinm`` output."""
    matched_sockets = 0
    total_bytes_acked = 0
    total_bytes_sent = 0
    blocks = re.split(r"(?m)^(?=ESTAB\b|SYN-SENT\b|FIN-WAIT\b)", ss_output)
    for blk in blocks:
        if not blk.strip():
            continue
        if not any(ip in blk for ip in eth_ips):
            continue
        matched_sockets += 1
        m_ack = re.search(r"bytes_acked:(\d+)", blk)
        m_sent = re.search(r"bytes_sent:(\d+)", blk)
        if m_ack:
            total_bytes_acked += int(m_ack.group(1))
        if m_sent:
            total_bytes_sent += int(m_sent.group(1))
    return {
        "eth_subflows_seen": matched_sockets,
        "eth_bytes_sent": total_bytes_sent,
        "eth_bytes_acked": total_bytes_acked,
    }


def _run_cmd(cmd: list[str], *, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)


def _available_schedulers() -> list[str]:
    path = Path("/proc/sys/net/mptcp/available_schedulers")
    try:
        return path.read_text(encoding="utf-8").strip().split()
    except OSError:
        return []


def _measure_rpc_rtt(ns_h1: str, ns_h2: str, dst_ip: str, payload_bytes: int, count: int) -> dict[str, Any]:
    """Run small-RPC echo latency measurements across MPTCP sockets inside namespaces."""
    script = f"""
import json, socket, statistics, subprocess, sys, threading, time
proto = getattr(socket, "IPPROTO_MPTCP", 262)
payload = b"x" * {payload_bytes}
rtts = []
for _ in range({count}):
    t0 = time.perf_counter_ns()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto) as s:
        s.settimeout(5.0)
        s.connect(({dst_ip!r}, 5299))
        s.sendall(payload)
        resp = s.recv(16)
        if resp != b"OK":
            raise RuntimeError(f"bad echo: {{resp!r}}")
    rtts.append((time.perf_counter_ns() - t0) / 1e6)
rtts.sort()
p50 = statistics.median(rtts)
p99 = rtts[min(len(rtts) - 1, int(0.99 * len(rtts)))]
print(json.dumps({{"count": len(rtts), "payload_bytes": {payload_bytes}, "p50_ms": round(p50, 3), "p99_ms": round(p99, 3), "max_ms": round(rtts[-1], 3)}}))
"""
    srv_code = """
import socket, sys
proto = getattr(socket, "IPPROTO_MPTCP", 262)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 5299))
srv.listen(8)
for _ in range(int(sys.argv[1])):
    conn, _ = srv.accept()
    with conn:
        got = 0
        target = int(sys.argv[2])
        while got < target:
            chunk = conn.recv(target - got)
            if not chunk:
                break
            got += len(chunk)
        conn.sendall(b"OK")
srv.close()
"""
    srv = subprocess.Popen(
        ["ip", "netns", "exec", ns_h2, sys.executable, "-c", srv_code, str(count), str(payload_bytes)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.25)
        cli = _run_cmd(["ip", "netns", "exec", ns_h1, sys.executable, "-c", script], timeout=30)
        return json.loads(cli.stdout.strip())
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv.kill()


def _execute_one(
    scheduler: str,
    scenario: str,
    links: list[LinkProfile],
    duration_s: int,
    rpc_bytes: int,
    rpc_count: int,
) -> dict[str, Any]:
    prefix = f"bmmp-{os.getpid()}-{int(time.time()) % 10000}"
    ns_h1, ns_h2 = f"{prefix}-h1", f"{prefix}-h2"
    setup_cmds = build_setup_commands(prefix, scheduler, links)
    teardown_cmds = build_teardown_commands(prefix)

    if scheduler not in _available_schedulers():
        return {
            "scheduler": scheduler,
            "scenario": scenario,
            "status": "SKIPPED",
            "measured": False,
            "reason": f"scheduler '{scheduler}' not in /proc/sys/net/mptcp/available_schedulers",
            "available_schedulers": _available_schedulers(),
        }

    if not shutil.which("iperf3"):
        return {
            "scheduler": scheduler,
            "scenario": scenario,
            "status": "ERROR",
            "measured": False,
            "reason": "iperf3 binary not found in PATH",
        }

    srv: subprocess.Popen[str] | None = None
    try:
        for cmd in setup_cmds:
            _run_cmd(cmd)

        rpc_stats = _measure_rpc_rtt(ns_h1, ns_h2, H2_LOOPBACK, rpc_bytes, rpc_count)

        srv = subprocess.Popen(
            ["ip", "netns", "exec", ns_h2, "iperf3", "-s", "-1", "-p", "5201"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.25)

        flap_event: dict[str, Any] | None = None
        flap_thread: threading.Thread | None = None
        if scenario == "flap" and len(links) >= 2:
            down_cmd, up_cmd = build_flap_commands(prefix, links[-1])

            def _inject_flap() -> None:
                time.sleep(max(1.0, duration_s / 3.0))
                _run_cmd(down_cmd, check=False)
                time.sleep(1.0)
                _run_cmd(up_cmd, check=False)

            flap_thread = threading.Thread(target=_inject_flap, daemon=True)
            flap_thread.start()
            flap_event = {"target_link": links[-1].key, "down_after_s": round(max(1.0, duration_s / 3.0), 2), "down_duration_s": 1.0}

        cli = subprocess.Popen(
            [
                "ip", "netns", "exec", ns_h1, "iperf3", "-c", H2_LOOPBACK,
                "-p", "5201", "-t", str(duration_s), "-M", "1400", "--mptcp", "-J",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(max(0.5, duration_s / 2.0))
        ss_out = _run_cmd(["ip", "netns", "exec", ns_h1, "ss", "-tinm"], check=False).stdout
        stdout, stderr = cli.communicate(timeout=duration_s + 20)
        if flap_thread is not None:
            flap_thread.join(timeout=5.0)
        if cli.returncode != 0:
            raise RuntimeError(f"iperf3 failed (rc={cli.returncode}): {stderr.strip()}")
        iperf = json.loads(stdout)
        bps = float(iperf["end"]["sum_received"]["bits_per_second"])
        retrans = int(iperf["end"]["sum_sent"].get("retransmits", 0))
        eth_ips = {lp.h1_ip for lp in links if lp.key == "path_b"} | {lp.h2_ip for lp in links if lp.key == "path_b"}
        spillover = parse_ss_spillover_bytes(ss_out, eth_ips) if eth_ips else None

        return {
            "scheduler": scheduler,
            "scenario": scenario,
            "status": "MEASURED",
            "measured": True,
            "goodput_mbps": round(bps / 1e6, 2),
            "retransmits": retrans,
            "rpc": rpc_stats,
            "eth_spillover": spillover,
            "flap": flap_event,
        }
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        return {
            "scheduler": scheduler,
            "scenario": scenario,
            "status": "ERROR",
            "measured": False,
            "reason": str(exc),
        }
    finally:
        if srv is not None:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
        for cmd in teardown_cmds:
            _run_cmd(cmd, check=False)


def render_markdown(report: dict[str, Any]) -> str:
    """Render concise Markdown receipt matching the JSON report honestly."""
    lines = [
        "# Asymmetric Multipath `netns` Benchmark Receipt",
        "",
        f"- **Schema:** `{report['schema']}`",
        f"- **Mode:** `{report['mode']}` (`measured={report['measured']}`)",
        f"- **Schedulers:** {', '.join(f'`{s}`' for s in report['schedulers'])}",
        f"- **Scenarios:** {', '.join(f'`{s}`' for s in report['scenarios'])}",
        f"- **Ethernet MTU:** `{report['eth_mtu']}`",
        "",
        "| Scheduler | Scenario | Status | Goodput (Mbps) | RPC p50 / p99 (ms) | Retrans | 1GbE Spillover (B) |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for row in report["results"]:
        if row.get("measured"):
            goodput = f"{row['goodput_mbps']:.2f}"
            rpc = f"{row['rpc']['p50_ms']:.3f} / {row['rpc']['p99_ms']:.3f}"
            retrans = str(row["retransmits"])
            spill = (
                str(row["eth_spillover"]["eth_bytes_acked"])
                if row.get("eth_spillover") is not None
                else "n/a"
            )
        else:
            goodput = rpc = retrans = spill = "NOT MEASURED"
        lines.append(
            f"| `{row['scheduler']}` | `{row['scenario']}` | {row['status']} "
            f"| {goodput} | {rpc} | {retrans} | {spill} |"
        )
    if not report["measured"]:
        lines.extend([
            "",
            (
                "> **Note:** Dry-run mode emits topology plans only (`measured=false`). "
                "No throughput or latency values were collected. Run with `sudo --execute` "
                "on a kernel with `CONFIG_MPTCP_SCHED_USBC_BLEST` enabled to record live results."
            ),
        ])
    return "\n".join(lines) + "\n"


def run_harness(
    *,
    schedulers: list[str],
    scenarios: list[str],
    execute: bool,
    eth_mtu: int,
    duration_s: int,
    rpc_bytes: int,
    rpc_count: int,
    prefix: str = "bmmp-plan",
) -> dict[str, Any]:
    """Run dry-run plan generation or privileged netns execution."""
    for sc in scenarios:
        if sc not in VALID_SCENARIOS:
            raise ValueError(f"unknown scenario {sc!r}; valid: {sorted(VALID_SCENARIOS)}")
    profiles = build_link_profiles(eth_mtu=eth_mtu)
    results: list[dict[str, Any]] = []
    any_measured = False

    if execute and os.geteuid() != 0:
        raise PermissionError("--execute requires root / CAP_NET_ADMIN privileges (use --dry-run unprivileged)")

    for sched in schedulers:
        for sc in scenarios:
            links = scenario_links(sc, profiles)
            if not execute:
                setup = build_setup_commands(prefix, sched, links)
                teardown = build_teardown_commands(prefix)
                flap_pair = build_flap_commands(prefix, links[-1]) if sc == "flap" else None
                results.append({
                    "scheduler": sched,
                    "scenario": sc,
                    "status": "DRY_RUN",
                    "measured": False,
                    "links": [
                        {
                            "key": lp.key,
                            "description": lp.description,
                            "h1_ip": lp.h1_ip,
                            "h2_ip": lp.h2_ip,
                            "mtu": lp.mtu,
                            "fwd_rate_mbit": lp.fwd_rate_mbit,
                            "rev_rate_mbit": lp.rev_rate_mbit,
                            "one_way_delay_ms": lp.one_way_delay_ms,
                        }
                        for lp in links
                    ],
                    "setup_command_count": len(setup),
                    "setup_commands": [" ".join(c) for c in setup],
                    "flap_commands": [" ".join(c) for c in flap_pair] if flap_pair else [],
                    "teardown_commands": [" ".join(c) for c in teardown],
                })
            else:
                row = _execute_one(sched, sc, links, duration_s, rpc_bytes, rpc_count)
                any_measured = any_measured or bool(row.get("measured"))
                results.append(row)

    return {
        "schema": SCHEMA,
        "mode": "execute" if execute else "dry_run",
        "measured": any_measured,
        "schedulers": schedulers,
        "scenarios": scenarios,
        "eth_mtu": eth_mtu,
        "duration_s": duration_s,
        "rpc_bytes": rpc_bytes,
        "rpc_count": rpc_count,
        "results": results,
    }


def _split_csv(raw: str) -> list[str]:
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        raise ValueError(f"empty comma-separated list: {raw!r}")
    return items


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Reproducible netns + veth + tc asymmetric MPTCP benchmark harness"
    )
    ap.add_argument(
        "--sched",
        default=",".join(DEFAULT_SCHEDULERS),
        help="comma-separated MPTCP schedulers (default: default,usbc_blest)",
    )
    ap.add_argument(
        "--scenarios",
        default=",".join(DEFAULT_SCENARIOS),
        help="comma-separated scenarios: asym,flap,mixed-eth-usbc",
    )
    ap.add_argument("--eth-mtu", type=int, default=1500, help="MTU for emulated 1GbE path (1500..9000)")
    ap.add_argument("--duration", type=int, default=6, help="iperf3 duration in seconds per scenario")
    ap.add_argument("--rpc-bytes", type=int, default=4096, help="small RPC payload bytes (< 65536)")
    ap.add_argument("--rpc-count", type=int, default=20, help="number of sequential small RPC probes")
    ap.add_argument("--out-dir", type=Path, help="optional directory to write receipt.json and receipt.md")
    ap.add_argument("--format", choices=("json", "markdown", "both"), default="json")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="emit plan and stub receipts only (default)")
    mode.add_argument("--execute", action="store_true", help="execute inside isolated Linux netns (root)")
    return ap


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.duration <= 0 or args.rpc_bytes <= 0 or args.rpc_bytes >= 65536 or args.rpc_count <= 0:
        print("ERROR: invalid duration/rpc parameters", file=sys.stderr)
        return 2
    try:
        report = run_harness(
            schedulers=_split_csv(args.sched),
            scenarios=_split_csv(args.scenarios),
            execute=bool(args.execute),
            eth_mtu=args.eth_mtu,
            duration_s=args.duration,
            rpc_bytes=args.rpc_bytes,
            rpc_count=args.rpc_count,
        )
    except PermissionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    md_text = render_markdown(report)
    json_text = json.dumps(report, indent=2, sort_keys=True) + "\n"

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "receipt.json").write_text(json_text, encoding="utf-8")
        (args.out_dir / "receipt.md").write_text(md_text, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(md_text)
    elif args.format == "both":
        sys.stdout.write(json_text)
        sys.stdout.write("\n")
        sys.stdout.write(md_text)
    else:
        sys.stdout.write(json_text)

    if args.execute and not report["measured"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
