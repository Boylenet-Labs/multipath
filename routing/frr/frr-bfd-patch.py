#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""frr-bfd-patch.py — Selective in-place FRR config patcher for BFD + Fast SPF.

Preserves all unrelated stanzas (static `ip route`, other routing protocols,
prefix-lists, route-maps, distinct `interface lo` IP vs `ospf router-id`, custom
OSPF neighbors/costs/areas, and unrelated interfaces) while selectively ensuring:
  - `bfd` -> `profile usbc-ring` (`detect-multiplier 3`, `receive-interval 50`, `transmit-interval 50`)
  - ring interfaces (default `sl0`, `sl1`) -> `ip ospf bfd` + `ip ospf bfd profile usbc-ring`
  - `router ospf` -> `timers throttle spf 5 50 500`
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_BFD_PROFILE = "usbc-ring"
DEFAULT_BFD_MULTIPLIER = "3"
DEFAULT_BFD_INTERVAL_MS = "50"
DEFAULT_SPF_THROTTLE = "5 50 500"
DEFAULT_RING_SUBNET = "198.51.100.0/24"

RING_IFACES = ("sl0", "sl1")


@dataclass
class Section:
    header: str | None  # None for global/preamble lines before any indented block
    lines: list[str]


def _split_frr_sections(text: str) -> list[Section]:
    """Parse FRR config into top-level sections without losing comments or unrelated blocks."""
    sections: list[Section] = []
    cur_header: str | None = None
    cur_lines: list[str] = []

    def _flush() -> None:
        nonlocal cur_header, cur_lines
        if cur_header is not None or cur_lines:
            sections.append(Section(header=cur_header, lines=cur_lines))
        cur_header = None
        cur_lines = []

    for raw_line in text.splitlines():
        if raw_line.rstrip() == "!":
            _flush()
            continue
        is_indented = raw_line[:1].isspace()
        if cur_header is not None:
            if is_indented:
                cur_lines.append(raw_line)
                continue
            _flush()

        if re.match(r"^(?:bfd|interface\s+\S+|router\s+.+|line\s+vty|route-map\s+.+)\s*$", raw_line):
            cur_header = raw_line.rstrip()
            cur_lines = []
        else:
            sections.append(Section(header=None, lines=[raw_line]))

    _flush()
    return sections


def _patch_bfd_section(
    lines: list[str],
    *,
    profile: str,
    multiplier: str,
    rx_ms: str,
    tx_ms: str,
) -> list[str]:
    """Insert or update `profile <profile>` inside an existing `bfd` section."""
    out: list[str] = []
    i = 0
    found_profile = False
    prof_header_re = re.compile(rf"^\s*profile\s+{re.escape(profile)}\s*$")

    while i < len(lines):
        ln = lines[i]
        if prof_header_re.match(ln):
            found_profile = True
            out.append(f" profile {profile}")
            i += 1
            prof_extra: list[str] = []
            while i < len(lines):
                sub = lines[i]
                sub_s = sub.strip()
                if sub_s == "!":
                    i += 1
                    break
                if re.match(r"^\s*profile\s+\S+", sub):
                    break
                if not re.match(
                    r"^\s*(?:detect-multiplier|receive-interval|transmit-interval)\b",
                    sub,
                ):
                    prof_extra.append(sub)
                i += 1
            out.append(f"  detect-multiplier {multiplier}")
            out.append(f"  receive-interval {rx_ms}")
            out.append(f"  transmit-interval {tx_ms}")
            out.extend(prof_extra)
            out.append(" !")
            continue
        out.append(ln)
        i += 1

    if not found_profile:
        out.extend(
            [
                f" profile {profile}",
                f"  detect-multiplier {multiplier}",
                f"  receive-interval {rx_ms}",
                f"  transmit-interval {tx_ms}",
                " !",
            ]
        )
    return out


def _patch_ring_interface_lines(lines: list[str], *, profile: str) -> list[str]:
    """Preserve all interface lines while ensuring `ip ospf bfd` + `ip ospf bfd profile`."""
    cleaned: list[str] = []
    for ln in lines:
        if re.match(r"^\s*(?:no\s+)?ip\s+ospf\s+bfd(?:\s+.*)?$", ln):
            continue
        cleaned.append(ln)
    cleaned.append(" ip ospf bfd")
    cleaned.append(f" ip ospf bfd profile {profile}")
    return cleaned


def _patch_ospf_lines(lines: list[str], *, spf_throttle: str) -> list[str]:
    """Preserve all router ospf lines while setting `timers throttle spf`."""
    out: list[str] = []
    replaced = False
    for ln in lines:
        if re.match(r"^\s*timers\s+throttle\s+spf\b", ln):
            if not replaced:
                out.append(f" timers throttle spf {spf_throttle}")
                replaced = True
            continue
        out.append(ln)
    if not replaced:
        out.append(f" timers throttle spf {spf_throttle}")
    return out


def render_fresh_from_template(
    tmpl_text: str,
    *,
    hostname: str,
    loopback_ip: str,
    ring_subnet: str = DEFAULT_RING_SUBNET,
    bfd_profile: str = DEFAULT_BFD_PROFILE,
    bfd_multiplier: str = DEFAULT_BFD_MULTIPLIER,
    bfd_rx_ms: str = DEFAULT_BFD_INTERVAL_MS,
    bfd_tx_ms: str = DEFAULT_BFD_INTERVAL_MS,
    sl0_cost: str = "10",
    sl1_cost: str = "10",
) -> str:
    rendered = tmpl_text
    for key, val in (
        ("{{HOSTNAME}}", hostname),
        ("{{LOOPBACK_IP}}", loopback_ip),
        ("{{RING_SUBNET}}", ring_subnet),
        ("{{BFD_PROFILE}}", bfd_profile),
        ("{{BFD_DETECT_MULTIPLIER}}", bfd_multiplier),
        ("{{BFD_RECEIVE_INTERVAL_MS}}", bfd_rx_ms),
        ("{{BFD_TRANSMIT_INTERVAL_MS}}", bfd_tx_ms),
        ("{{SL0_COST}}", sl0_cost),
        ("{{SL1_COST}}", sl1_cost),
    ):
        rendered = rendered.replace(key, val)
    return rendered


def _verify_preserved_directives(existing_text: str, patched_text: str) -> None:
    """Fail closed if any critical existing routing/interface directive disappeared."""
    critical_prefixes = (
        "ip route ",
        "ipv6 route ",
        "router bgp ",
        "router isis ",
        "router rip ",
        "interface lo",
        "ospf router-id ",
        "ip address ",
        "neighbor ",
        "network ",
        "redistribute ",
        "ip ospf cost ",
        "ip ospf hello-interval ",
        "ip ospf dead-interval ",
        "ip ospf network ",
        "route-map ",
        "ip prefix-list ",
    )
    patched_lines = {ln.strip() for ln in patched_text.splitlines()}
    for raw in existing_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("!"):
            continue
        if any(s.startswith(pfx) for pfx in critical_prefixes) and s not in patched_lines:
            raise ValueError(f"Refusing FRR patch: existing directive dropped: {s!r}")


def patch_frr_config(
    *,
    tmpl_text: str,
    hostname: str,
    default_loopback_ip: str,
    ring_subnet: str = DEFAULT_RING_SUBNET,
    existing_text: str | None = None,
    bfd_profile: str = DEFAULT_BFD_PROFILE,
    bfd_multiplier: str = DEFAULT_BFD_MULTIPLIER,
    bfd_rx_ms: str = DEFAULT_BFD_INTERVAL_MS,
    bfd_tx_ms: str = DEFAULT_BFD_INTERVAL_MS,
    spf_throttle: str = DEFAULT_SPF_THROTTLE,
) -> str:
    """Selectively patch an existing FRR config, or render from template if empty/absent."""
    if not existing_text or not existing_text.strip():
        return render_fresh_from_template(
            tmpl_text,
            hostname=hostname,
            loopback_ip=default_loopback_ip,
            ring_subnet=ring_subnet,
            bfd_profile=bfd_profile,
            bfd_multiplier=bfd_multiplier,
            bfd_rx_ms=bfd_rx_ms,
            bfd_tx_ms=bfd_tx_ms,
        )

    sections = _split_frr_sections(existing_text)
    has_bfd = False
    has_ospf = False
    seen_ifaces: set[str] = set()

    for sec in sections:
        if sec.header is None:
            continue
        if sec.header.strip() == "bfd":
            has_bfd = True
            sec.lines = _patch_bfd_section(
                sec.lines,
                profile=bfd_profile,
                multiplier=bfd_multiplier,
                rx_ms=bfd_rx_ms,
                tx_ms=bfd_tx_ms,
            )
        elif sec.header.strip() == "router ospf":
            has_ospf = True
            sec.lines = _patch_ospf_lines(sec.lines, spf_throttle=spf_throttle)
        else:
            m_ifc = re.match(r"^interface\s+(\S+)\s*$", sec.header.strip())
            if m_ifc:
                ifc_name = m_ifc.group(1)
                seen_ifaces.add(ifc_name)
                if ifc_name in RING_IFACES:
                    sec.lines = _patch_ring_interface_lines(sec.lines, profile=bfd_profile)

    if not has_bfd:
        bfd_sec = Section(
            header="bfd",
            lines=[
                f" profile {bfd_profile}",
                f"  detect-multiplier {bfd_multiplier}",
                f"  receive-interval {bfd_rx_ms}",
                f"  transmit-interval {bfd_tx_ms}",
                " !",
            ],
        )
        insert_idx = next(
            (idx for idx, s in enumerate(sections) if s.header and (s.header.startswith("interface ") or s.header == "router ospf")),
            len(sections),
        )
        sections.insert(insert_idx, bfd_sec)

    for ring_if in RING_IFACES:
        if ring_if not in seen_ifaces:
            ring_sec = Section(
                header=f"interface {ring_if}",
                lines=[
                    " ip ospf network point-to-point",
                    " ip ospf cost 10",
                    " ip ospf hello-interval 1",
                    " ip ospf dead-interval 3",
                    " ip ospf bfd",
                    f" ip ospf bfd profile {bfd_profile}",
                ],
            )
            insert_idx = next(
                (idx for idx, s in enumerate(sections) if s.header and s.header.strip() == "router ospf"),
                len(sections),
            )
            sections.insert(insert_idx, ring_sec)

    if not has_ospf:
        ospf_sec = Section(
            header="router ospf",
            lines=[
                f" ospf router-id {default_loopback_ip}",
                " passive-interface default",
                " no passive-interface sl0",
                " no passive-interface sl1",
                f" network {default_loopback_ip}/32 area 0",
                f" network {ring_subnet} area 0",
                " redistribute connected route-map RING-LINK-ONLY",
                " maximum-paths 4",
                f" timers throttle spf {spf_throttle}",
            ],
        )
        insert_idx = next(
            (idx for idx, s in enumerate(sections) if s.header and s.header.strip() == "line vty"),
            len(sections),
        )
        sections.insert(insert_idx, ospf_sec)

    out_lines: list[str] = []
    for idx, sec in enumerate(sections):
        if sec.header is None:
            out_lines.extend(sec.lines)
            if (
                idx + 1 < len(sections)
                and sections[idx + 1].header is not None
                and out_lines
                and out_lines[-1].strip() != "!"
            ):
                out_lines.append("!")
        else:
            out_lines.append(sec.header)
            out_lines.extend(sec.lines)
            out_lines.append("!")

    patched = "\n".join(out_lines) + "\n"
    _verify_preserved_directives(existing_text, patched)
    return patched


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Selectively patch FRR config for BFD + Fast SPF")
    parser.add_argument("--template", required=True, help="Path to ring-frr.conf.tmpl")
    parser.add_argument("--hostname", required=True, help="Target hostname")
    parser.add_argument("--default-loopback", required=True, help="Default loopback IPv4 (e.g. 203.0.113.129)")
    parser.add_argument("--ring-subnet", default=DEFAULT_RING_SUBNET, help="Ring point-to-point CIDR (default: 198.51.100.0/24)")
    parser.add_argument("--existing", default="", help="Optional path to existing /etc/frr/frr.conf")
    parser.add_argument("--out", default="", help="Output file path (prints to stdout if omitted)")
    args = parser.parse_args(argv)

    tmpl_text = Path(args.template).read_text(encoding="utf-8")
    existing_text = ""
    if args.existing and Path(args.existing).is_file():
        existing_text = Path(args.existing).read_text(encoding="utf-8")

    result = patch_frr_config(
        tmpl_text=tmpl_text,
        hostname=args.hostname,
        default_loopback_ip=args.default_loopback,
        ring_subnet=args.ring_subnet,
        existing_text=existing_text,
    )
    if args.out:
        Path(args.out).write_text(result, encoding="utf-8")
    else:
        sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
