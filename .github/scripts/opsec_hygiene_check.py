#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict OPSEC hygiene scanner for public repository publication.

Scans tracked/repository files for forbidden private network indicators,
personal identifiers, internal hostnames, Dell service tags, hardware MACs/enx*,
and internal order IDs. Includes --self-test as a positive control verifying
every forbidden pattern class is detected.

Approved explicit allowlist (minimal & exact):
  - GitHub noreply email: 132790785+mcboyle@users.noreply.github.com
  - Public GitHub repository slugs: mcboyle/boylenet-(multipath|usbc-net|turing|security-showcase)
  - RFC 5737 documentation IPs: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

APPROVED_LITERALS: tuple[str, ...] = (
    "Matthew Boyle <132790785+mcboyle@users.noreply.github.com>",
    "132790785+mcboyle@users.noreply.github.com",
    "mcboyle/boylenet-multipath",
    "mcboyle/boylenet-usbc-net",
    "mcboyle/boylenet-turing",
    "mcboyle/boylenet-security-showcase",
    "github.com/mcboyle/boylenet-multipath",
    "github.com/mcboyle/boylenet-usbc-net",
    "github.com/mcboyle/boylenet-turing",
    "github.com/mcboyle/boylenet-security-showcase",
)

SKIP_DIRS: frozenset[str] = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"})
SKIP_FILES: frozenset[str] = frozenset({"opsec_hygiene_check.py"})


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]


RULES: tuple[Rule, ...] = (
    Rule(
        "private_ipv4",
        re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
    ),
    Rule(
        "internal_hostnames",
        re.compile(
            r"\b(?:bm-qbm\d*|bm-7010(?:-[a-z0-9]+)?|node(?:3|5|6|15|17)|hub-mesh01|"
            r"esxi0\d|gpu-t4-[a-z0-9-]+|qbm1250)\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "personal_identity_and_paths",
        re.compile(
            r"mcboyle1865@gmail\.com|/home/mboyle|\bmboyle\b|\bmcboyle\b|"
            r"boylenet\.local|bd-persist|bm-join\.yml|Runner\.(?:Worker|Listener)",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "internal_order_ids",
        re.compile(r"\bO38\d{2}\b"),
    ),
    Rule(
        "real_macs_and_enx",
        re.compile(
            r"\b(?:10:82:86:37:[0-9a-f]{2}:[0-9a-f]{2}|"
            r"enx108286[0-9a-f]{6}|enx58ef68[0-9a-f]{6}|enx80691a[0-9a-f]{6})\b",
            re.IGNORECASE,
        ),
    ),
    Rule(
        "dell_service_tags",
        re.compile(
            r"\b(?:9LS94J4|D22B4J4|2D7B4J4|1F7B4J4|G87B4J4|BNS94J4|"
            r"JHZ94J4|362B4J4|C7NN7Y3|DB9N7Y3|5VJP7Y3|8B9N7Y3)\b"
        ),
    ),
    Rule(
        "hardcoded_secrets",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    ),
    Rule(
        "legacy_fleet_units",
        re.compile(r"\b(?:bd-deploy-mptcp-3path|bd-scx-fabric-cosched-profile|bd-mptcp-2path-7010)\b"),
    ),
)

SELF_TEST_SAMPLES: tuple[tuple[str, str], ...] = (
    ("private_ipv4", "addr=10.255.20.1 and 192.168.1.5 and 172.16.0.9"),
    ("internal_hostnames", "host bm-qbm01 -> node3 -> hub-mesh01 -> qbm1250"),
    ("personal_identity_and_paths", "mcboyle1865@gmail.com /home/mboyle build@boylenet.local Runner.Listener"),
    ("internal_order_ids", "see O3847 and O3844-3"),
    ("real_macs_and_enx", "iface enx108286379b1a mac 10:82:86:37:9b:1a"),
    ("dell_service_tags", "tag 9LS94J4 and 8B9N7Y3"),
    ("hardcoded_secrets", "token ghp_0123456789abcdefghij012345"),
    ("legacy_fleet_units", "run bd-deploy-mptcp-3path.sh"),
)

CLEAN_CONTROL_LINES: tuple[str, ...] = (
    'MODULE_AUTHOR("Matthew Boyle <132790785+mcboyle@users.noreply.github.com>");',
    "See https://github.com/mcboyle/boylenet-usbc-net and mcboyle/boylenet-turing",
    "RFC 5737: 198.51.100.1 203.0.113.129 192.0.2.10",
    "MAC 02:00:5e:00:53:01 on node-a via usb0 and eth0",
)


def _strip_approved(line: str) -> str:
    cleaned = line
    for lit in sorted(APPROVED_LITERALS, key=len, reverse=True):
        cleaned = cleaned.replace(lit, "")
    return cleaned


def scan_text(text: str, source: str = "<mem>") -> list[str]:
    """Return list of human-readable violation strings for a block of text."""
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        scrubbed = _strip_approved(line)
        for rule in RULES:
            for match in rule.pattern.finditer(scrubbed):
                findings.append(f"{source}:{lineno}: [{rule.name}] matched {match.group(0)!r}")
    return findings


def scan_repo(root: Path) -> list[str]:
    """Scan all non-binary files under root (skipping SKIP_DIRS and this scanner)."""
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILES and ".github/scripts" in path.as_posix():
            continue
        try:
            raw = path.read_bytes()
        except OSError as exc:
            findings.append(f"{path}: [read_error] {exc}")
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = str(path.relative_to(root))
        findings.extend(scan_text(text, source=rel))
    return findings


def run_self_test() -> list[str]:
    """Verify every OPSEC rule fires on its positive control and stays quiet on clean lines."""
    errors: list[str] = []
    for expected_rule, sample in SELF_TEST_SAMPLES:
        hits = scan_text(sample, source="self-test")
        if not any(f"[{expected_rule}]" in h for h in hits):
            errors.append(f"positive control FAILED for {expected_rule}: no match on {sample!r}")
    for clean in CLEAN_CONTROL_LINES:
        hits = scan_text(clean, source="clean-control")
        if hits:
            errors.append(f"clean control FALSE POSITIVE on {clean!r}: {hits}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPSEC hygiene scanner for public release")
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root to scan")
    parser.add_argument("--self-test", action="store_true", help="run positive/negative control self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        errs = run_self_test()
        if errs:
            for e in errs:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1
        print(f"SELF-TEST PASS ({len(RULES)} rules, {len(CLEAN_CONTROL_LINES)} clean controls)")
        if len(sys.argv if argv is None else argv) == 2:
            return 0

    findings = scan_repo(args.root.resolve())
    if findings:
        for f in findings:
            print(f"OPSEC VIOLATION: {f}", file=sys.stderr)
        print(f"FOUND {len(findings)} OPSEC violation(s)", file=sys.stderr)
        return 1
    print("FOUND NONE (0 OPSEC violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
