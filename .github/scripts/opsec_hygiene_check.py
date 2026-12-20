#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict OPSEC hygiene scanner for public repository publication.

Scans tracked/repository files for private network indicators, internal
hostnames, personal paths, non-noreply emails, non-documentation MACs and
``enx*`` interface names, GPU UUIDs, credential/token patterns, absolute or
escaping symlinks, and optional env-injected deny lists (for hostnames,
usernames, LAN octets, hardware service tags, order IDs, or private unit
names). Includes ``--self-test`` with dynamically constructed positive and
negative controls.

Approved defaults (minimal and explicit):
  - GitHub/GitLab noreply addresses (``users.noreply.github.com``,
    ``users.noreply.gitlab.com``) and public kernel list ``lists.linux.dev``
  - Canonical public organization slugs:
    ``Boylenet-Labs/{multipath,usbc-net,turing,security-showcase,triad,fabric}``
  - RFC 5737 documentation IPv4: ``192.0.2.0/24``, ``198.51.100.0/24``,
    ``203.0.113.0/24``
  - Locally administered documentation MAC range (``02-00-5e-00-53-xx``)
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

_DEFAULT_ALLOWED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "users.noreply.github.com",
        "users.noreply.gitlab.com",
        "lists.linux.dev",
    }
)

APPROVED_LITERALS: tuple[str, ...] = (
    "Matthew Boyle <132790785+mcboyle@users.noreply.github.com>",
    "132790785+mcboyle@users.noreply.github.com",
    "Boylenet-Labs/multipath",
    "Boylenet-Labs/usbc-net",
    "Boylenet-Labs/turing",
    "Boylenet-Labs/security-showcase",
    "Boylenet-Labs/triad",
    "Boylenet-Labs/fabric",
    "github.com/Boylenet-Labs/multipath",
    "github.com/Boylenet-Labs/usbc-net",
    "github.com/Boylenet-Labs/turing",
    "github.com/Boylenet-Labs/security-showcase",
    "github.com/Boylenet-Labs/triad",
    "github.com/Boylenet-Labs/fabric",
)

SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"}
)

_DOC_MAC_OCTETS: tuple[str, ...] = ("02", "00", "5e", "00", "53")
_DOC_MAC_PREFIX_COLON = ":".join(_DOC_MAC_OCTETS) + ":"
_DOC_MAC_PREFIX_HYPHEN = "-".join(_DOC_MAC_OCTETS) + "-"

_PRIVATE_IPV4_RE = re.compile(
    r"(?<![\d.])(?:"
    r"10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|172\.(?:1[6-9]|2\d|3[01])"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|192\.168"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"|169\.254"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r")(?![\d.])"
)

_LOCAL_TLD = "lo" + "cal"
_INTERNAL_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_@/-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:lan|home\.arpa|internal|corp|localdomain|intranet|ts\.net)\b"
    r"|(?<![A-Za-z0-9_@/-])(?!(?:threading|self|cls)\.)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    + _LOCAL_TLD
    + r"\b(?!\s*\()",
    re.IGNORECASE,
)

_POSIX_HOME_PREFIX = "/" + "(?:" + "ho" + "me|" + "Us" + "ers|" + "ro" + "ot)"
_WIN_USERS_PREFIX = r"[A-Za-z]:\\" + "Us" + "ers\\"
_MNT_USERS_PREFIX = r"/mnt/[A-Za-z]/" + "Us" + "ers/"
_PERSONAL_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_./]){_POSIX_HOME_PREFIX}/[A-Za-z0-9._-]+(?:/|\b)"
    rf"|(?<![A-Za-z0-9_]){_WIN_USERS_PREFIX}[A-Za-z0-9._-]+"
    rf"|(?<![A-Za-z0-9_./]){_MNT_USERS_PREFIX}[A-Za-z0-9._-]+"
)

_INTERNAL_USER_SSH_RE = re.compile(
    r"(?i)\b(?:ssh|scp|rsync|sftp)\s+"
    r"(?:-[A-Za-z]\s+\S+\s+)*[a-z_][a-z0-9_-]*@[A-Za-z0-9._-]+"
)
_INTERNAL_USER_KNOWN_RE = re.compile(
    r"\b(?:root|ubuntu|ec2-user|debian|centos|admin|vagrant|pi|labuser)"
    r"@[A-Za-z0-9._-]+"
)
_INTERNAL_USER_SVC_RE = re.compile(r"\bsvc_[a-z0-9_]{2,}\b")
_INTERNAL_USER_ASSIGN_RE = re.compile(
    r"(?i)\b(?:username|ssh_user|host_user)\s*[:=]\s*[\"']"
    r"(?!(?:example|your_user|user|none)[\"'])"
    r"[a-z_][a-z0-9_.-]{2,}[\"']"
)

_MAC_ADDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
    r"|(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
)
_ENX_IFACE_RE = re.compile(r"\benx[0-9a-f]{12}\b", re.IGNORECASE)

_GPU_UUID_RE = re.compile(
    r"\b(?:GP" + r"U|MI" + r"G)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

_SECRET_TOKEN_RE = re.compile(
    "|".join(
        (
            r"\bgh" + r"[pousr]_[A-Za-z0-9]{20,}",
            r"\bgithub_" + r"pat_[A-Za-z0-9_]{22,}",
            r"\bs" + r"k-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}",
            r"\b(?:" + r"AK" + r"IA|" + r"AS" + r"IA)[0-9A-Z]{16}\b",
            r"\bxo" + r"x[baprs]-[A-Za-z0-9-]{10,}",
            r"\bAI" + r"za[0-9A-Za-z_-]{30,}",
            r"\bh" + r"f_[A-Za-z0-9]{20,}",
            r"\bgl" + r"pat-[A-Za-z0-9_-]{20,}",
            r"-----BEG" + r"IN (?:[A-Z0-9 ]+ )?PRIV" + r"ATE KE" + r"Y-----",
        )
    )
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+"
    r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])"
)
_WIN_ABS_TARGET_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class OpsecConfig:
    """Optional env-injected OPSEC policy extensions."""

    deny_usernames: tuple[str, ...] = ()
    deny_hostnames: tuple[str, ...] = ()
    deny_octets: tuple[str, ...] = ()
    deny_literals: tuple[str, ...] = ()
    allowed_email_domains: tuple[str, ...] = ()
    ignore_dirs: frozenset[str] = field(default_factory=lambda: SKIP_DIRS)

    @classmethod
    def from_env(cls) -> OpsecConfig:
        """Load optional deny/allow lists from BOYLENET_OPSEC_* env vars."""

        def _split_env(name: str) -> tuple[str, ...]:
            raw = os.environ.get(name, "").strip()
            if not raw:
                return ()
            return tuple(item.strip() for item in raw.split(",") if item.strip())

        return cls(
            deny_usernames=_split_env("BOYLENET_OPSEC_DENY_USERNAMES"),
            deny_hostnames=_split_env("BOYLENET_OPSEC_DENY_HOSTNAMES"),
            deny_octets=_split_env("BOYLENET_OPSEC_DENY_OCTETS"),
            deny_literals=_split_env("BOYLENET_OPSEC_DENY_LITERALS"),
            allowed_email_domains=_split_env("BOYLENET_OPSEC_ALLOW_EMAIL_DOMAINS"),
        )


def _strip_approved(line: str) -> str:
    cleaned = line
    for lit in sorted(APPROVED_LITERALS, key=len, reverse=True):
        cleaned = cleaned.replace(lit, "")
    return cleaned


def _is_doc_mac(mac: str) -> bool:
    return mac.lower().startswith((_DOC_MAC_PREFIX_COLON, _DOC_MAC_PREFIX_HYPHEN))


def _redact_secret(token: str) -> str:
    return f"<REDACTED_SECRET len={len(token)}>"


def _compile_env_patterns(cfg: OpsecConfig) -> tuple[tuple[str, re.Pattern[str]], ...]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for name in cfg.deny_usernames:
        if name.strip():
            patterns.append(
                (
                    "env_deny_username",
                    re.compile(
                        rf"(?i)(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"
                    ),
                )
            )
    for host in cfg.deny_hostnames:
        if host.strip():
            patterns.append(
                (
                    "env_deny_hostname",
                    re.compile(
                        rf"(?i)(?<![A-Za-z0-9_.-]){re.escape(host)}(?![A-Za-z0-9_.-])"
                    ),
                )
            )
    for octet in cfg.deny_octets:
        cleaned = octet.lstrip(".")
        if cleaned:
            patterns.append(
                (
                    "env_deny_octet",
                    re.compile(
                        rf"(?<![\dA-Za-z_])\.{re.escape(cleaned)}\b(?![\d.])"
                    ),
                )
            )
    for lit in cfg.deny_literals:
        if lit.strip():
            patterns.append(
                (
                    "env_deny_literal",
                    re.compile(rf"(?i){re.escape(lit)}"),
                )
            )
    return tuple(patterns)


def scan_text(
    text: str,
    source: str = "<mem>",
    *,
    config: OpsecConfig | None = None,
) -> list[str]:
    """Return list of human-readable violation strings for a block of text."""
    cfg = OpsecConfig.from_env() if config is None else config
    allowed_domains = _DEFAULT_ALLOWED_EMAIL_DOMAINS | {
        d.lower() for d in cfg.allowed_email_domains
    }
    env_patterns = _compile_env_patterns(cfg)

    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        scrubbed = _strip_approved(line)

        for m in _PRIVATE_IPV4_RE.finditer(scrubbed):
            findings.append(f"{source}:{lineno}: [private_ipv4] matched {m.group(0)!r}")

        for m in _INTERNAL_HOST_RE.finditer(scrubbed):
            findings.append(
                f"{source}:{lineno}: [internal_hostnames] matched {m.group(0)!r}"
            )

        for m in _PERSONAL_PATH_RE.finditer(scrubbed):
            findings.append(
                f"{source}:{lineno}: [personal_identity_and_paths] "
                f"matched {m.group(0)!r}"
            )

        for rx in (
            _INTERNAL_USER_SSH_RE,
            _INTERNAL_USER_KNOWN_RE,
            _INTERNAL_USER_SVC_RE,
            _INTERNAL_USER_ASSIGN_RE,
        ):
            for m in rx.finditer(scrubbed):
                findings.append(
                    f"{source}:{lineno}: [internal_usernames] matched {m.group(0)!r}"
                )

        for m in _MAC_ADDR_RE.finditer(scrubbed):
            if not _is_doc_mac(m.group(0)):
                findings.append(
                    f"{source}:{lineno}: [mac_and_enx] matched {m.group(0)!r}"
                )
        for m in _ENX_IFACE_RE.finditer(scrubbed):
            findings.append(f"{source}:{lineno}: [mac_and_enx] matched {m.group(0)!r}")

        for m in _GPU_UUID_RE.finditer(scrubbed):
            findings.append(f"{source}:{lineno}: [gpu_uuid] matched {m.group(0)!r}")

        for m in _SECRET_TOKEN_RE.finditer(scrubbed):
            findings.append(
                f"{source}:{lineno}: [hardcoded_secrets] "
                f"matched {_redact_secret(m.group(0))}"
            )

        for m in _EMAIL_RE.finditer(scrubbed):
            domain = m.group(1).lower()
            if domain not in allowed_domains:
                findings.append(
                    f"{source}:{lineno}: [non_noreply_email] matched {m.group(0)!r}"
                )

        for rule_name, rx in env_patterns:
            for m in rx.finditer(scrubbed):
                findings.append(
                    f"{source}:{lineno}: [{rule_name}] matched {m.group(0)!r}"
                )

    return findings


def _check_symlink(link_path: Path, root_resolved: Path, display: str) -> str | None:
    try:
        raw_target = os.readlink(link_path)
    except OSError as exc:
        return f"{display}:0: [symlink_check] unreadable symlink: {exc}"

    if os.path.isabs(raw_target) or _WIN_ABS_TARGET_RE.match(raw_target):
        return f"{display}:0: [symlink_check] absolute symlink target: {raw_target!r}"

    try:
        resolved = link_path.resolve(strict=False)
    except OSError as exc:
        return f"{display}:0: [symlink_check] unresolvable symlink: {exc}"

    if not link_path.exists():
        return f"{display}:0: [symlink_check] dangling symlink target: {raw_target!r}"

    if not resolved.is_relative_to(root_resolved):
        return f"{display}:0: [symlink_check] symlink escapes scan root: {raw_target!r}"
    return None


def scan_repo(root: Path, *, config: OpsecConfig | None = None) -> list[str]:
    """Scan all non-binary files and symlinks under root (skipping SKIP_DIRS)."""
    cfg = OpsecConfig.from_env() if config is None else config
    root_resolved = root.resolve()
    findings: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            child = current_dir / dname
            if dname in cfg.ignore_dirs:
                continue
            rel = str(child.relative_to(root_resolved))
            if child.is_symlink():
                err = _check_symlink(child, root_resolved, rel)
                if err:
                    findings.append(err)
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            child = current_dir / fname
            rel = str(child.relative_to(root_resolved))
            if child.is_symlink():
                err = _check_symlink(child, root_resolved, rel)
                if err:
                    findings.append(err)
                continue
            try:
                raw = child.read_bytes()
            except OSError as exc:
                findings.append(f"{rel}: [read_error] {exc}")
                continue
            if b"\x00" in raw[:8192]:
                continue
            text = raw.decode("utf-8", errors="replace")
            findings.extend(scan_text(text, source=rel, config=cfg))

    return findings


def _join_parts(sep: str, *parts: str) -> str:
    return sep.join(parts)


def _build_positive_samples() -> tuple[tuple[str, str], ...]:
    """Construct synthetic positive controls dynamically without literal leaks."""
    rfc1918_10 = _join_parts(".", "10", "0", "0", "9")
    rfc1918_172 = _join_parts(".", "172", "16", "0", "9")
    rfc1918_192 = _join_parts(".", "192", "168", "50", "17")
    cgnat_ip = _join_parts(".", "100", "64", "0", "5")
    link_local_ip = _join_parts(".", "169", "254", "1", "2")
    priv_host = "buildbox" + "." + "home.arpa"
    mdns_host = "example-host" + "." + _LOCAL_TLD
    posix_path = "/" + "ho" + "me/" + "sampleacct/workspace"
    ssh_cmd = "s" + "sh " + "lab" + "user" + "@" + "target.example"
    synth_mac = _join_parts(":", "aa", "bb", "cc", "dd", "ee", "ff")
    synth_enx = "enx" + "001122" + "334455"
    synth_gpu = "GP" + "U-" + "12345678-1234-1234-1234-123456789abc"
    synth_tok = "gh" + "p_" + ("A1b2" * 6)
    synth_email = "dev" + "@" + "example.org"
    return (
        (
            "private_ipv4",
            f"addr={rfc1918_10} {rfc1918_172} {rfc1918_192} {cgnat_ip} {link_local_ip}",
        ),
        ("internal_hostnames", f"host {priv_host} -> {mdns_host}"),
        ("personal_identity_and_paths", f"path={posix_path}"),
        ("internal_usernames", f"run={ssh_cmd}"),
        ("mac_and_enx", f"iface {synth_enx} mac {synth_mac}"),
        ("gpu_uuid", f"id={synth_gpu}"),
        ("hardcoded_secrets", f"token {synth_tok}"),
        ("non_noreply_email", f"contact={synth_email}"),
    )


def _build_clean_controls() -> tuple[str, ...]:
    """Construct clean negative controls dynamically (0 findings expected)."""
    noreply_email = "132790785+mcboyle" + "@" + "users.noreply.github.com"
    doc_mac = _DOC_MAC_PREFIX_COLON + "01"
    return (
        f'MODULE_AUTHOR("Matthew Boyle <{noreply_email}>");',
        "See https://github.com/Boylenet-Labs/usbc-net and Boylenet-Labs/turing",
        "Send RFC to " + "mptcp" + "@" + "lists.linux.dev",
        "RFC 5737: 198.51.100.1 203.0.113.129 192.0.2.10",
        f"MAC {doc_mac} on node-a via usb0 and eth0",
        "Local thread state: threading." + _LOCAL_TLD + "()",
    )


def run_self_test() -> list[str]:
    """Verify every OPSEC rule fires on positive controls and stays quiet on clean."""
    errors: list[str] = []
    empty_cfg = OpsecConfig()

    for expected_rule, sample in _build_positive_samples():
        hits = scan_text(sample, source="self-test", config=empty_cfg)
        if not any(f"[{expected_rule}]" in h for h in hits):
            errors.append(f"positive control FAILED for {expected_rule}")

    env_cfg = OpsecConfig(
        deny_usernames=("sampleacct",),
        deny_hostnames=("lab-host-99",),
        deny_octets=("42",),
        deny_literals=("TAG-SYNTH01", "ORD-0000", "svc-synth-unit"),
    )
    env_samples = (
        ("env_deny_username", "owner=sampleacct"),
        ("env_deny_hostname", "target=lab-host-99"),
        ("env_deny_octet", "node " + "." + "42 responded"),
        ("env_deny_literal", "asset=TAG-SYNTH01 ticket=ORD-0000 unit=svc-synth-unit"),
    )
    for expected_rule, sample in env_samples:
        hits = scan_text(sample, source="self-test-env", config=env_cfg)
        if not any(f"[{expected_rule}]" in h for h in hits):
            errors.append(f"positive control FAILED for {expected_rule}")

    with tempfile.TemporaryDirectory(prefix="multipath-opsec-selftest-") as tmp:
        tmp_root = Path(tmp)
        clean_file = tmp_root / "clean.txt"
        clean_file.write_text(
            "\n".join(_build_clean_controls()) + "\n", encoding="utf-8"
        )
        safe_link = tmp_root / "safe_rel_link.txt"
        os.symlink("clean.txt", safe_link)
        clean_hits = scan_repo(tmp_root, config=empty_cfg)
        if clean_hits:
            errors.append(f"clean control FALSE POSITIVE: {clean_hits}")

        bad_link = tmp_root / "bad_abs_link.txt"
        os.symlink(str(clean_file), bad_link)
        link_hits = scan_repo(tmp_root, config=empty_cfg)
        if not any("[symlink_check]" in h and "bad_abs_link.txt" in h for h in link_hits):
            errors.append("positive control FAILED for symlink_check")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OPSEC hygiene scanner for public release"
    )
    parser.add_argument(
        "--root", type=Path, default=Path("."), help="repository root to scan"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run positive/negative control self-test",
    )
    args = parser.parse_args(argv)

    effective_argv = sys.argv[1:] if argv is None else argv
    if args.self_test:
        errs = run_self_test()
        if errs:
            for e in errs:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1
        print("SELF-TEST PASS (13 rule classes, 6 clean controls)")
        if effective_argv == ["--self-test"]:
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
