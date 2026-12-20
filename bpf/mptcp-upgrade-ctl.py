#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transparent Cgroup-v2 BPF TCP->MPTCP Upgrader Control CLI.

Manages loading, transactional map population (allowed/excluded cgroups,
excluded comms, cluster LPM trie subnets), status inspection, and fail-closed
link/pin rollback for `mptcp_upgrade.bpf.o` via `bpftool` + bpffs pinning.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_BPF_OBJ = SCRIPT_DIR / "mptcp_upgrade.bpf.o"
DEFAULT_PIN_DIR = Path("/sys/fs/bpf/mptcp_upgrade")
DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")
DEFAULT_SLICE_UNIT = "mptcp-upgrade.slice"
DEFAULT_SLICE_FALLBACK_REL = "mptcp-upgrade.slice"

BPF_PROG_NAMES: frozenset[str] = frozenset(
    {
        "mptcp_update_socket_protocol",
        "mptcp_check_add_subflow",
    }
)

# RFC 5737 documentation defaults — pass production cluster CIDRs via --subnet.
DEFAULT_CLUSTER_SUBNETS: tuple[str, ...] = (
    "198.51.100.0/24",
    "203.0.113.0/24",
    "192.0.2.0/24",
)

# Operators should pass --exclude-comm <name> for external TLS agents/clients.
DEFAULT_EXCLUDED_COMMS: tuple[str, ...] = ()

STAT_NAMES: dict[int, str] = {
    0: "sock_checked",
    1: "sock_upgraded",
    2: "sock_excluded",
    3: "subflow_allowed",
    4: "subflow_denied",
}


def validate_subnets(subnets: list[str]) -> list[ipaddress.IPv4Network]:
    """Validate and normalize IPv4 CIDR subnets for the LPM trie allowlist."""
    nets: list[ipaddress.IPv4Network] = []
    for raw in subnets:
        net = ipaddress.ip_network(raw, strict=False)
        if not isinstance(net, ipaddress.IPv4Network):
            raise TypeError(f"Expected IPv4 CIDR subnet, got: {raw}")
        nets.append(net)
    return nets


def encode_lpm_v4_key(net: ipaddress.IPv4Network) -> list[str]:
    """Encode struct lpm_v4_key { __u32 prefixlen; __u32 addr_be32; } as hex byte tokens."""
    packed = struct.pack("<I4s", net.prefixlen, net.network_address.packed)
    return [f"{b:02x}" for b in packed]


def encode_cgroup_id(cgroup_id: int) -> list[str]:
    """Encode __u64 cgroup-v2 inode ID in host little-endian byte order."""
    if cgroup_id <= 0:
        raise ValueError(f"Invalid cgroup ID: {cgroup_id}")
    packed = struct.pack("<Q", cgroup_id)
    return [f"{b:02x}" for b in packed]


def encode_comm_key(comm: str) -> list[str]:
    """Encode TASK_COMM_LEN (16-byte NUL-padded) process comm key."""
    raw = comm.encode("utf-8")
    if not raw or len(raw) >= 16:
        raise ValueError(f"comm must be 1..15 UTF-8 bytes, got {len(raw)}: {comm!r}")
    padded = raw + b"\x00" * (16 - len(raw))
    return [f"{b:02x}" for b in padded]


def resolve_cgroup_id(cgroup_path: Path) -> int:
    """Resolve cgroup-v2 ID from directory inode (`stat().st_ino`)."""
    st = cgroup_path.stat()
    return int(st.st_ino)


def resolve_default_slice_relpath(cgroup_root: Path) -> str:
    """Resolve actual ControlGroup path for mptcp-upgrade.slice."""
    if cgroup_root == DEFAULT_CGROUP_ROOT:
        systemctl = shutil.which("systemctl")
        if systemctl:
            res = subprocess.run(
                [systemctl, "show", "-p", "ControlGroup", "--value", DEFAULT_SLICE_UNIT],
                capture_output=True,
                text=True,
                check=False,
            )
            cg_val = res.stdout.strip()
            if res.returncode == 0 and cg_val.startswith("/") and len(cg_val) > 1:
                return cg_val.lstrip("/")
    return DEFAULT_SLICE_FALLBACK_REL


def _run(cmd: list[str], dry_run: bool = False) -> subprocess.CompletedProcess[str] | None:
    if dry_run:
        print(f"DRY-RUN: {' '.join(cmd)}")
        return None
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def build_plan(
    bpf_obj: Path,
    pin_dir: Path,
    cgroup_root: Path,
    cgroup_rel_paths: list[str],
    excluded_cgroup_rel_paths: list[str],
    excluded_comms: list[str],
    subnets: list[str],
) -> dict[str, Any]:
    """Build deterministic deployment plan & map entries without side effects."""
    nets = validate_subnets(subnets)
    cgroups_resolved: list[dict[str, Any]] = []
    for rel in cgroup_rel_paths:
        p = cgroup_root / rel.lstrip("/")
        cid = resolve_cgroup_id(p) if p.exists() else None
        cgroups_resolved.append({"path": str(p), "cgroup_id": cid, "exists": p.exists()})

    excl_cgroups_resolved: list[dict[str, Any]] = []
    for rel in excluded_cgroup_rel_paths:
        p = cgroup_root / rel.lstrip("/")
        cid = resolve_cgroup_id(p) if p.exists() else None
        excl_cgroups_resolved.append({"path": str(p), "cgroup_id": cid, "exists": p.exists()})

    lpm_entries = [
        {"cidr": str(net), "key_hex": " ".join(encode_lpm_v4_key(net)), "val_hex": "01"}
        for net in nets
    ]
    comm_entries = [
        {"comm": c, "key_hex": " ".join(encode_comm_key(c)), "val_hex": "01"}
        for c in excluded_comms
    ]
    return {
        "bpf_obj": str(bpf_obj),
        "bpf_obj_exists": bpf_obj.is_file(),
        "pin_dir": str(pin_dir),
        "cgroup_root": str(cgroup_root),
        "allowed_cgroups": cgroups_resolved,
        "excluded_cgroups": excl_cgroups_resolved,
        "excluded_comms": comm_entries,
        "cluster_ipv4_subnets": lpm_entries,
        "hooks": [
            "fmod_ret/update_socket_protocol",
            "lsm/mptcp_add_subflow",
        ],
    }


def _require_bpftool() -> str:
    bt = shutil.which("bpftool") or (
        "/usr/sbin/bpftool" if Path("/usr/sbin/bpftool").is_file() else ""
    )
    if not bt:
        raise RuntimeError("bpftool not found in PATH or /usr/sbin/bpftool")
    return bt


def _require_root(action: str) -> None:
    if os.geteuid() != 0:
        raise PermissionError(
            f"--{action} requires root privileges (or pass --dry-run)"
        )


def _find_matching_prog_ids(bt: str) -> tuple[bool, set[int]]:
    """Return (query_ok, prog_ids) for live bpftool prog show belonging to mptcp_upgrade."""
    res = _run([bt, "-j", "prog", "show"])
    if res is None or res.returncode != 0:
        return False, set()
    try:
        rows = json.loads(res.stdout or "[]")
    except json.JSONDecodeError:
        return False, set()
    if not isinstance(rows, list):
        return False, set()
    ids: set[int] = set()
    for row in rows:
        if isinstance(row, dict) and row.get("name") in BPF_PROG_NAMES and "id" in row:
            ids.add(int(row["id"]))
    return True, ids


def _list_active_matching_links(bt: str, prog_ids: set[int]) -> tuple[bool, list[dict[str, Any]]]:
    """Return (query_ok, active_links) matching our prog_ids or tracing/lsm targets."""
    res = _run([bt, "-j", "link", "show"])
    if res is None or res.returncode != 0:
        return False, []
    try:
        rows = json.loads(res.stdout or "[]")
    except json.JSONDecodeError:
        return False, []
    if not isinstance(rows, list):
        return False, []

    active: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        pid = row.get("prog_id")
        target_name = str(row.get("target_name", "") or "")
        pinned = row.get("pinned") or []
        if (
            (pid is not None and int(pid) in prog_ids)
            or target_name in ("update_socket_protocol", "mptcp_add_subflow")
            or any("mptcp_upgrade" in str(p) for p in pinned)
        ):
            active.append(row)
    return True, active


def _rollback_pin_dir(bt: str, pin_dir: Path) -> tuple[bool, list[str], list[str]]:
    """Strictly unlink all pinned objects/maps, remove pin_dir, and verify no links remain."""
    errors: list[str] = []
    removed: list[str] = []
    prog_query_ok, prog_ids = _find_matching_prog_ids(bt)
    if not prog_query_ok:
        errors.append("bpftool -j prog show failed during rollback verification")

    if pin_dir.exists():
        # Unlink top-level pins (programs and links; tracing/lsm bpf_links drop on unlink)
        for entry in sorted(pin_dir.iterdir()):
            if entry.is_dir():
                continue
            # Best-effort link detach for link types that support .detach
            _run([bt, "link", "detach", "pinned", str(entry)])
            try:
                entry.unlink()
                removed.append(str(entry))
            except OSError as exc:
                errors.append(f"unlink({entry}): {exc}")

        maps_dir = pin_dir / "maps"
        if maps_dir.exists():
            for mentry in sorted(maps_dir.iterdir()):
                try:
                    mentry.unlink()
                    removed.append(str(mentry))
                except OSError as exc:
                    errors.append(f"unlink({mentry}): {exc}")
            try:
                maps_dir.rmdir()
                removed.append(str(maps_dir))
            except OSError as exc:
                errors.append(f"rmdir({maps_dir}): {exc}")

        # Remove any unexpected subdirs cleanly without ignoring failures
        for leftover in sorted(pin_dir.rglob("*"), reverse=True):
            try:
                if leftover.is_dir():
                    leftover.rmdir()
                else:
                    leftover.unlink()
                removed.append(str(leftover))
            except OSError as exc:
                errors.append(f"cleanup({leftover}): {exc}")

        try:
            pin_dir.rmdir()
            removed.append(str(pin_dir))
        except OSError as exc:
            errors.append(f"rmdir({pin_dir}): {exc}")

    if pin_dir.exists():
        errors.append(f"pin_dir still exists after cleanup: {pin_dir}")

    query_ok, active_links = _list_active_matching_links(bt, prog_ids)
    if not query_ok:
        errors.append("bpftool -j link show failed during rollback verification")
    elif active_links:
        errors.append(
            f"active BPF links still attached after rollback: {json.dumps(active_links)}"
        )

    return len(errors) == 0, removed, errors


def cmd_load(args: argparse.Namespace) -> int:
    cgroup_root = Path(args.cgroup_root)
    default_slice = resolve_default_slice_relpath(cgroup_root)
    plan = build_plan(
        bpf_obj=Path(args.bpf_obj),
        pin_dir=Path(args.pin_dir),
        cgroup_root=cgroup_root,
        cgroup_rel_paths=args.cgroup or [default_slice],
        excluded_cgroup_rel_paths=args.exclude_cgroup or [],
        excluded_comms=args.exclude_comm or list(DEFAULT_EXCLUDED_COMMS),
        subnets=args.subnet or list(DEFAULT_CLUSTER_SUBNETS),
    )

    if args.dry_run:
        print(json.dumps({"action": "load", "dry_run": True, "plan": plan}, indent=2))
        return 0

    try:
        _require_root("load")
        bt = _require_bpftool()
    except (PermissionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    bpf_obj = Path(args.bpf_obj)
    if not bpf_obj.is_file():
        print(
            f"ERROR: Compiled BPF object missing: {bpf_obj}. "
            "Install clang/llvm/libbpf-dev and run 'make' first.",
            file=sys.stderr,
        )
        return 2

    # Fail closed BEFORE loading BPF if any allowlisted cgroup does not resolve
    missing_cgroups = [e["path"] for e in plan["allowed_cgroups"] if e["cgroup_id"] is None]
    resolved_cgroups = [e for e in plan["allowed_cgroups"] if e["cgroup_id"] is not None]
    if missing_cgroups or not resolved_cgroups:
        print(
            f"ERROR: Fail-closed: allowlisted cgroup-v2 paths missing or unresolved: {missing_cgroups}",
            file=sys.stderr,
        )
        return 1

    pin_dir = Path(args.pin_dir)
    if pin_dir.exists() and any(pin_dir.iterdir()):
        print(
            f"ERROR: Fail-closed: pin_dir {pin_dir} is already occupied; run --rollback first",
            file=sys.stderr,
        )
        return 1

    maps_dir = pin_dir / "maps"
    pin_dir.mkdir(parents=True, exist_ok=True)
    maps_dir.mkdir(parents=True, exist_ok=True)

    res = _run([
        bt, "prog", "loadall", str(bpf_obj), str(pin_dir),
        "pinmaps", str(maps_dir), "autoattach",
    ])
    if res is None or res.returncode != 0:
        err_msg = res.stderr.strip() if res else "unknown error"
        print(f"ERROR: bpftool prog loadall failed: {err_msg}", file=sys.stderr)
        _rollback_pin_dir(bt, pin_dir)
        return 1

    # Transactional map population: exclusions and subnet allowlist BEFORE allowed_cgroups
    try:
        lpm_map = maps_dir / "cluster_ipv4_subnets"
        for entry in plan["cluster_ipv4_subnets"]:
            ures = _run([
                bt, "map", "update", "pinned", str(lpm_map),
                "key", "hex", *entry["key_hex"].split(),
                "value", "hex", entry["val_hex"],
            ])
            if ures is None or ures.returncode != 0:
                raise RuntimeError(
                    f"failed inserting subnet {entry['cidr']}: "
                    f"{ures.stderr.strip() if ures else 'unknown'}"
                )

        comm_map = maps_dir / "excluded_comms"
        for entry in plan["excluded_comms"]:
            ures = _run([
                bt, "map", "update", "pinned", str(comm_map),
                "key", "hex", *entry["key_hex"].split(),
                "value", "hex", entry["val_hex"],
            ])
            if ures is None or ures.returncode != 0:
                raise RuntimeError(
                    f"failed inserting excluded_comm {entry['comm']}: "
                    f"{ures.stderr.strip() if ures else 'unknown'}"
                )

        excl_map = maps_dir / "excluded_cgroups"
        for entry in plan["excluded_cgroups"]:
            cid = entry["cgroup_id"]
            if cid is None:
                raise RuntimeError(f"excluded cgroup path missing: {entry['path']}")
            ures = _run([
                bt, "map", "update", "pinned", str(excl_map),
                "key", "hex", *encode_cgroup_id(int(cid)),
                "value", "hex", "01",
            ])
            if ures is None or ures.returncode != 0:
                raise RuntimeError(
                    f"failed inserting excluded_cgroup {entry['path']}: "
                    f"{ures.stderr.strip() if ures else 'unknown'}"
                )

        cgrp_map = maps_dir / "allowed_cgroups"
        for entry in resolved_cgroups:
            ures = _run([
                bt, "map", "update", "pinned", str(cgrp_map),
                "key", "hex", *encode_cgroup_id(int(entry["cgroup_id"])),
                "value", "hex", "01",
            ])
            if ures is None or ures.returncode != 0:
                raise RuntimeError(
                    f"failed inserting allowed_cgroup {entry['path']}: "
                    f"{ures.stderr.strip() if ures else 'unknown'}"
                )
    except (OSError, RuntimeError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        print(f"ERROR: map setup failed ({exc}); rolling back BPF pins/links", file=sys.stderr)
        rb_ok, _rem, rb_errs = _rollback_pin_dir(bt, pin_dir)
        if not rb_ok:
            print(f"ERROR: rollback after failed load incomplete: {rb_errs}", file=sys.stderr)
        return 1

    print(json.dumps({"action": "load", "ok": True, "pin_dir": str(pin_dir), "plan": plan}, indent=2))
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    pin_dir = Path(args.pin_dir)
    if args.dry_run:
        print(json.dumps({
            "action": "rollback",
            "dry_run": True,
            "pin_dir": str(pin_dir),
            "commands": [
                f"unlink pinned links/maps under {pin_dir}",
                f"rmdir {pin_dir}/maps && rmdir {pin_dir}",
                "bpftool -j link show (verify zero live hooks)",
            ],
        }, indent=2))
        return 0

    try:
        _require_root("rollback")
        bt = _require_bpftool()
    except (PermissionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    ok, removed, errors = _rollback_pin_dir(bt, pin_dir)
    payload = {
        "action": "rollback",
        "ok": ok,
        "removed": removed,
        "errors": errors,
        "pin_dir": str(pin_dir),
    }
    print(json.dumps(payload, indent=2))
    if not ok:
        print(f"ERROR: rollback incomplete: {errors}", file=sys.stderr)
        return 1
    return 0


def decode_bpf_uint(raw: Any) -> int:
    """Decode a bpftool JSON scalar or little-endian byte list (e.g. [\"0x0c\", ...])."""
    if isinstance(raw, bool):
        raise TypeError(f"Expected BPF uint or byte list, got bool: {raw!r}")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        return int(raw.strip(), 0)
    if isinstance(raw, list):
        if not raw:
            raise ValueError("Empty BPF byte list")
        byte_vals: list[int] = []
        for elem in raw:
            val = decode_bpf_uint(elem)
            if not 0 <= val <= 0xFF:
                raise ValueError(f"BPF byte out of range 0..255: {val}")
            byte_vals.append(val)
        return int.from_bytes(bytes(byte_vals), "little")
    raise ValueError(f"Unsupported BPF JSON value type {type(raw).__name__}: {raw!r}")


def parse_stats_map_dump(raw_stats: Any) -> dict[str, int]:
    """Parse bpftool -j map dump output for PERCPU_ARRAY stats_map across CPUs."""
    if not isinstance(raw_stats, list):
        raise TypeError(f"Expected JSON list from bpftool map dump, got {type(raw_stats).__name__}")
    totals: dict[str, int] = {}
    for row in raw_stats:
        if not isinstance(row, dict):
            continue
        fmt = row.get("formatted")
        if "key" in row:
            idx = decode_bpf_uint(row["key"])
        elif isinstance(fmt, dict) and "key" in fmt:
            idx = decode_bpf_uint(fmt["key"])
        else:
            idx = -1
        name = STAT_NAMES.get(idx, f"stat_{idx}")
        values = row.get("values")
        if not isinstance(values, list) and isinstance(fmt, dict):
            values = fmt.get("values")
        if isinstance(values, list):
            total = sum(
                decode_bpf_uint(v.get("value", 0))
                for v in values
                if isinstance(v, dict)
            )
        elif "value" in row:
            total = decode_bpf_uint(row["value"])
        else:
            total = 0
        totals[name] = total
    return totals


def cmd_status(args: argparse.Namespace) -> int:
    cgroup_root = Path(args.cgroup_root)
    default_slice = resolve_default_slice_relpath(cgroup_root)
    pin_dir = Path(args.pin_dir)
    plan = build_plan(
        bpf_obj=Path(args.bpf_obj),
        pin_dir=pin_dir,
        cgroup_root=cgroup_root,
        cgroup_rel_paths=args.cgroup or [default_slice],
        excluded_cgroup_rel_paths=args.exclude_cgroup or [],
        excluded_comms=args.exclude_comm or list(DEFAULT_EXCLUDED_COMMS),
        subnets=args.subnet or list(DEFAULT_CLUSTER_SUBNETS),
    )
    bpffs_readable = True
    try:
        pinned_files = sorted(str(p.relative_to(pin_dir)) for p in pin_dir.rglob("*")) if pin_dir.exists() else []
    except PermissionError:
        bpffs_readable = False
        pinned_files = []
    status: dict[str, Any] = {
        "action": "status",
        "dry_run": args.dry_run,
        "pin_dir": str(pin_dir),
        "bpffs_readable": bpffs_readable,
        "active": bool(pinned_files),
        "pinned_objects": pinned_files,
        "configured_plan": plan,
        "stats": {},
    }

    stats_pin = pin_dir / "maps" / "stats_map"
    try:
        has_stats_pin = bpffs_readable and stats_pin.exists()
    except PermissionError:
        has_stats_pin = False
    if not args.dry_run and has_stats_pin:
        try:
            bt = _require_bpftool()
            res = _run([bt, "-j", "map", "dump", "pinned", str(stats_pin)])
            if res is not None and res.returncode == 0:
                raw_stats = json.loads(res.stdout)
                status["stats"] = parse_stats_map_dump(raw_stats)
        except (OSError, RuntimeError, ValueError, TypeError, json.JSONDecodeError) as exc:
            status["stats_error"] = str(exc)

    print(json.dumps(status, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Transparent Cgroup-v2 BPF TCP->MPTCP Upgrader Control"
    )
    parser.add_argument("--bpf-obj", default=str(DEFAULT_BPF_OBJ), help="Path to compiled mptcp_upgrade.bpf.o")
    parser.add_argument("--pin-dir", default=str(DEFAULT_PIN_DIR), help="bpffs pin directory")
    parser.add_argument("--cgroup-root", default=str(DEFAULT_CGROUP_ROOT), help="cgroup2 mount root")
    parser.add_argument("--cgroup", action="append", help="Allowlisted cgroup path relative to --cgroup-root (repeatable)")
    parser.add_argument("--exclude-cgroup", action="append", help="Excluded cgroup path relative to --cgroup-root (repeatable)")
    parser.add_argument("--exclude-comm", action="append", help="Excluded process comm name (repeatable; e.g., external TLS client)")
    parser.add_argument("--subnet", action="append", help="Cluster IPv4 CIDR allowlist entry (repeatable; defaults use RFC 5737)")
    parser.add_argument("--dry-run", action="store_true", help="Print resolved plan without mutating bpffs or kernel state")

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="Inspect pinned BPF links, maps, and stats")
    mode.add_argument("--rollback", action="store_true", help="Unlink pinned BPF links/maps and verify zero active hooks")
    mode.add_argument("--load", action="store_true", help="Load, autoattach, pin, and populate BPF maps")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.rollback:
        return cmd_rollback(args)
    if args.load:
        return cmd_load(args)
    return cmd_status(args)


if __name__ == "__main__":
    sys.exit(main())
