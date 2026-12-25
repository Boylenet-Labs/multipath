#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MPTCP subflow exception, P2P MTU drift, and blackhole failover validator.

Offline, pure-synthetic, read-only verifier checking four invariants across
declared MPTCP topology snapshots:

1. Exclusion lists & exception governance:
   No active non-backup subflow traverses excluded nodes, interfaces, CIDR
   prefixes, or peer links; backup-only rules require ``backup_flag=True`` and
   ``role="backup"``; exceptions must be approved, non-expired, non-orphan, and
   cannot bypass hard exclusions unless explicitly allowed by rule policy.
2. Subflow symmetry:
   Every forward subflow has a mirrored reverse subflow over the same link with
   matching address family, tier, role, backup/signal/fullmesh flags, state,
   endpoint IDs, reversed addresses/interfaces, and observed MTU; optional
   link-disjointness prevents hidden single-link fan-out.
3. P2P MTU drift & jumbo/standard consistency:
   Peer link MTUs match both sides and the declared link tier (``standard``
   1500, ``jumbo`` 9000, ``usbc_superjumbo`` 16384), effective PMTU is symmetric
   and consistent with link MTU, DF-bit blackhole probes pass both ways,
   derived MPTCP payload MSS meets safe minimums, and subflow observed MTUs
   agree with the underlying peer link.
4. Deterministic blackhole failover & throughput bounds:
   Under link/node/PMTU-drop fault scenarios, surviving eligible links exclude
   faulted and hard-excluded paths, backup fallback engages when only backup
   links remain, convergence and blackhole durations stay within bounds,
   packet loss/retransmits/resets/PMTU-blackhole drops satisfy limits, and
   measured failover throughput falls within overhead-adjusted deterministic
   lower and physical upper capacity bounds.

Never runs subprocesses, never opens network sockets, and never mutates live
host or kernel state. Runs identically under ``python3 -O`` (no runtime checks
rely on ``assert``).

Exit codes:
  0  PASS (FOUND NONE)
  1  FAIL (FOUND n)
  2  USAGE (CLI argument error)
  3  COULD_NOT_LOOK (invalid/missing/malformed snapshot, fail closed)
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

SCHEMA_VERSION = "boylenet.multipath.subflow_validator.v1"

RC_PASS = 0
RC_FAIL = 1
RC_USAGE = 2
RC_COULD_NOT_LOOK = 3

LinkTier = Literal["standard", "jumbo", "usbc_superjumbo"]
ExclusionKind = Literal["node", "iface", "prefix", "link"]
ExclusionPolicy = Literal["exclude", "backup_only"]
SubflowRole = Literal["primary", "secondary", "backup"]
SubflowState = Literal["established", "syn_sent", "closed", "reset"]
SubflowDirection = Literal["fwd", "rev"]
ExceptionReason = Literal[
    "asymmetric_hw",
    "maintenance_drain",
    "nat_traversal",
    "link_exclusion",
]
FaultType = Literal[
    "link_blackhole",
    "silent_pmtu_drop",
    "peer_iface_down",
    "node_isolation",
    "asym_tx_drop",
]
Pillar = Literal["exclusion", "symmetry", "mtu", "failover", "opsec", "topology"]

VALID_TIERS: frozenset[str] = frozenset({"standard", "jumbo", "usbc_superjumbo"})
VALID_EXCLUSION_KINDS: frozenset[str] = frozenset({"node", "iface", "prefix", "link"})
VALID_EXCLUSION_POLICIES: frozenset[str] = frozenset({"exclude", "backup_only"})
VALID_ROLES: frozenset[str] = frozenset({"primary", "secondary", "backup"})
VALID_STATES: frozenset[str] = frozenset({"established", "syn_sent", "closed", "reset"})
VALID_DIRECTIONS: frozenset[str] = frozenset({"fwd", "rev"})
VALID_EXCEPTION_REASONS: frozenset[str] = frozenset(
    {"asymmetric_hw", "maintenance_drain", "nat_traversal", "link_exclusion"}
)
VALID_FAULT_TYPES: frozenset[str] = frozenset(
    {
        "link_blackhole",
        "silent_pmtu_drop",
        "peer_iface_down",
        "node_isolation",
        "asym_tx_drop",
    }
)

_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
_NODE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_IFACE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,15}$")

_DOC_IPV4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_DOC_IPV6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001:db8::/32"),
)

_IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
_IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


class InvalidSnapshotError(ValueError):
    """Raised when snapshot JSON or schema invariants cannot be parsed safely."""


@dataclass(frozen=True)
class MtuPolicy:
    """Expected MTU tiers and payload overhead parameters."""

    standard_mtu: int = 1500
    jumbo_mtu: int = 9000
    usbc_superjumbo_mtu: int = 16384
    max_peer_drift_bytes: int = 0
    min_valid_mtu: int = 1280
    max_valid_mtu: int = 65535
    ipv4_header_bytes: int = 20
    ipv6_header_bytes: int = 40
    tcp_header_bytes: int = 20
    mptcp_opt_reserve_bytes: int = 32
    min_standard_mss_bytes: int = 536
    min_jumbo_mss_bytes: int = 1200

    def expected_for_tier(self, tier: LinkTier) -> int:
        if tier == "standard":
            return self.standard_mtu
        if tier == "jumbo":
            return self.jumbo_mtu
        return self.usbc_superjumbo_mtu

    def min_mss_for_tier(self, tier: LinkTier) -> int:
        if tier == "standard":
            return self.min_standard_mss_bytes
        return self.min_jumbo_mss_bytes


@dataclass(frozen=True)
class FailoverBounds:
    """Deterministic SLA bounds applied to every blackhole failover scenario."""

    max_convergence_ms: float = 150.0
    max_blackhole_ms: float = 150.0
    min_survivor_retention_ratio: float = 0.90
    max_throughput_overshoot_ratio: float = 1.05
    min_abs_throughput_mbps: float = 100.0
    max_packet_loss_ratio: float = 0.001
    max_retransmit_ratio: float = 0.05
    max_socket_resets: int = 0


@dataclass(frozen=True)
class PeerLinkRecord:
    """Point-to-point peer link metrics observed from both endpoints."""

    link_id: str
    tier: LinkTier
    node_a: str
    iface_a: str
    mtu_a: int
    node_b: str
    iface_b: str
    mtu_b: int
    effective_pmtu_ab: int
    effective_pmtu_ba: int
    df_blackhole_probe_ab: bool
    df_blackhole_probe_ba: bool
    capacity_mbps: float
    rtt_ms: float
    up: bool = True

    def connects(self, node_x: str, node_y: str) -> bool:
        return (self.node_a == node_x and self.node_b == node_y) or (
            self.node_a == node_y and self.node_b == node_x
        )

    def endpoint_mtu_for(self, node: str, iface: str) -> int | None:
        if node == self.node_a and iface == self.iface_a:
            return self.mtu_a
        if node == self.node_b and iface == self.iface_b:
            return self.mtu_b
        return None


@dataclass(frozen=True)
class ExclusionRule:
    """Hard exclusion or backup-only restriction on MPTCP subflow placement."""

    rule_id: str
    kind: ExclusionKind
    target: str
    policy: ExclusionPolicy
    reason: str
    allow_exception_override: bool = False


@dataclass(frozen=True)
class SubflowRecord:
    """Single directional MPTCP subflow observation within a flow."""

    subflow_id: str
    direction: SubflowDirection
    local_node: str
    remote_node: str
    local_addr: str
    remote_addr: str
    local_iface: str
    remote_iface: str
    link_id: str
    tier: LinkTier
    role: SubflowRole
    state: SubflowState
    signal: bool
    fullmesh: bool
    backup_flag: bool
    local_endpoint_id: int
    remote_endpoint_id: int
    observed_mtu: int


@dataclass(frozen=True)
class SubflowException:
    """Explicit documented exception attached to a flow or subflow."""

    exception_id: str
    flow_id: str
    subflow_id: str | None
    reason_code: ExceptionReason
    expires_at_epoch: int | None
    approved: bool
    note: str = ""


@dataclass(frozen=True)
class MptcpFlowRecord:
    """Declared MPTCP session containing directional subflows and exceptions."""

    flow_id: str
    src_node: str
    dst_node: str
    scheduler: str
    expected_min_subflows: int
    require_symmetric_pairs: bool
    require_disjoint_links: bool
    subflows: tuple[SubflowRecord, ...]
    exceptions: tuple[SubflowException, ...] = ()


@dataclass(frozen=True)
class FailoverScenario:
    """Measured failover result under a synthetic or captured fault."""

    scenario_id: str
    flow_id: str
    fault_type: FaultType
    faulted_link_ids: tuple[str, ...]
    faulted_node_ids: tuple[str, ...]
    baseline_mbps: float
    measured_failover_mbps: float
    convergence_ms: float
    blackhole_duration_ms: float
    packet_loss_ratio: float
    retransmit_ratio: float
    socket_resets: int
    active_survivor_link_ids: tuple[str, ...]
    bytes_dropped_pmtu_blackhole: int
    fallback_engaged: bool


@dataclass(frozen=True)
class ValidationSnapshot:
    """Complete self-contained offline input for the validator."""

    schema_version: str
    snapshot_id: str
    evaluated_at_epoch: int
    nodes: tuple[str, ...]
    links: tuple[PeerLinkRecord, ...]
    exclusions: tuple[ExclusionRule, ...]
    flows: tuple[MptcpFlowRecord, ...]
    failover_scenarios: tuple[FailoverScenario, ...]
    mtu_policy: MtuPolicy = field(default_factory=MtuPolicy)
    failover_bounds: FailoverBounds = field(default_factory=FailoverBounds)


@dataclass(frozen=True)
class Finding:
    """Single deterministic validation violation."""

    code: str
    pillar: Pillar
    subject: str
    detail: str
    expected: str
    actual: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "pillar": self.pillar,
            "subject": self.subject,
            "detail": self.detail,
            "expected": self.expected,
            "actual": self.actual,
        }


@dataclass(frozen=True)
class WaivedException:
    """Auditable record of a valid, approved, non-expired exception applied."""

    exception_id: str
    flow_id: str
    subflow_id: str | None
    reason_code: ExceptionReason
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "exception_id": self.exception_id,
            "flow_id": self.flow_id,
            "subflow_id": self.subflow_id,
            "reason_code": self.reason_code,
            "note": self.note,
        }


@dataclass(frozen=True)
class ScenarioBoundSummary:
    """Computed deterministic failover throughput bounds for one scenario."""

    scenario_id: str
    flow_id: str
    eligible_survivor_links: tuple[str, ...]
    baseline_raw_capacity_mbps: float
    survivor_raw_capacity_mbps: float
    survivor_goodput_ceiling_mbps: float
    expected_lower_bound_mbps: float
    expected_upper_bound_mbps: float
    measured_failover_mbps: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "flow_id": self.flow_id,
            "eligible_survivor_links": list(self.eligible_survivor_links),
            "baseline_raw_capacity_mbps": round(self.baseline_raw_capacity_mbps, 3),
            "survivor_raw_capacity_mbps": round(self.survivor_raw_capacity_mbps, 3),
            "survivor_goodput_ceiling_mbps": round(
                self.survivor_goodput_ceiling_mbps, 3
            ),
            "expected_lower_bound_mbps": round(self.expected_lower_bound_mbps, 3),
            "expected_upper_bound_mbps": round(self.expected_upper_bound_mbps, 3),
            "measured_failover_mbps": round(self.measured_failover_mbps, 3),
        }


@dataclass(frozen=True)
class ValidationReport:
    """Immutable deterministic report returned by ``validate_snapshot``."""

    schema_version: str
    snapshot_id: str
    evaluated_at_epoch: int
    ok: bool
    outcome: str
    findings: tuple[Finding, ...]
    waived_exceptions: tuple[WaivedException, ...]
    failover_summaries: tuple[ScenarioBoundSummary, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "evaluated_at_epoch": self.evaluated_at_epoch,
            "ok": self.ok,
            "outcome": self.outcome,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "waived_exceptions": [w.to_dict() for w in self.waived_exceptions],
            "failover_summaries": [s.to_dict() for s in self.failover_summaries],
        }


def _reject_nonfinite(token: str) -> Any:
    raise InvalidSnapshotError(f"non-finite JSON constant: {token}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise InvalidSnapshotError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _as_mapping(value: Any, ctx: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise InvalidSnapshotError(f"{ctx}: expected JSON object")
    for key in value:
        if not isinstance(key, str):
            raise InvalidSnapshotError(f"{ctx}: object keys must be strings")
    return value


def _check_keys(
    obj: Mapping[str, Any],
    required: frozenset[str],
    optional: frozenset[str],
    ctx: str,
) -> None:
    keys = frozenset(obj.keys())
    missing = sorted(required - keys)
    if missing:
        raise InvalidSnapshotError(
            f"{ctx}: missing required keys: {', '.join(missing)}"
        )
    unknown = sorted(keys - (required | optional))
    if unknown:
        raise InvalidSnapshotError(f"{ctx}: unknown keys: {', '.join(unknown)}")


def _req_str(
    obj: Mapping[str, Any], key: str, ctx: str, *, allow_empty: bool = False
) -> str:
    val = obj[key]
    if not isinstance(val, str):
        raise InvalidSnapshotError(f"{ctx}.{key}: expected string")
    if not allow_empty and not val.strip():
        raise InvalidSnapshotError(f"{ctx}.{key}: must be non-empty")
    return val


def _opt_str(obj: Mapping[str, Any], key: str, ctx: str, default: str = "") -> str:
    if key not in obj:
        return default
    val = obj[key]
    if not isinstance(val, str):
        raise InvalidSnapshotError(f"{ctx}.{key}: expected string")
    return val


def _req_bool(obj: Mapping[str, Any], key: str, ctx: str) -> bool:
    val = obj[key]
    if type(val) is not bool:
        raise InvalidSnapshotError(f"{ctx}.{key}: expected boolean")
    return val


def _opt_bool(obj: Mapping[str, Any], key: str, ctx: str, default: bool) -> bool:
    if key not in obj:
        return default
    return _req_bool(obj, key, ctx)


def _req_int(
    obj: Mapping[str, Any],
    key: str,
    ctx: str,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    val = obj[key]
    if type(val) is not int:
        raise InvalidSnapshotError(f"{ctx}.{key}: expected integer")
    if val < minimum or (maximum is not None and val > maximum):
        raise InvalidSnapshotError(f"{ctx}.{key}: integer out of bounds")
    return val


def _opt_int(
    obj: Mapping[str, Any],
    key: str,
    ctx: str,
    default: int,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    if key not in obj:
        return default
    return _req_int(obj, key, ctx, minimum=minimum, maximum=maximum)


def _req_float(
    obj: Mapping[str, Any],
    key: str,
    ctx: str,
    *,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    val = obj[key]
    if type(val) not in (int, float):
        raise InvalidSnapshotError(f"{ctx}.{key}: expected finite number")
    try:
        num = float(val)
    except OverflowError as exc:
        raise InvalidSnapshotError(f"{ctx}.{key}: non-finite number") from exc
    if not math.isfinite(num):
        raise InvalidSnapshotError(f"{ctx}.{key}: non-finite number")
    if num < minimum or (maximum is not None and num > maximum):
        raise InvalidSnapshotError(f"{ctx}.{key}: number out of bounds")
    return num


def _opt_float(
    obj: Mapping[str, Any],
    key: str,
    ctx: str,
    default: float,
    *,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    if key not in obj:
        return default
    return _req_float(obj, key, ctx, minimum=minimum, maximum=maximum)


def _req_list(obj: Mapping[str, Any], key: str, ctx: str) -> list[Any]:
    val = obj[key]
    if not isinstance(val, list):
        raise InvalidSnapshotError(f"{ctx}.{key}: expected array")
    return val


def _req_str_tuple(obj: Mapping[str, Any], key: str, ctx: str) -> tuple[str, ...]:
    raw = _req_list(obj, key, ctx)
    out: list[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            raise InvalidSnapshotError(f"{ctx}.{key}[{idx}]: expected non-empty string")
        out.append(item)
    return tuple(out)


def _check_pattern(value: str, pattern: re.Pattern[str], ctx: str) -> str:
    if pattern.fullmatch(value) is None:
        raise InvalidSnapshotError(f"{ctx}: invalid identifier {value!r}")
    return value


def _parse_ip(raw: str, ctx: str) -> _IPAddr:
    try:
        return ipaddress.ip_address(raw)
    except ValueError as exc:
        raise InvalidSnapshotError(f"{ctx}: invalid IP address {raw!r}") from exc


def _parse_network(raw: str, ctx: str) -> _IPNet:
    try:
        return ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise InvalidSnapshotError(f"{ctx}: invalid CIDR prefix {raw!r}") from exc


def is_documentation_ip(addr: _IPAddr) -> bool:
    """Return True iff address belongs to RFC 5737 (IPv4) or RFC 3849 (IPv6)."""
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _DOC_IPV4_NETS)
    return any(addr in net for net in _DOC_IPV6_NETS)


def is_documentation_network(net: _IPNet) -> bool:
    """Return True iff CIDR prefix is wholly contained in RFC 5737 or RFC 3849."""
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.subnet_of(doc) for doc in _DOC_IPV4_NETS)
    return any(net.subnet_of(doc) for doc in _DOC_IPV6_NETS)


def _canonical_link_pair(raw: str) -> tuple[str, str] | None:
    parts = raw.split(":")
    if len(parts) != 2:
        return None
    left, right = parts
    if _NODE_RE.fullmatch(left) is None or _NODE_RE.fullmatch(right) is None:
        return None
    return (left, right) if left <= right else (right, left)


def _parse_mtu_policy(raw: Any) -> MtuPolicy:
    obj = _as_mapping(raw, "mtu_policy")
    allowed = frozenset(
        {
            "standard_mtu",
            "jumbo_mtu",
            "usbc_superjumbo_mtu",
            "max_peer_drift_bytes",
            "min_valid_mtu",
            "max_valid_mtu",
            "ipv4_header_bytes",
            "ipv6_header_bytes",
            "tcp_header_bytes",
            "mptcp_opt_reserve_bytes",
            "min_standard_mss_bytes",
            "min_jumbo_mss_bytes",
        }
    )
    _check_keys(obj, frozenset(), allowed, "mtu_policy")
    policy = MtuPolicy(
        standard_mtu=_opt_int(
            obj, "standard_mtu", "mtu_policy", 1500, minimum=576, maximum=65535
        ),
        jumbo_mtu=_opt_int(
            obj, "jumbo_mtu", "mtu_policy", 9000, minimum=1501, maximum=65535
        ),
        usbc_superjumbo_mtu=_opt_int(
            obj, "usbc_superjumbo_mtu", "mtu_policy", 16384, minimum=9001, maximum=65535
        ),
        max_peer_drift_bytes=_opt_int(
            obj, "max_peer_drift_bytes", "mtu_policy", 0, minimum=0, maximum=65535
        ),
        min_valid_mtu=_opt_int(
            obj, "min_valid_mtu", "mtu_policy", 1280, minimum=576, maximum=65535
        ),
        max_valid_mtu=_opt_int(
            obj, "max_valid_mtu", "mtu_policy", 65535, minimum=1280, maximum=65535
        ),
        ipv4_header_bytes=_opt_int(
            obj, "ipv4_header_bytes", "mtu_policy", 20, minimum=20, maximum=60
        ),
        ipv6_header_bytes=_opt_int(
            obj, "ipv6_header_bytes", "mtu_policy", 40, minimum=40, maximum=128
        ),
        tcp_header_bytes=_opt_int(
            obj, "tcp_header_bytes", "mtu_policy", 20, minimum=20, maximum=60
        ),
        mptcp_opt_reserve_bytes=_opt_int(
            obj, "mptcp_opt_reserve_bytes", "mtu_policy", 32, minimum=0, maximum=40
        ),
        min_standard_mss_bytes=_opt_int(
            obj, "min_standard_mss_bytes", "mtu_policy", 536, minimum=256, maximum=1460
        ),
        min_jumbo_mss_bytes=_opt_int(
            obj, "min_jumbo_mss_bytes", "mtu_policy", 1200, minimum=536, maximum=9000
        ),
    )
    if policy.min_valid_mtu > policy.max_valid_mtu:
        raise InvalidSnapshotError("mtu_policy: min_valid_mtu exceeds max_valid_mtu")
    return policy


def _parse_failover_bounds(raw: Any) -> FailoverBounds:
    obj = _as_mapping(raw, "failover_bounds")
    allowed = frozenset(
        {
            "max_convergence_ms",
            "max_blackhole_ms",
            "min_survivor_retention_ratio",
            "max_throughput_overshoot_ratio",
            "min_abs_throughput_mbps",
            "max_packet_loss_ratio",
            "max_retransmit_ratio",
            "max_socket_resets",
        }
    )
    _check_keys(obj, frozenset(), allowed, "failover_bounds")
    bounds = FailoverBounds(
        max_convergence_ms=_opt_float(
            obj, "max_convergence_ms", "failover_bounds", 150.0, minimum=0.1
        ),
        max_blackhole_ms=_opt_float(
            obj, "max_blackhole_ms", "failover_bounds", 150.0, minimum=0.0
        ),
        min_survivor_retention_ratio=_opt_float(
            obj,
            "min_survivor_retention_ratio",
            "failover_bounds",
            0.90,
            minimum=0.0,
            maximum=1.0,
        ),
        max_throughput_overshoot_ratio=_opt_float(
            obj,
            "max_throughput_overshoot_ratio",
            "failover_bounds",
            1.05,
            minimum=1.0,
            maximum=2.0,
        ),
        min_abs_throughput_mbps=_opt_float(
            obj, "min_abs_throughput_mbps", "failover_bounds", 100.0, minimum=0.0
        ),
        max_packet_loss_ratio=_opt_float(
            obj,
            "max_packet_loss_ratio",
            "failover_bounds",
            0.001,
            minimum=0.0,
            maximum=1.0,
        ),
        max_retransmit_ratio=_opt_float(
            obj,
            "max_retransmit_ratio",
            "failover_bounds",
            0.05,
            minimum=0.0,
            maximum=1.0,
        ),
        max_socket_resets=_opt_int(
            obj, "max_socket_resets", "failover_bounds", 0, minimum=0
        ),
    )
    if bounds.max_blackhole_ms > bounds.max_convergence_ms:
        raise InvalidSnapshotError(
            "failover_bounds: max_blackhole_ms exceeds max_convergence_ms"
        )
    return bounds


def _parse_tier(raw: str, ctx: str) -> LinkTier:
    if raw == "standard":
        return "standard"
    if raw == "jumbo":
        return "jumbo"
    if raw == "usbc_superjumbo":
        return "usbc_superjumbo"
    raise InvalidSnapshotError(f"{ctx}: invalid tier {raw!r}")


def _parse_exclusion_kind(raw: str, ctx: str) -> ExclusionKind:
    if raw == "node":
        return "node"
    if raw == "iface":
        return "iface"
    if raw == "prefix":
        return "prefix"
    if raw == "link":
        return "link"
    raise InvalidSnapshotError(f"{ctx}: invalid exclusion kind {raw!r}")


def _parse_exclusion_policy(raw: str, ctx: str) -> ExclusionPolicy:
    if raw == "exclude":
        return "exclude"
    if raw == "backup_only":
        return "backup_only"
    raise InvalidSnapshotError(f"{ctx}: invalid exclusion policy {raw!r}")


def _parse_role(raw: str, ctx: str) -> SubflowRole:
    if raw == "primary":
        return "primary"
    if raw == "secondary":
        return "secondary"
    if raw == "backup":
        return "backup"
    raise InvalidSnapshotError(f"{ctx}: invalid subflow role {raw!r}")


def _parse_state(raw: str, ctx: str) -> SubflowState:
    if raw == "established":
        return "established"
    if raw == "syn_sent":
        return "syn_sent"
    if raw == "closed":
        return "closed"
    if raw == "reset":
        return "reset"
    raise InvalidSnapshotError(f"{ctx}: invalid subflow state {raw!r}")


def _parse_direction(raw: str, ctx: str) -> SubflowDirection:
    if raw == "fwd":
        return "fwd"
    if raw == "rev":
        return "rev"
    raise InvalidSnapshotError(f"{ctx}: invalid subflow direction {raw!r}")


def _parse_exception_reason(raw: str, ctx: str) -> ExceptionReason:
    if raw == "asymmetric_hw":
        return "asymmetric_hw"
    if raw == "maintenance_drain":
        return "maintenance_drain"
    if raw == "nat_traversal":
        return "nat_traversal"
    if raw == "link_exclusion":
        return "link_exclusion"
    raise InvalidSnapshotError(f"{ctx}: invalid exception reason_code {raw!r}")


def _parse_fault_type(raw: str, ctx: str) -> FaultType:
    if raw == "link_blackhole":
        return "link_blackhole"
    if raw == "silent_pmtu_drop":
        return "silent_pmtu_drop"
    if raw == "peer_iface_down":
        return "peer_iface_down"
    if raw == "node_isolation":
        return "node_isolation"
    if raw == "asym_tx_drop":
        return "asym_tx_drop"
    raise InvalidSnapshotError(f"{ctx}: invalid fault_type {raw!r}")


def parse_snapshot(data: Any) -> ValidationSnapshot:
    """Parse and structurally validate a raw decoded JSON snapshot object."""
    root = _as_mapping(data, "snapshot")
    _check_keys(
        root,
        frozenset(
            {
                "schema_version",
                "snapshot_id",
                "evaluated_at_epoch",
                "nodes",
                "links",
                "exclusions",
                "flows",
                "failover_scenarios",
            }
        ),
        frozenset({"mtu_policy", "failover_bounds"}),
        "snapshot",
    )
    schema_version = _req_str(root, "schema_version", "snapshot")
    if schema_version != SCHEMA_VERSION:
        raise InvalidSnapshotError(
            f"unsupported schema_version {schema_version!r}; expected {SCHEMA_VERSION!r}"
        )
    snapshot_id = _check_pattern(
        _req_str(root, "snapshot_id", "snapshot"), _TOKEN_RE, "snapshot.snapshot_id"
    )
    evaluated_at_epoch = _req_int(root, "evaluated_at_epoch", "snapshot", minimum=0)

    raw_nodes = _req_str_tuple(root, "nodes", "snapshot")
    if len(raw_nodes) < 2:
        raise InvalidSnapshotError("snapshot.nodes: must contain at least 2 nodes")
    node_set: set[str] = set()
    for idx, node in enumerate(raw_nodes):
        _check_pattern(node, _NODE_RE, f"snapshot.nodes[{idx}]")
        if node in node_set:
            raise InvalidSnapshotError(
                f"snapshot.nodes[{idx}]: duplicate node {node!r}"
            )
        node_set.add(node)

    mtu_policy = (
        _parse_mtu_policy(root["mtu_policy"]) if "mtu_policy" in root else MtuPolicy()
    )
    failover_bounds = (
        _parse_failover_bounds(root["failover_bounds"])
        if "failover_bounds" in root
        else FailoverBounds()
    )

    links: list[PeerLinkRecord] = []
    link_ids: set[str] = set()
    link_required = frozenset(
        {
            "link_id",
            "tier",
            "node_a",
            "iface_a",
            "mtu_a",
            "node_b",
            "iface_b",
            "mtu_b",
            "effective_pmtu_ab",
            "effective_pmtu_ba",
            "df_blackhole_probe_ab",
            "df_blackhole_probe_ba",
            "capacity_mbps",
            "rtt_ms",
        }
    )
    for idx, raw_link in enumerate(_req_list(root, "links", "snapshot")):
        ctx = f"snapshot.links[{idx}]"
        obj = _as_mapping(raw_link, ctx)
        _check_keys(obj, link_required, frozenset({"up"}), ctx)
        link_id = _check_pattern(
            _req_str(obj, "link_id", ctx), _TOKEN_RE, f"{ctx}.link_id"
        )
        if link_id in link_ids:
            raise InvalidSnapshotError(f"{ctx}.link_id: duplicate link_id {link_id!r}")
        link_ids.add(link_id)
        node_a = _check_pattern(_req_str(obj, "node_a", ctx), _NODE_RE, f"{ctx}.node_a")
        node_b = _check_pattern(_req_str(obj, "node_b", ctx), _NODE_RE, f"{ctx}.node_b")
        if node_a == node_b:
            raise InvalidSnapshotError(f"{ctx}: self-loop link on {node_a!r}")
        if node_a not in node_set or node_b not in node_set:
            raise InvalidSnapshotError(f"{ctx}: link references undeclared node")
        links.append(
            PeerLinkRecord(
                link_id=link_id,
                tier=_parse_tier(_req_str(obj, "tier", ctx), f"{ctx}.tier"),
                node_a=node_a,
                iface_a=_check_pattern(
                    _req_str(obj, "iface_a", ctx), _IFACE_RE, f"{ctx}.iface_a"
                ),
                mtu_a=_req_int(obj, "mtu_a", ctx, minimum=0),
                node_b=node_b,
                iface_b=_check_pattern(
                    _req_str(obj, "iface_b", ctx), _IFACE_RE, f"{ctx}.iface_b"
                ),
                mtu_b=_req_int(obj, "mtu_b", ctx, minimum=0),
                effective_pmtu_ab=_req_int(obj, "effective_pmtu_ab", ctx, minimum=0),
                effective_pmtu_ba=_req_int(obj, "effective_pmtu_ba", ctx, minimum=0),
                df_blackhole_probe_ab=_req_bool(obj, "df_blackhole_probe_ab", ctx),
                df_blackhole_probe_ba=_req_bool(obj, "df_blackhole_probe_ba", ctx),
                capacity_mbps=_req_float(obj, "capacity_mbps", ctx, minimum=0.0),
                rtt_ms=_req_float(obj, "rtt_ms", ctx, minimum=0.0),
                up=_opt_bool(obj, "up", ctx, True),
            )
        )

    if not links:
        raise InvalidSnapshotError("snapshot.links: must contain at least 1 link")

    exclusions: list[ExclusionRule] = []
    rule_ids: set[str] = set()
    excl_required = frozenset({"rule_id", "kind", "target", "policy", "reason"})
    for idx, raw_rule in enumerate(_req_list(root, "exclusions", "snapshot")):
        ctx = f"snapshot.exclusions[{idx}]"
        obj = _as_mapping(raw_rule, ctx)
        _check_keys(obj, excl_required, frozenset({"allow_exception_override"}), ctx)
        rule_id = _check_pattern(
            _req_str(obj, "rule_id", ctx), _TOKEN_RE, f"{ctx}.rule_id"
        )
        if rule_id in rule_ids:
            raise InvalidSnapshotError(f"{ctx}.rule_id: duplicate rule_id {rule_id!r}")
        rule_ids.add(rule_id)
        exclusions.append(
            ExclusionRule(
                rule_id=rule_id,
                kind=_parse_exclusion_kind(_req_str(obj, "kind", ctx), f"{ctx}.kind"),
                target=_req_str(obj, "target", ctx),
                policy=_parse_exclusion_policy(
                    _req_str(obj, "policy", ctx), f"{ctx}.policy"
                ),
                reason=_req_str(obj, "reason", ctx),
                allow_exception_override=_opt_bool(
                    obj, "allow_exception_override", ctx, False
                ),
            )
        )

    flows: list[MptcpFlowRecord] = []
    flow_ids: set[str] = set()
    flow_required = frozenset(
        {
            "flow_id",
            "src_node",
            "dst_node",
            "scheduler",
            "expected_min_subflows",
            "require_symmetric_pairs",
            "require_disjoint_links",
            "subflows",
        }
    )
    sf_required = frozenset(
        {
            "subflow_id",
            "direction",
            "local_node",
            "remote_node",
            "local_addr",
            "remote_addr",
            "local_iface",
            "remote_iface",
            "link_id",
            "tier",
            "role",
            "state",
            "signal",
            "fullmesh",
            "backup_flag",
            "local_endpoint_id",
            "remote_endpoint_id",
            "observed_mtu",
        }
    )
    exc_required = frozenset(
        {
            "exception_id",
            "flow_id",
            "subflow_id",
            "reason_code",
            "expires_at_epoch",
            "approved",
        }
    )
    for fidx, raw_flow in enumerate(_req_list(root, "flows", "snapshot")):
        fctx = f"snapshot.flows[{fidx}]"
        fobj = _as_mapping(raw_flow, fctx)
        _check_keys(fobj, flow_required, frozenset({"exceptions"}), fctx)
        flow_id = _check_pattern(
            _req_str(fobj, "flow_id", fctx), _TOKEN_RE, f"{fctx}.flow_id"
        )
        if flow_id in flow_ids:
            raise InvalidSnapshotError(f"{fctx}.flow_id: duplicate flow_id {flow_id!r}")
        flow_ids.add(flow_id)
        src_node = _check_pattern(
            _req_str(fobj, "src_node", fctx), _NODE_RE, f"{fctx}.src_node"
        )
        dst_node = _check_pattern(
            _req_str(fobj, "dst_node", fctx), _NODE_RE, f"{fctx}.dst_node"
        )
        if src_node not in node_set or dst_node not in node_set:
            raise InvalidSnapshotError(f"{fctx}: flow references undeclared node")
        if src_node == dst_node:
            raise InvalidSnapshotError(f"{fctx}: self-flow on {src_node!r}")

        subflows: list[SubflowRecord] = []
        sf_ids: set[str] = set()
        for sidx, raw_sf in enumerate(_req_list(fobj, "subflows", fctx)):
            sctx = f"{fctx}.subflows[{sidx}]"
            sobj = _as_mapping(raw_sf, sctx)
            _check_keys(sobj, sf_required, frozenset(), sctx)
            sf_id = _check_pattern(
                _req_str(sobj, "subflow_id", sctx), _TOKEN_RE, f"{sctx}.subflow_id"
            )
            if sf_id in sf_ids:
                raise InvalidSnapshotError(
                    f"{sctx}.subflow_id: duplicate subflow_id {sf_id!r}"
                )
            sf_ids.add(sf_id)
            local_addr = _req_str(sobj, "local_addr", sctx)
            remote_addr = _req_str(sobj, "remote_addr", sctx)
            _parse_ip(local_addr, f"{sctx}.local_addr")
            _parse_ip(remote_addr, f"{sctx}.remote_addr")
            local_node = _check_pattern(
                _req_str(sobj, "local_node", sctx), _NODE_RE, f"{sctx}.local_node"
            )
            remote_node = _check_pattern(
                _req_str(sobj, "remote_node", sctx), _NODE_RE, f"{sctx}.remote_node"
            )
            if local_node not in node_set or remote_node not in node_set:
                raise InvalidSnapshotError(
                    f"{sctx}: subflow references undeclared node"
                )
            subflows.append(
                SubflowRecord(
                    subflow_id=sf_id,
                    direction=_parse_direction(
                        _req_str(sobj, "direction", sctx), f"{sctx}.direction"
                    ),
                    local_node=local_node,
                    remote_node=remote_node,
                    local_addr=local_addr,
                    remote_addr=remote_addr,
                    local_iface=_check_pattern(
                        _req_str(sobj, "local_iface", sctx),
                        _IFACE_RE,
                        f"{sctx}.local_iface",
                    ),
                    remote_iface=_check_pattern(
                        _req_str(sobj, "remote_iface", sctx),
                        _IFACE_RE,
                        f"{sctx}.remote_iface",
                    ),
                    link_id=_check_pattern(
                        _req_str(sobj, "link_id", sctx), _TOKEN_RE, f"{sctx}.link_id"
                    ),
                    tier=_parse_tier(_req_str(sobj, "tier", sctx), f"{sctx}.tier"),
                    role=_parse_role(_req_str(sobj, "role", sctx), f"{sctx}.role"),
                    state=_parse_state(_req_str(sobj, "state", sctx), f"{sctx}.state"),
                    signal=_req_bool(sobj, "signal", sctx),
                    fullmesh=_req_bool(sobj, "fullmesh", sctx),
                    backup_flag=_req_bool(sobj, "backup_flag", sctx),
                    local_endpoint_id=_req_int(
                        sobj, "local_endpoint_id", sctx, minimum=0, maximum=255
                    ),
                    remote_endpoint_id=_req_int(
                        sobj, "remote_endpoint_id", sctx, minimum=0, maximum=255
                    ),
                    observed_mtu=_req_int(sobj, "observed_mtu", sctx, minimum=0),
                )
            )

        exceptions: list[SubflowException] = []
        exc_ids: set[str] = set()
        raw_excs = _req_list(fobj, "exceptions", fctx) if "exceptions" in fobj else []
        for eidx, raw_exc in enumerate(raw_excs):
            ectx = f"{fctx}.exceptions[{eidx}]"
            eobj = _as_mapping(raw_exc, ectx)
            _check_keys(eobj, exc_required, frozenset({"note"}), ectx)
            exc_id = _check_pattern(
                _req_str(eobj, "exception_id", ectx), _TOKEN_RE, f"{ectx}.exception_id"
            )
            if exc_id in exc_ids:
                raise InvalidSnapshotError(
                    f"{ectx}.exception_id: duplicate exception_id {exc_id!r}"
                )
            exc_ids.add(exc_id)
            raw_sf_ref = eobj["subflow_id"]
            if raw_sf_ref is not None and not isinstance(raw_sf_ref, str):
                raise InvalidSnapshotError(
                    f"{ectx}.subflow_id: expected string or null"
                )
            if isinstance(raw_sf_ref, str):
                _check_pattern(raw_sf_ref, _TOKEN_RE, f"{ectx}.subflow_id")
            raw_exp = eobj["expires_at_epoch"]
            if raw_exp is not None and type(raw_exp) is not int:
                raise InvalidSnapshotError(
                    f"{ectx}.expires_at_epoch: expected integer or null"
                )
            if isinstance(raw_exp, int) and raw_exp < 0:
                raise InvalidSnapshotError(
                    f"{ectx}.expires_at_epoch: must be non-negative"
                )
            exceptions.append(
                SubflowException(
                    exception_id=exc_id,
                    flow_id=_check_pattern(
                        _req_str(eobj, "flow_id", ectx), _TOKEN_RE, f"{ectx}.flow_id"
                    ),
                    subflow_id=raw_sf_ref,
                    reason_code=_parse_exception_reason(
                        _req_str(eobj, "reason_code", ectx), f"{ectx}.reason_code"
                    ),
                    expires_at_epoch=raw_exp,
                    approved=_req_bool(eobj, "approved", ectx),
                    note=_opt_str(eobj, "note", ectx, ""),
                )
            )

        flows.append(
            MptcpFlowRecord(
                flow_id=flow_id,
                src_node=src_node,
                dst_node=dst_node,
                scheduler=_check_pattern(
                    _req_str(fobj, "scheduler", fctx), _TOKEN_RE, f"{fctx}.scheduler"
                ),
                expected_min_subflows=_req_int(
                    fobj, "expected_min_subflows", fctx, minimum=1
                ),
                require_symmetric_pairs=_req_bool(
                    fobj, "require_symmetric_pairs", fctx
                ),
                require_disjoint_links=_req_bool(fobj, "require_disjoint_links", fctx),
                subflows=tuple(subflows),
                exceptions=tuple(exceptions),
            )
        )

    scenarios: list[FailoverScenario] = []
    sc_ids: set[str] = set()
    sc_required = frozenset(
        {
            "scenario_id",
            "flow_id",
            "fault_type",
            "faulted_link_ids",
            "faulted_node_ids",
            "baseline_mbps",
            "measured_failover_mbps",
            "convergence_ms",
            "blackhole_duration_ms",
            "packet_loss_ratio",
            "retransmit_ratio",
            "socket_resets",
            "active_survivor_link_ids",
            "bytes_dropped_pmtu_blackhole",
            "fallback_engaged",
        }
    )
    for sc_idx, raw_sc in enumerate(_req_list(root, "failover_scenarios", "snapshot")):
        sctx = f"snapshot.failover_scenarios[{sc_idx}]"
        sobj = _as_mapping(raw_sc, sctx)
        _check_keys(sobj, sc_required, frozenset(), sctx)
        sc_id = _check_pattern(
            _req_str(sobj, "scenario_id", sctx), _TOKEN_RE, f"{sctx}.scenario_id"
        )
        if sc_id in sc_ids:
            raise InvalidSnapshotError(
                f"{sctx}.scenario_id: duplicate scenario_id {sc_id!r}"
            )
        sc_ids.add(sc_id)
        sc_flow_id = _check_pattern(
            _req_str(sobj, "flow_id", sctx), _TOKEN_RE, f"{sctx}.flow_id"
        )
        fault_type = _parse_fault_type(
            _req_str(sobj, "fault_type", sctx), f"{sctx}.fault_type"
        )
        faulted_link_ids = _req_str_tuple(sobj, "faulted_link_ids", sctx)
        faulted_node_ids = _req_str_tuple(sobj, "faulted_node_ids", sctx)
        if not faulted_link_ids and not faulted_node_ids:
            raise InvalidSnapshotError(
                f"{sctx}: failover scenario must specify at least one faulted link or node"
            )
        if fault_type == "node_isolation" and not faulted_node_ids:
            raise InvalidSnapshotError(
                f"{sctx}: fault_type 'node_isolation' requires at least one faulted node"
            )
        scenarios.append(
            FailoverScenario(
                scenario_id=sc_id,
                flow_id=sc_flow_id,
                fault_type=fault_type,
                faulted_link_ids=faulted_link_ids,
                faulted_node_ids=faulted_node_ids,
                baseline_mbps=_req_float(sobj, "baseline_mbps", sctx, minimum=0.0),
                measured_failover_mbps=_req_float(
                    sobj, "measured_failover_mbps", sctx, minimum=0.0
                ),
                convergence_ms=_req_float(sobj, "convergence_ms", sctx, minimum=0.0),
                blackhole_duration_ms=_req_float(
                    sobj, "blackhole_duration_ms", sctx, minimum=0.0
                ),
                packet_loss_ratio=_req_float(
                    sobj, "packet_loss_ratio", sctx, minimum=0.0, maximum=1.0
                ),
                retransmit_ratio=_req_float(
                    sobj, "retransmit_ratio", sctx, minimum=0.0, maximum=1.0
                ),
                socket_resets=_req_int(sobj, "socket_resets", sctx, minimum=0),
                active_survivor_link_ids=_req_str_tuple(
                    sobj, "active_survivor_link_ids", sctx
                ),
                bytes_dropped_pmtu_blackhole=_req_int(
                    sobj, "bytes_dropped_pmtu_blackhole", sctx, minimum=0
                ),
                fallback_engaged=_req_bool(sobj, "fallback_engaged", sctx),
            )
        )

    return ValidationSnapshot(
        schema_version=schema_version,
        snapshot_id=snapshot_id,
        evaluated_at_epoch=evaluated_at_epoch,
        nodes=raw_nodes,
        links=tuple(links),
        exclusions=tuple(exclusions),
        flows=tuple(flows),
        failover_scenarios=tuple(scenarios),
        mtu_policy=mtu_policy,
        failover_bounds=failover_bounds,
    )


def load_snapshot_json(raw_text: str) -> ValidationSnapshot:
    """Strictly decode JSON (rejecting duplicate keys and non-finite floats)."""
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_nonfinite,
        )
    except InvalidSnapshotError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        raise InvalidSnapshotError(f"invalid JSON: {msg}") from exc
    return parse_snapshot(parsed)


def _addr_in_network(addr: _IPAddr, net: _IPNet) -> bool:
    if addr.version == net.version and addr in net:
        return True
    if net.version == 4 and isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        return mapped is not None and mapped in net
    return False


def _rule_matches_subflow(
    rule: ExclusionRule,
    sf: SubflowRecord,
    link: PeerLinkRecord | None,
) -> bool:
    if rule.kind == "node":
        return sf.local_node == rule.target or sf.remote_node == rule.target
    if rule.kind == "iface":
        return sf.local_iface == rule.target or sf.remote_iface == rule.target
    if rule.kind == "prefix":
        net = ipaddress.ip_network(rule.target, strict=False)
        la = ipaddress.ip_address(sf.local_addr)
        ra = ipaddress.ip_address(sf.remote_addr)
        return _addr_in_network(la, net) or _addr_in_network(ra, net)
    pair = _canonical_link_pair(rule.target)
    if pair is None:
        return False
    sf_pair = (
        (sf.local_node, sf.remote_node)
        if sf.local_node <= sf.remote_node
        else (sf.remote_node, sf.local_node)
    )
    if sf_pair == pair:
        return True
    if link is not None:
        lk_pair = (
            (link.node_a, link.node_b)
            if link.node_a <= link.node_b
            else (link.node_b, link.node_a)
        )
        return lk_pair == pair
    return False


def _rule_matches_link(rule: ExclusionRule, link: PeerLinkRecord) -> bool:
    if rule.kind == "node":
        return link.node_a == rule.target or link.node_b == rule.target
    if rule.kind == "iface":
        return link.iface_a == rule.target or link.iface_b == rule.target
    if rule.kind == "link":
        pair = _canonical_link_pair(rule.target)
        if pair is None:
            return False
        lk_pair = (
            (link.node_a, link.node_b)
            if link.node_a <= link.node_b
            else (link.node_b, link.node_a)
        )
        return lk_pair == pair
    return False


def _is_link_hard_excluded(
    link: PeerLinkRecord,
    subflows_on_link: Sequence[SubflowRecord],
    valid_rules: Sequence[ExclusionRule],
) -> bool:
    for rule in valid_rules:
        if rule.policy != "exclude":
            continue
        if _rule_matches_link(rule, link):
            return True
        if any(_rule_matches_subflow(rule, sf, link) for sf in subflows_on_link):
            return True
    return False


def _validate_exclusions_schema(
    snapshot: ValidationSnapshot,
    findings: list[Finding],
    *,
    require_doc_ips: bool,
) -> list[ExclusionRule]:
    node_set = set(snapshot.nodes)
    valid_rules: list[ExclusionRule] = []
    policies_by_key: dict[tuple[ExclusionKind, str], set[ExclusionPolicy]] = {}

    for rule in snapshot.exclusions:
        key_target = rule.target
        bad = False
        if rule.kind == "node":
            if _NODE_RE.fullmatch(rule.target) is None:
                findings.append(
                    Finding(
                        code="EXCLUSION_INVALID_TARGET",
                        pillar="exclusion",
                        subject=rule.rule_id,
                        detail="exclusion node target has invalid format",
                        expected="valid node identifier",
                        actual=rule.target,
                    )
                )
                bad = True
            elif rule.target not in node_set:
                findings.append(
                    Finding(
                        code="EXCLUSION_DANGLING_TARGET",
                        pillar="exclusion",
                        subject=rule.rule_id,
                        detail="exclusion references undeclared topology node",
                        expected="declared node name",
                        actual=rule.target,
                    )
                )
                bad = True
        elif rule.kind == "iface":
            if _IFACE_RE.fullmatch(rule.target) is None:
                findings.append(
                    Finding(
                        code="EXCLUSION_INVALID_TARGET",
                        pillar="exclusion",
                        subject=rule.rule_id,
                        detail="exclusion iface target has invalid format",
                        expected="valid interface name",
                        actual=rule.target,
                    )
                )
                bad = True
        elif rule.kind == "prefix":
            try:
                net = ipaddress.ip_network(rule.target, strict=False)
            except ValueError:
                findings.append(
                    Finding(
                        code="EXCLUSION_INVALID_TARGET",
                        pillar="exclusion",
                        subject=rule.rule_id,
                        detail="exclusion prefix target is not a valid CIDR",
                        expected="IPv4/IPv6 CIDR",
                        actual=rule.target,
                    )
                )
                bad = True
            else:
                key_target = str(net)
                if require_doc_ips and not is_documentation_network(net):
                    findings.append(
                        Finding(
                            code="NON_DOCUMENTATION_IP",
                            pillar="opsec",
                            subject=rule.rule_id,
                            detail="exclusion CIDR is outside RFC 5737 / RFC 3849 ranges",
                            expected="RFC 5737 / RFC 3849 CIDR",
                            actual=rule.target,
                        )
                    )
        else:
            pair = _canonical_link_pair(rule.target)
            if pair is None:
                findings.append(
                    Finding(
                        code="EXCLUSION_INVALID_TARGET",
                        pillar="exclusion",
                        subject=rule.rule_id,
                        detail="exclusion link target must have format node-a:node-b",
                        expected="node-a:node-b",
                        actual=rule.target,
                    )
                )
                bad = True
            else:
                key_target = f"{pair[0]}:{pair[1]}"
                if pair[0] not in node_set or pair[1] not in node_set:
                    findings.append(
                        Finding(
                            code="EXCLUSION_DANGLING_TARGET",
                            pillar="exclusion",
                            subject=rule.rule_id,
                            detail="exclusion link references undeclared topology node",
                            expected="declared node pair",
                            actual=rule.target,
                        )
                    )
                    bad = True

        if not bad:
            valid_rules.append(rule)
            policies_by_key.setdefault((rule.kind, key_target), set()).add(rule.policy)

    for (kind, target), policies in sorted(policies_by_key.items()):
        if len(policies) > 1:
            findings.append(
                Finding(
                    code="EXCLUSION_CONFLICTING_POLICY",
                    pillar="exclusion",
                    subject=f"{kind}:{target}",
                    detail="conflicting exclude and backup_only rules target the same resource",
                    expected="single unambiguous policy",
                    actual=",".join(sorted(policies)),
                )
            )
    return valid_rules


def _validate_links_mtu(
    snapshot: ValidationSnapshot,
    findings: list[Finding],
) -> dict[str, PeerLinkRecord]:
    policy = snapshot.mtu_policy
    links_by_id: dict[str, PeerLinkRecord] = {}
    for link in snapshot.links:
        links_by_id[link.link_id] = link
        expected_mtu = policy.expected_for_tier(link.tier)
        for side, mtu in (("mtu_a", link.mtu_a), ("mtu_b", link.mtu_b)):
            if mtu < policy.min_valid_mtu or mtu > policy.max_valid_mtu:
                findings.append(
                    Finding(
                        code="MTU_OUT_OF_BOUNDS",
                        pillar="mtu",
                        subject=f"{link.link_id}.{side}",
                        detail="endpoint MTU is outside configured valid range",
                        expected=f"[{policy.min_valid_mtu}, {policy.max_valid_mtu}]",
                        actual=str(mtu),
                    )
                )
            elif mtu != expected_mtu:
                findings.append(
                    Finding(
                        code="MTU_TIER_MISMATCH",
                        pillar="mtu",
                        subject=f"{link.link_id}.{side}",
                        detail=f"endpoint MTU does not match declared tier {link.tier}",
                        expected=str(expected_mtu),
                        actual=str(mtu),
                    )
                )

        if abs(link.mtu_a - link.mtu_b) > policy.max_peer_drift_bytes:
            findings.append(
                Finding(
                    code="MTU_PEER_DRIFT",
                    pillar="mtu",
                    subject=link.link_id,
                    detail="peer endpoint MTUs drift beyond allowed tolerance",
                    expected=f"|mtu_a - mtu_b| <= {policy.max_peer_drift_bytes}",
                    actual=f"{link.mtu_a} vs {link.mtu_b}",
                )
            )

        min_link_mtu = min(link.mtu_a, link.mtu_b)
        for label, pmtu in (
            ("effective_pmtu_ab", link.effective_pmtu_ab),
            ("effective_pmtu_ba", link.effective_pmtu_ba),
        ):
            if pmtu < policy.min_valid_mtu or pmtu > policy.max_valid_mtu:
                findings.append(
                    Finding(
                        code="MTU_OUT_OF_BOUNDS",
                        pillar="mtu",
                        subject=f"{link.link_id}.{label}",
                        detail="effective PMTU is outside configured valid range",
                        expected=f"[{policy.min_valid_mtu}, {policy.max_valid_mtu}]",
                        actual=str(pmtu),
                    )
                )
            elif pmtu > min_link_mtu:
                findings.append(
                    Finding(
                        code="MTU_PMTU_EXCEEDS_LINK_MTU",
                        pillar="mtu",
                        subject=f"{link.link_id}.{label}",
                        detail="effective PMTU exceeds minimum endpoint link MTU",
                        expected=f"<= {min_link_mtu}",
                        actual=str(pmtu),
                    )
                )
            elif pmtu < min_link_mtu:
                findings.append(
                    Finding(
                        code="MTU_PMTU_DROP_BLACKHOLE",
                        pillar="mtu",
                        subject=f"{link.link_id}.{label}",
                        detail="effective PMTU is clamped below endpoint link MTU",
                        expected=str(min_link_mtu),
                        actual=str(pmtu),
                    )
                )

        if (
            abs(link.effective_pmtu_ab - link.effective_pmtu_ba)
            > policy.max_peer_drift_bytes
        ):
            findings.append(
                Finding(
                    code="MTU_PMTU_ASYMMETRY",
                    pillar="mtu",
                    subject=link.link_id,
                    detail="forward and reverse effective PMTU disagree",
                    expected=f"|ab - ba| <= {policy.max_peer_drift_bytes}",
                    actual=f"{link.effective_pmtu_ab} vs {link.effective_pmtu_ba}",
                )
            )

        if not link.df_blackhole_probe_ab or not link.df_blackhole_probe_ba:
            findings.append(
                Finding(
                    code="MTU_DF_PROBE_BLACKHOLE",
                    pillar="mtu",
                    subject=link.link_id,
                    detail="DF-bit blackhole probe failed on one or both directions",
                    expected="ab=True,ba=True",
                    actual=f"ab={link.df_blackhole_probe_ab},ba={link.df_blackhole_probe_ba}",
                )
            )

        worst_hdr = (
            policy.ipv6_header_bytes
            + policy.tcp_header_bytes
            + policy.mptcp_opt_reserve_bytes
        )
        min_pmtu = min(link.effective_pmtu_ab, link.effective_pmtu_ba)
        derived_mss = min_pmtu - worst_hdr
        min_mss = policy.min_mss_for_tier(link.tier)
        if derived_mss < min_mss:
            findings.append(
                Finding(
                    code="MTU_MSS_TOO_SMALL",
                    pillar="mtu",
                    subject=link.link_id,
                    detail="derived worst-case MPTCP payload MSS is below safe minimum",
                    expected=f">= {min_mss}",
                    actual=str(derived_mss),
                )
            )
    return links_by_id


def _index_valid_exceptions(
    flow: MptcpFlowRecord,
    evaluated_at_epoch: int,
    findings: list[Finding],
    waived: list[WaivedException],
) -> tuple[dict[str, list[SubflowException]], list[SubflowException]]:
    sf_ids = {sf.subflow_id for sf in flow.subflows}
    valid_by_sf: dict[str, list[SubflowException]] = {}
    valid_flow_level: list[SubflowException] = []

    for exc in flow.exceptions:
        if exc.flow_id != flow.flow_id:
            findings.append(
                Finding(
                    code="SUBFLOW_EXCEPTION_FLOW_MISMATCH",
                    pillar="exclusion",
                    subject=f"{flow.flow_id}:{exc.exception_id}",
                    detail="exception flow_id does not match enclosing flow",
                    expected=flow.flow_id,
                    actual=exc.flow_id,
                )
            )
            continue
        if exc.subflow_id is not None and exc.subflow_id not in sf_ids:
            findings.append(
                Finding(
                    code="SUBFLOW_EXCEPTION_ORPHAN",
                    pillar="exclusion",
                    subject=f"{flow.flow_id}:{exc.exception_id}",
                    detail="exception references a non-existent subflow_id",
                    expected="existing subflow_id or null",
                    actual=exc.subflow_id,
                )
            )
            continue
        if not exc.approved:
            findings.append(
                Finding(
                    code="SUBFLOW_EXCEPTION_UNAPPROVED",
                    pillar="exclusion",
                    subject=f"{flow.flow_id}:{exc.exception_id}",
                    detail="exception is not approved",
                    expected="approved=True",
                    actual="approved=False",
                )
            )
            continue
        if (
            exc.expires_at_epoch is not None
            and exc.expires_at_epoch <= evaluated_at_epoch
        ):
            findings.append(
                Finding(
                    code="SUBFLOW_EXCEPTION_EXPIRED",
                    pillar="exclusion",
                    subject=f"{flow.flow_id}:{exc.exception_id}",
                    detail="exception has expired as of evaluated_at_epoch",
                    expected=f"> {evaluated_at_epoch}",
                    actual=str(exc.expires_at_epoch),
                )
            )
            continue
        if exc.subflow_id is None:
            valid_flow_level.append(exc)
        else:
            valid_by_sf.setdefault(exc.subflow_id, []).append(exc)
        waived.append(
            WaivedException(
                exception_id=exc.exception_id,
                flow_id=exc.flow_id,
                subflow_id=exc.subflow_id,
                reason_code=exc.reason_code,
                note=exc.note,
            )
        )
    return valid_by_sf, valid_flow_level


def _validate_flows(
    snapshot: ValidationSnapshot,
    links_by_id: Mapping[str, PeerLinkRecord],
    valid_rules: Sequence[ExclusionRule],
    findings: list[Finding],
    waived: list[WaivedException],
    *,
    require_doc_ips: bool,
) -> dict[str, MptcpFlowRecord]:
    flows_by_id: dict[str, MptcpFlowRecord] = {}
    for flow in snapshot.flows:
        flows_by_id[flow.flow_id] = flow
        valid_by_sf, valid_flow_excs = _index_valid_exceptions(
            flow, snapshot.evaluated_at_epoch, findings, waived
        )
        flow_has_deficit_waiver = any(
            exc.reason_code in ("asymmetric_hw", "maintenance_drain")
            for exc in valid_flow_excs
        )

        fwd_subflows: list[SubflowRecord] = []
        rev_subflows: list[SubflowRecord] = []
        seen_fwd_endpoints: dict[tuple[str, int], str] = {}
        seen_rev_endpoints: dict[tuple[str, int], str] = {}
        seen_fwd_addrs: dict[tuple[_IPAddr, str], str] = {}
        seen_rev_addrs: dict[tuple[_IPAddr, str], str] = {}
        seen_fwd_links: dict[str, str] = {}

        for sf in flow.subflows:
            subj = f"{flow.flow_id}:{sf.subflow_id}"
            link = links_by_id.get(sf.link_id)
            if link is None:
                findings.append(
                    Finding(
                        code="SUBFLOW_UNKNOWN_LINK",
                        pillar="symmetry",
                        subject=subj,
                        detail="subflow references an undeclared link_id",
                        expected="declared link_id",
                        actual=sf.link_id,
                    )
                )
            else:
                if not link.connects(sf.local_node, sf.remote_node):
                    findings.append(
                        Finding(
                            code="SUBFLOW_LINK_ENDPOINT_MISMATCH",
                            pillar="symmetry",
                            subject=subj,
                            detail="subflow nodes do not match declared peer link endpoints",
                            expected=f"{link.node_a}<->{link.node_b}",
                            actual=f"{sf.local_node}<->{sf.remote_node}",
                        )
                    )
                if sf.tier != link.tier:
                    findings.append(
                        Finding(
                            code="SUBFLOW_TIER_LINK_MISMATCH",
                            pillar="mtu",
                            subject=subj,
                            detail="subflow tier disagrees with underlying peer link tier",
                            expected=link.tier,
                            actual=sf.tier,
                        )
                    )
                expected_pmtu = min(
                    link.mtu_a,
                    link.mtu_b,
                    link.effective_pmtu_ab,
                    link.effective_pmtu_ba,
                )
                if sf.observed_mtu != expected_pmtu:
                    findings.append(
                        Finding(
                            code="SUBFLOW_MTU_LINK_DRIFT",
                            pillar="mtu",
                            subject=subj,
                            detail="subflow observed MTU disagrees with peer link effective PMTU",
                            expected=str(expected_pmtu),
                            actual=str(sf.observed_mtu),
                        )
                    )
                iface_mtu = link.endpoint_mtu_for(sf.local_node, sf.local_iface)
                if iface_mtu is None:
                    findings.append(
                        Finding(
                            code="SUBFLOW_IFACE_LINK_MISMATCH",
                            pillar="symmetry",
                            subject=subj,
                            detail="subflow local_iface does not match peer link interface",
                            expected=f"{link.node_a}:{link.iface_a}/{link.node_b}:{link.iface_b}",
                            actual=f"{sf.local_node}:{sf.local_iface}",
                        )
                    )
                remote_iface_mtu = link.endpoint_mtu_for(
                    sf.remote_node, sf.remote_iface
                )
                if remote_iface_mtu is None:
                    findings.append(
                        Finding(
                            code="SUBFLOW_IFACE_LINK_MISMATCH",
                            pillar="symmetry",
                            subject=subj,
                            detail="subflow remote_iface does not match peer link interface",
                            expected=f"{link.node_a}:{link.iface_a}/{link.node_b}:{link.iface_b}",
                            actual=f"{sf.remote_node}:{sf.remote_iface}",
                        )
                    )

            la = ipaddress.ip_address(sf.local_addr)
            ra = ipaddress.ip_address(sf.remote_addr)
            if la.version != ra.version:
                findings.append(
                    Finding(
                        code="SUBFLOW_AF_MISMATCH",
                        pillar="symmetry",
                        subject=subj,
                        detail="subflow mixes IPv4 and IPv6 addresses",
                        expected=f"IPv{la.version}",
                        actual=f"IPv{la.version}/IPv{ra.version}",
                    )
                )
            if require_doc_ips and (
                not is_documentation_ip(la) or not is_documentation_ip(ra)
            ):
                findings.append(
                    Finding(
                        code="NON_DOCUMENTATION_IP",
                        pillar="opsec",
                        subject=subj,
                        detail="subflow address is outside RFC 5737 / RFC 3849 ranges",
                        expected="RFC 5737 / RFC 3849 address",
                        actual=f"{sf.local_addr}->{sf.remote_addr}",
                    )
                )

            if (sf.role == "backup") != sf.backup_flag:
                findings.append(
                    Finding(
                        code="SUBFLOW_ROLE_FLAG_MISMATCH",
                        pillar="exclusion",
                        subject=subj,
                        detail="subflow backup role disagrees with backup_flag",
                        expected="role=backup iff backup_flag=True",
                        actual=f"role={sf.role},backup_flag={sf.backup_flag}",
                    )
                )

            sf_excs = valid_by_sf.get(sf.subflow_id, [])
            if sf.state in ("closed", "reset") and not sf_excs:
                findings.append(
                    Finding(
                        code="SUBFLOW_DEAD_STATE",
                        pillar="exclusion",
                        subject=subj,
                        detail="subflow is in a dead state without a valid exception",
                        expected="established or syn_sent",
                        actual=sf.state,
                    )
                )

            for rule in valid_rules:
                if not _rule_matches_subflow(rule, sf, link):
                    continue
                if rule.policy == "exclude":
                    can_waive = rule.allow_exception_override and any(
                        exc.reason_code == "link_exclusion" for exc in sf_excs
                    )
                    if not can_waive and sf.state != "closed":
                        findings.append(
                            Finding(
                                code="EXCLUSION_VIOLATION",
                                pillar="exclusion",
                                subject=subj,
                                detail=f"subflow violates hard exclusion rule {rule.rule_id}",
                                expected=f"not matching {rule.kind}:{rule.target}",
                                actual=f"{sf.local_node}:{sf.local_iface}->{sf.remote_node}:{sf.remote_iface}",
                            )
                        )
                elif rule.policy == "backup_only" and (
                    sf.role != "backup" or not sf.backup_flag
                ):
                    findings.append(
                        Finding(
                            code="EXCLUSION_BACKUP_ONLY_VIOLATION",
                            pillar="exclusion",
                            subject=subj,
                            detail=f"subflow matches backup_only rule {rule.rule_id} without backup role/flag",
                            expected="role=backup,backup_flag=True",
                            actual=f"role={sf.role},backup_flag={sf.backup_flag}",
                        )
                    )

            if sf.direction == "fwd":
                fwd_subflows.append(sf)
                if sf.local_node != flow.src_node or sf.remote_node != flow.dst_node:
                    findings.append(
                        Finding(
                            code="SUBFLOW_DIRECTION_NODE_MISMATCH",
                            pillar="symmetry",
                            subject=subj,
                            detail="forward subflow endpoints do not match flow src_node/dst_node",
                            expected=f"{flow.src_node}->{flow.dst_node}",
                            actual=f"{sf.local_node}->{sf.remote_node}",
                        )
                    )
                ep_key = (sf.local_node, sf.local_endpoint_id)
                if ep_key in seen_fwd_endpoints:
                    findings.append(
                        Finding(
                            code="SUBFLOW_ENDPOINT_COLLISION",
                            pillar="exclusion",
                            subject=subj,
                            detail="multiple forward subflows share the same local endpoint ID",
                            expected="unique (local_node, local_endpoint_id)",
                            actual=f"{sf.local_node}:{sf.local_endpoint_id} (dup {seen_fwd_endpoints[ep_key]})",
                        )
                    )
                else:
                    seen_fwd_endpoints[ep_key] = sf.subflow_id
                addr_key = (la, sf.local_iface)
                if addr_key in seen_fwd_addrs:
                    findings.append(
                        Finding(
                            code="SUBFLOW_ADDRESS_COLLISION",
                            pillar="exclusion",
                            subject=subj,
                            detail="multiple forward subflows share the same local address and iface",
                            expected="unique (local_addr, local_iface)",
                            actual=f"{sf.local_addr}@{sf.local_iface} (dup {seen_fwd_addrs[addr_key]})",
                        )
                    )
                else:
                    seen_fwd_addrs[addr_key] = sf.subflow_id
                if flow.require_disjoint_links:
                    if sf.link_id in seen_fwd_links:
                        findings.append(
                            Finding(
                                code="SUBFLOW_SHARED_LINK_COLLISION",
                                pillar="symmetry",
                                subject=subj,
                                detail="flow requires disjoint links but reuses link_id across subflows",
                                expected="unique link_id per forward subflow",
                                actual=f"{sf.link_id} (dup {seen_fwd_links[sf.link_id]})",
                            )
                        )
                    else:
                        seen_fwd_links[sf.link_id] = sf.subflow_id
            else:
                rev_subflows.append(sf)
                if sf.local_node != flow.dst_node or sf.remote_node != flow.src_node:
                    findings.append(
                        Finding(
                            code="SUBFLOW_DIRECTION_NODE_MISMATCH",
                            pillar="symmetry",
                            subject=subj,
                            detail="reverse subflow endpoints do not match flow dst_node/src_node",
                            expected=f"{flow.dst_node}->{flow.src_node}",
                            actual=f"{sf.local_node}->{sf.remote_node}",
                        )
                    )
                ep_key = (sf.local_node, sf.local_endpoint_id)
                if ep_key in seen_rev_endpoints:
                    findings.append(
                        Finding(
                            code="SUBFLOW_ENDPOINT_COLLISION",
                            pillar="exclusion",
                            subject=subj,
                            detail="multiple reverse subflows share the same local endpoint ID",
                            expected="unique (local_node, local_endpoint_id)",
                            actual=f"{sf.local_node}:{sf.local_endpoint_id} (dup {seen_rev_endpoints[ep_key]})",
                        )
                    )
                else:
                    seen_rev_endpoints[ep_key] = sf.subflow_id
                rev_addr_key = (la, sf.local_iface)
                if rev_addr_key in seen_rev_addrs:
                    findings.append(
                        Finding(
                            code="SUBFLOW_ADDRESS_COLLISION",
                            pillar="exclusion",
                            subject=subj,
                            detail="multiple reverse subflows share the same local address and iface",
                            expected="unique (local_addr, local_iface)",
                            actual=f"{sf.local_addr}@{sf.local_iface} (dup {seen_rev_addrs[rev_addr_key]})",
                        )
                    )
                else:
                    seen_rev_addrs[rev_addr_key] = sf.subflow_id

        usable_fwd = [sf for sf in fwd_subflows if sf.state == "established"]
        if len(usable_fwd) < flow.expected_min_subflows and not flow_has_deficit_waiver:
            findings.append(
                Finding(
                    code="SUBFLOW_COUNT_DEFICIT",
                    pillar="symmetry",
                    subject=flow.flow_id,
                    detail="established forward subflow count is below expected_min_subflows",
                    expected=f">= {flow.expected_min_subflows}",
                    actual=str(len(usable_fwd)),
                )
            )

        if flow.require_symmetric_pairs:
            _validate_flow_symmetry(flow.flow_id, fwd_subflows, rev_subflows, findings)
    return flows_by_id


def _validate_flow_symmetry(
    flow_id: str,
    fwd_subflows: Sequence[SubflowRecord],
    rev_subflows: Sequence[SubflowRecord],
    findings: list[Finding],
) -> None:
    rev_by_link: dict[str, list[SubflowRecord]] = {}
    for rev in rev_subflows:
        rev_by_link.setdefault(rev.link_id, []).append(rev)
    matched_rev_ids: set[str] = set()

    for fwd in fwd_subflows:
        subj = f"{flow_id}:{fwd.subflow_id}"
        candidates = [
            r
            for r in rev_by_link.get(fwd.link_id, [])
            if r.subflow_id not in matched_rev_ids
        ]
        if not candidates:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_MISSING_PEER",
                    pillar="symmetry",
                    subject=subj,
                    detail="forward subflow has no matching reverse subflow on the same link",
                    expected=f"reverse subflow on link {fwd.link_id}",
                    actual="none",
                )
            )
            continue
        # Match by mirrored endpoint IDs first, otherwise take first deterministic candidate.
        candidates.sort(
            key=lambda r: (
                0
                if (
                    r.local_endpoint_id == fwd.remote_endpoint_id
                    and r.remote_endpoint_id == fwd.local_endpoint_id
                )
                else 1,
                r.subflow_id,
            )
        )
        rev = candidates[0]
        matched_rev_ids.add(rev.subflow_id)

        fwd_local_ip = ipaddress.ip_address(fwd.local_addr)
        fwd_remote_ip = ipaddress.ip_address(fwd.remote_addr)
        rev_local_ip = ipaddress.ip_address(rev.local_addr)
        rev_remote_ip = ipaddress.ip_address(rev.remote_addr)
        if (
            rev.local_node != fwd.remote_node
            or rev.remote_node != fwd.local_node
            or rev_local_ip != fwd_remote_ip
            or rev_remote_ip != fwd_local_ip
            or rev.local_iface != fwd.remote_iface
            or rev.remote_iface != fwd.local_iface
            or rev.local_endpoint_id != fwd.remote_endpoint_id
            or rev.remote_endpoint_id != fwd.local_endpoint_id
        ):
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_ENDPOINT_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"reverse peer {rev.subflow_id} does not mirror forward tuple",
                    expected=(
                        f"{fwd.remote_node}:{fwd.remote_iface}:{fwd.remote_addr}"
                        f"(ep{fwd.remote_endpoint_id})->{fwd.local_node}:{fwd.local_iface}"
                        f":{fwd.local_addr}(ep{fwd.local_endpoint_id})"
                    ),
                    actual=(
                        f"{rev.local_node}:{rev.local_iface}:{rev.local_addr}"
                        f"(ep{rev.local_endpoint_id})->{rev.remote_node}:{rev.remote_iface}"
                        f":{rev.remote_addr}(ep{rev.remote_endpoint_id})"
                    ),
                )
            )
        if fwd.tier != rev.tier:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_TIER_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"tier disagrees with reverse peer {rev.subflow_id}",
                    expected=fwd.tier,
                    actual=rev.tier,
                )
            )
        if fwd.role != rev.role or fwd.backup_flag != rev.backup_flag:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_ROLE_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"role/backup flag disagrees with reverse peer {rev.subflow_id}",
                    expected=f"role={fwd.role},backup={fwd.backup_flag}",
                    actual=f"role={rev.role},backup={rev.backup_flag}",
                )
            )
        if fwd.signal != rev.signal or fwd.fullmesh != rev.fullmesh:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_FLAG_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"signal/fullmesh flags disagree with reverse peer {rev.subflow_id}",
                    expected=f"signal={fwd.signal},fullmesh={fwd.fullmesh}",
                    actual=f"signal={rev.signal},fullmesh={rev.fullmesh}",
                )
            )
        if fwd.state != rev.state:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_STATE_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"state disagrees with reverse peer {rev.subflow_id}",
                    expected=fwd.state,
                    actual=rev.state,
                )
            )
        if fwd.observed_mtu != rev.observed_mtu:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_MTU_MISMATCH",
                    pillar="symmetry",
                    subject=subj,
                    detail=f"observed MTU disagrees with reverse peer {rev.subflow_id}",
                    expected=str(fwd.observed_mtu),
                    actual=str(rev.observed_mtu),
                )
            )

    for rev in rev_subflows:
        if rev.subflow_id not in matched_rev_ids:
            findings.append(
                Finding(
                    code="SUBFLOW_ASYMMETRY_ORPHAN_PEER",
                    pillar="symmetry",
                    subject=f"{flow_id}:{rev.subflow_id}",
                    detail="reverse subflow has no matching forward subflow",
                    expected="paired forward subflow",
                    actual="orphan reverse subflow",
                )
            )


def _ensure_finite(value: float, ctx: str) -> float:
    if not math.isfinite(value):
        raise InvalidSnapshotError(f"{ctx}: overflow to non-finite value")
    return value


def _link_goodput_ceiling_mbps(
    link: PeerLinkRecord,
    ip_version: int,
    policy: MtuPolicy,
) -> float:
    eff_pmtu = min(
        link.mtu_a, link.mtu_b, link.effective_pmtu_ab, link.effective_pmtu_ba
    )
    if eff_pmtu <= 0:
        return 0.0
    ip_hdr = policy.ipv6_header_bytes if ip_version == 6 else policy.ipv4_header_bytes
    hdr = ip_hdr + policy.tcp_header_bytes + policy.mptcp_opt_reserve_bytes
    if eff_pmtu <= hdr:
        return 0.0
    return link.capacity_mbps * ((eff_pmtu - hdr) / eff_pmtu)


def _validate_failover_scenarios(
    snapshot: ValidationSnapshot,
    links_by_id: Mapping[str, PeerLinkRecord],
    flows_by_id: Mapping[str, MptcpFlowRecord],
    valid_rules: Sequence[ExclusionRule],
    findings: list[Finding],
) -> list[ScenarioBoundSummary]:
    bounds = snapshot.failover_bounds
    policy = snapshot.mtu_policy
    summaries: list[ScenarioBoundSummary] = []

    for sc in snapshot.failover_scenarios:
        flow = flows_by_id.get(sc.flow_id)
        if flow is None:
            findings.append(
                Finding(
                    code="FAILOVER_UNKNOWN_FLOW",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="failover scenario references undeclared flow_id",
                    expected="declared flow_id",
                    actual=sc.flow_id,
                )
            )
            continue

        flow_all_sfs_by_link: dict[str, list[SubflowRecord]] = {}
        flow_est_sfs_by_link: dict[str, list[SubflowRecord]] = {}
        flow_est_fwd_by_link: dict[str, list[SubflowRecord]] = {}
        for sf in flow.subflows:
            flow_all_sfs_by_link.setdefault(sf.link_id, []).append(sf)
            if sf.state != "established":
                continue
            flow_est_sfs_by_link.setdefault(sf.link_id, []).append(sf)
            if sf.direction == "fwd":
                flow_est_fwd_by_link.setdefault(sf.link_id, []).append(sf)

        role_priority: dict[SubflowRole, int] = {
            "primary": 0,
            "secondary": 1,
            "backup": 2,
        }
        flow_link_roles: dict[str, tuple[SubflowRole, int]] = {}
        for lid, est_fwd_sfs in flow_est_fwd_by_link.items():
            best_role = min(
                (sf.role for sf in est_fwd_sfs),
                key=lambda role: role_priority[role],
            )
            af = (
                6
                if any(
                    ipaddress.ip_address(sf.local_addr).version == 6
                    for sf in est_fwd_sfs
                )
                else 4
            )
            flow_link_roles[lid] = (best_role, af)

        faulted_links = set(sc.faulted_link_ids)
        faulted_nodes = set(sc.faulted_node_ids)

        if not faulted_links and not faulted_nodes:
            findings.append(
                Finding(
                    code="FAILOVER_NO_FAULT_INJECTED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="failover scenario declares neither faulted links nor faulted nodes",
                    expected=">= 1 faulted link or node",
                    actual="0 faulted links, 0 faulted nodes",
                )
            )
        if sc.fault_type == "node_isolation" and not faulted_nodes:
            findings.append(
                Finding(
                    code="FAILOVER_FAULT_TYPE_MISMATCH",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="node_isolation scenario must declare at least one faulted node",
                    expected=">= 1 faulted_node_id",
                    actual="0",
                )
            )

        for lid in sorted(faulted_links):
            if lid not in links_by_id:
                findings.append(
                    Finding(
                        code="FAILOVER_UNKNOWN_LINK",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="faulted_link_ids references undeclared link_id",
                        expected="declared link_id",
                        actual=lid,
                    )
                )
        for nid in sorted(faulted_nodes):
            if nid not in snapshot.nodes:
                findings.append(
                    Finding(
                        code="FAILOVER_UNKNOWN_NODE",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="faulted_node_ids references undeclared node",
                        expected="declared node",
                        actual=nid,
                    )
                )

        affected_flow_links: set[str] = set()
        affected_flow_nodes: set[str] = set()
        for lid in flow_link_roles:
            lk = links_by_id.get(lid)
            if lk is None:
                continue
            if lid in faulted_links:
                affected_flow_links.add(lid)
            if lk.node_a in faulted_nodes:
                affected_flow_links.add(lid)
                affected_flow_nodes.add(lk.node_a)
            if lk.node_b in faulted_nodes:
                affected_flow_links.add(lid)
                affected_flow_nodes.add(lk.node_b)

        if faulted_links or faulted_nodes:
            if not affected_flow_links:
                findings.append(
                    Finding(
                        code="FAILOVER_UNRELATED_FAULT",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail=(
                            "declared fault does not affect any established link "
                            "or endpoint carried by target flow"
                        ),
                        expected=f"fault affecting flow {sc.flow_id}",
                        actual=(
                            f"links={','.join(sorted(faulted_links)) or 'none'} "
                            f"nodes={','.join(sorted(faulted_nodes)) or 'none'}"
                        ),
                    )
                )
                if sc.fault_type != "node_isolation" and not faulted_links:
                    findings.append(
                        Finding(
                            code="FAILOVER_FAULT_TYPE_MISMATCH",
                            pillar="failover",
                            subject=sc.scenario_id,
                            detail=(
                                f"{sc.fault_type} scenario must specify at least one "
                                "faulted link or a faulted node affecting a flow link"
                            ),
                            expected=">= 1 faulted link or affected flow link",
                            actual="0",
                        )
                    )
            if (
                sc.fault_type == "node_isolation"
                and faulted_nodes
                and not affected_flow_nodes
            ):
                findings.append(
                    Finding(
                        code="FAILOVER_FAULT_TYPE_MISMATCH",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail=(
                            "node_isolation faulted_node_ids do not affect any "
                            "established link endpoint of target flow"
                        ),
                        expected=f"faulted node carrying flow {sc.flow_id}",
                        actual=",".join(sorted(faulted_nodes)),
                    )
                )

        baseline_raw = 0.0
        for lid in flow_link_roles:
            lk = links_by_id.get(lid)
            if lk is not None and lk.up:
                baseline_raw += lk.capacity_mbps
        baseline_raw = _ensure_finite(
            baseline_raw,
            f"failover_scenarios[{sc.scenario_id}].baseline_raw_capacity_mbps",
        )
        baseline_upper = _ensure_finite(
            baseline_raw * bounds.max_throughput_overshoot_ratio,
            f"failover_scenarios[{sc.scenario_id}].baseline_upper_bound_mbps",
        )

        if sc.baseline_mbps > baseline_upper:
            findings.append(
                Finding(
                    code="FAILOVER_BASELINE_EXCEEDS_CAPACITY",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="baseline throughput exceeds physical capacity of flow links",
                    expected=f"<= {baseline_upper:.3f} Mbps",
                    actual=f"{sc.baseline_mbps:.3f} Mbps",
                )
            )

        eligible_survivors: dict[str, tuple[PeerLinkRecord, SubflowRole, int]] = {}
        for lid, (role, af) in sorted(flow_link_roles.items()):
            lk = links_by_id.get(lid)
            if lk is None or not lk.up:
                continue
            if lid in faulted_links:
                continue
            if lk.node_a in faulted_nodes or lk.node_b in faulted_nodes:
                continue
            if _is_link_hard_excluded(
                lk, flow_est_sfs_by_link.get(lid, ()), valid_rules
            ):
                continue
            eligible_survivors[lid] = (lk, role, af)

        active_set = set(sc.active_survivor_link_ids)
        for lid in sorted(active_set):
            lk = links_by_id.get(lid)
            if lk is None:
                findings.append(
                    Finding(
                        code="FAILOVER_UNKNOWN_LINK",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="active_survivor_link_ids references undeclared link_id",
                        expected="declared link_id",
                        actual=lid,
                    )
                )
                continue
            if (
                lid in faulted_links
                or lk.node_a in faulted_nodes
                or lk.node_b in faulted_nodes
            ):
                findings.append(
                    Finding(
                        code="FAILOVER_FAULTED_LINK_ACTIVE",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="faulted link or node remains active in survivor set",
                        expected="excluded from active survivors",
                        actual=lid,
                    )
                )
                continue
            est_sfs = flow_est_sfs_by_link.get(lid)
            link_sfs: Sequence[SubflowRecord] = (
                est_sfs if est_sfs else (flow_all_sfs_by_link.get(lid) or ())
            )
            if _is_link_hard_excluded(lk, link_sfs, valid_rules):
                findings.append(
                    Finding(
                        code="FAILOVER_EXCLUDED_LINK_ACTIVE",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="hard-excluded link became active during failover",
                        expected="not active",
                        actual=lid,
                    )
                )
                continue
            if lid not in eligible_survivors:
                findings.append(
                    Finding(
                        code="FAILOVER_UNDECLARED_SURVIVOR",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="active survivor link is not an eligible up link of the flow",
                        expected="member of flow eligible survivors",
                        actual=lid,
                    )
                )

        if sc.blackhole_duration_ms > sc.convergence_ms:
            findings.append(
                Finding(
                    code="FAILOVER_CONVERGENCE_INCONSISTENT",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="blackhole_duration_ms exceeds reported convergence_ms",
                    expected=f"<= {sc.convergence_ms:.3f} ms",
                    actual=f"{sc.blackhole_duration_ms:.3f} ms",
                )
            )
        if sc.convergence_ms > bounds.max_convergence_ms:
            findings.append(
                Finding(
                    code="FAILOVER_CONVERGENCE_EXCEEDED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="failover convergence duration exceeded bound",
                    expected=f"<= {bounds.max_convergence_ms:.3f} ms",
                    actual=f"{sc.convergence_ms:.3f} ms",
                )
            )
        if sc.blackhole_duration_ms > bounds.max_blackhole_ms:
            findings.append(
                Finding(
                    code="FAILOVER_BLACKHOLE_DURATION_EXCEEDED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="blackhole outage duration exceeded bound",
                    expected=f"<= {bounds.max_blackhole_ms:.3f} ms",
                    actual=f"{sc.blackhole_duration_ms:.3f} ms",
                )
            )
        if sc.packet_loss_ratio > bounds.max_packet_loss_ratio:
            findings.append(
                Finding(
                    code="FAILOVER_LOSS_EXCEEDED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="packet loss ratio during failover exceeded bound",
                    expected=f"<= {bounds.max_packet_loss_ratio:.6f}",
                    actual=f"{sc.packet_loss_ratio:.6f}",
                )
            )
        if sc.retransmit_ratio > bounds.max_retransmit_ratio:
            findings.append(
                Finding(
                    code="FAILOVER_RETRANSMIT_EXCEEDED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="retransmit ratio during failover exceeded bound",
                    expected=f"<= {bounds.max_retransmit_ratio:.6f}",
                    actual=f"{sc.retransmit_ratio:.6f}",
                )
            )
        if sc.socket_resets > bounds.max_socket_resets:
            findings.append(
                Finding(
                    code="FAILOVER_SOCKET_RESETS",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="socket resets occurred during failover",
                    expected=f"<= {bounds.max_socket_resets}",
                    actual=str(sc.socket_resets),
                )
            )
        if sc.bytes_dropped_pmtu_blackhole > 0:
            findings.append(
                Finding(
                    code="FAILOVER_PMTU_BLACKHOLE_DROPS",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="silent PMTU blackhole packet drops detected during failover",
                    expected="0",
                    actual=str(sc.bytes_dropped_pmtu_blackhole),
                )
            )

        if not eligible_survivors:
            findings.append(
                Finding(
                    code="FAILOVER_NO_SURVIVOR",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="no eligible surviving link remains after injected fault",
                    expected=">= 1 eligible surviving link",
                    actual="0",
                )
            )
            if sc.measured_failover_mbps > 0.0:
                findings.append(
                    Finding(
                        code="FAILOVER_THROUGHPUT_ABOVE_BOUND",
                        pillar="failover",
                        subject=sc.scenario_id,
                        detail="non-zero throughput claimed with zero eligible survivors",
                        expected="<= 0.000 Mbps",
                        actual=f"{sc.measured_failover_mbps:.3f} Mbps",
                    )
                )
            summaries.append(
                ScenarioBoundSummary(
                    scenario_id=sc.scenario_id,
                    flow_id=sc.flow_id,
                    eligible_survivor_links=(),
                    baseline_raw_capacity_mbps=baseline_raw,
                    survivor_raw_capacity_mbps=0.0,
                    survivor_goodput_ceiling_mbps=0.0,
                    expected_lower_bound_mbps=0.0,
                    expected_upper_bound_mbps=0.0,
                    measured_failover_mbps=sc.measured_failover_mbps,
                )
            )
            continue

        non_backup_survivors = [
            lid for lid, (_, role, _) in eligible_survivors.items() if role != "backup"
        ]
        if not non_backup_survivors and not sc.fallback_engaged:
            findings.append(
                Finding(
                    code="FAILOVER_BACKUP_NOT_ENGAGED",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="only backup links survive but fallback_engaged is False",
                    expected="fallback_engaged=True",
                    actual="fallback_engaged=False",
                )
            )

        # Standby backup links stay idle when non-backup paths survive and fallback is not engaged.
        capacity_survivors = (
            eligible_survivors
            if (sc.fallback_engaged or not non_backup_survivors)
            else {
                lid: entry
                for lid, entry in eligible_survivors.items()
                if entry[1] != "backup"
            }
        )
        survivor_raw = _ensure_finite(
            sum(lk.capacity_mbps for lk, _, _ in capacity_survivors.values()),
            f"failover_scenarios[{sc.scenario_id}].survivor_raw_capacity_mbps",
        )
        survivor_goodput = _ensure_finite(
            sum(
                _link_goodput_ceiling_mbps(lk, af, policy)
                for lk, _, af in capacity_survivors.values()
            ),
            f"failover_scenarios[{sc.scenario_id}].survivor_goodput_ceiling_mbps",
        )
        # Bound lower expectation by baseline when the app itself was baseline-limited.
        effective_ceiling = (
            min(survivor_goodput, sc.baseline_mbps)
            if sc.baseline_mbps > 0.0
            else survivor_goodput
        )
        expected_lower = _ensure_finite(
            effective_ceiling * bounds.min_survivor_retention_ratio,
            f"failover_scenarios[{sc.scenario_id}].expected_lower_bound_mbps",
        )
        expected_upper = _ensure_finite(
            survivor_raw * bounds.max_throughput_overshoot_ratio,
            f"failover_scenarios[{sc.scenario_id}].expected_upper_bound_mbps",
        )

        active_raw = _ensure_finite(
            sum(
                capacity_survivors[lid][0].capacity_mbps
                for lid in active_set
                if lid in capacity_survivors
            ),
            f"failover_scenarios[{sc.scenario_id}].active_survivor_capacity_mbps",
        )
        active_upper = _ensure_finite(
            active_raw * bounds.max_throughput_overshoot_ratio,
            f"failover_scenarios[{sc.scenario_id}].active_upper_bound_mbps",
        )

        summaries.append(
            ScenarioBoundSummary(
                scenario_id=sc.scenario_id,
                flow_id=sc.flow_id,
                eligible_survivor_links=tuple(sorted(eligible_survivors)),
                baseline_raw_capacity_mbps=baseline_raw,
                survivor_raw_capacity_mbps=survivor_raw,
                survivor_goodput_ceiling_mbps=survivor_goodput,
                expected_lower_bound_mbps=expected_lower,
                expected_upper_bound_mbps=expected_upper,
                measured_failover_mbps=sc.measured_failover_mbps,
            )
        )

        if sc.measured_failover_mbps < bounds.min_abs_throughput_mbps:
            findings.append(
                Finding(
                    code="FAILOVER_THROUGHPUT_BELOW_FLOOR",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="post-failover throughput fell below absolute floor",
                    expected=f">= {bounds.min_abs_throughput_mbps:.3f} Mbps",
                    actual=f"{sc.measured_failover_mbps:.3f} Mbps",
                )
            )
        if sc.measured_failover_mbps < expected_lower:
            findings.append(
                Finding(
                    code="FAILOVER_THROUGHPUT_BELOW_BOUND",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="post-failover throughput fell below deterministic retention bound",
                    expected=f">= {expected_lower:.3f} Mbps",
                    actual=f"{sc.measured_failover_mbps:.3f} Mbps",
                )
            )
        if sc.measured_failover_mbps > expected_upper:
            findings.append(
                Finding(
                    code="FAILOVER_THROUGHPUT_ABOVE_BOUND",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="post-failover throughput exceeds surviving physical capacity",
                    expected=f"<= {expected_upper:.3f} Mbps",
                    actual=f"{sc.measured_failover_mbps:.3f} Mbps",
                )
            )
        elif sc.measured_failover_mbps > active_upper:
            findings.append(
                Finding(
                    code="FAILOVER_THROUGHPUT_ABOVE_ACTIVE_BOUND",
                    pillar="failover",
                    subject=sc.scenario_id,
                    detail="post-failover throughput exceeds declared active survivor links",
                    expected=f"<= {active_upper:.3f} Mbps",
                    actual=f"{sc.measured_failover_mbps:.3f} Mbps",
                )
            )
    return summaries


def validate_snapshot(
    snapshot: ValidationSnapshot,
    *,
    require_doc_ips: bool = False,
) -> ValidationReport:
    """Validate all four MPTCP invariants offline and return a deterministic report."""
    findings: list[Finding] = []
    waived: list[WaivedException] = []

    if not snapshot.links:
        findings.append(
            Finding(
                code="EMPTY_TOPOLOGY",
                pillar="topology",
                subject=snapshot.snapshot_id,
                detail="snapshot declares no links to validate",
                expected=">= 1 declared link",
                actual="0",
            )
        )

    valid_rules = _validate_exclusions_schema(
        snapshot, findings, require_doc_ips=require_doc_ips
    )
    links_by_id = _validate_links_mtu(snapshot, findings)
    flows_by_id = _validate_flows(
        snapshot,
        links_by_id,
        valid_rules,
        findings,
        waived,
        require_doc_ips=require_doc_ips,
    )
    summaries = _validate_failover_scenarios(
        snapshot, links_by_id, flows_by_id, valid_rules, findings
    )

    ordered_findings = tuple(
        sorted(findings, key=lambda f: (f.pillar, f.code, f.subject, f.detail))
    )
    ordered_waived = tuple(sorted(waived, key=lambda w: (w.flow_id, w.exception_id)))
    ordered_summaries = tuple(
        sorted(summaries, key=lambda s: (s.flow_id, s.scenario_id))
    )
    ok = len(ordered_findings) == 0
    outcome = "FOUND NONE" if ok else f"FOUND {len(ordered_findings)}"
    return ValidationReport(
        schema_version=SCHEMA_VERSION,
        snapshot_id=snapshot.snapshot_id,
        evaluated_at_epoch=snapshot.evaluated_at_epoch,
        ok=ok,
        outcome=outcome,
        findings=ordered_findings,
        waived_exceptions=ordered_waived,
        failover_summaries=ordered_summaries,
    )


def build_synthetic_snapshot_dict() -> dict[str, Any]:
    """Return a clean pure-synthetic RFC 5737 fixture spanning all four pillars."""
    return {
        "schema_version": SCHEMA_VERSION,
        "snapshot_id": "synthetic-ring-01",
        "evaluated_at_epoch": 1766669375,
        "nodes": [f"node-0{i}" for i in range(1, 9)],
        "mtu_policy": {
            "standard_mtu": 1500,
            "jumbo_mtu": 9000,
            "usbc_superjumbo_mtu": 16384,
            "max_peer_drift_bytes": 0,
            "min_valid_mtu": 1280,
            "max_valid_mtu": 65535,
        },
        "failover_bounds": {
            "max_convergence_ms": 150.0,
            "max_blackhole_ms": 150.0,
            "min_survivor_retention_ratio": 0.90,
            "max_throughput_overshoot_ratio": 1.05,
            "min_abs_throughput_mbps": 100.0,
            "max_packet_loss_ratio": 0.001,
            "max_retransmit_ratio": 0.05,
            "max_socket_resets": 0,
        },
        "links": [
            {
                "link_id": "usbc-01-02",
                "tier": "usbc_superjumbo",
                "node_a": "node-01",
                "iface_a": "usb0",
                "mtu_a": 16384,
                "node_b": "node-02",
                "iface_b": "usb0",
                "mtu_b": 16384,
                "effective_pmtu_ab": 16384,
                "effective_pmtu_ba": 16384,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 10000.0,
                "rtt_ms": 0.15,
                "up": True,
            },
            {
                "link_id": "jumbo-01-02",
                "tier": "jumbo",
                "node_a": "node-01",
                "iface_a": "eth1",
                "mtu_a": 9000,
                "node_b": "node-02",
                "iface_b": "eth1",
                "mtu_b": 9000,
                "effective_pmtu_ab": 9000,
                "effective_pmtu_ba": 9000,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.40,
                "up": True,
            },
            {
                "link_id": "std-03-04",
                "tier": "standard",
                "node_a": "node-03",
                "iface_a": "eth0",
                "mtu_a": 1500,
                "node_b": "node-04",
                "iface_b": "eth0",
                "mtu_b": 1500,
                "effective_pmtu_ab": 1500,
                "effective_pmtu_ba": 1500,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.35,
                "up": True,
            },
            {
                "link_id": "chord-03-04",
                "tier": "jumbo",
                "node_a": "node-03",
                "iface_a": "eth2",
                "mtu_a": 9000,
                "node_b": "node-04",
                "iface_b": "eth2",
                "mtu_b": 9000,
                "effective_pmtu_ab": 9000,
                "effective_pmtu_ba": 9000,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.50,
                "up": True,
            },
            {
                "link_id": "maint-07-08",
                "tier": "standard",
                "node_a": "node-07",
                "iface_a": "eth9",
                "mtu_a": 1500,
                "node_b": "node-08",
                "iface_b": "eth9",
                "mtu_b": 1500,
                "effective_pmtu_ab": 1500,
                "effective_pmtu_ba": 1500,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.55,
                "up": True,
            },
        ],
        "exclusions": [
            {
                "rule_id": "excl-node-08",
                "kind": "node",
                "target": "node-08",
                "policy": "exclude",
                "reason": "maintenance quarantine",
                "allow_exception_override": False,
            },
            {
                "rule_id": "excl-iface-eth9",
                "kind": "iface",
                "target": "eth9",
                "policy": "exclude",
                "reason": "isolated staging interface",
                "allow_exception_override": False,
            },
            {
                "rule_id": "excl-mgmt-prefix",
                "kind": "prefix",
                "target": "192.0.2.240/28",
                "policy": "exclude",
                "reason": "out-of-band management range",
                "allow_exception_override": False,
            },
            {
                "rule_id": "bkup-chord-03-04",
                "kind": "link",
                "target": "node-03:node-04",
                "policy": "backup_only",
                "reason": "reserve eth2 backup chord unless primary fails",
                "allow_exception_override": False,
            },
        ],
        "flows": [
            {
                "flow_id": "flow-01-02",
                "src_node": "node-01",
                "dst_node": "node-02",
                "scheduler": "usbc_blest",
                "expected_min_subflows": 2,
                "require_symmetric_pairs": True,
                "require_disjoint_links": True,
                "subflows": [
                    {
                        "subflow_id": "sf-usbc-fwd",
                        "direction": "fwd",
                        "local_node": "node-01",
                        "remote_node": "node-02",
                        "local_addr": "198.51.100.1",
                        "remote_addr": "198.51.100.2",
                        "local_iface": "usb0",
                        "remote_iface": "usb0",
                        "link_id": "usbc-01-02",
                        "tier": "usbc_superjumbo",
                        "role": "primary",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 16384,
                    },
                    {
                        "subflow_id": "sf-usbc-rev",
                        "direction": "rev",
                        "local_node": "node-02",
                        "remote_node": "node-01",
                        "local_addr": "198.51.100.2",
                        "remote_addr": "198.51.100.1",
                        "local_iface": "usb0",
                        "remote_iface": "usb0",
                        "link_id": "usbc-01-02",
                        "tier": "usbc_superjumbo",
                        "role": "primary",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 16384,
                    },
                    {
                        "subflow_id": "sf-jumbo-fwd",
                        "direction": "fwd",
                        "local_node": "node-01",
                        "remote_node": "node-02",
                        "local_addr": "203.0.113.1",
                        "remote_addr": "203.0.113.2",
                        "local_iface": "eth1",
                        "remote_iface": "eth1",
                        "link_id": "jumbo-01-02",
                        "tier": "jumbo",
                        "role": "secondary",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 9000,
                    },
                    {
                        "subflow_id": "sf-jumbo-rev",
                        "direction": "rev",
                        "local_node": "node-02",
                        "remote_node": "node-01",
                        "local_addr": "203.0.113.2",
                        "remote_addr": "203.0.113.1",
                        "local_iface": "eth1",
                        "remote_iface": "eth1",
                        "link_id": "jumbo-01-02",
                        "tier": "jumbo",
                        "role": "secondary",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 9000,
                    },
                ],
                "exceptions": [],
            },
            {
                "flow_id": "flow-03-04",
                "src_node": "node-03",
                "dst_node": "node-04",
                "scheduler": "usbc_blest",
                "expected_min_subflows": 2,
                "require_symmetric_pairs": True,
                "require_disjoint_links": True,
                "subflows": [
                    {
                        "subflow_id": "sf-std-fwd",
                        "direction": "fwd",
                        "local_node": "node-03",
                        "remote_node": "node-04",
                        "local_addr": "192.0.2.11",
                        "remote_addr": "192.0.2.12",
                        "local_iface": "eth0",
                        "remote_iface": "eth0",
                        "link_id": "std-03-04",
                        "tier": "standard",
                        "role": "backup",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-std-rev",
                        "direction": "rev",
                        "local_node": "node-04",
                        "remote_node": "node-03",
                        "local_addr": "192.0.2.12",
                        "remote_addr": "192.0.2.11",
                        "local_iface": "eth0",
                        "remote_iface": "eth0",
                        "link_id": "std-03-04",
                        "tier": "standard",
                        "role": "backup",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-chord-fwd",
                        "direction": "fwd",
                        "local_node": "node-03",
                        "remote_node": "node-04",
                        "local_addr": "203.0.113.11",
                        "remote_addr": "203.0.113.12",
                        "local_iface": "eth2",
                        "remote_iface": "eth2",
                        "link_id": "chord-03-04",
                        "tier": "jumbo",
                        "role": "backup",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 9000,
                    },
                    {
                        "subflow_id": "sf-chord-rev",
                        "direction": "rev",
                        "local_node": "node-04",
                        "remote_node": "node-03",
                        "local_addr": "203.0.113.12",
                        "remote_addr": "203.0.113.11",
                        "local_iface": "eth2",
                        "remote_iface": "eth2",
                        "link_id": "chord-03-04",
                        "tier": "jumbo",
                        "role": "backup",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 9000,
                    },
                ],
                "exceptions": [
                    {
                        "exception_id": "exc-backup-drill",
                        "flow_id": "flow-03-04",
                        "subflow_id": "sf-chord-fwd",
                        "reason_code": "asymmetric_hw",
                        "expires_at_epoch": 1766755775,
                        "approved": True,
                        "note": "approved synthetic dual-backup drill",
                    }
                ],
            },
        ],
        "failover_scenarios": [
            {
                "scenario_id": "fo-usbc-blackhole",
                "flow_id": "flow-01-02",
                "fault_type": "link_blackhole",
                "faulted_link_ids": ["usbc-01-02"],
                "faulted_node_ids": [],
                "baseline_mbps": 10800.0,
                "measured_failover_mbps": 960.0,
                "convergence_ms": 42.5,
                "blackhole_duration_ms": 38.0,
                "packet_loss_ratio": 0.0002,
                "retransmit_ratio": 0.008,
                "socket_resets": 0,
                "active_survivor_link_ids": ["jumbo-01-02"],
                "bytes_dropped_pmtu_blackhole": 0,
                "fallback_engaged": True,
            },
            {
                "scenario_id": "fo-std-blackhole-to-backup",
                "flow_id": "flow-03-04",
                "fault_type": "peer_iface_down",
                "faulted_link_ids": ["std-03-04"],
                "faulted_node_ids": [],
                "baseline_mbps": 950.0,
                "measured_failover_mbps": 935.0,
                "convergence_ms": 65.0,
                "blackhole_duration_ms": 60.0,
                "packet_loss_ratio": 0.0004,
                "retransmit_ratio": 0.012,
                "socket_resets": 0,
                "active_survivor_link_ids": ["chord-03-04"],
                "bytes_dropped_pmtu_blackhole": 0,
                "fallback_engaged": True,
            },
        ],
    }


def run_self_test() -> list[str]:
    """Verify positive control and negative controls for all four pillars."""
    failures: list[str] = []

    base_raw = build_synthetic_snapshot_dict()
    base_report = validate_snapshot(parse_snapshot(base_raw), require_doc_ips=True)
    if not base_report.ok:
        failures.append(
            f"positive control failed: {[f.code for f in base_report.findings]}"
        )

    # 1. Exclusion violation negative control
    excl_raw = copy.deepcopy(base_raw)
    excl_raw["flows"][0]["subflows"][0]["local_addr"] = "192.0.2.241"
    excl_report = validate_snapshot(parse_snapshot(excl_raw), require_doc_ips=True)
    if "EXCLUSION_VIOLATION" not in {f.code for f in excl_report.findings}:
        failures.append("negative control failed: EXCLUSION_VIOLATION not detected")

    # 2. Subflow asymmetry negative control
    sym_raw = copy.deepcopy(base_raw)
    sym_raw["flows"][0]["subflows"][1]["observed_mtu"] = 9000
    sym_report = validate_snapshot(parse_snapshot(sym_raw), require_doc_ips=True)
    if "SUBFLOW_ASYMMETRY_MTU_MISMATCH" not in {f.code for f in sym_report.findings}:
        failures.append(
            "negative control failed: SUBFLOW_ASYMMETRY_MTU_MISMATCH not detected"
        )

    # 3. Peer MTU drift negative control
    mtu_raw = copy.deepcopy(base_raw)
    mtu_raw["links"][1]["mtu_b"] = 1500
    mtu_report = validate_snapshot(parse_snapshot(mtu_raw), require_doc_ips=True)
    if "MTU_PEER_DRIFT" not in {f.code for f in mtu_report.findings}:
        failures.append("negative control failed: MTU_PEER_DRIFT not detected")

    # 4. Blackhole failover throughput stall negative control
    fo_raw = copy.deepcopy(base_raw)
    fo_raw["failover_scenarios"][0]["measured_failover_mbps"] = 2.0
    fo_report = validate_snapshot(parse_snapshot(fo_raw), require_doc_ips=True)
    fo_codes = {f.code for f in fo_report.findings}
    if "FAILOVER_THROUGHPUT_BELOW_BOUND" not in fo_codes:
        failures.append(
            "negative control failed: FAILOVER_THROUGHPUT_BELOW_BOUND not detected"
        )

    # 5. Silent PMTU drop negative control
    pmtu_raw = copy.deepcopy(base_raw)
    pmtu_raw["links"][0]["df_blackhole_probe_ab"] = False
    pmtu_raw["failover_scenarios"][0]["bytes_dropped_pmtu_blackhole"] = 4096
    pmtu_report = validate_snapshot(parse_snapshot(pmtu_raw), require_doc_ips=True)
    pmtu_codes = {f.code for f in pmtu_report.findings}
    if not {"MTU_DF_PROBE_BLACKHOLE", "FAILOVER_PMTU_BLACKHOLE_DROPS"}.issubset(
        pmtu_codes
    ):
        failures.append("negative control failed: PMTU blackhole checks not detected")

    # 6. Expired exception negative control
    exp_raw = copy.deepcopy(base_raw)
    exp_raw["flows"][1]["exceptions"][0]["expires_at_epoch"] = exp_raw[
        "evaluated_at_epoch"
    ]
    exp_report = validate_snapshot(parse_snapshot(exp_raw), require_doc_ips=True)
    if "SUBFLOW_EXCEPTION_EXPIRED" not in {f.code for f in exp_report.findings}:
        failures.append(
            "negative control failed: SUBFLOW_EXCEPTION_EXPIRED not detected"
        )

    # 7. Fault-free failover scenario negative control
    nofault_raw = copy.deepcopy(base_raw)
    nofault_raw["failover_scenarios"][0]["faulted_link_ids"] = []
    nofault_raw["failover_scenarios"][0]["faulted_node_ids"] = []
    try:
        parse_snapshot(nofault_raw)
        failures.append("negative control failed: fault-free scenario accepted")
    except InvalidSnapshotError:
        pass

    # 8. Unrelated failover fault negative control
    unrel_raw = copy.deepcopy(base_raw)
    unrel_raw["failover_scenarios"][0]["faulted_link_ids"] = ["std-03-04"]
    unrel_raw["failover_scenarios"][0]["faulted_node_ids"] = []
    unrel_report = validate_snapshot(parse_snapshot(unrel_raw), require_doc_ips=True)
    if "FAILOVER_UNRELATED_FAULT" not in {f.code for f in unrel_report.findings}:
        failures.append(
            "negative control failed: FAILOVER_UNRELATED_FAULT not detected"
        )

    # 9. node_isolation without faulted_node_ids negative control
    iso_raw = copy.deepcopy(base_raw)
    iso_raw["failover_scenarios"][0]["fault_type"] = "node_isolation"
    iso_raw["failover_scenarios"][0]["faulted_node_ids"] = []
    try:
        parse_snapshot(iso_raw)
        failures.append(
            "negative control failed: node_isolation without faulted node accepted"
        )
    except InvalidSnapshotError:
        pass

    # 10. Empty topology snapshot negative control
    empty_raw = copy.deepcopy(base_raw)
    empty_raw["links"] = []
    empty_raw["flows"] = []
    empty_raw["exclusions"] = []
    empty_raw["failover_scenarios"] = []
    try:
        parse_snapshot(empty_raw)
        failures.append("negative control failed: empty topology snapshot accepted")
    except InvalidSnapshotError:
        pass

    return failures


def _format_text(report: ValidationReport) -> str:
    lines = [
        f"snapshot={report.snapshot_id} ok={report.ok} outcome={report.outcome}",
    ]
    for f in report.findings:
        lines.append(
            f"  [{f.pillar}] {f.code} {f.subject}: {f.detail} "
            f"(expected={f.expected}, actual={f.actual})"
        )
    for w in report.waived_exceptions:
        lines.append(
            f"  [waived] {w.flow_id}:{w.exception_id} subflow={w.subflow_id} "
            f"reason={w.reason_code}"
        )
    for s in report.failover_summaries:
        lines.append(
            f"  [failover] {s.scenario_id}: survivors={','.join(s.eligible_survivor_links) or 'none'} "
            f"measured={s.measured_failover_mbps:.3f} "
            f"bounds=[{s.expected_lower_bound_mbps:.3f}, {s.expected_upper_bound_mbps:.3f}] Mbps"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Offline MPTCP subflow exception, P2P MTU drift, and blackhole "
            "failover validator (never mutates live network state)."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--snapshot",
        help="path to snapshot JSON file (or '-' for stdin)",
    )
    mode.add_argument(
        "--synthetic-demo",
        action="store_true",
        help="validate the built-in RFC 5737 synthetic snapshot",
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="run built-in positive and negative control self-tests",
    )
    parser.add_argument(
        "--require-doc-ips",
        action="store_true",
        help="fail if any address or exclusion prefix is outside RFC 5737 / RFC 3849",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return RC_PASS if code in (0, None) else RC_USAGE

    if args.self_test:
        failures = run_self_test()
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ok": not failures,
                        "outcome": "FOUND NONE"
                        if not failures
                        else f"FOUND {len(failures)}",
                        "failures": failures,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        elif failures:
            for item in failures:
                print(f"FAIL: {item}", file=sys.stderr)
        else:
            print("self-test: OK (positive and negative controls passed)")
        return RC_PASS if not failures else RC_FAIL

    if args.snapshot is None and not args.synthetic_demo:
        parser.print_usage(sys.stderr)
        return RC_USAGE

    try:
        if args.synthetic_demo:
            snapshot = parse_snapshot(build_synthetic_snapshot_dict())
        elif args.snapshot == "-":
            snapshot = load_snapshot_json(sys.stdin.read())
        else:
            snapshot = load_snapshot_json(
                Path(args.snapshot).read_text(encoding="utf-8")
            )
        report = validate_snapshot(snapshot, require_doc_ips=bool(args.require_doc_ips))
    except (OSError, UnicodeDecodeError, InvalidSnapshotError) as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "ok": False,
                        "outcome": "COULD NOT LOOK",
                        "error": str(exc),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(f"COULD NOT LOOK: {exc}", file=sys.stderr)
        return RC_COULD_NOT_LOOK

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(_format_text(report))
    return RC_PASS if report.ok else RC_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
