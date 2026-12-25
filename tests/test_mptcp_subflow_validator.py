# SPDX-License-Identifier: GPL-2.0-only
"""Unit and adversarial tests for tools/mptcp_subflow_validator.py.

All fixtures use pure synthetic RFC 5737 / RFC 3849 documentation addresses and
node-01..node-08 identifiers. Zero live network calls or kernel mutations.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import ipaddress
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools"
SCRIPT_PATH = TOOLS_DIR / "mptcp_subflow_validator.py"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import mptcp_subflow_validator as val


def _base() -> dict[str, Any]:
    return val.build_synthetic_snapshot_dict()


def _codes(raw: dict[str, Any], *, require_doc_ips: bool = True) -> set[str]:
    report = val.validate_snapshot(
        val.parse_snapshot(raw), require_doc_ips=require_doc_ips
    )
    return {f.code for f in report.findings}


def _run_cli(
    *args: str, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# Module purity, determinism, positive control, and CLI contract
# ---------------------------------------------------------------------------


def test_stdlib_only_no_network_no_subprocess_no_assert() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH))
    imported: set[str] = set()
    forbidden_modules = {
        "subprocess",
        "socket",
        "urllib",
        "http",
        "ssl",
        "ctypes",
        "shutil",
    }
    asserts: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Assert):
            asserts.append(node.lineno)
    assert imported - sys.stdlib_module_names == set()
    assert imported & forbidden_modules == set()
    assert asserts == [], (
        "runtime validator must not rely on assert (breaks under python3 -O)"
    )


def test_positive_control_and_byte_identical_determinism() -> None:
    raw = _base()
    rep1 = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)
    rep2 = val.validate_snapshot(
        val.parse_snapshot(copy.deepcopy(raw)), require_doc_ips=True
    )
    assert rep1.ok is True
    assert rep1.outcome == "FOUND NONE"
    assert rep1.findings == ()
    assert len(rep1.waived_exceptions) == 1
    assert rep1.waived_exceptions[0].exception_id == "exc-backup-drill"
    assert json.dumps(rep1.to_dict(), sort_keys=True) == json.dumps(
        rep2.to_dict(), sort_keys=True
    )


def test_self_test_passes_and_under_python_O() -> None:
    assert val.run_self_test() == []
    proc = subprocess.run(
        [sys.executable, "-O", "-I", str(SCRIPT_PATH), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == val.RC_PASS, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["outcome"] == "FOUND NONE"
    assert payload["failures"] == []


def test_cli_synthetic_demo_snapshot_stdin_and_error_exit_codes(tmp_path: Path) -> None:
    demo = _run_cli("--synthetic-demo", "--require-doc-ips", "--json")
    assert demo.returncode == val.RC_PASS
    assert json.loads(demo.stdout)["ok"] is True

    demo_text = _run_cli("--synthetic-demo", "--require-doc-ips")
    assert demo_text.returncode == val.RC_PASS
    assert "outcome=FOUND NONE" in demo_text.stdout

    bad_raw = _base()
    bad_raw["links"][1]["mtu_b"] = 1500
    snap_path = tmp_path / "bad.json"
    snap_path.write_text(json.dumps(bad_raw), encoding="utf-8")
    fail_proc = _run_cli("--snapshot", str(snap_path), "--json")
    assert fail_proc.returncode == val.RC_FAIL
    fail_doc = json.loads(fail_proc.stdout)
    assert fail_doc["ok"] is False
    assert fail_doc["finding_count"] >= 1

    stdin_proc = _run_cli("--snapshot", "-", stdin_text=json.dumps(_base()))
    assert stdin_proc.returncode == val.RC_PASS

    missing_proc = _run_cli("--snapshot", str(tmp_path / "nonexistent.json"), "--json")
    assert missing_proc.returncode == val.RC_COULD_NOT_LOOK
    assert json.loads(missing_proc.stdout)["outcome"] == "COULD NOT LOOK"

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    utf8_proc = _run_cli("--snapshot", str(bad_utf8))
    assert utf8_proc.returncode == val.RC_COULD_NOT_LOOK

    usage_proc = _run_cli()
    assert usage_proc.returncode == val.RC_USAGE

    unknown_flag = _run_cli("--no-such-flag")
    assert unknown_flag.returncode == val.RC_USAGE


# ---------------------------------------------------------------------------
# Strict JSON parsing & fail-closed adversarial schema tests
# ---------------------------------------------------------------------------


def test_rejects_duplicate_json_keys_and_nonfinite_constants() -> None:
    dup_json = '{"schema_version":"a","schema_version":"b"}'
    with pytest.raises(val.InvalidSnapshotError, match="duplicate JSON key"):
        val.load_snapshot_json(dup_json)

    base_text = json.dumps(_base())
    nan_text = base_text.replace("10000.0", "NaN", 1)
    with pytest.raises(val.InvalidSnapshotError, match="non-finite"):
        val.load_snapshot_json(nan_text)

    inf_text = base_text.replace("10000.0", "Infinity", 1)
    with pytest.raises(val.InvalidSnapshotError, match="non-finite"):
        val.load_snapshot_json(inf_text)

    with pytest.raises(val.InvalidSnapshotError, match="invalid JSON"):
        val.load_snapshot_json("{broken")


@pytest.mark.parametrize(
    ("mutator", "match"),
    [
        (
            lambda d: d.update({"schema_version": "wrong.v0"}),
            "unsupported schema_version",
        ),
        (lambda d: d.update({"extra_typo_field": 1}), "unknown keys"),
        (lambda d: d.pop("links"), "missing required keys"),
        (lambda d: d.update({"nodes": ["node-01"]}), "at least 2 nodes"),
        (lambda d: d.update({"nodes": ["node-01", "node-01"]}), "duplicate node"),
        (lambda d: d["links"][0].update({"mtu_a": True}), "expected integer"),
        (
            lambda d: d["links"][0].update({"capacity_mbps": True}),
            "expected finite number",
        ),
        (lambda d: d["links"][0].update({"capacity_mbps": -1.0}), "out of bounds"),
        (
            lambda d: d["links"][0].update({"node_b": d["links"][0]["node_a"]}),
            "self-loop",
        ),
        (lambda d: d["links"][0].update({"node_b": "node-99"}), "undeclared node"),
        (
            lambda d: d["links"].append(copy.deepcopy(d["links"][0])),
            "duplicate link_id",
        ),
        (
            lambda d: d["exclusions"].append(copy.deepcopy(d["exclusions"][0])),
            "duplicate rule_id",
        ),
        (
            lambda d: d["flows"].append(copy.deepcopy(d["flows"][0])),
            "duplicate flow_id",
        ),
        (lambda d: d["flows"][0].update({"dst_node": "node-01"}), "self-flow"),
        (
            lambda d: d["flows"][0]["subflows"][0].update({"local_addr": "not-an-ip"}),
            "invalid IP",
        ),
        (
            lambda d: d["flows"][0]["subflows"][0].update({"local_iface": "bad;cmd"}),
            "invalid identifier",
        ),
        (
            lambda d: d["failover_bounds"].update({"max_blackhole_ms": 200.0}),
            "max_blackhole_ms exceeds max_convergence_ms",
        ),
        (
            lambda d: d["mtu_policy"].update(
                {"min_valid_mtu": 9001, "max_valid_mtu": 9000}
            ),
            "min_valid_mtu exceeds max_valid_mtu",
        ),
        (
            lambda d: d["flows"][0]["subflows"][0].update({"local_endpoint_id": 256}),
            "out of bounds",
        ),
        (
            lambda d: d["flows"][1]["exceptions"][0].update({"expires_at_epoch": True}),
            "expected integer or null",
        ),
        (
            lambda d: d["failover_scenarios"][0].update({"packet_loss_ratio": 1.5}),
            "out of bounds",
        ),
        (
            lambda d: d["links"][0].update({"tier": "mystery_tier"}),
            "invalid tier",
        ),
        (
            lambda d: d["failover_scenarios"][0].update({"fault_type": "cosmic_ray"}),
            "invalid fault_type",
        ),
    ],
)
def test_schema_rejections_fail_closed(mutator: Any, match: str) -> None:
    raw = _base()
    mutator(raw)
    with pytest.raises(val.InvalidSnapshotError, match=match):
        val.parse_snapshot(raw)


# ---------------------------------------------------------------------------
# Pillar 1: Exclusion lists & exception governance
# ---------------------------------------------------------------------------


def test_exclusion_violations_across_node_iface_prefix_and_link() -> None:
    # Node exclusion: add link+subflow touching quarantined node-08
    node_raw = _base()
    node_raw["links"].append(
        {
            "link_id": "std-01-08",
            "tier": "standard",
            "node_a": "node-01",
            "iface_a": "eth3",
            "mtu_a": 1500,
            "node_b": "node-08",
            "iface_b": "eth3",
            "mtu_b": 1500,
            "effective_pmtu_ab": 1500,
            "effective_pmtu_ba": 1500,
            "df_blackhole_probe_ab": True,
            "df_blackhole_probe_ba": True,
            "capacity_mbps": 1000.0,
            "rtt_ms": 0.4,
            "up": True,
        }
    )
    node_raw["flows"].append(
        {
            "flow_id": "flow-01-08",
            "src_node": "node-01",
            "dst_node": "node-08",
            "scheduler": "usbc_blest",
            "expected_min_subflows": 1,
            "require_symmetric_pairs": False,
            "require_disjoint_links": True,
            "subflows": [
                {
                    "subflow_id": "sf-01-08",
                    "direction": "fwd",
                    "local_node": "node-01",
                    "remote_node": "node-08",
                    "local_addr": "192.0.2.50",
                    "remote_addr": "192.0.2.51",
                    "local_iface": "eth3",
                    "remote_iface": "eth3",
                    "link_id": "std-01-08",
                    "tier": "standard",
                    "role": "primary",
                    "state": "established",
                    "signal": True,
                    "fullmesh": False,
                    "backup_flag": False,
                    "local_endpoint_id": 1,
                    "remote_endpoint_id": 1,
                    "observed_mtu": 1500,
                }
            ],
            "exceptions": [],
        }
    )
    assert "EXCLUSION_VIOLATION" in _codes(node_raw)

    # Interface exclusion (eth9)
    iface_raw = _base()
    iface_raw["links"][1]["iface_a"] = "eth9"
    iface_raw["flows"][0]["subflows"][2]["local_iface"] = "eth9"
    iface_raw["flows"][0]["subflows"][3]["remote_iface"] = "eth9"
    assert "EXCLUSION_VIOLATION" in _codes(iface_raw)

    # CIDR prefix exclusion (192.0.2.240/28)
    cidr_raw = _base()
    cidr_raw["flows"][0]["subflows"][0]["local_addr"] = "192.0.2.245"
    assert "EXCLUSION_VIOLATION" in _codes(cidr_raw)

    # Backup-only link exclusion violated when non-backup subflow uses link
    bk_raw = _base()
    bk_raw["flows"][1]["subflows"][2]["role"] = "secondary"
    bk_raw["flows"][1]["subflows"][2]["backup_flag"] = False
    bk_raw["flows"][1]["subflows"][3]["role"] = "secondary"
    bk_raw["flows"][1]["subflows"][3]["backup_flag"] = False
    assert "EXCLUSION_BACKUP_ONLY_VIOLATION" in _codes(bk_raw)


def test_exclusion_cannot_be_bypassed_without_override_flag() -> None:
    raw = _base()
    raw["flows"][0]["subflows"][0]["local_addr"] = "192.0.2.242"
    raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-try-bypass",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-fwd",
            "reason_code": "link_exclusion",
            "expires_at_epoch": 1766755775,
            "approved": True,
            "note": "attempt bypass",
        }
    ]
    assert "EXCLUSION_VIOLATION" in _codes(raw)

    # With explicit rule opt-in, waiver succeeds cleanly
    raw["exclusions"][2]["allow_exception_override"] = True
    assert "EXCLUSION_VIOLATION" not in _codes(raw)


def test_exclusion_dangling_invalid_and_conflicting_rules() -> None:
    raw = _base()
    raw["exclusions"].extend(
        [
            {
                "rule_id": "dangling-node",
                "kind": "node",
                "target": "node-99",
                "policy": "exclude",
                "reason": "typo",
            },
            {
                "rule_id": "bad-cidr",
                "kind": "prefix",
                "target": "999.0.0.1/99",
                "policy": "exclude",
                "reason": "malformed",
            },
            {
                "rule_id": "bad-link-fmt",
                "kind": "link",
                "target": "only-one-node",
                "policy": "exclude",
                "reason": "malformed",
            },
            {
                "rule_id": "conflict-link",
                "kind": "link",
                "target": "node-04:node-03",  # reversed order still conflicts
                "policy": "exclude",
                "reason": "conflicting",
            },
        ]
    )
    codes = _codes(raw)
    assert "EXCLUSION_DANGLING_TARGET" in codes
    assert "EXCLUSION_INVALID_TARGET" in codes
    assert "EXCLUSION_CONFLICTING_POLICY" in codes


def test_exception_governance_and_role_flag_dead_state_collisions() -> None:
    raw = _base()
    raw["flows"][1]["exceptions"] = [
        {
            "exception_id": "exc-unapproved",
            "flow_id": "flow-03-04",
            "subflow_id": "sf-chord-fwd",
            "reason_code": "asymmetric_hw",
            "expires_at_epoch": 1766755775,
            "approved": False,
        },
        {
            "exception_id": "exc-orphan",
            "flow_id": "flow-03-04",
            "subflow_id": "sf-does-not-exist",
            "reason_code": "nat_traversal",
            "expires_at_epoch": 1766755775,
            "approved": True,
        },
        {
            "exception_id": "exc-wrong-flow",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-std-fwd",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": 1766755775,
            "approved": True,
        },
        {
            "exception_id": "exc-expired",
            "flow_id": "flow-03-04",
            "subflow_id": "sf-std-fwd",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": raw["evaluated_at_epoch"],
            "approved": True,
        },
    ]
    codes = _codes(raw)
    assert {
        "SUBFLOW_EXCEPTION_UNAPPROVED",
        "SUBFLOW_EXCEPTION_ORPHAN",
        "SUBFLOW_EXCEPTION_FLOW_MISMATCH",
        "SUBFLOW_EXCEPTION_EXPIRED",
    }.issubset(codes)

    bad_sf = _base()
    bad_sf["flows"][0]["subflows"][0]["backup_flag"] = True
    bad_sf["flows"][0]["subflows"][2]["state"] = "reset"
    bad_sf["flows"][0]["subflows"][2]["local_endpoint_id"] = 1
    bad_sf["flows"][0]["subflows"][2]["local_addr"] = "198.51.100.1"
    bad_sf["flows"][0]["subflows"][2]["local_iface"] = "usb0"
    bad_sf["flows"][0]["subflows"][3]["local_endpoint_id"] = 1
    bad_sf["flows"][0]["subflows"][3]["local_addr"] = "198.51.100.2"
    bad_sf["flows"][0]["subflows"][3]["local_iface"] = "usb0"
    sf_codes = _codes(bad_sf)
    assert {
        "SUBFLOW_ROLE_FLAG_MISMATCH",
        "SUBFLOW_DEAD_STATE",
        "SUBFLOW_ENDPOINT_COLLISION",
        "SUBFLOW_ADDRESS_COLLISION",
        "SUBFLOW_COUNT_DEFICIT",
    }.issubset(sf_codes)


def test_flow_level_maintenance_waiver_allows_count_deficit() -> None:
    raw = _base()
    # Keep only sf-usbc-fwd/rev active on flow-01-02 (below expected_min_subflows=2)
    raw["flows"][0]["subflows"] = raw["flows"][0]["subflows"][:2]
    raw["failover_scenarios"] = [
        sc for sc in raw["failover_scenarios"] if sc["flow_id"] != "flow-01-02"
    ]
    assert "SUBFLOW_COUNT_DEFICIT" in _codes(raw)

    raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-maint-drain",
            "flow_id": "flow-01-02",
            "subflow_id": None,
            "reason_code": "maintenance_drain",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
            "note": "planned single-leg drain",
        }
    ]
    assert "SUBFLOW_COUNT_DEFICIT" not in _codes(raw)


# ---------------------------------------------------------------------------
# Pillar 2: Subflow symmetry verification
# ---------------------------------------------------------------------------


def test_subflow_symmetry_missing_orphan_and_field_mismatches() -> None:
    # Missing reverse subflow
    miss = _base()
    miss["flows"][0]["subflows"] = [
        sf for sf in miss["flows"][0]["subflows"] if sf["subflow_id"] != "sf-jumbo-rev"
    ]
    assert "SUBFLOW_ASYMMETRY_MISSING_PEER" in _codes(miss)

    # Orphan reverse subflow
    orphan = _base()
    extra = copy.deepcopy(orphan["flows"][0]["subflows"][1])
    extra["subflow_id"] = "sf-usbc-rev-dup"
    extra["local_endpoint_id"] = 99
    orphan["flows"][0]["subflows"].append(extra)
    assert "SUBFLOW_ASYMMETRY_ORPHAN_PEER" in _codes(orphan)

    # Tier, role, signal, state, endpoint, observed_mtu asymmetry
    asym = _base()
    rev = asym["flows"][0]["subflows"][1]
    rev["tier"] = "jumbo"
    rev["role"] = "backup"
    rev["backup_flag"] = True
    rev["signal"] = False
    rev["state"] = "syn_sent"
    rev["remote_endpoint_id"] = 7
    rev["observed_mtu"] = 9000
    assert {
        "SUBFLOW_ASYMMETRY_TIER_MISMATCH",
        "SUBFLOW_ASYMMETRY_ROLE_MISMATCH",
        "SUBFLOW_ASYMMETRY_FLAG_MISMATCH",
        "SUBFLOW_ASYMMETRY_STATE_MISMATCH",
        "SUBFLOW_ASYMMETRY_ENDPOINT_MISMATCH",
        "SUBFLOW_ASYMMETRY_MTU_MISMATCH",
    }.issubset(_codes(asym))

    # Shared link collision when require_disjoint_links=True
    shared = _base()
    shared["flows"][0]["subflows"][2]["link_id"] = "usbc-01-02"
    shared["flows"][0]["subflows"][3]["link_id"] = "usbc-01-02"
    assert "SUBFLOW_SHARED_LINK_COLLISION" in _codes(shared)

    # Mismatched remote_iface even without symmetric pairs
    rem_if = _base()
    rem_if["flows"][0]["require_symmetric_pairs"] = False
    rem_if["flows"][0]["subflows"][0]["remote_iface"] = "eth5"
    assert "SUBFLOW_IFACE_LINK_MISMATCH" in _codes(rem_if)

    # Mixed IPv4 / IPv6 address family
    af_mix = _base()
    af_mix["flows"][0]["subflows"][0]["remote_addr"] = "2001:db8::2"
    assert "SUBFLOW_AF_MISMATCH" in _codes(af_mix)


# ---------------------------------------------------------------------------
# Pillar 3: P2P MTU drift & jumbo/standard consistency
# ---------------------------------------------------------------------------


def test_p2p_mtu_drift_tier_pmtu_df_probe_and_mss_checks() -> None:
    # Jumbo dropped to standard on peer B
    drift = _base()
    drift["links"][1]["mtu_b"] = 1500
    drift["links"][1]["effective_pmtu_ab"] = 1500
    drift["links"][1]["effective_pmtu_ba"] = 1500
    assert {"MTU_PEER_DRIFT", "MTU_TIER_MISMATCH", "SUBFLOW_MTU_LINK_DRIFT"}.issubset(
        _codes(drift)
    )

    # Standard bumped to jumbo on both sides -> tier mismatch
    bumped = _base()
    bumped["links"][2]["mtu_a"] = 9000
    bumped["links"][2]["mtu_b"] = 9000
    bumped["links"][2]["effective_pmtu_ab"] = 9000
    bumped["links"][2]["effective_pmtu_ba"] = 9000
    assert "MTU_TIER_MISMATCH" in _codes(bumped)

    # Asymmetric PMTU clamping + impossible PMTU > link MTU + failed DF probe
    pmtu = _base()
    pmtu["links"][0]["effective_pmtu_ab"] = 1400
    pmtu["links"][0]["effective_pmtu_ba"] = 16500
    pmtu["links"][0]["df_blackhole_probe_ba"] = False
    assert {
        "MTU_PMTU_DROP_BLACKHOLE",
        "MTU_PMTU_EXCEEDS_LINK_MTU",
        "MTU_PMTU_ASYMMETRY",
        "MTU_DF_PROBE_BLACKHOLE",
    }.issubset(_codes(pmtu))

    # Out-of-bounds MTU (< 1280 IPv6 minimum) & tiny MSS on jumbo link
    oob = _base()
    oob["links"][0]["mtu_a"] = 576
    oob["links"][1]["effective_pmtu_ab"] = 1280
    oob["links"][1]["effective_pmtu_ba"] = 1280
    assert {"MTU_OUT_OF_BOUNDS", "MTU_MSS_TOO_SMALL"}.issubset(_codes(oob))

    # Tolerance allows minor peer drift when explicitly configured
    tol = _base()
    tol["mtu_policy"]["max_peer_drift_bytes"] = 64
    tol["links"][0]["mtu_b"] = 16320
    assert "MTU_PEER_DRIFT" not in _codes(tol)


# ---------------------------------------------------------------------------
# Pillar 4: Deterministic blackhole failover & throughput bounds
# ---------------------------------------------------------------------------


def test_failover_bounds_stall_overshoot_timing_loss_resets_and_pmtu() -> None:
    # Classic stall (0.002 Gbps = 2.0 Mbps)
    stall = _base()
    stall["failover_scenarios"][0]["measured_failover_mbps"] = 2.0
    assert {
        "FAILOVER_THROUGHPUT_BELOW_FLOOR",
        "FAILOVER_THROUGHPUT_BELOW_BOUND",
    }.issubset(_codes(stall))

    # Phantom throughput exceeding surviving physical link capacity
    over = _base()
    over["failover_scenarios"][0]["measured_failover_mbps"] = 1500.0
    assert "FAILOVER_THROUGHPUT_ABOVE_BOUND" in _codes(over)

    # Impossible baseline > total flow capacity
    bad_base = _base()
    bad_base["failover_scenarios"][0]["baseline_mbps"] = 20000.0
    assert "FAILOVER_BASELINE_EXCEEDS_CAPACITY" in _codes(bad_base)

    # Convergence, blackhole, inconsistency, loss, retransmit, resets, PMTU drops
    sla = _base()
    sc = sla["failover_scenarios"][0]
    sc["convergence_ms"] = 200.0
    sc["blackhole_duration_ms"] = 250.0
    sc["packet_loss_ratio"] = 0.05
    sc["retransmit_ratio"] = 0.25
    sc["socket_resets"] = 2
    sc["bytes_dropped_pmtu_blackhole"] = 1480
    assert {
        "FAILOVER_CONVERGENCE_INCONSISTENT",
        "FAILOVER_CONVERGENCE_EXCEEDED",
        "FAILOVER_BLACKHOLE_DURATION_EXCEEDED",
        "FAILOVER_LOSS_EXCEEDED",
        "FAILOVER_RETRANSMIT_EXCEEDED",
        "FAILOVER_SOCKET_RESETS",
        "FAILOVER_PMTU_BLACKHOLE_DROPS",
    }.issubset(_codes(sla))


def test_failover_faulted_active_backup_unengaged_and_no_survivor() -> None:
    raw = _base()
    sc0 = raw["failover_scenarios"][0]
    sc0["active_survivor_link_ids"] = ["usbc-01-02", "chord-03-04"]
    sc1 = raw["failover_scenarios"][1]
    sc1["fallback_engaged"] = False
    assert {
        "FAILOVER_FAULTED_LINK_ACTIVE",
        "FAILOVER_UNDECLARED_SURVIVOR",
        "FAILOVER_BACKUP_NOT_ENGAGED",
    }.issubset(_codes(raw))

    # Fault every link in flow-01-02 while claiming throughput and PMTU drops
    total = _base()
    ts = total["failover_scenarios"][0]
    ts["faulted_link_ids"] = ["usbc-01-02", "jumbo-01-02"]
    ts["measured_failover_mbps"] = 500.0
    ts["bytes_dropped_pmtu_blackhole"] = 8192
    ts["socket_resets"] = 1
    assert {
        "FAILOVER_NO_SURVIVOR",
        "FAILOVER_THROUGHPUT_ABOVE_BOUND",
        "FAILOVER_PMTU_BLACKHOLE_DROPS",
        "FAILOVER_SOCKET_RESETS",
    }.issubset(_codes(total))

    # Active survivor duplicate IDs cannot inflate active throughput bound
    dup_active = _base()
    dup_active["failover_scenarios"][0]["active_survivor_link_ids"] = [
        "jumbo-01-02",
        "jumbo-01-02",
    ]
    dup_active["failover_scenarios"][0]["measured_failover_mbps"] = 1500.0
    assert "FAILOVER_THROUGHPUT_ABOVE_BOUND" in _codes(dup_active)


def test_failover_overhead_adjusted_goodput_ipv4_vs_ipv6() -> None:
    # Verify exact overhead calculation: 1000 Mbps standard 1500B IPv4 vs IPv6
    link = val.PeerLinkRecord(
        link_id="std-test",
        tier="standard",
        node_a="node-01",
        iface_a="eth0",
        mtu_a=1500,
        node_b="node-02",
        iface_b="eth0",
        mtu_b=1500,
        effective_pmtu_ab=1500,
        effective_pmtu_ba=1500,
        df_blackhole_probe_ab=True,
        df_blackhole_probe_ba=True,
        capacity_mbps=1000.0,
        rtt_ms=0.2,
    )
    policy = val.MtuPolicy()
    v4 = val._link_goodput_ceiling_mbps(link, 4, policy)
    v6 = val._link_goodput_ceiling_mbps(link, 6, policy)
    assert v4 == pytest.approx(1000.0 * (1500 - 72) / 1500)
    assert v6 == pytest.approx(1000.0 * (1500 - 92) / 1500)
    assert v6 < v4


def test_failover_hard_excluded_link_cannot_count_as_survivor() -> None:
    raw = _base()
    raw["exclusions"].append(
        {
            "rule_id": "excl-jumbo-iface",
            "kind": "iface",
            "target": "eth1",
            "policy": "exclude",
            "reason": "emergency quarantine",
        }
    )
    codes = _codes(raw)
    assert "FAILOVER_EXCLUDED_LINK_ACTIVE" in codes
    assert "FAILOVER_NO_SURVIVOR" in codes


# ---------------------------------------------------------------------------
# OPSEC documentation-range enforcement
# ---------------------------------------------------------------------------


def test_require_doc_ips_flags_rfc1918_and_allows_rfc5737_rfc3849() -> None:
    # Construct an RFC 1918 test address from integer octets so repo OPSEC stays clean.
    priv_ip = str(ipaddress.IPv4Address((10 << 24) | 1))
    priv_cidr = f"{ipaddress.IPv4Address(10 << 24)}/24"
    raw = _base()
    raw["flows"][0]["subflows"][0]["local_addr"] = priv_ip
    raw["exclusions"].append(
        {
            "rule_id": "excl-priv-cidr",
            "kind": "prefix",
            "target": priv_cidr,
            "policy": "exclude",
            "reason": "synthetic non-doc test",
        }
    )
    assert "NON_DOCUMENTATION_IP" in _codes(raw, require_doc_ips=True)
    assert "NON_DOCUMENTATION_IP" not in _codes(raw, require_doc_ips=False)

    # RFC 3849 IPv6 documentation addresses pass strictly
    v6_raw = _base()
    v6_raw["flows"][0]["subflows"][0]["local_addr"] = "2001:db8::1"
    v6_raw["flows"][0]["subflows"][0]["remote_addr"] = "2001:db8::2"
    v6_raw["flows"][0]["subflows"][1]["local_addr"] = "2001:db8::2"
    v6_raw["flows"][0]["subflows"][1]["remote_addr"] = "2001:db8::1"
    assert "NON_DOCUMENTATION_IP" not in _codes(v6_raw, require_doc_ips=True)


# ---------------------------------------------------------------------------
# Review regression tests (Findings 1-6)
# ---------------------------------------------------------------------------


def test_failover_empty_active_survivors_with_nonzero_throughput() -> None:
    raw = _base()
    raw["failover_scenarios"][0]["active_survivor_link_ids"] = []
    raw["failover_scenarios"][0]["measured_failover_mbps"] = 960.0
    report = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)
    assert report.ok is False
    assert "FAILOVER_THROUGHPUT_ABOVE_ACTIVE_BOUND" in {f.code for f in report.findings}
    proc = _run_cli("--snapshot", "-", "--json", stdin_text=json.dumps(raw))
    assert proc.returncode == val.RC_FAIL

    zero_raw = _base()
    zero_raw["failover_scenarios"][0]["active_survivor_link_ids"] = []
    zero_raw["failover_scenarios"][0]["measured_failover_mbps"] = 0.0
    assert {
        "FAILOVER_THROUGHPUT_BELOW_BOUND",
        "FAILOVER_THROUGHPUT_BELOW_FLOOR",
    }.issubset(_codes(zero_raw))


def test_failover_closed_and_syn_sent_subflows_not_eligible_survivors() -> None:
    raw = _base()
    raw["flows"][0]["subflows"][0]["state"] = "closed"
    raw["flows"][0]["subflows"][1]["state"] = "closed"
    raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-drain-fwd",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-fwd",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-drain-rev",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-rev",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-drain-flow",
            "flow_id": "flow-01-02",
            "subflow_id": None,
            "reason_code": "maintenance_drain",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
    ]
    sc = raw["failover_scenarios"][0]
    sc["faulted_link_ids"] = ["jumbo-01-02"]
    sc["active_survivor_link_ids"] = ["usbc-01-02"]
    sc["baseline_mbps"] = 950.0
    sc["measured_failover_mbps"] = 900.0
    report = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)
    # Positive control: Pillar 1/2/3 remain clean with valid drain waivers.
    assert {f.pillar for f in report.findings} == {"failover"}
    assert report.ok is False
    assert {
        "FAILOVER_NO_SURVIVOR",
        "FAILOVER_UNDECLARED_SURVIVOR",
        "FAILOVER_THROUGHPUT_ABOVE_BOUND",
    }.issubset({f.code for f in report.findings})

    syn_raw = _base()
    syn_raw["flows"][0]["subflows"][0]["state"] = "syn_sent"
    syn_raw["flows"][0]["subflows"][1]["state"] = "syn_sent"
    syn_sc = syn_raw["failover_scenarios"][0]
    syn_sc["faulted_link_ids"] = ["jumbo-01-02"]
    syn_sc["active_survivor_link_ids"] = ["usbc-01-02"]
    syn_sc["baseline_mbps"] = 950.0
    syn_sc["measured_failover_mbps"] = 900.0
    assert "FAILOVER_NO_SURVIVOR" in _codes(syn_raw)


def test_failover_hard_excluded_prefix_cannot_count_as_survivor() -> None:
    raw = _base()
    raw["exclusions"].append(
        {
            "rule_id": "excl-jumbo-cidr",
            "kind": "prefix",
            "target": "203.0.113.0/30",
            "policy": "exclude",
            "reason": "quarantine subnet",
            "allow_exception_override": True,
        }
    )
    # Even with an approved override waiving Pillar 1, Pillar 4 must still exclude it.
    raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-jumbo-cidr",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-jumbo-fwd",
            "reason_code": "link_exclusion",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-jumbo-cidr-rev",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-jumbo-rev",
            "reason_code": "link_exclusion",
            "expires_at_epoch": raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
    ]
    report = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)
    p4_codes = {f.code for f in report.findings if f.pillar == "failover"}
    assert "EXCLUSION_VIOLATION" not in {f.code for f in report.findings}
    assert {
        "FAILOVER_EXCLUDED_LINK_ACTIVE",
        "FAILOVER_NO_SURVIVOR",
        "FAILOVER_THROUGHPUT_ABOVE_BOUND",
    }.issubset(p4_codes)

    # IPv6 CIDR hard exclusion with non-canonical spelling also blocks failover eligibility.
    v6_raw = _base()
    v6_raw["flows"][0]["subflows"][2]["local_addr"] = "2001:db8:0001::0001"
    v6_raw["flows"][0]["subflows"][2]["remote_addr"] = "2001:db8:0001::0002"
    v6_raw["flows"][0]["subflows"][3]["local_addr"] = "2001:db8:1::2"
    v6_raw["flows"][0]["subflows"][3]["remote_addr"] = "2001:db8:1::1"
    v6_raw["exclusions"].append(
        {
            "rule_id": "excl-jumbo-v6",
            "kind": "prefix",
            "target": "2001:db8:1::/48",
            "policy": "exclude",
            "reason": "quarantine IPv6 subnet",
        }
    )
    v6_codes = _codes(v6_raw)
    assert {"FAILOVER_EXCLUDED_LINK_ACTIVE", "FAILOVER_NO_SURVIVOR"}.issubset(v6_codes)

    # Multi-subflow link (disjoint=False): closed excluded sf keeps clean est sf eligible,
    # while an established excluded sf disqualifies the link.
    multi = _base()
    multi["flows"][0]["require_disjoint_links"] = False
    extra_fwd = copy.deepcopy(multi["flows"][0]["subflows"][2])
    extra_fwd.update(
        {
            "subflow_id": "sf-jumbo-old-fwd",
            "local_addr": "192.0.2.241",
            "remote_addr": "192.0.2.242",
            "local_endpoint_id": 9,
            "remote_endpoint_id": 9,
            "state": "closed",
        }
    )
    extra_rev = copy.deepcopy(multi["flows"][0]["subflows"][3])
    extra_rev.update(
        {
            "subflow_id": "sf-jumbo-old-rev",
            "local_addr": "192.0.2.242",
            "remote_addr": "192.0.2.241",
            "local_endpoint_id": 9,
            "remote_endpoint_id": 9,
            "state": "closed",
        }
    )
    multi["flows"][0]["subflows"].extend([extra_fwd, extra_rev])
    multi["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-old-fwd",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-jumbo-old-fwd",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": multi["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-old-rev",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-jumbo-old-rev",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": multi["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
    ]
    m_rep = val.validate_snapshot(val.parse_snapshot(multi), require_doc_ips=True)
    assert m_rep.ok is True

    multi_omitted = copy.deepcopy(multi)
    multi_omitted["failover_scenarios"][0]["active_survivor_link_ids"] = []
    assert "FAILOVER_THROUGHPUT_ABOVE_ACTIVE_BOUND" in _codes(multi_omitted)

    multi["flows"][0]["subflows"][-2]["state"] = "established"
    multi["flows"][0]["subflows"][-1]["state"] = "established"
    m_bad_codes = _codes(multi)
    assert {"FAILOVER_EXCLUDED_LINK_ACTIVE", "FAILOVER_NO_SURVIVOR"}.issubset(
        m_bad_codes
    )


def test_failover_idle_backup_excluded_when_fallback_not_engaged() -> None:
    raw: dict[str, Any] = {
        "schema_version": val.SCHEMA_VERSION,
        "snapshot_id": "idle-backup-test",
        "evaluated_at_epoch": 1766669375,
        "nodes": ["node-01", "node-02"],
        "links": [
            {
                "link_id": "prim-1g",
                "tier": "standard",
                "node_a": "node-01",
                "iface_a": "eth0",
                "mtu_a": 1500,
                "node_b": "node-02",
                "iface_b": "eth0",
                "mtu_b": 1500,
                "effective_pmtu_ab": 1500,
                "effective_pmtu_ba": 1500,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.2,
                "up": True,
            },
            {
                "link_id": "sec-1g",
                "tier": "standard",
                "node_a": "node-01",
                "iface_a": "eth1",
                "mtu_a": 1500,
                "node_b": "node-02",
                "iface_b": "eth1",
                "mtu_b": 1500,
                "effective_pmtu_ab": 1500,
                "effective_pmtu_ba": 1500,
                "df_blackhole_probe_ab": True,
                "df_blackhole_probe_ba": True,
                "capacity_mbps": 1000.0,
                "rtt_ms": 0.2,
                "up": True,
            },
            {
                "link_id": "bkp-10g",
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
                "rtt_ms": 0.1,
                "up": True,
            },
        ],
        "exclusions": [],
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
                        "subflow_id": "sf-p-fwd",
                        "direction": "fwd",
                        "local_node": "node-01",
                        "remote_node": "node-02",
                        "local_addr": "192.0.2.1",
                        "remote_addr": "192.0.2.2",
                        "local_iface": "eth0",
                        "remote_iface": "eth0",
                        "link_id": "prim-1g",
                        "tier": "standard",
                        "role": "primary",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-p-rev",
                        "direction": "rev",
                        "local_node": "node-02",
                        "remote_node": "node-01",
                        "local_addr": "192.0.2.2",
                        "remote_addr": "192.0.2.1",
                        "local_iface": "eth0",
                        "remote_iface": "eth0",
                        "link_id": "prim-1g",
                        "tier": "standard",
                        "role": "primary",
                        "state": "established",
                        "signal": True,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 1,
                        "remote_endpoint_id": 1,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-s-fwd",
                        "direction": "fwd",
                        "local_node": "node-01",
                        "remote_node": "node-02",
                        "local_addr": "198.51.100.1",
                        "remote_addr": "198.51.100.2",
                        "local_iface": "eth1",
                        "remote_iface": "eth1",
                        "link_id": "sec-1g",
                        "tier": "standard",
                        "role": "secondary",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-s-rev",
                        "direction": "rev",
                        "local_node": "node-02",
                        "remote_node": "node-01",
                        "local_addr": "198.51.100.2",
                        "remote_addr": "198.51.100.1",
                        "local_iface": "eth1",
                        "remote_iface": "eth1",
                        "link_id": "sec-1g",
                        "tier": "standard",
                        "role": "secondary",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": False,
                        "local_endpoint_id": 2,
                        "remote_endpoint_id": 2,
                        "observed_mtu": 1500,
                    },
                    {
                        "subflow_id": "sf-b-fwd",
                        "direction": "fwd",
                        "local_node": "node-01",
                        "remote_node": "node-02",
                        "local_addr": "203.0.113.1",
                        "remote_addr": "203.0.113.2",
                        "local_iface": "usb0",
                        "remote_iface": "usb0",
                        "link_id": "bkp-10g",
                        "tier": "usbc_superjumbo",
                        "role": "backup",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 3,
                        "remote_endpoint_id": 3,
                        "observed_mtu": 16384,
                    },
                    {
                        "subflow_id": "sf-b-rev",
                        "direction": "rev",
                        "local_node": "node-02",
                        "remote_node": "node-01",
                        "local_addr": "203.0.113.2",
                        "remote_addr": "203.0.113.1",
                        "local_iface": "usb0",
                        "remote_iface": "usb0",
                        "link_id": "bkp-10g",
                        "tier": "usbc_superjumbo",
                        "role": "backup",
                        "state": "established",
                        "signal": False,
                        "fullmesh": False,
                        "backup_flag": True,
                        "local_endpoint_id": 3,
                        "remote_endpoint_id": 3,
                        "observed_mtu": 16384,
                    },
                ],
                "exceptions": [],
            }
        ],
        "failover_scenarios": [
            {
                "scenario_id": "fo-sec-down",
                "flow_id": "flow-01-02",
                "fault_type": "link_blackhole",
                "faulted_link_ids": ["sec-1g"],
                "faulted_node_ids": [],
                "baseline_mbps": 1900.0,
                "measured_failover_mbps": 920.0,
                "convergence_ms": 25.0,
                "blackhole_duration_ms": 20.0,
                "packet_loss_ratio": 0.0,
                "retransmit_ratio": 0.0,
                "socket_resets": 0,
                "active_survivor_link_ids": ["prim-1g"],
                "bytes_dropped_pmtu_blackhole": 0,
                "fallback_engaged": False,
            }
        ],
    }
    report = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)
    assert report.ok is True
    assert report.outcome == "FOUND NONE"
    summary = report.failover_summaries[0]
    assert summary.eligible_survivor_links == ("bkp-10g", "prim-1g")
    assert summary.survivor_raw_capacity_mbps == pytest.approx(1000.0)
    expected_goodput = 1000.0 * (1500 - 72) / 1500
    assert summary.survivor_goodput_ceiling_mbps == pytest.approx(expected_goodput)
    assert summary.expected_lower_bound_mbps == pytest.approx(expected_goodput * 0.9)
    assert summary.expected_upper_bound_mbps == pytest.approx(1050.0)

    # Idle backup cannot satisfy active_survivor_link_ids while fallback_engaged=False.
    claim_bkp = copy.deepcopy(raw)
    claim_bkp["failover_scenarios"][0]["active_survivor_link_ids"] = ["bkp-10g"]
    assert "FAILOVER_THROUGHPUT_ABOVE_ACTIVE_BOUND" in _codes(claim_bkp)

    # When fallback IS engaged, backup capacity is included.
    engaged = copy.deepcopy(raw)
    engaged["failover_scenarios"][0]["fallback_engaged"] = True
    engaged_rep = val.validate_snapshot(
        val.parse_snapshot(engaged), require_doc_ips=True
    )
    assert engaged_rep.failover_summaries[
        0
    ].survivor_raw_capacity_mbps == pytest.approx(11000.0)


def test_rejects_huge_rfc8259_integer_without_overflow_crash() -> None:
    huge = 10**400
    raw = _base()
    raw["failover_scenarios"][0]["baseline_mbps"] = huge
    with pytest.raises(val.InvalidSnapshotError, match="non-finite number"):
        val.parse_snapshot(raw)

    raw_json = json.dumps(raw)
    with pytest.raises(val.InvalidSnapshotError, match="non-finite number"):
        val.load_snapshot_json(raw_json)

    proc = _run_cli("--snapshot", "-", "--json", stdin_text=raw_json)
    assert proc.returncode == val.RC_COULD_NOT_LOOK
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False
    assert payload["outcome"] == "COULD NOT LOOK"

    neg_raw = _base()
    neg_raw["failover_scenarios"][0]["baseline_mbps"] = -huge
    with pytest.raises(val.InvalidSnapshotError, match="non-finite number"):
        val.load_snapshot_json(json.dumps(neg_raw))


def test_ipv6_normalization_and_multiple_valid_exceptions_preserved() -> None:
    # Equivalent IPv6 spellings must not trigger false asymmetry mismatch.
    eq_raw = _base()
    eq_raw["flows"][0]["subflows"][0]["local_addr"] = "2001:db8::0001"
    eq_raw["flows"][0]["subflows"][0]["remote_addr"] = "2001:db8::0002"
    eq_raw["flows"][0]["subflows"][1]["local_addr"] = "2001:db8::2"
    eq_raw["flows"][0]["subflows"][1]["remote_addr"] = "2001:db8:0:0::1"
    eq_rep = val.validate_snapshot(val.parse_snapshot(eq_raw), require_doc_ips=True)
    assert eq_rep.ok is True
    assert "SUBFLOW_ASYMMETRY_ENDPOINT_MISMATCH" not in {
        f.code for f in eq_rep.findings
    }

    # Equivalent IPv6 spellings on same iface must be caught as address collisions (fwd & rev).
    col_raw = _base()
    col_raw["flows"][0]["subflows"][0]["local_addr"] = "2001:db8::1"
    col_raw["flows"][0]["subflows"][0]["remote_addr"] = "2001:db8::2"
    col_raw["flows"][0]["subflows"][1]["local_addr"] = "2001:db8::2"
    col_raw["flows"][0]["subflows"][1]["remote_addr"] = "2001:db8::1"
    col_raw["flows"][0]["subflows"][2]["local_addr"] = "2001:db8:0::0001"
    col_raw["flows"][0]["subflows"][2]["remote_addr"] = "2001:db8::0003"
    col_raw["flows"][0]["subflows"][2]["local_iface"] = "usb0"
    col_raw["flows"][0]["subflows"][3]["local_addr"] = "2001:db8:0::0002"
    col_raw["flows"][0]["subflows"][3]["remote_addr"] = "2001:db8::0001"
    col_raw["flows"][0]["subflows"][3]["local_iface"] = "usb0"
    col_rep = val.validate_snapshot(val.parse_snapshot(col_raw), require_doc_ips=True)
    addr_collisions = [
        f for f in col_rep.findings if f.code == "SUBFLOW_ADDRESS_COLLISION"
    ]
    assert {f.subject for f in addr_collisions} == {
        "flow-01-02:sf-jumbo-fwd",
        "flow-01-02:sf-jumbo-rev",
    }

    # Multiple valid exceptions on one subflow must not overwrite earlier waivers.
    exc_raw = _base()
    exc_raw["exclusions"][2]["allow_exception_override"] = True
    exc_raw["flows"][0]["subflows"][0]["local_addr"] = "192.0.2.242"
    exc_raw["flows"][0]["subflows"][1]["remote_addr"] = "192.0.2.242"
    exc_raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-link-excl-first",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-fwd",
            "reason_code": "link_exclusion",
            "expires_at_epoch": exc_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-asym-second",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-fwd",
            "reason_code": "asymmetric_hw",
            "expires_at_epoch": exc_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-rev-link-excl",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-rev",
            "reason_code": "link_exclusion",
            "expires_at_epoch": exc_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
    ]
    exc_rep = val.validate_snapshot(val.parse_snapshot(exc_raw), require_doc_ips=True)
    assert "EXCLUSION_VIOLATION" not in {f.code for f in exc_rep.findings}
    assert {w.exception_id for w in exc_rep.waived_exceptions} >= {
        "exc-link-excl-first",
        "exc-asym-second",
        "exc-rev-link-excl",
    }


def test_hostile_json_value_and_recursion_errors_exit_could_not_look() -> None:
    huge_int_json = '{"x": ' + ("9" * 5000) + "}"
    with pytest.raises(val.InvalidSnapshotError, match="invalid JSON:"):
        val.load_snapshot_json(huge_int_json)
    proc_int = _run_cli("--snapshot", "-", "--json", stdin_text=huge_int_json)
    assert proc_int.returncode == val.RC_COULD_NOT_LOOK
    payload_int = json.loads(proc_int.stdout)
    assert payload_int["ok"] is False
    assert payload_int["outcome"] == "COULD NOT LOOK"

    deep_json = ("[" * 200000) + ("]" * 200000)
    with pytest.raises(val.InvalidSnapshotError, match="invalid JSON:"):
        val.load_snapshot_json(deep_json)
    proc_deep = _run_cli("--snapshot", "-", "--json", stdin_text=deep_json)
    assert proc_deep.returncode == val.RC_COULD_NOT_LOOK
    payload_deep = json.loads(proc_deep.stdout)
    assert payload_deep["ok"] is False
    assert payload_deep["outcome"] == "COULD NOT LOOK"


def test_ipv4_mapped_ipv6_cannot_bypass_ipv4_cidr_exclusion() -> None:
    raw = _base()
    raw["flows"][0]["subflows"][0]["local_addr"] = "::ffff:192.0.2.241"
    raw["flows"][0]["subflows"][0]["remote_addr"] = "::ffff:198.51.100.2"
    raw["flows"][0]["subflows"][1]["local_addr"] = "::ffff:198.51.100.2"
    raw["flows"][0]["subflows"][1]["remote_addr"] = "::ffff:192.0.2.241"

    rep = val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=False)
    assert rep.ok is False
    assert any(
        f.code == "EXCLUSION_VIOLATION" and f.subject == "flow-01-02:sf-usbc-fwd"
        for f in rep.findings
    )
    assert any(
        f.code == "EXCLUSION_VIOLATION" and f.subject == "flow-01-02:sf-usbc-rev"
        for f in rep.findings
    )

    # Also prove IPv4-mapped IPv6 triggers hard-exclusion blocking on failover survivors.
    fo_raw = _base()
    fo_raw["exclusions"].append(
        {
            "rule_id": "excl-jumbo-v4",
            "kind": "prefix",
            "target": "203.0.113.0/30",
            "policy": "exclude",
            "reason": "quarantine IPv4 subnet",
        }
    )
    fo_raw["flows"][0]["subflows"][2]["local_addr"] = "::ffff:203.0.113.1"
    fo_raw["flows"][0]["subflows"][2]["remote_addr"] = "::ffff:203.0.113.2"
    fo_raw["flows"][0]["subflows"][3]["local_addr"] = "::ffff:203.0.113.2"
    fo_raw["flows"][0]["subflows"][3]["remote_addr"] = "::ffff:203.0.113.1"
    fo_rep = val.validate_snapshot(val.parse_snapshot(fo_raw), require_doc_ips=False)
    fo_codes = {f.code for f in fo_rep.findings}
    assert {
        "EXCLUSION_VIOLATION",
        "FAILOVER_EXCLUDED_LINK_ACTIVE",
        "FAILOVER_NO_SURVIVOR",
    }.issubset(fo_codes)

    # Non-matching IPv4-mapped IPv6 must not false-positive against 192.0.2.240/28.
    clean = _base()
    clean["flows"][0]["subflows"][2]["local_addr"] = "::ffff:203.0.113.1"
    clean["flows"][0]["subflows"][2]["remote_addr"] = "::ffff:203.0.113.2"
    clean["flows"][0]["subflows"][3]["local_addr"] = "::ffff:203.0.113.2"
    clean["flows"][0]["subflows"][3]["remote_addr"] = "::ffff:203.0.113.1"
    clean_rep = val.validate_snapshot(val.parse_snapshot(clean), require_doc_ips=False)
    assert clean_rep.ok is True


def test_capacity_summation_overflow_raises_invalid_snapshot_error() -> None:
    raw = _base()
    raw["links"][0]["capacity_mbps"] = 1e308
    raw["links"][1]["capacity_mbps"] = 1e308

    with pytest.raises(val.InvalidSnapshotError, match="non-finite"):
        val.validate_snapshot(val.parse_snapshot(raw), require_doc_ips=True)

    proc = _run_cli("--snapshot", "-", "--json", stdin_text=json.dumps(raw))
    assert proc.returncode == val.RC_COULD_NOT_LOOK
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False
    assert payload["outcome"] == "COULD NOT LOOK"
    assert "non-finite" in payload["error"]

    # Also verify single-link overshoot multiplication overflow (1.75e308 * 1.05 > DBL_MAX).
    raw_mul = _base()
    raw_mul["links"][0]["capacity_mbps"] = 1.75e308
    raw_mul["links"][1]["capacity_mbps"] = 1000.0
    with pytest.raises(val.InvalidSnapshotError, match="non-finite"):
        val.validate_snapshot(val.parse_snapshot(raw_mul), require_doc_ips=True)


# ---------------------------------------------------------------------------
# Failover fault soundness & empty topology regression tests
# ---------------------------------------------------------------------------


def _run_cli_with_opt(
    *args: str, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", "-I", str(SCRIPT_PATH), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def test_failover_rejects_fault_free_scenario_normal_and_opt() -> None:
    raw = _base()
    raw["failover_scenarios"][0]["faulted_link_ids"] = []
    raw["failover_scenarios"][0]["faulted_node_ids"] = []

    with pytest.raises(
        val.InvalidSnapshotError,
        match="at least one faulted link or node",
    ):
        val.parse_snapshot(raw)

    # Direct ValidationSnapshot bypass (skipping parse_snapshot) must also fail closed.
    valid_snap = val.parse_snapshot(_base())
    sc0 = dataclasses.replace(
        valid_snap.failover_scenarios[0],
        faulted_link_ids=(),
        faulted_node_ids=(),
    )
    direct_snap = dataclasses.replace(
        valid_snap,
        failover_scenarios=(sc0, *valid_snap.failover_scenarios[1:]),
    )
    direct_report = val.validate_snapshot(direct_snap, require_doc_ips=True)
    assert direct_report.ok is False
    assert "FAILOVER_NO_FAULT_INJECTED" in {f.code for f in direct_report.findings}

    # Verify CLI rejects identically under normal Python and python3 -O.
    payload_text = json.dumps(raw)
    for proc in (
        _run_cli("--snapshot", "-", "--json", stdin_text=payload_text),
        _run_cli_with_opt("--snapshot", "-", "--json", stdin_text=payload_text),
    ):
        assert proc.returncode == val.RC_COULD_NOT_LOOK
        doc = json.loads(proc.stdout)
        assert doc["ok"] is False
        assert doc["outcome"] == "COULD NOT LOOK"


def test_failover_rejects_unrelated_fault_normal_and_opt() -> None:
    # Unrelated link belonging to flow-03-04 injected against flow-01-02
    link_raw = _base()
    link_raw["failover_scenarios"][0]["faulted_link_ids"] = ["std-03-04"]
    link_raw["failover_scenarios"][0]["faulted_node_ids"] = []
    link_report = val.validate_snapshot(
        val.parse_snapshot(link_raw), require_doc_ips=True
    )
    assert link_report.ok is False
    assert "FAILOVER_UNRELATED_FAULT" in {f.code for f in link_report.findings}

    # Unrelated node not touching any established link of flow-01-02
    node_raw = _base()
    node_raw["failover_scenarios"][0]["faulted_link_ids"] = []
    node_raw["failover_scenarios"][0]["faulted_node_ids"] = ["node-03"]
    node_report = val.validate_snapshot(
        val.parse_snapshot(node_raw), require_doc_ips=True
    )
    assert node_report.ok is False
    node_codes = {f.code for f in node_report.findings}
    assert {"FAILOVER_UNRELATED_FAULT", "FAILOVER_FAULT_TYPE_MISMATCH"}.issubset(
        node_codes
    )

    # Faulting a link whose subflows on the target flow are only closed must not pass.
    closed_raw = _base()
    closed_raw["flows"][0]["subflows"][0]["state"] = "closed"
    closed_raw["flows"][0]["subflows"][1]["state"] = "closed"
    closed_raw["flows"][0]["exceptions"] = [
        {
            "exception_id": "exc-drain-fwd",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-fwd",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": closed_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-drain-rev",
            "flow_id": "flow-01-02",
            "subflow_id": "sf-usbc-rev",
            "reason_code": "maintenance_drain",
            "expires_at_epoch": closed_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
        {
            "exception_id": "exc-drain-flow",
            "flow_id": "flow-01-02",
            "subflow_id": None,
            "reason_code": "maintenance_drain",
            "expires_at_epoch": closed_raw["evaluated_at_epoch"] + 3600,
            "approved": True,
        },
    ]
    closed_raw["failover_scenarios"][0]["baseline_mbps"] = 950.0
    closed_report = val.validate_snapshot(
        val.parse_snapshot(closed_raw), require_doc_ips=True
    )
    assert closed_report.ok is False
    assert "FAILOVER_UNRELATED_FAULT" in {f.code for f in closed_report.findings}

    # Verify CLI rejects identically under normal Python and python3 -O.
    payload_text = json.dumps(link_raw)
    for proc in (
        _run_cli("--snapshot", "-", "--json", stdin_text=payload_text),
        _run_cli_with_opt("--snapshot", "-", "--json", stdin_text=payload_text),
    ):
        assert proc.returncode == val.RC_FAIL
        doc = json.loads(proc.stdout)
        assert doc["ok"] is False
        assert any(f["code"] == "FAILOVER_UNRELATED_FAULT" for f in doc["findings"])


def test_failover_enforces_fault_type_semantics_normal_and_opt() -> None:
    # node_isolation with empty faulted_node_ids must fail even if faulted_link_ids is set.
    iso_raw = _base()
    iso_raw["failover_scenarios"][0]["fault_type"] = "node_isolation"
    iso_raw["failover_scenarios"][0]["faulted_node_ids"] = []
    with pytest.raises(
        val.InvalidSnapshotError,
        match="node_isolation",
    ):
        val.parse_snapshot(iso_raw)

    # Direct ValidationSnapshot bypass for node_isolation with empty faulted_node_ids.
    valid_snap = val.parse_snapshot(_base())
    sc_iso = dataclasses.replace(
        valid_snap.failover_scenarios[0],
        fault_type="node_isolation",
        faulted_node_ids=(),
    )
    iso_direct = val.validate_snapshot(
        dataclasses.replace(
            valid_snap,
            failover_scenarios=(sc_iso, *valid_snap.failover_scenarios[1:]),
        ),
        require_doc_ips=True,
    )
    assert iso_direct.ok is False
    assert "FAILOVER_FAULT_TYPE_MISMATCH" in {f.code for f in iso_direct.findings}

    # node_isolation with unrelated faulted_node_ids + related faulted_link_ids fails.
    smuggled_raw = _base()
    smuggled_raw["failover_scenarios"][0]["fault_type"] = "node_isolation"
    smuggled_raw["failover_scenarios"][0]["faulted_link_ids"] = ["usbc-01-02"]
    smuggled_raw["failover_scenarios"][0]["faulted_node_ids"] = ["node-03"]
    smuggled_report = val.validate_snapshot(
        val.parse_snapshot(smuggled_raw), require_doc_ips=True
    )
    assert smuggled_report.ok is False
    assert "FAILOVER_FAULT_TYPE_MISMATCH" in {f.code for f in smuggled_report.findings}

    # link_blackhole targeting a faulted node that affects a flow link is permitted by fault-type rules
    # (and fails only due to no surviving links when both flow links terminate on that node).
    node_blk = _base()
    node_blk["failover_scenarios"][0]["fault_type"] = "link_blackhole"
    node_blk["failover_scenarios"][0]["faulted_link_ids"] = []
    node_blk["failover_scenarios"][0]["faulted_node_ids"] = ["node-01"]
    node_blk_report = val.validate_snapshot(
        val.parse_snapshot(node_blk), require_doc_ips=True
    )
    node_blk_codes = {f.code for f in node_blk_report.findings}
    assert "FAILOVER_UNRELATED_FAULT" not in node_blk_codes
    assert "FAILOVER_FAULT_TYPE_MISMATCH" not in node_blk_codes
    assert "FAILOVER_NO_SURVIVOR" in node_blk_codes

    # Verify CLI rejects node_isolation without faulted node under normal Python and python3 -O.
    payload_text = json.dumps(iso_raw)
    for proc in (
        _run_cli("--snapshot", "-", "--json", stdin_text=payload_text),
        _run_cli_with_opt("--snapshot", "-", "--json", stdin_text=payload_text),
    ):
        assert proc.returncode == val.RC_COULD_NOT_LOOK
        doc = json.loads(proc.stdout)
        assert doc["ok"] is False
        assert doc["outcome"] == "COULD NOT LOOK"


def test_empty_topology_snapshot_rejected_normal_and_opt() -> None:
    empty_raw: dict[str, Any] = {
        "schema_version": val.SCHEMA_VERSION,
        "snapshot_id": "empty-snapshot",
        "evaluated_at_epoch": 1766669375,
        "nodes": ["node-01", "node-02"],
        "links": [],
        "exclusions": [],
        "flows": [],
        "failover_scenarios": [],
    }
    with pytest.raises(val.InvalidSnapshotError, match="at least 1 link"):
        val.parse_snapshot(empty_raw)

    # Empty links with non-empty exclusions also fails closed.
    empty_links_only = copy.deepcopy(empty_raw)
    empty_links_only["exclusions"] = [
        {
            "rule_id": "excl-node-02",
            "kind": "node",
            "target": "node-02",
            "policy": "exclude",
            "reason": "maintenance",
        }
    ]
    with pytest.raises(val.InvalidSnapshotError, match="at least 1 link"):
        val.parse_snapshot(empty_links_only)

    # Direct ValidationSnapshot bypass (skipping parse_snapshot) emits EMPTY_TOPOLOGY.
    direct_empty = val.ValidationSnapshot(
        schema_version=val.SCHEMA_VERSION,
        snapshot_id="empty-direct",
        evaluated_at_epoch=1766669375,
        nodes=("node-01", "node-02"),
        links=(),
        exclusions=(),
        flows=(),
        failover_scenarios=(),
        mtu_policy=val.MtuPolicy(),
        failover_bounds=val.FailoverBounds(),
    )
    direct_report = val.validate_snapshot(direct_empty, require_doc_ips=True)
    assert direct_report.ok is False
    assert direct_report.outcome != "FOUND NONE"
    assert "EMPTY_TOPOLOGY" in {f.code for f in direct_report.findings}

    # Verify CLI rejects identically under normal Python and python3 -O.
    payload_text = json.dumps(empty_raw)
    for proc in (
        _run_cli("--snapshot", "-", "--json", stdin_text=payload_text),
        _run_cli_with_opt("--snapshot", "-", "--json", stdin_text=payload_text),
    ):
        assert proc.returncode == val.RC_COULD_NOT_LOOK
        doc = json.loads(proc.stdout)
        assert doc["ok"] is False
        assert doc["outcome"] == "COULD NOT LOOK"
