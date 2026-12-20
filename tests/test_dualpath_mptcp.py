# SPDX-License-Identifier: GPL-2.0-only
"""Dual-path MPTCP planner and offline verifier tests (hermetic, RFC 5737 fixtures)."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
PLANNER_PATH = ROOT / "tools" / "dualpath-mptcp-planner.py"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


planner = _load("dualpath_mptcp_planner", PLANNER_PATH)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Ring model + plan
# ---------------------------------------------------------------------------


def test_ring_model_is_ten_nodes_with_four_chords() -> None:
    topo = planner.DEFAULT_TOPOLOGY
    assert len(topo.nodes) == 10
    assert len(set(topo.loopbacks.values())) == 10
    assert len(topo.chords) == 4
    for a, b in topo.chords:
        assert topo.platforms[a] == topo.platforms[b] == "dual-nic-chord"
    assert planner.min_chord_cost() == 100
    assert planner.min_chord_cost(12) == 111


def test_antipodal_plan_is_native_ecmp_with_disjoint_halves() -> None:
    plan = planner.build_plan("node-a", "node-f")
    assert plan["cw"]["path"] == [
        "node-a",
        "node-b",
        "node-c",
        "node-d",
        "node-e",
        "node-f",
    ]
    assert plan["ccw"]["path"] == [
        "node-a",
        "node-j",
        "node-i",
        "node-h",
        "node-g",
        "node-f",
    ]
    assert plan["cw"]["cost"] == plan["ccw"]["cost"] == 50
    assert plan["halves_disjoint"] and plan["ecmp_native"]
    assert not plan["source_policy_required"]
    assert plan["findings"] == []
    assert "sysctl -w net.mptcp.scheduler=usbc_blest" in plan["commands"]
    assert plan["kconfig"] == "CONFIG_MPTCP_SCHED_USBC_BLEST"


def test_non_antipodal_plan_requires_source_policy() -> None:
    plan = planner.build_plan("node-a", "node-d")
    assert plan["cw"]["hops"] == 3 and plan["ccw"]["hops"] == 7
    assert plan["source_policy_required"] and not plan["ecmp_native"]
    assert plan["halves_disjoint"]
    assert any("table 202" in c for c in plan["commands"])


def test_every_pair_has_disjoint_halves_and_ring_beats_chord_at_floor() -> None:
    for src in planner.DEFAULT_TOPOLOGY.nodes:
        for dst in planner.DEFAULT_TOPOLOGY.nodes:
            if src == dst:
                continue
            plan = planner.build_plan(src, dst, chord_cost=planner.min_chord_cost())
            assert plan["halves_disjoint"], (src, dst)
            assert not plan["ospf_shortest"]["uses_chord"], (src, dst)


def test_chord_cost_35_leaks_and_steals_the_route() -> None:
    plan = planner.build_plan("node-a", "node-f", chord_cost=35)
    codes = [f["code"] for f in plan["findings"]]
    assert codes == ["CHORD_COST_LEAK", "CHORD_STEALS_ROUTE"]
    assert plan["ospf_shortest"]["uses_chord"]
    assert plan["ospf_shortest"]["cost"] == 45


def test_plan_rejects_bad_nodes() -> None:
    with pytest.raises(ValueError):
        planner.ring_halves("node-a", "node-a")
    with pytest.raises(ValueError):
        planner.ring_halves("node-a", "node-zz")
    assert planner.antipode("node-a") == "node-f"


# ---------------------------------------------------------------------------
# Verification parsers
# ---------------------------------------------------------------------------

OSPF_OK: dict[str, Any] = {
    "interfaces": {
        "dbc0": {"ipAddress": "198.51.100.65", "cost": 10},
        "sl1": {"ipAddress": "198.51.100.2", "cost": 10},
        "eth1": {"ipAddress": "203.0.113.1", "cost": 100},
        "lo": {"ipAddress": "203.0.113.129", "cost": 10},
    }
}

ROUTE_ECMP: dict[str, Any] = {
    "203.0.113.134/32": [
        {
            "prefix": "203.0.113.134/32",
            "protocol": "ospf",
            "selected": True,
            "nexthops": [
                {"ip": "198.51.100.66", "interfaceName": "dbc0", "active": True},
                {"ip": "198.51.100.1", "interfaceName": "sl1", "active": True},
            ],
        }
    ]
}

FAILOVER_OK: dict[str, Any] = {
    "events": [
        {"ts_ms": 1000.0, "kind": "flow_start"},
        {"ts_ms": 5000.0, "kind": "bfd_down", "peer": "198.51.100.66"},
        {"ts_ms": 5031.0, "kind": "route_change"},
    ],
    "counters_before": {
        "MPTcpExtMPCurrEstab": 1,
        "TcpEstabResets": 7,
        "TcpExtTCPAbortOnTimeout": 0,
    },
    "counters_after": {
        "MPTcpExtMPCurrEstab": 1,
        "TcpEstabResets": 7,
        "TcpExtTCPAbortOnTimeout": 0,
    },
    "flow": {"bytes_before": 10_000_000, "bytes_after": 90_000_000},
}


def _route(*nexthops: dict[str, Any]) -> dict[str, Any]:
    return {"203.0.113.134/32": [{"selected": True, "nexthops": list(nexthops)}]}


def test_scheduler_check() -> None:
    assert planner.check_scheduler("usbc_blest\n")["status"] == "PASS"
    assert planner.check_scheduler("default\n")["code"] == "SCHED_NOT_BLEST"
    assert planner.check_scheduler(None)["status"] == "COULD_NOT_LOOK"


def test_ospf_chord_cost_leak_detection_positive_and_negative() -> None:
    assert planner.check_ospf_costs(OSPF_OK)["status"] == "PASS"
    leak = copy.deepcopy(OSPF_OK)
    leak["interfaces"]["eth1"]["cost"] = 35
    out = planner.check_ospf_costs(leak)
    assert out["status"] == "FAIL" and out["code"] == "CHORD_COST_LEAK"
    assert out["leaks"] == [{"iface": "eth1", "cost": 35, "min_chord_cost": 100}]
    leak["interfaces"]["eth1"]["cost"] = 99
    assert planner.check_ospf_costs(leak)["status"] == "FAIL"
    assert planner.check_ospf_costs(OSPF_OK["interfaces"])["status"] == "PASS"


def test_ospf_without_ring_or_chord_fails_closed() -> None:
    only_chord = {"eth1": {"ipAddress": "203.0.113.5", "cost": 200}}
    assert planner.check_ospf_costs(only_chord)["reason"] == "NO_RING_INTERFACES_PARSED"
    ring_only = {"dbc0": {"ipAddress": "198.51.100.65", "cost": 10}}
    assert (
        planner.check_ospf_costs(ring_only, node="node-a")["status"] == "COULD_NOT_LOOK"
    )
    ring_only_node = planner.check_ospf_costs(ring_only, node="node-b")
    assert ring_only_node["status"] == "PASS" and ring_only_node["found"] == "FOUND NONE"
    bad_cost = {**ring_only, "eth1": {"ipAddress": "203.0.113.5", "cost": "n/a"}}
    assert planner.check_ospf_costs(bad_cost)["reason"] == "CHORD_COST_UNREADABLE"


def test_route_check_ecmp_and_chord_steal() -> None:
    ok = planner.check_route(ROUTE_ECMP, OSPF_OK)
    assert ok["status"] == "PASS" and ok["ecmp"] is True
    stolen = copy.deepcopy(ROUTE_ECMP)
    stolen["203.0.113.134/32"][0]["nexthops"] = [
        {"ip": "203.0.113.2", "interfaceName": "eth1", "active": True}
    ]
    out = planner.check_route(stolen, OSPF_OK)
    assert out["status"] == "FAIL" and out["code"] == "CHORD_STEALS_ROUTE"
    unselected = copy.deepcopy(ROUTE_ECMP)
    unselected["203.0.113.134/32"][0]["selected"] = False
    assert planner.check_route(unselected, OSPF_OK)["status"] == "COULD_NOT_LOOK"


def test_route_mgmt_nexthop_is_not_ring() -> None:
    mgmt = {"ip": "192.0.2.1", "interfaceName": "eth0", "active": True}
    out = planner.check_route(_route(mgmt), OSPF_OK)
    assert out["status"] == "FAIL" and out["code"] == "ROUTE_NOT_ON_RING"
    ring = {"ip": "198.51.100.66", "interfaceName": "dbc0", "active": True}
    out = planner.check_route(_route(ring, mgmt), OSPF_OK)
    assert out["status"] == "FAIL" and out["code"] == "ROUTE_NOT_ON_RING"
    odd = {"ip": "198.51.100.9", "interfaceName": "eth0", "active": True}
    assert planner.check_route(_route(ring, odd), OSPF_OK)["code"] == "ROUTE_NOT_ON_RING"


def test_route_single_ring_nexthop_is_not_dual_path() -> None:
    one = copy.deepcopy(ROUTE_ECMP)
    one["203.0.113.134/32"][0]["nexthops"].pop()
    out = planner.check_route(one, OSPF_OK)
    assert out["status"] == "FAIL" and out["code"] == "NO_DUAL_RING_PATH"
    assert out["ecmp"] is False
    inactive = copy.deepcopy(ROUTE_ECMP)
    del inactive["203.0.113.134/32"][0]["nexthops"][1]["active"]
    assert planner.check_route(inactive, OSPF_OK)["code"] == "NO_DUAL_RING_PATH"
    inactive["203.0.113.134/32"][0]["nexthops"][1]["active"] = False
    assert planner.check_route(inactive, OSPF_OK)["code"] == "NO_DUAL_RING_PATH"
    same = copy.deepcopy(ROUTE_ECMP)
    same["203.0.113.134/32"][0]["nexthops"][1]["interfaceName"] = "dbc0"
    assert planner.check_route(same, OSPF_OK)["code"] == "NO_DUAL_RING_PATH"


def test_route_unclassifiable_or_no_ospf_is_could_not_look() -> None:
    blank = {"active": True}
    out = planner.check_route(_route(blank, blank), OSPF_OK)
    assert out["status"] == "COULD_NOT_LOOK"
    assert out["reason"] == "UNCLASSIFIABLE_NEXTHOP"
    assert planner.check_route(ROUTE_ECMP, {})["status"] == "FAIL"
    by_ip = _route(
        {"ip": "198.51.100.66", "active": True}, {"ip": "198.51.100.1", "active": True}
    )
    assert planner.check_route(by_ip, {})["status"] == "PASS"


def test_verify_dualpath_single_path_route_fails() -> None:
    one = copy.deepcopy(ROUTE_ECMP)
    one["203.0.113.134/32"][0]["nexthops"].pop()
    out = planner.verify_dualpath(
        scheduler_text="usbc_blest",
        ospf_doc=OSPF_OK,
        route_doc=one,
        failover_doc=FAILOVER_OK,
    )
    assert out["verdict"] == "FAIL" and out["rc"] == 1


def test_failover_requires_established_mptcp() -> None:
    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_before"]["MPTcpExtMPCurrEstab"] = 0
    ev["counters_after"]["MPTcpExtMPCurrEstab"] = 0
    out = planner.check_failover(ev)
    assert out["status"] == "COULD_NOT_LOOK"
    assert out["reason"] == "NO_ESTABLISHED_MPTCP"
    ev = copy.deepcopy(FAILOVER_OK)
    del ev["counters_after"]["MPTcpExtMPCurrEstab"]
    assert planner.check_failover(ev)["reason"] == "MISSING_COUNTERS"
    ok = planner.check_failover(FAILOVER_OK)
    assert ok["status"] == "PASS" and ok["mptcp_established"] == 1


def test_failover_vanished_regressed_or_missing_drop_counters() -> None:
    ev = copy.deepcopy(FAILOVER_OK)
    del ev["counters_after"]["TcpEstabResets"]
    out = planner.check_failover(ev)
    assert out["status"] == "COULD_NOT_LOOK" and out["reason"] == "DROP_COUNTER_VANISHED"
    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_after"]["MPTcpExtMPRstTx"] = 3
    assert planner.check_failover(ev)["reason"] == "DROP_COUNTER_VANISHED"
    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_after"]["TcpEstabResets"] = 0
    assert planner.check_failover(ev)["reason"] == "DROP_COUNTER_REGRESSED"
    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_before"] = {"MPTcpExtMPCurrEstab": 1}
    ev["counters_after"] = {"MPTcpExtMPCurrEstab": 1}
    assert planner.check_failover(ev)["reason"] == "NO_DROP_COUNTERS"


@pytest.mark.parametrize(
    "raw", [float("nan"), float("inf"), "nan", "x", None, True, [1]]
)
@pytest.mark.parametrize("idx", [1, 2])
def test_failover_non_finite_ts_fails_closed(raw: Any, idx: int) -> None:
    ev = copy.deepcopy(FAILOVER_OK)
    ev["events"][idx]["ts_ms"] = raw
    assert planner.check_failover(ev)["reason"] == "UNREADABLE_EVENT_TS"
    ev["events"][idx].pop("ts_ms")
    assert planner.check_failover(ev)["reason"] == "UNREADABLE_EVENT_TS"


@pytest.mark.parametrize("raw", ["seven", -1, 1.5, None, True])
def test_failover_unreadable_counter_fails_closed(raw: Any) -> None:
    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_after"]["TcpEstabResets"] = raw
    assert planner.check_failover(ev)["reason"] == "UNREADABLE_COUNTER"
    ev = copy.deepcopy(FAILOVER_OK)
    ev["flow"]["bytes_after"] = raw
    assert planner.check_failover(ev)["reason"] == "UNREADABLE_FLOW_PROGRESS"


def test_failover_zero_drops_fast_reroute_and_failure_modes() -> None:
    ok = planner.check_failover(FAILOVER_OK)
    assert ok["status"] == "PASS"
    assert ok["convergence_ms"] == pytest.approx(31.0)
    assert ok["socket_drops"] == 0

    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_after"]["TcpEstabResets"] = 8
    assert planner.check_failover(ev)["code"] == "FAILOVER_SOCKET_DROP"

    ev = copy.deepcopy(FAILOVER_OK)
    ev["counters_after"]["MPTcpExtMPCurrEstab"] = 0
    assert planner.check_failover(ev)["findings"][0]["drops"] == {"MPTcpExtMPCurrEstab": -1}

    ev = copy.deepcopy(FAILOVER_OK)
    ev["events"][2]["ts_ms"] = 5050.0
    assert planner.check_failover(ev)["code"] == "SLOW_CONVERGENCE"
    ev["events"] = ev["events"][:2]
    assert planner.check_failover(ev)["code"] == "NO_REROUTE"
    ev["events"].append({"ts_ms": 4990.0, "kind": "route_change"})
    assert planner.check_failover(ev)["code"] == "NO_REROUTE"

    ev = copy.deepcopy(FAILOVER_OK)
    ev["flow"]["bytes_after"] = ev["flow"]["bytes_before"]
    assert planner.check_failover(ev)["code"] == "FLOW_STALLED"

    ev = copy.deepcopy(FAILOVER_OK)
    ev["events"] = [e for e in ev["events"] if e["kind"] != "bfd_down"]
    assert planner.check_failover(ev)["reason"] == "NO_BFD_DOWN_EVENT"
    assert planner.check_failover([])["status"] == "COULD_NOT_LOOK"


def test_positive_controls_and_verify_aggregation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    controls = planner.run_positive_controls()
    assert controls and all(controls.values()), controls

    kw: dict[str, Any] = {
        "scheduler_text": "usbc_blest",
        "ospf_doc": OSPF_OK,
        "route_doc": ROUTE_ECMP,
        "failover_doc": FAILOVER_OK,
    }
    assert planner.verify_dualpath(**kw)["verdict"] == "PASS"
    assert planner.verify_dualpath(**{**kw, "failover_doc": None})["rc"] == 3
    leak = copy.deepcopy(OSPF_OK)
    leak["interfaces"]["eth1"]["cost"] = 35
    assert planner.verify_dualpath(**{**kw, "ospf_doc": leak, "failover_doc": None})["rc"] == 1

    monkeypatch.setattr(planner, "check_failover", lambda ev: {"status": "PASS"})
    broken = planner.verify_dualpath(**kw)
    assert broken["verdict"] == "COULD_NOT_LOOK"
    assert broken["reason"] == "POSITIVE_CONTROL_FAILED"


def test_cli_plan_and_verify(tmp_path: Path) -> None:
    plan = subprocess.run(
        [sys.executable, str(PLANNER_PATH), "--plan", "--src", "node-e", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert plan.returncode == 0, plan.stderr
    doc = json.loads(plan.stdout)
    assert doc["plan"]["dst"] == "node-j" and doc["dry_run"] is True
    assert planner.main(["--chord-cost", "35"]) == 1
    assert planner.main(["--src", "node-zz"]) == 2
    assert planner.main(["--src", "node-e", "--dst", "node-e"]) == 2

    proc_root = tmp_path / "proc"
    _write(proc_root / "sys/net/mptcp/scheduler", "usbc_blest\n")
    for name, payload in (("ospf", OSPF_OK), ("route", ROUTE_ECMP), ("failover", FAILOVER_OK)):
        (tmp_path / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
    argv = [
        "--verify-dualpath",
        "--node",
        "node-a",
        "--proc-root",
        str(proc_root),
        "--ospf-json",
        str(tmp_path / "ospf.json"),
        "--route-json",
        str(tmp_path / "route.json"),
        "--failover-json",
        str(tmp_path / "failover.json"),
        "--json",
    ]
    assert planner.main(argv) == 0
    _write(proc_root / "sys/net/mptcp/scheduler", "default\n")
    assert planner.main(argv) == 1
    assert planner.main(["--verify-dualpath", "--proc-root", str(tmp_path / "none")]) == 3


def test_route_frr_unnumbered_null_ip_and_negative_controls() -> None:
    ospf_unnum: dict[str, Any] = {
        "interfaces": {
            "dbc0": {"ifUp": True, "ospfEnabled": True, "ipAddress": "198.51.100.65", "cost": 10},
            "sl0": {"ifUp": True, "ospfEnabled": True, "ifUnnumbered": True, "cost": 10},
            "eth1": {"ifUp": True, "ospfEnabled": True, "ipAddress": "203.0.113.1", "cost": 500},
            "eth0": {"ipAddress": None, "ospfEnabled": True, "cost": 10},
        }
    }
    route_ok = _route(
        {"ip": "198.51.100.26", "interfaceName": "sl0", "active": True, "onLink": True},
        {"ip": "198.51.100.66", "interfaceName": "dbc0", "active": True},
    )
    assert planner.check_route(route_ok, ospf_unnum)["ecmp"] is True

    route_null = _route(
        {"ipAddress": None, "interfaceName": "sl0", "active": True},
        {"ipAddress": None, "interfaceName": "dbc0", "active": True},
    )
    assert planner.check_route(route_null, ospf_unnum)["status"] == "PASS"

    mgmt_null = {"ipAddress": None, "interfaceName": "eth0", "active": True}
    dbc0_null = {"ipAddress": None, "interfaceName": "dbc0", "active": True}
    assert planner.check_route(_route(mgmt_null), ospf_unnum)["code"] == "ROUTE_NOT_ON_RING"
    assert planner.check_route(_route(dbc0_null, mgmt_null), ospf_unnum)["code"] == "ROUTE_NOT_ON_RING"

    chord_null = {"ipAddress": None, "interfaceName": "eth1", "active": True}
    assert planner.check_route(_route(dbc0_null, chord_null), ospf_unnum)["code"] == "CHORD_STEALS_ROUTE"

    sl0_null = {"ipAddress": None, "interfaceName": "sl0", "active": True}
    for bad_hop in (
        {"ip": "192.0.2.1", "interfaceName": "dbc0", "active": True},
        {"ipAddress": "192.0.2.1", "interfaceName": "dbc0", "active": True},
        {"ip": "not-an-ip", "interfaceName": "sl0", "active": True},
        {"ip": "", "interfaceName": "sl0", "active": True},
        {"ip": 123, "interfaceName": "sl0", "active": True},
    ):
        partner = sl0_null if bad_hop["interfaceName"] == "dbc0" else dbc0_null
        assert planner.check_route(_route(partner, bad_hop), ospf_unnum)["code"] == "ROUTE_NOT_ON_RING"
