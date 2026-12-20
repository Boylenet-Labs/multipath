# SPDX-License-Identifier: GPL-2.0-only
"""Hermetic checks of OSPF ring snapshot validation, reboot gating and CLI receipts."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "routing" / "frr" / "ospf-ring-guard.py"
spec = importlib.util.spec_from_file_location("ring_guard", SCRIPT)
assert spec is not None and spec.loader is not None
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

RING = ["node-a", "node-b", "node-c", "node-d"]
HOPS = list(zip(RING, RING[1:] + RING[:1]))
MESH = "usbc-mesh.service"
TIMER = "usbc-ring-healer.timer"


@pytest.fixture
def docs() -> dict[str, dict[str, Any]]:
    ids = {name: f"192.0.2.{i}" for i, name in enumerate(RING, 1)}
    costs = [{"src": a, "dst": b, "cost": 1} for a, b in HOPS + [(b, a) for a, b in HOPS]]
    return {
        "expected-topology": {"schema_version": 1, "ring": RING.copy()},
        "ring-state": {
            "schema_version": 1,
            "links": [
                {
                    "src": a,
                    "dst": b,
                    "driver": "xhci_dbc",
                    "device": "ttyDBC0",
                    "carrier": True,
                    "tx_gbps": 10,
                    "rx_gbps": 10,
                    "mtu": 1500,
                    "usb_power_share": True,
                    "vbus_v": 5,
                }
                for a, b in HOPS
            ],
        },
        "expected-costs": {
            "schema_version": 1, "ring": RING.copy(), "router_ids": ids, "costs": costs
        },
        "ospf-neighbors": {
            "schema_version": 1,
            "neighbors": [
                dict(**row, router_id=ids[row["dst"]], state="Full", lsa_age_sec=30)
                for row in costs
            ],
        },
        "peer-units-json": {
            "schema_version": 1,
            "units": {name: {MESH: "inactive", TIMER: "paused"} for name in ("node-a", "node-d")},
        },
    }


def run(
    root: Path,
    docs: dict[str, dict[str, Any]],
    *flags: Any,
    target: str | None = "node-d",
    expected: int = 0,
) -> list[str]:
    argv = [str(SCRIPT), "--json", *(str(f) for f in flags)]
    for key, doc in docs.items():
        path = root / key
        path.write_text(json.dumps(doc), encoding="utf-8")
        argv.extend(["--" + key, str(path)])
    if target is not None:
        argv.extend(["--reboot-target", target])
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert result.returncode == expected, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["ok"] is (expected == 0)
    assert (
        report["outcome"]
        == ("FOUND NONE", f"FOUND {len(report['issues'])}", "COULD NOT LOOK")[expected]
    )
    assert bool(report["issues"]) == bool(expected)
    return list(report["issues"])


def test_combined_success_and_stale_metric_replacement(
    tmp_path: Path, docs: dict[str, dict[str, Any]]
) -> None:
    path = tmp_path / "ring.prom"
    flags = ("--prom-out", path, "--max-lsa-age-sec", "30")
    run(tmp_path, docs, *flags)
    assert path.read_text(encoding="utf-8") == (
        "# TYPE usbc_ospf_ring_ok gauge\nusbc_ospf_ring_ok 1\n"
    )
    docs["ring-state"]["links"].pop()
    assert run(tmp_path, docs, *flags, expected=1) == ["link node-d->node-a missing"]
    assert path.read_text(encoding="utf-8").endswith("usbc_ospf_ring_ok 0\n")


@pytest.mark.parametrize(
    "field,value",
    [
        ("driver", "other"),
        ("device", "ttyDBC1"),
        ("carrier", 1),
        ("carrier", False),
        ("tx_gbps", 9),
        ("rx_gbps", 5),
        ("tx_gbps", True),
        ("mtu", 1400),
        ("mtu", True),
        ("usb_power_share", False),
        ("usb_power_share", 1),
        ("vbus_v", 0),
    ],
)
def test_link_drift(
    tmp_path: Path, docs: dict[str, dict[str, Any]], field: str, value: Any
) -> None:
    docs["ring-state"]["links"][2][field] = value
    assert run(tmp_path, docs, expected=1) == ["link node-c->node-d " + field]


def test_rewired_ring(tmp_path: Path, docs: dict[str, dict[str, Any]]) -> None:
    docs["ring-state"]["links"][0]["dst"] = "node-c"
    assert run(tmp_path, docs, expected=1) == [
        "link node-a->node-b missing",
        "link unexpected edges: 1",
    ]


@pytest.mark.parametrize(
    "field,value",
    [
        ("state", "Init"),
        ("state", "Fullish"),
        ("router_id", "192.0.2.99"),
        ("cost", 2),
        ("cost", True),
        ("lsa_age_sec", True),
        ("lsa_age_sec", -1),
        ("lsa_age_sec", 31),
        ("lsa_age_sec", None),
    ],
)
def test_adjacency_drift(
    tmp_path: Path, docs: dict[str, dict[str, Any]], field: str, value: Any
) -> None:
    docs["ospf-neighbors"]["neighbors"][-1][field] = value
    assert run(tmp_path, docs, "--max-lsa-age-sec", "30", expected=1) == [
        "ospf node-a->node-d " + field
    ]


def test_deterministic_ospf_only(
    tmp_path: Path, docs: dict[str, dict[str, Any]]
) -> None:
    subset = {key: docs[key] for key in ("ospf-neighbors", "expected-costs")}
    run(tmp_path, subset, target=None)
    rows = subset["ospf-neighbors"]["neighbors"]
    rows[0]["dst"] = "node-c"
    rows[1]["cost"] = 2
    issues = run(tmp_path, subset, target=None, expected=1)
    assert issues == [
        "ospf node-a->node-b missing",
        "ospf node-b->node-c cost",
        "ospf unexpected edges: 1",
    ]
    rows.reverse()
    assert run(tmp_path, subset, target=None, expected=1) == issues


@pytest.mark.parametrize("node", ["node-a", "node-d"])
@pytest.mark.parametrize("unit", [MESH, TIMER])
@pytest.mark.parametrize("state", ["active", "failed", None, False])
def test_both_nodes_must_pause_both_units(
    tmp_path: Path, docs: dict[str, dict[str, Any]], node: str, unit: str, state: Any
) -> None:
    docs["peer-units-json"]["units"][node][unit] = state
    assert run(tmp_path, docs, expected=1) == [f"{node} {unit} pause unconfirmed"]


def test_reboot_requires_explicit_topology(tmp_path: Path) -> None:
    units = {name: {MESH: "inactive", TIMER: "inactive"} for name in ("node-a", "node-b")}
    data = {"peer-units-json": {"schema_version": 1, "units": units}}
    assert run(tmp_path, data, target="node-a", expected=2) == [
        "missing expected topology"
    ]


def test_symlink_output_refused(
    tmp_path: Path, docs: dict[str, dict[str, Any]]
) -> None:
    dest = tmp_path / "dest"
    link = tmp_path / "link"
    dest.write_text("unchanged", encoding="utf-8")
    link.symlink_to(dest)
    assert run(tmp_path, docs, "--prom-out", link, expected=2) == [
        "metrics output refused"
    ]
    assert dest.read_text(encoding="utf-8") == "unchanged"


def test_preserve_input(tmp_path: Path, docs: dict[str, dict[str, Any]]) -> None:
    source = tmp_path / "ring-state"
    run(tmp_path, docs, "--prom-out", source, expected=2)
    assert json.loads(source.read_text(encoding="utf-8")) == docs["ring-state"]
