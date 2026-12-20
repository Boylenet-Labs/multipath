# SPDX-License-Identifier: GPL-2.0-only
"""Offline Möbius chord graph proof & verifier tests (RFC 5737 fixtures)."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "routing" / "chords" / "mobius_chaos_verify.py"
INVENTORY = ROOT / "examples" / "mobius-hosts.example.json"

spec = importlib.util.spec_from_file_location("mobius", SCRIPT)
assert spec is not None and spec.loader is not None
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def test_normal() -> None:
    assert len(m.RING) == 8 and len(m.CHORDS) == 4
    routes = m.paths()
    for i in range(8):
        assert sum(i in edge for edge in m.EDGES) == 3
        for k, cost in enumerate([0, 10, 20, 30, 35, 30, 20, 10]):
            assert routes[i, (i + k) % 8] == (cost, 1 if k == 4 else cost // 10)
    assert max(m.paths(unit=True).values()) == (2, 2)
    assert m.simulate() == {
        "diameter": 2,
        "ospf_max_hops": 3,
        "connected_cases": 20,
        "single_failure_max_cost": {"usb": 65, "chord": 40, "node": 55},
    }


@pytest.mark.parametrize("edge", list(m.EDGES))
def test_cut(edge: tuple[int, int]) -> None:
    routes = m.paths(cut=edge)
    assert len(routes) == 64
    assert (
        max(v[0] for v in routes.values())
        == routes[edge][0]
        == (65 if edge in m.RING else 40)
    )


@pytest.mark.parametrize("node", range(8))
def test_failure(node: int) -> None:
    routes = m.paths(removed=node)
    assert len(routes) == 49 and all(node not in pair for pair in routes)
    assert max(v[0] for v in routes.values()) == 55


def test_disconnected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m, "EDGES", m.CHORDS)
    assert m.main(["--simulate"]) == 1


@pytest.fixture
def snapshot() -> dict[str, dict[str, str]]:
    inv = json.loads(INVENTORY.read_text(encoding="utf-8"))
    order = inv["order"]
    nodes = inv["nodes"]
    ring_prefix = inv["ring_prefix"]
    data: dict[str, dict[str, str]] = {}
    local = [
        (25, 37),
        (10, 38),
        (9, 45),
        (49, 46),
        (50, 53),
        (54, 30),
        (29, 61),
        (26, 62),
    ]
    for i, host in enumerate(order):
        dev = nodes[host]["dev"]
        row: dict[str, str] = {
            "links": json.dumps([{"ifname": dev, "mtu": 9000}]),
            "ospf": "Neighbor ID Pri State Dead Time Address Interface RXmtL RqstL DBsmL\n",
            "bfd": "BFD Peers:\n",
        }
        for j, interface in enumerate(["sl0", "sl1", dev]):
            if j < 2:
                octet = local[i][j]
                remote = octet + (1 if octet % 2 else -1)
                neighbor = next(n for n, pair in enumerate(local) if remote in pair)
                peer = f"{ring_prefix}.{remote}"
                addr = f"{ring_prefix}.{local[i][j]}"
                row[interface] = (
                    f"Features for {interface}:\nrx-checksumming: on\ntx-checksumming: off [fixed]\n"
                )
            else:
                neighbor = (i + 4) % 8
                peer = nodes[order[neighbor]]["cidr"].split("/")[0]
                addr = nodes[host]["cidr"].split("/")[0]
            row["ospf"] += (
                f"203.0.113.{129 + neighbor} 1 Full/- 3.211s {peer} {interface}:{addr} 0 0 0\n"
            )
            row["bfd"] += (
                f"  peer {peer} local-address {addr} vrf default interface {interface}\n"
                "    ID: 45\n    Status: up\n    Uptime: 2 hour(s)\n"
            )
        data[host] = row
    return data


def test_success(
    snapshot: dict[str, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(m.sys, "stdin", io.StringIO(json.dumps(snapshot)))
    assert m.main(["--offline", "-", "--inventory", str(INVENTORY)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verified"] == {
        "ospf_full": "24/24",
        "bfd_up": "24/24",
        "tx_off": "16/16",
        "mtu_9000": "8/8",
    }
    assert report["status"] == "FOUND NONE"


def test_missing_inventory_fails_closed() -> None:
    assert m.main(["--offline", "-"]) == 2


@pytest.mark.parametrize("host", ["node-a", "node-d", "node-h"])
@pytest.mark.parametrize("key", [None, *m.COMMANDS])
def test_missing(
    snapshot: dict[str, dict[str, str]], host: str, key: str | None
) -> None:
    if key is None:
        del snapshot[host]
    else:
        del snapshot[host][key]
    report = m.verify(snapshot, INVENTORY)
    assert report["unknown"] == [host]
    assert report["status"] == "COULD NOT LOOK"


@pytest.mark.parametrize(
    ("key", "before", "after", "metric"),
    [
        ("ospf", "Full/-", "Init/-", "ospf_full"),
        ("bfd", "Status: up", "Status: down", "bfd_up"),
        ("links", "9000", "1500", "mtu_9000"),
        ("sl0", "off [fixed]", "on", "tx_off"),
        ("sl1", "off", "on", "tx_off"),
        ("ospf", "198.51.100.26", "198.51.100.99", "ospf_full"),
    ],
)
def test_drift(
    snapshot: dict[str, dict[str, str]],
    key: str,
    before: str,
    after: str,
    metric: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    row = snapshot["node-a"]
    row[key] = row[key].replace(before, after, 1)
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    assert m.main(["--offline", str(path), "--inventory", str(INVENTORY)]) == 1
    assert json.loads(capsys.readouterr().out)["drift"] == {"node-a": [metric]}


def test_live_read_only(
    snapshot: dict[str, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def read(argv: list[str], **kwargs: object) -> str:
        assert argv[0] == "ssh" and int(kwargs["timeout"]) > 0
        host, command = argv[-2:]
        calls.append(command)
        return snapshot[host][next(k for k, v in m.COMMANDS.items() if v == command)]

    monkeypatch.setattr(m.subprocess, "check_output", read)
    assert m.main(["--live", "--inventory", str(INVENTORY)]) == 0
    assert len(calls) == 40


def test_no_error_leak(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = "synthetic-private-diagnostic"

    def fail(argv: list[str], **kwargs: object) -> str:
        raise subprocess.CalledProcessError(1, argv, output=marker, stderr=marker)

    monkeypatch.setattr(m.subprocess, "check_output", fail)
    monkeypatch.setattr(m.sys, "stdin", io.StringIO(marker))
    rc_live = m.main(["--live", "--inventory", str(INVENTORY)])
    rc_off = m.main(["--offline", "-", "--inventory", str(INVENTORY)])
    assert rc_live == rc_off == 2
    out, err = capsys.readouterr()
    assert "COULD NOT LOOK" in out and marker not in out + err


FRR_1051 = "203.0.113.130  1 Full/-  1h30m49s  2.258s 198.51.100.26  sl0:198.51.100.25  0 0 0"


@pytest.mark.parametrize("state", ["Full/-", "Full/ -"])
@pytest.mark.parametrize("uptime", ["1h30m49s", ""])
def test_ospf_layouts(state: str, uptime: str) -> None:
    row = FRR_1051.replace("Full/-", state).replace("1h30m49s", uptime)
    assert m.ospf_rows(row) == {"sl0": ("203.0.113.130", "198.51.100.26", "Full")}


@pytest.mark.parametrize(
    "row",
    [
        FRR_1051.rsplit(" ", 1)[0],
        FRR_1051.replace("1h30m49s", "").rsplit(" ", 1)[0],
        FRR_1051.replace("Full/-", "Full/"),
        FRR_1051.replace("0 0 0", "0 x 0"),
        FRR_1051 + " 0",
    ],
)
def test_malformed_ospf(row: str) -> None:
    with pytest.raises(ValueError):
        m.ospf_rows(row)
