# SPDX-License-Identifier: GPL-2.0-only
"""Unit and dry-run CLI tests for benchmarks/netns_asym_bench.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "benchmarks" / "netns_asym_bench.py"
WRAPPER = ROOT / "benchmarks" / "run_netns_bench.sh"

spec = importlib.util.spec_from_file_location("netns_asym_bench", HARNESS)
assert spec is not None and spec.loader is not None
bench = importlib.util.module_from_spec(spec)
sys.modules["netns_asym_bench"] = bench
spec.loader.exec_module(bench)


def test_link_profiles_use_rfc5737_and_validate_mtu() -> None:
    profiles = bench.build_link_profiles(eth_mtu=9000)
    assert set(profiles) == {"path_a", "path_b", "path_c"}
    assert profiles["path_a"].mtu == 16384
    assert profiles["path_a"].fwd_rate_mbit == 3400
    assert profiles["path_a"].rev_rate_mbit == 2200
    assert profiles["path_b"].mtu == 9000
    assert profiles["path_c"].one_way_delay_ms == 0.45
    with pytest.raises(ValueError):
        bench.build_link_profiles(eth_mtu=1200)


def test_setup_flap_and_teardown_commands() -> None:
    profiles = bench.build_link_profiles()
    links = bench.scenario_links("mixed-eth-usbc", profiles)
    cmds = bench.build_setup_commands("t", "usbc_blest", links)
    flat = [" ".join(c) for c in cmds]
    assert any("net.mptcp.scheduler=usbc_blest" in line for line in flat)
    assert any("tbf rate 3400mbit" in line for line in flat)
    assert any("tbf rate 2200mbit" in line for line in flat)
    assert any("netem delay" in line for line in flat)
    down, up = bench.build_flap_commands("t", profiles["path_c"])
    assert down[-1] == "down" and up[-1] == "up"
    assert len(bench.build_teardown_commands("t")) == 3


def test_parse_ss_spillover_bytes() -> None:
    sample = (
        "ESTAB 0 0 198.51.100.1:41234 198.51.100.6:5201\n"
        "\t cubic wscale:7,7 rto:201 bytes_sent:5000000 bytes_acked:4999000\n"
        "ESTAB 0 0 192.0.2.1:41235 192.0.2.6:5201\n"
        "\t cubic wscale:7,7 rto:201 bytes_sent:131072 bytes_acked:130000\n"
    )
    out = bench.parse_ss_spillover_bytes(sample, {"192.0.2.1", "192.0.2.6"})
    assert out == {
        "eth_subflows_seen": 1,
        "eth_bytes_sent": 131072,
        "eth_bytes_acked": 130000,
    }


def test_wrapper_dry_run_emits_honest_receipts(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            str(WRAPPER),
            "--sched",
            "default,usbc_blest",
            "--scenarios",
            "asym,flap,mixed-eth-usbc",
            "--dry-run",
            "--out-dir",
            str(tmp_path),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    receipt = json.loads((tmp_path / "receipt.json").read_text(encoding="utf-8"))
    md = (tmp_path / "receipt.md").read_text(encoding="utf-8")
    assert receipt["mode"] == "dry_run"
    assert receipt["measured"] is False
    assert len(receipt["results"]) == 6
    assert all(r["measured"] is False and r["status"] == "DRY_RUN" for r in receipt["results"])
    assert "NOT MEASURED" in md
    assert "measured=False" in md


@pytest.mark.skipif(os.geteuid() == 0, reason="unprivileged check only")
def test_execute_requires_root_when_unprivileged() -> None:
    proc = subprocess.run(
        [sys.executable, str(HARNESS), "--execute"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "requires root" in proc.stderr


def test_bad_scenario_returns_usage_error() -> None:
    proc = subprocess.run(
        [sys.executable, str(HARNESS), "--scenarios", "bogus", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
