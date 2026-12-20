# SPDX-License-Identifier: GPL-2.0-only
"""Tests for BPF source invariants and mptcp-upgrade-ctl.py dry-run/encoders."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BPF_C = ROOT / "bpf" / "mptcp_upgrade.bpf.c"
BPF_MK = ROOT / "bpf" / "Makefile"
BPF_SLICE = ROOT / "bpf" / "mptcp.slice"
CTL_PATH = ROOT / "bpf" / "mptcp-upgrade-ctl.py"

spec = importlib.util.spec_from_file_location("mptcp_upgrade_ctl", CTL_PATH)
assert spec is not None and spec.loader is not None
ctl = importlib.util.module_from_spec(spec)
sys.modules["mptcp_upgrade_ctl"] = ctl
spec.loader.exec_module(ctl)


def test_bpf_source_and_makefile_invariants() -> None:
    text = BPF_C.read_text(encoding="utf-8")
    assert text.startswith("// SPDX-License-Identifier: GPL-2.0-only\n")
    assert 'SEC("fmod_ret/update_socket_protocol")' in text
    assert 'SEC("lsm/mptcp_add_subflow")' in text
    assert "BPF_MAP_TYPE_LPM_TRIE" in text
    assert "excluded_comms" in text
    assert "is_runner_listener" not in text
    assert "198.51.100.0/24" in text

    mk_text = BPF_MK.read_text(encoding="utf-8")
    assert "mptcp_upgrade.bpf.c" in mk_text
    assert "bd_mptcp_upgrade" not in mk_text

    slice_text = BPF_SLICE.read_text(encoding="utf-8")
    assert "mptcp-upgrade.slice" in slice_text
    assert "203.0.113.0/24" in slice_text


def test_ctl_defaults_and_encoders() -> None:
    assert ctl.DEFAULT_CLUSTER_SUBNETS == (
        "198.51.100.0/24",
        "203.0.113.0/24",
        "192.0.2.0/24",
    )
    assert ctl.DEFAULT_EXCLUDED_COMMS == ()
    assert ctl.encode_lpm_v4_key(ctl.validate_subnets(["198.51.100.0/24"])[0]) == [
        "18",
        "00",
        "00",
        "00",
        "c6",
        "33",
        "64",
        "00",
    ]
    assert ctl.encode_cgroup_id(42) == ["2a", "00", "00", "00", "00", "00", "00", "00"]
    comm_hex = ctl.encode_comm_key("curl")
    assert len(comm_hex) == 16 and comm_hex[:5] == ["63", "75", "72", "6c", "00"]
    with pytest.raises(ValueError):
        ctl.encode_comm_key("x" * 16)


def test_ctl_parse_stats_map_dump() -> None:
    raw = [
        {"key": 0, "values": [{"cpu": 0, "value": 5}, {"cpu": 1, "value": 7}]},
        {"key": 1, "values": [{"cpu": 0, "value": 3}, {"cpu": 1, "value": 4}]},
    ]
    assert ctl.parse_stats_map_dump(raw) == {"sock_checked": 12, "sock_upgraded": 7}


def test_ctl_dry_run_load_status_and_rollback(tmp_path: Path) -> None:
    cg = tmp_path / "mptcp-upgrade.slice"
    cg.mkdir()
    for mode in ("--load", "--status", "--rollback"):
        proc = subprocess.run(
            [
                sys.executable,
                str(CTL_PATH),
                mode,
                "--dry-run",
                "--cgroup-root",
                str(tmp_path),
                "--cgroup",
                "mptcp-upgrade.slice",
                "--exclude-comm",
                "tls-agent",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        doc = json.loads(proc.stdout)
        assert doc["dry_run"] is True
        if mode == "--load":
            assert doc["plan"]["allowed_cgroups"][0]["cgroup_id"] is not None
            assert doc["plan"]["excluded_comms"][0]["comm"] == "tls-agent"
