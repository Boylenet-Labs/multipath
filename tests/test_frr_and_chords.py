# SPDX-License-Identifier: GPL-2.0-only
"""Tests for FRR OSPF+BFD templates, selective patcher, and chord fabric reconciler."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TMPL_PATH = ROOT / "routing" / "frr" / "ring-frr.conf.tmpl"
PATCHER_PATH = ROOT / "routing" / "frr" / "frr-bfd-patch.py"
CHORD_FRR = ROOT / "routing" / "chords" / "chord.frr.j2"
CHORD_NET = ROOT / "routing" / "chords" / "chord.network.j2"
FABRIC_CONF = ROOT / "routing" / "chords" / "fabric.conf.j2"
FABRIC_PY = ROOT / "routing" / "chords" / "fabric.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


patcher = _load("frr_bfd_patch", PATCHER_PATH)
fabric = _load("chord_fabric", FABRIC_PY)


def test_frr_template_renders_cleanly_with_rfc5737() -> None:
    tmpl = TMPL_PATH.read_text(encoding="utf-8")
    rendered = patcher.render_fresh_from_template(
        tmpl,
        hostname="node-a",
        loopback_ip="203.0.113.129",
        ring_subnet="198.51.100.0/24",
    )
    assert "{{" not in rendered and "}}" not in rendered
    assert "hostname node-a" in rendered
    assert "ip address 203.0.113.129/32" in rendered
    assert "network 198.51.100.0/24 area 0" in rendered
    assert "timers throttle spf 5 50 500" in rendered
    assert "detect-multiplier 3" in rendered


def test_frr_selective_patch_preserves_existing_directives() -> None:
    existing = """!
frr defaults traditional
hostname node-a
!
ip route 203.0.113.200/32 192.0.2.1
!
interface lo
 ip address 203.0.113.129/32
!
interface sl0
 ip ospf network point-to-point
 ip ospf cost 10
!
router ospf
 ospf router-id 203.0.113.129
 network 198.51.100.0/24 area 0
!
line vty
!
"""
    tmpl = TMPL_PATH.read_text(encoding="utf-8")
    patched = patcher.patch_frr_config(
        tmpl_text=tmpl,
        hostname="node-a",
        default_loopback_ip="203.0.113.129",
        existing_text=existing,
    )
    assert "ip route 203.0.113.200/32 192.0.2.1" in patched
    assert "profile usbc-ring" in patched
    assert "ip ospf bfd profile usbc-ring" in patched
    assert "interface sl1" in patched
    assert "timers throttle spf 5 50 500" in patched


def test_chord_templates_and_endpoint_plan() -> None:
    assert "203.0.113.0/25" in CHORD_FRR.read_text(encoding="utf-8")
    assert "MTUBytes=9000" in CHORD_NET.read_text(encoding="utf-8")
    assert "rp_filter=2" in FABRIC_CONF.read_text(encoding="utf-8")

    cfg = {"dev": "eth1", "cidr": "203.0.113.1/30"}
    current = [{"id": 2, "dev": "sl0", "address": "198.51.100.1", "signal": True}]
    remove, add = fabric.endpoint_plan(cfg, current)
    assert remove == [["delete", "id", "2"]]
    assert ["add", "198.51.100.1", "dev", "sl0", "id", "4", "signal"] in add
    assert ["add", "203.0.113.1", "dev", "eth1", "id", "2", "signal"] in add

    with pytest.raises(ValueError, match="unmanaged MPTCP conflict"):
        fabric.endpoint_plan(
            cfg, [{"id": 2, "dev": "eth9", "address": "192.0.2.9", "signal": True}]
        )
