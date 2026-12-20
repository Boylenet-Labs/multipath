# SPDX-License-Identifier: GPL-2.0-only
"""Repository integrity checks: OPSEC gate, license, symlinks, and exclusions."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPSEC_SCRIPT = ROOT / ".github" / "scripts" / "opsec_hygiene_check.py"

spec = importlib.util.spec_from_file_location("opsec_hygiene_check", OPSEC_SCRIPT)
assert spec is not None and spec.loader is not None
opsec = importlib.util.module_from_spec(spec)
sys.modules["opsec_hygiene_check"] = opsec
spec.loader.exec_module(opsec)


def test_opsec_self_test_and_repo_scan() -> None:
    assert opsec.run_self_test() == []
    assert opsec.scan_repo(ROOT) == []


def test_root_license_is_gpl_v2() -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "GNU GENERAL PUBLIC LICENSE" in text
    assert "Version 2, June 1991" in text


def test_no_absolute_symlinks() -> None:
    bad: list[str] = []
    for path in ROOT.rglob("*"):
        if ".git" in path.parts:
            continue
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target):
                bad.append(f"{path} -> {target}")
    assert bad == []


def test_excluded_fleet_files_absent() -> None:
    forbidden_exact = {"hosts.json"}
    forbidden_prefixes = ("bd-deploy-", "bd-scx-", "bd-mptcp-")
    present = [
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if ".git" not in p.parts
        and (p.name in forbidden_exact or p.name.startswith(forbidden_prefixes))
    ]
    assert present == []
