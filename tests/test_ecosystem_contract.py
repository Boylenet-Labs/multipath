# SPDX-License-Identifier: GPL-2.0-only
"""Standalone contract, byte-identity, schema, and OPSEC tests for ecosystem v1."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
EMITTER_PATH = ROOT / "scripts" / "emit_ecosystem_capability.py"
MANIFEST_PATH = ROOT / "ecosystem" / "capability.v1.json"
RECEIPTS_DIR = ROOT / "benchmarks" / "receipts"
OPSEC_SCRIPT = ROOT / ".github" / "scripts" / "opsec_hygiene_check.py"
VERIFY_SCRIPT = ROOT / "scripts" / "verify_benchmarks.py"

EXPECTED_PRODUCES_SCHEMAS: tuple[str, ...] = (
    "boylenet.multipath.netns_inverted_and_4modes.v1",
    "netns-asym-bench-v1",
    "boylenet.multipath.physical_active_active.v1",
    "boylenet.multipath.physical_usbc_blest.v1",
    "boylenet.multipath.physical_usbc_blest_v2_fixed.v1",
)

EXPECTED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "project_id",
        "version",
        "role",
        "execution_mode",
        "side_effects",
        "consumes_schemas",
        "produces_schemas",
        "power_meter_sources",
        "legacy_adapted",
        "source_schema",
        "notes",
    }
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


emitter = _load_module("emit_ecosystem_capability_testmod", EMITTER_PATH)
opsec = _load_module("opsec_hygiene_check_eco", OPSEC_SCRIPT)
verifier = _load_module("verify_benchmarks_eco", VERIFY_SCRIPT)


def _isolated_env() -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return env


def test_generator_imports_stdlib_only_and_zero_sibling_deps() -> None:
    tree = ast.parse(EMITTER_PATH.read_text(encoding="utf-8"), filename=str(EMITTER_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    non_stdlib = sorted(imported - sys.stdlib_module_names)
    assert non_stdlib == [], f"Generator must use stdlib only; found {non_stdlib}"


def test_standalone_zero_sibling_cli_execution(tmp_path: Path) -> None:
    # Run directly from repo in isolated mode (-I ignores PYTHONPATH and user site-packages).
    proc_stdout = subprocess.run(
        [sys.executable, "-I", str(EMITTER_PATH), "--stdout"],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        check=False,
    )
    assert proc_stdout.returncode == 0, proc_stdout.stderr.decode("utf-8", errors="replace")
    assert proc_stdout.stdout == MANIFEST_PATH.read_bytes()

    proc_check = subprocess.run(
        [sys.executable, "-I", str(EMITTER_PATH), "--check"],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_check.returncode == 0, proc_check.stderr
    assert "CAPABILITY-CHECK-PASS" in proc_check.stdout

    proc_selftest = subprocess.run(
        [sys.executable, "-I", str(EMITTER_PATH), "--self-test"],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_selftest.returncode == 0, proc_selftest.stderr
    assert "CAPABILITY-SELF-TEST-PASS" in proc_selftest.stdout


def test_standalone_script_runs_copied_without_repo_or_siblings(tmp_path: Path) -> None:
    # Copy ONLY the standalone script into an empty directory to prove zero repo/sibling coupling.
    standalone_dir = tmp_path / "isolated_only"
    standalone_dir.mkdir()
    copied_script = standalone_dir / "emit_ecosystem_capability.py"
    shutil.copy2(EMITTER_PATH, copied_script)
    out_manifest = standalone_dir / "out" / "capability.v1.json"

    proc_write = subprocess.run(
        [sys.executable, "-I", str(copied_script), "--write", "--output", str(out_manifest)],
        cwd=str(standalone_dir),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_write.returncode == 0, proc_write.stderr
    assert out_manifest.read_bytes() == MANIFEST_PATH.read_bytes()

    proc_validate = subprocess.run(
        [sys.executable, "-I", str(copied_script), "--validate", str(out_manifest)],
        cwd=str(standalone_dir),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_validate.returncode == 0, proc_validate.stderr
    assert "CAPABILITY-VALID" in proc_validate.stdout


def test_manifest_and_generator_byte_identity_and_drift_detection(tmp_path: Path) -> None:
    assert MANIFEST_PATH.is_file(), "ecosystem/capability.v1.json must exist"
    raw_bytes = MANIFEST_PATH.read_bytes()
    raw_text = raw_bytes.decode("utf-8", errors="strict")
    assert raw_text.endswith("\n") and not raw_text.endswith("\n\n")

    built = emitter.build_capability_manifest(ROOT)
    assert emitter.get_capability(ROOT) == built
    rendered = emitter.serialize_manifest(built)
    assert raw_bytes == rendered.encode("utf-8")

    # Mutated copy must fail --check with drift error.
    drifted = dict(built)
    drifted["notes"] = built["notes"] + " "
    drifted_path = tmp_path / "drifted.json"
    drifted_path.write_text(emitter.serialize_manifest(drifted), encoding="utf-8")
    proc_drift = subprocess.run(
        [sys.executable, "-I", str(EMITTER_PATH), "--check", "--input", str(drifted_path)],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_drift.returncode != 0
    assert "drift" in proc_drift.stderr.lower()


def test_manifest_schema_conformance_receipt_coverage_and_gpl_license() -> None:
    raw_bytes = MANIFEST_PATH.read_bytes()
    data = emitter.strict_load_json(raw_bytes)
    validated = emitter.validate_capability_manifest(data)
    emitter.verify_repo_consistency(validated, ROOT)

    assert set(validated.keys()) == EXPECTED_TOP_LEVEL_KEYS
    assert validated["schema_version"] == "boylenet.ecosystem.capability.v1"
    assert validated["project_id"] == "boylenet-multipath"
    assert validated["version"] == emitter.read_citation_version(ROOT) == "1.0.0"
    assert validated["role"] == "workload_runtime"
    assert validated["execution_mode"] == "live_optional"
    assert validated["side_effects"] == {
        "network_egress": True,
        "live_hardware_mutation": True,
        "subprocess_execution": True,
    }
    assert validated["consumes_schemas"] == []
    assert validated["produces_schemas"] == list(EXPECTED_PRODUCES_SCHEMAS)
    assert validated["power_meter_sources"] == []
    assert validated["legacy_adapted"] is False
    assert validated["source_schema"] == "boylenet.multipath.netns_inverted_and_4modes.v1"
    assert validated["source_schema"] in validated["produces_schemas"]
    assert len(validated["notes"]) <= 512

    # Explicitly prove the three physical v1 schemas and GPL-2.0-only license are documented.
    for token in (
        "physical_active_active.v1",
        "physical_usbc_blest.v1",
        "physical_usbc_blest_v2_fixed.v1",
        "GPL-2.0-only",
    ):
        assert token in validated["notes"]

    # Prove exact match against all archived JSON receipts under benchmarks/receipts/.
    disk_schemas: set[str] = set()
    for receipt in sorted(RECEIPTS_DIR.glob("*.json")):
        parsed = emitter.strict_load_json(receipt.read_bytes())
        disk_schemas.add(parsed["schema"])
    assert disk_schemas == set(validated["produces_schemas"])
    assert len(disk_schemas) == 5

    # License consistency across LICENSE, CITATION.cff, emitter, and this test file.
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "GNU GENERAL PUBLIC LICENSE" in license_text
    assert "Version 2, June 1991" in license_text
    assert emitter.read_citation_license(ROOT) == "GPL-2.0-only"
    assert "SPDX-License-Identifier: GPL-2.0-only" in EMITTER_PATH.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: GPL-2.0-only" in Path(__file__).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.pop("notes"),
        lambda d: d.__setitem__("extra_unknown", True),
        lambda d: d.__setitem__("schema_version", "boylenet.ecosystem.capability.v0"),
        lambda d: d.__setitem__("project_id", "Invalid_Upper"),
        lambda d: d.__setitem__("project_id", "x"),
        lambda d: d.__setitem__("version", "v1.0"),
        lambda d: d.__setitem__("role", "unknown_role"),
        lambda d: d.__setitem__("execution_mode", "live_only"),
        lambda d: d.__setitem__("side_effects", {"network_egress": False}),
        lambda d: d["side_effects"].__setitem__("network_egress", 1),
        lambda d: d.__setitem__("produces_schemas", ["dup", "dup"]),
        lambda d: d.__setitem__("produces_schemas", [""]),
        lambda d: d.__setitem__("produces_schemas", ["a" * 129]),
        lambda d: d.__setitem__("power_meter_sources", ["unknown_meter"]),
        lambda d: d.__setitem__("legacy_adapted", 0),
        lambda d: d.__setitem__("source_schema", "x" * 129),
        lambda d: d.__setitem__("notes", "n" * 513),
    ],
)
def test_validator_rejects_schema_violations_fail_closed(mutator: Any) -> None:
    payload = emitter.build_capability_manifest(ROOT)
    mutator(payload)
    with pytest.raises((TypeError, ValueError)):
        emitter.validate_capability_manifest(payload)


@pytest.mark.parametrize("flag", ["network_egress", "live_hardware_mutation", "subprocess_execution"])
def test_validator_enforces_simulation_only_and_grid_safety_invariants(flag: str) -> None:
    sim_bad = emitter.build_capability_manifest(ROOT)
    sim_bad["execution_mode"] = "simulation_only"
    sim_bad["side_effects"] = {
        "network_egress": False,
        "live_hardware_mutation": False,
        "subprocess_execution": False,
    }
    # Clean simulation_only manifest must pass.
    assert emitter.validate_capability_manifest(sim_bad)["execution_mode"] == "simulation_only"

    # Enabling any side-effect flag under simulation_only must fail closed.
    sim_bad["side_effects"][flag] = True
    with pytest.raises(ValueError, match="simulation_only"):
        emitter.validate_capability_manifest(sim_bad)

    # boylenet-grid must never declare non-simulation_only execution_mode.
    grid_bad = emitter.build_capability_manifest(ROOT)
    grid_bad["project_id"] = "boylenet-grid"
    grid_bad["execution_mode"] = "offline_analysis"
    grid_bad["side_effects"] = {
        "network_egress": False,
        "live_hardware_mutation": False,
        "subprocess_execution": False,
    }
    with pytest.raises(ValueError, match="boylenet-grid"):
        emitter.validate_capability_manifest(grid_bad)


def test_strict_json_rejects_nan_infinity_duplicates_and_bad_utf8() -> None:
    for bad in (
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"a": 1, "a": 2}',
        "   ",
        b"\xff\xfe",
    ):
        with pytest.raises((ValueError, UnicodeDecodeError, json.JSONDecodeError)):
            emitter.strict_load_json(bad)


def test_opsec_cleanliness_across_manifest_generator_tests_and_positive_controls() -> None:
    # 1. All new ecosystem files must pass repo OPSEC gate + benchmark verifier OPSEC gate.
    for path in (MANIFEST_PATH, EMITTER_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT).as_posix()
        assert opsec.scan_text(text, source=rel) == []
        assert verifier.scan_opsec_text(text, rel) == []

    # 2. Manifest raw text and parsed object must pass emitter OPSEC scanner.
    manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")
    assert emitter.scan_text_opsec(manifest_text) == []
    assert emitter.scan_manifest_opsec(emitter.strict_load_json(manifest_text)) == []

    # 3. Synthesized OPSEC positive controls must all be rejected fail-closed.
    synthesized_bad_notes = (
        f"rfc1918 {10}.{0}.{42}.{9}",
        f"rfc1918 {192}.{168}.{1}.{5}",
        f"loopback {127}.{0}.{0}.{1}",
        f"linklocal {169}.{254}.{1}.{2}",
        f"cgnat {100}.{64}.{0}.{1}",
        "path /" + "ho" + "me/alice/repo",
        "path /" + "ro" + "ot/key",
        "win C:\\" + "Us" + "ers\\alice",
        "mac " + ":".join(f"{octet:02x}" for octet in range(0xAA, 0xB0)),
        "dns host." + "loc" + "al",
        "-----BEGIN PRIVATE " + "KEY-----",
        "gh" + "p_" + ("AbCd1234" * 4),
        "sk" + "-" + ("AbCd1234" * 4),
        "AK" + "IA" + ("01234567" * 2),
        f"masked {192}.x.x.{1}",
    )
    for sample in synthesized_bad_notes:
        bad = emitter.build_capability_manifest(ROOT)
        bad["notes"] = sample
        with pytest.raises(ValueError, match="OPSEC"):
            emitter.validate_capability_manifest(bad)

    # 4. Forbidden key names must be rejected by scan_manifest_opsec.
    assert any(
        "forbidden_key" in finding
        for finding in emitter.scan_manifest_opsec({"api_key": "placeholder"})
    )
