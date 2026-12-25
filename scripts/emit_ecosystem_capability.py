#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-stdlib generator and validator for ecosystem/capability.v1.json.

Emits and fail-closed validates this repository's standalone declaration for
the ``boylenet.ecosystem.capability.v1`` contract (optional peer discovery via
``boylenet.ecosystem.v1``). Zero third-party or sibling-repository imports.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH: Final[Path] = REPO_ROOT / "ecosystem" / "capability.v1.json"

CAPABILITY_SCHEMA_VERSION: Final[str] = "boylenet.ecosystem.capability.v1"
PROJECT_ID: Final[str] = "boylenet-multipath"
DEFAULT_VERSION: Final[str] = "1.0.0"
EXPECTED_LICENSE_SPDX: Final[str] = "GPL-2.0-only"
PROJECT_ROLE: Final[str] = "workload_runtime"
EXECUTION_MODE: Final[str] = "live_optional"
SOURCE_SCHEMA: Final[str] = "boylenet.multipath.netns_inverted_and_4modes.v1"

MAX_JSON_BYTES: Final[int] = 10 * 1024 * 1024
MAX_JSON_DEPTH: Final[int] = 64

PRODUCES_SCHEMAS: Final[tuple[str, ...]] = (
    "boylenet.multipath.netns_inverted_and_4modes.v1",
    "netns-asym-bench-v1",
    "boylenet.multipath.physical_active_active.v1",
    "boylenet.multipath.physical_usbc_blest.v1",
    "boylenet.multipath.physical_usbc_blest_v2_fixed.v1",
)
POWER_METER_SOURCES: Final[tuple[str, ...]] = ()
MANIFEST_NOTES: Final[str] = (
    "GPL-2.0-only asymmetric USB-C+Ethernet MPTCP scheduler (usbc_blest), CO-RE eBPF "
    "TCP-to-MPTCP upgrader, FRR OSPF/BFD guards, and netns/physical benchmark harness. "
    "Offline verification/dry-run needs zero sibling repos or live privileges; optional "
    "live tools mutate kernel BPF/MPTCP/routing state or probe SSH inventory. Produces "
    "netns_inverted_and_4modes.v1, netns-asym-bench-v1, physical_active_active.v1, "
    "physical_usbc_blest.v1, and physical_usbc_blest_v2_fixed.v1."
)

ALLOWED_ROLES: Final[frozenset[str]] = frozenset(
    {
        "topology",
        "power_admission",
        "workload_runtime",
        "benchmark_verifier",
        "public_observatory",
        "adapter",
    }
)
ALLOWED_EXECUTION_MODES: Final[frozenset[str]] = frozenset(
    {"simulation_only", "offline_analysis", "live_optional"}
)
ALLOWED_POWER_METER_SOURCES: Final[frozenset[str]] = frozenset(
    {
        "rapl_pkg",
        "rapl_psys",
        "nvml_board",
        "wall_ups",
        "pdu_outlet",
        "redfish_psu",
        "external_wall_meter",
    }
)
REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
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
SIDE_EFFECT_KEYS: Final[frozenset[str]] = frozenset(
    {"network_egress", "live_hardware_mutation", "subprocess_execution"}
)

_PROJECT_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_SEMVER_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$"
)
_CFF_VERSION_RE: Final[re.Pattern[str]] = re.compile(
    r'^version:\s*["\']?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)["\']?\s*$'
)
_CFF_LICENSE_RE: Final[re.Pattern[str]] = re.compile(
    r'^license:\s*["\']?([A-Za-z0-9.+-]+)["\']?\s*$'
)

_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?<![\d.]){_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}(?!\d|\.\d)"
)
_PRIVATE_IPV4_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x0A000000, 0x0AFFFFFF),  # RFC 1918 /8
    (0x64400000, 0x647FFFFF),  # RFC 6598 CGNAT /10
    (0x7F000000, 0x7FFFFFFF),  # RFC 1122 loopback /8
    (0xA9FE0000, 0xA9FEFFFF),  # RFC 3927 link-local /16
    (0xAC100000, 0xAC1FFFFF),  # RFC 1918 /12
    (0xC0A80000, 0xC0A8FFFF),  # RFC 1918 /16
)

# Split literal prefixes so this file passes repository OPSEC pattern scans cleanly.
_FORBIDDEN_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "user_home_path",
        re.compile(r"(?i)(?<![A-Za-z0-9_])/(?:ho" + r"me|Us" + r"ers)/[A-Za-z0-9._-]+"),
    ),
    ("root_home_path", re.compile(r"(?<![A-Za-z0-9_])/ro" + r"ot/(?:[A-Za-z0-9._-]+)?")),
    ("windows_user_path", re.compile(r"(?i)[A-Z]:\\Us" + r"ers\\[A-Za-z0-9._-]+")),
    (
        "mac_address",
        re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"),
    ),
    (
        "internal_dns_suffix",
        re.compile(r"(?i)\b[a-z0-9-]+\.(?:loc" + r"al|lan|ho" + r"me\.arpa|internal|corp)\b"),
    ),
    (
        "private_key_header",
        re.compile(
            r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE " + r"KEY-----"
        ),
    ),
    (
        "token_prefix_github",
        re.compile(
            r"\b(?:" + r"gh" + r"[pousr]_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{20,})\b"
        ),
    ),
    ("token_prefix_openai", re.compile(r"\b" + r"sk" + r"-[A-Za-z0-9_-]{20,}\b")),
    ("token_prefix_aws", re.compile(r"\b" + r"AK" + r"IA[0-9A-Z]{16}\b")),
    (
        "masked_lan_ip",
        re.compile(
            r"(?<![\w.])(?:10|172|192)\.(?:(?:\d{1,3}|[xX*])\.){2}(?:\d{1,3}|[xX*])(?!\w)"
        ),
    ),
    ("non_finite_token", re.compile(r"(?<![A-Za-z0-9_])(?:NaN|-?Infinity)(?!\w)")),
)
_FORBIDDEN_KEY_NAMES: Final[frozenset[str]] = frozenset(
    {
        "api_key",
        "access_token",
        "private_key",
        "password",
        "secret",
        "ssh_key",
        "mac_address",
        "bmc_ip",
        "mgmt_ip",
        "host_ip",
        "internal_ip",
    }
)


def read_citation_version(repo_root: Path = REPO_ROOT) -> str:
    """Return the semver ``version`` field from ``CITATION.cff`` (or default if absent)."""
    citation_path = repo_root / "CITATION.cff"
    if not citation_path.is_file():
        return DEFAULT_VERSION
    for line in citation_path.read_text(encoding="utf-8").splitlines():
        match = _CFF_VERSION_RE.match(line.strip())
        if match:
            return match.group(1)
    raise ValueError(f"Could not find valid semver version in {citation_path.name}")


def read_citation_license(repo_root: Path = REPO_ROOT) -> str | None:
    """Return the SPDX ``license`` field from ``CITATION.cff``, or ``None`` if absent."""
    citation_path = repo_root / "CITATION.cff"
    if not citation_path.is_file():
        return None
    for line in citation_path.read_text(encoding="utf-8").splitlines():
        match = _CFF_LICENSE_RE.match(line.strip())
        if match:
            return match.group(1)
    raise ValueError(f"Could not find license field in {citation_path.name}")


def discover_receipt_schemas(repo_root: Path = REPO_ROOT) -> tuple[str, ...]:
    """Return sorted unique ``schema`` tokens from ``benchmarks/receipts/*.json``."""
    receipts_dir = repo_root / "benchmarks" / "receipts"
    if not receipts_dir.is_dir():
        return ()
    schemas: set[str] = set()
    for path in sorted(receipts_dir.glob("*.json")):
        parsed = strict_load_json(path.read_bytes())
        if not isinstance(parsed, Mapping):
            raise TypeError(f"Receipt root must be an object: {path.name}")
        token = parsed.get("schema")
        if not isinstance(token, str) or not token.strip():
            raise ValueError(f"Receipt missing string schema token: {path.name}")
        schemas.add(token.strip())
    return tuple(sorted(schemas))


def build_capability_manifest(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Construct and validate the canonical ``boylenet.ecosystem.capability.v1`` manifest."""
    manifest: dict[str, Any] = {
        "schema_version": CAPABILITY_SCHEMA_VERSION,
        "project_id": PROJECT_ID,
        "version": read_citation_version(repo_root),
        "role": PROJECT_ROLE,
        "execution_mode": EXECUTION_MODE,
        "side_effects": {
            "network_egress": True,
            "live_hardware_mutation": True,
            "subprocess_execution": True,
        },
        "consumes_schemas": [],
        "produces_schemas": list(PRODUCES_SCHEMAS),
        "power_meter_sources": list(POWER_METER_SOURCES),
        "legacy_adapted": False,
        "source_schema": SOURCE_SCHEMA,
        "notes": MANIFEST_NOTES,
    }
    validate_capability_manifest(manifest)
    return manifest


def get_capability(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Optional programmatic discovery hook returning a validated capability dict."""
    return build_capability_manifest(repo_root)


def serialize_manifest(manifest: Mapping[str, Any]) -> str:
    """Validate and serialize a capability manifest deterministically with trailing newline."""
    validate_capability_manifest(manifest)
    return json.dumps(manifest, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Disallowed non-finite JSON constant: {token}")


def _assert_finite_tree(value: Any, label: str = "root", depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds maximum ({MAX_JSON_DEPTH}) at {label}")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite float at {label}")
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_finite_tree(item, f"{label}[{idx}]", depth + 1)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"JSON object key must be string at {label}")
            _assert_finite_tree(item, f"{label}.{key}", depth + 1)


def strict_load_json(raw: str | bytes) -> Any:
    """Parse strict RFC 8259 JSON, rejecting duplicates, non-UTF-8, deep nesting, and NaN."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_JSON_BYTES:
            raise ValueError(f"JSON payload exceeds max bytes ({MAX_JSON_BYTES})")
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        encoded = raw.encode("utf-8", errors="strict")
        if len(encoded) > MAX_JSON_BYTES:
            raise ValueError(f"JSON payload exceeds max bytes ({MAX_JSON_BYTES})")
        text = raw
    else:
        raise TypeError("strict_load_json requires str or bytes")

    if not text.strip():
        raise ValueError("Empty JSON payload")

    parsed = json.loads(
        text,
        object_pairs_hook=_no_duplicate_pairs,
        parse_constant=_reject_constant,
    )
    _assert_finite_tree(parsed)
    return parsed


def _ipv4_to_int(addr: str) -> int:
    a, b, c, d = (int(part) for part in addr.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def scan_text_opsec(text: str, *, allow_non_finite_token: bool = False) -> list[str]:
    """Return OPSEC violation codes found in ``text`` (empty list when clean)."""
    findings: list[str] = []
    for match in _IPV4_RE.finditer(text):
        ip_int = _ipv4_to_int(match.group(0))
        if any(lo <= ip_int <= hi for lo, hi in _PRIVATE_IPV4_RANGES):
            findings.append("private_ipv4")
            break
    for code, pattern in _FORBIDDEN_PATTERNS:
        if allow_non_finite_token and code == "non_finite_token":
            continue
        if pattern.search(text):
            findings.append(code)
    return findings


def _scan_value_opsec(value: Any, path: str, findings: list[str], depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        findings.append(f"max_depth_exceeded:{path}")
        return
    if isinstance(value, str):
        for code in scan_text_opsec(value, allow_non_finite_token=True):
            findings.append(f"{code}:{path}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_value_opsec(item, f"{path}[{idx}]", findings, depth + 1)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in _FORBIDDEN_KEY_NAMES:
                findings.append(f"forbidden_key:{path}.{key_str}")
            for code in scan_text_opsec(key_str, allow_non_finite_token=True):
                findings.append(f"{code}:{path}.{key_str}")
            _scan_value_opsec(item, f"{path}.{key_str}", findings, depth + 1)


def scan_manifest_opsec(payload: Any, *, label: str = "capability") -> list[str]:
    """Return sorted unique OPSEC violation strings for ``payload``."""
    findings: list[str] = []
    _scan_value_opsec(payload, label, findings)
    return sorted(set(findings))


def _validate_string_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list):
        raise TypeError(f"{field} must be an array of strings")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not (1 <= len(item) <= 128):
            raise ValueError(f"{field} entries must be non-empty strings <= 128 chars")
        if item in seen:
            raise ValueError(f"{field} contains duplicate entry: {item!r}")
        seen.add(item)
    return value


def validate_capability_manifest(data: Any) -> dict[str, Any]:
    """Validate ``data`` strictly against ``boylenet.ecosystem.capability.v1`` and OPSEC."""
    if not isinstance(data, Mapping):
        raise TypeError("capability manifest must be a JSON object")

    keys = set(data.keys())
    if keys != REQUIRED_KEYS:
        missing = sorted(REQUIRED_KEYS - keys)
        extra = sorted(keys - REQUIRED_KEYS)
        raise ValueError(
            f"capability manifest keys mismatch (missing={missing}, extra={extra})"
        )

    opsec_findings = scan_manifest_opsec(data, label="capability")
    if opsec_findings:
        raise ValueError(f"OPSEC gate rejected manifest: {', '.join(opsec_findings[:5])}")

    schema_version = data["schema_version"]
    if not isinstance(schema_version, str) or schema_version != CAPABILITY_SCHEMA_VERSION:
        raise ValueError(f"invalid schema_version: {schema_version!r}")

    project_id = data["project_id"]
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.fullmatch(project_id):
        raise ValueError(f"invalid project_id: {project_id!r}")

    version = data["version"]
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid semver version: {version!r}")

    role = data["role"]
    if not isinstance(role, str) or role not in ALLOWED_ROLES:
        raise ValueError(f"invalid role: {role!r}")

    execution_mode = data["execution_mode"]
    if not isinstance(execution_mode, str) or execution_mode not in ALLOWED_EXECUTION_MODES:
        raise ValueError(f"invalid execution_mode: {execution_mode!r}")

    side_effects = data["side_effects"]
    if not isinstance(side_effects, Mapping) or set(side_effects.keys()) != SIDE_EFFECT_KEYS:
        raise ValueError("side_effects must contain exact boolean flag keys")
    for flag in sorted(SIDE_EFFECT_KEYS):
        if not isinstance(side_effects[flag], bool):
            raise TypeError(f"side_effects.{flag} must be a boolean")

    if project_id == "boylenet-grid" and execution_mode != "simulation_only":
        raise ValueError("boylenet-grid must declare execution_mode == 'simulation_only'")
    if execution_mode == "simulation_only" and any(side_effects.values()):
        raise ValueError(
            "simulation_only mode forbids network_egress, live_hardware_mutation, "
            "and subprocess_execution"
        )

    _validate_string_list(data["consumes_schemas"], "consumes_schemas")
    _validate_string_list(data["produces_schemas"], "produces_schemas")
    meters = _validate_string_list(data["power_meter_sources"], "power_meter_sources")
    for meter in meters:
        if meter not in ALLOWED_POWER_METER_SOURCES:
            raise ValueError(f"unknown power_meter_sources entry: {meter!r}")

    if not isinstance(data["legacy_adapted"], bool):
        raise TypeError("legacy_adapted must be a boolean")

    source_schema = data["source_schema"]
    if source_schema is not None and (
        not isinstance(source_schema, str) or len(source_schema) > 128
    ):
        raise ValueError("source_schema must be a string <= 128 chars or null")

    notes = data["notes"]
    if not isinstance(notes, str) or len(notes) > 512:
        raise ValueError("notes must be a string <= 512 chars")

    return dict(data)


def verify_repo_consistency(manifest: Mapping[str, Any], repo_root: Path = REPO_ROOT) -> None:
    """Verify manifest matches repository license, version, and archived receipt schemas."""
    cff_license = read_citation_license(repo_root)
    if cff_license is not None and cff_license != EXPECTED_LICENSE_SPDX:
        raise ValueError(
            f"CITATION.cff license mismatch: {cff_license!r} != {EXPECTED_LICENSE_SPDX!r}"
        )
    license_path = repo_root / "LICENSE"
    if license_path.is_file():
        license_text = license_path.read_text(encoding="utf-8")
        if "GNU GENERAL PUBLIC LICENSE" not in license_text or "Version 2, June 1991" not in license_text:
            raise ValueError("LICENSE does not match GPL-2.0-only")
    if EXPECTED_LICENSE_SPDX not in str(manifest.get("notes", "")):
        raise ValueError(f"manifest notes must accurately document {EXPECTED_LICENSE_SPDX}")

    receipt_schemas = discover_receipt_schemas(repo_root)
    if receipt_schemas:
        declared = set(manifest.get("produces_schemas", ()))
        if set(receipt_schemas) != declared:
            raise ValueError(
                f"produces_schemas {sorted(declared)} != archived receipts {list(receipt_schemas)}"
            )


def run_self_test() -> list[str]:
    """Positive and negative controls for strict JSON, capability schema, and OPSEC rules."""
    errors: list[str] = []

    base = build_capability_manifest()

    # 1. Strict JSON: NaN and duplicate keys must fail.
    for label, payload in (
        ("nan", '{"x": NaN}'),
        ("dup_key", '{"a": 1, "a": 2}'),
    ):
        try:
            strict_load_json(payload)
            errors.append(f"strict_load_json failed to reject {label}")
        except ValueError:
            pass

    # 2. Extra/missing keys must fail.
    extra = dict(base)
    extra["unexpected_field"] = True
    try:
        validate_capability_manifest(extra)
        errors.append("validator failed to reject extra top-level key")
    except ValueError:
        pass

    # 3. simulation_only with side effect must fail.
    bad_sim = dict(base)
    bad_sim["execution_mode"] = "simulation_only"
    bad_sim["side_effects"] = {
        "network_egress": False,
        "live_hardware_mutation": False,
        "subprocess_execution": True,
    }
    try:
        validate_capability_manifest(bad_sim)
        errors.append("validator failed to reject simulation_only side_effects")
    except ValueError:
        pass

    # 4. boylenet-grid non-simulation_only must fail.
    bad_grid = dict(base)
    bad_grid["project_id"] = "boylenet-grid"
    bad_grid["execution_mode"] = "offline_analysis"
    bad_grid["side_effects"] = {
        "network_egress": False,
        "live_hardware_mutation": False,
        "subprocess_execution": False,
    }
    try:
        validate_capability_manifest(bad_grid)
        errors.append("validator failed to reject non-simulation_only boylenet-grid")
    except ValueError:
        pass

    # 5. OPSEC positive controls (synthesized dynamically).
    bad_ip = f"{10}.{0}.{1}.{42}"
    bad_home = "/" + "ho" + "me/" + "demo" + "/repo"
    bad_tok = "gh" + "p_" + ("A1b2C3d4" * 4)
    for label, sample in (
        ("private_ipv4", f"addr={bad_ip}"),
        ("user_home_path", bad_home),
        ("token_prefix_github", bad_tok),
    ):
        bad_opsec = dict(base)
        bad_opsec["notes"] = sample
        try:
            validate_capability_manifest(bad_opsec)
            errors.append(f"OPSEC positive control failed for {label}")
        except ValueError:
            pass

    # 6. Clean manifest negative control must pass.
    if scan_text_opsec(serialize_manifest(base)):
        errors.append("OPSEC negative control failed on canonical manifest")

    return errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate or validate ecosystem/capability.v1.json (stdlib only)."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="Write the canonical manifest to --output (default: ecosystem/capability.v1.json).",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Validate --input (default: ecosystem/capability.v1.json) and verify zero drift.",
    )
    mode.add_argument(
        "--validate",
        metavar="PATH",
        help="Strictly validate any capability v1 JSON file at PATH.",
    )
    mode.add_argument(
        "--stdout",
        action="store_true",
        help="Print the canonical manifest JSON to stdout (default when no mode is set).",
    )
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in positive and negative controls.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Destination path for --write.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Manifest path for --check.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.self_test:
            st_errors = run_self_test()
            if st_errors:
                for err in st_errors:
                    print(f"CAPABILITY-SELF-TEST-FAIL: {err}", file=sys.stderr)
                return 1
            print("CAPABILITY-SELF-TEST-PASS")
            return 0

        if args.validate:
            target = Path(args.validate)
            raw_bytes = target.read_bytes()
            data = strict_load_json(raw_bytes)
            validate_capability_manifest(data)
            opsec_hits = scan_text_opsec(raw_bytes.decode("utf-8", errors="strict"))
            if opsec_hits:
                raise ValueError(f"OPSEC gate rejected raw text: {', '.join(opsec_hits)}")
            print(f"CAPABILITY-VALID: {target.name}")
            return 0

        expected = build_capability_manifest()
        rendered = serialize_manifest(expected)

        if args.check:
            target = Path(args.input)
            raw_bytes = target.read_bytes()
            actual_text = raw_bytes.decode("utf-8", errors="strict")
            actual = strict_load_json(raw_bytes)
            validate_capability_manifest(actual)
            verify_repo_consistency(actual, REPO_ROOT)
            opsec_hits = scan_text_opsec(actual_text)
            if opsec_hits:
                raise ValueError(f"OPSEC gate rejected raw text: {', '.join(opsec_hits)}")
            if actual_text != rendered:
                raise ValueError(
                    f"Manifest drift detected in {target.name}; regenerate with --write"
                )
            print(f"CAPABILITY-CHECK-PASS: {target.name}")
            return 0

        if args.write:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered, encoding="utf-8")
            print(f"CAPABILITY-WROTE: {target.name}")
            return 0

        sys.stdout.write(rendered)
        return 0
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"CAPABILITY-ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
