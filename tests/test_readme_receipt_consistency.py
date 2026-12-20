# SPDX-License-Identifier: GPL-2.0-only
"""Strict README-vs-receipt consistency, OPSEC, finite-JSON, and hardware-fact tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
UPSTREAM_PLAN = ROOT / "docs" / "MPTCP_NET_NEXT_UPSTREAM_PLAN.md"
RECEIPTS_DIR = ROOT / "benchmarks" / "receipts"
OPSEC_SCRIPT = ROOT / ".github" / "scripts" / "opsec_hygiene_check.py"

NEG_CTRL_PATH = RECEIPTS_DIR / "physical_usbc_blest_active_active.json"
NEG_CTRL_SHA256 = "852c52839d1f616f8c6cd1414202ab1f18abb305e093a71621229e2314c4a388"

spec = importlib.util.spec_from_file_location("opsec_hygiene_check_rrc", OPSEC_SCRIPT)
assert spec is not None and spec.loader is not None
opsec = importlib.util.module_from_spec(spec)
sys.modules["opsec_hygiene_check_rrc"] = opsec
spec.loader.exec_module(opsec)

# Additional tokens not covered by opsec_hygiene_check.py (which already checks
# private IPv4, internal hostnames, and personal paths).
EXTRA_FORBIDDEN_RE = re.compile(r"(?:/dev/shm/bd-|\benp\d+s\d+f\d+\b)")


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant encountered: {token}")


def _assert_all_finite(obj: Any, loc: str = "$") -> None:
    if isinstance(obj, float):
        assert math.isfinite(obj), f"Non-finite float at {loc}: {obj}"
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_all_finite(v, f"{loc}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_all_finite(v, f"{loc}[{i}]")


def _load_receipt(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw, parse_constant=_reject_nonfinite)
    assert isinstance(data, dict), f"Receipt root must be JSON object: {path}"
    _assert_all_finite(data, path.name)
    return data


def _strip_md(cell: str) -> str:
    return cell.strip().strip("`").replace("**", "").strip()


def _parse_markdown_tables(md_text: str) -> list[tuple[list[str], list[list[str]]]]:
    tables: list[tuple[list[str], list[list[str]]]] = []
    lines = md_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith("|") and i + 1 < len(lines) and lines[i + 1].strip().startswith("|---"):
            headers = [_strip_md(c) for c in line.strip("|").split("|")]
            rows: list[list[str]] = []
            j = i + 2
            while j < len(lines) and lines[j].strip().startswith("|"):
                rows.append([_strip_md(c) for c in lines[j].strip().strip("|").split("|")])
                j += 1
            tables.append((headers, rows))
            i = j
        else:
            i += 1
    return tables


def _find_table(tables: list[tuple[list[str], list[list[str]]]], first_cols: tuple[str, ...]) -> list[dict[str, str]]:
    for headers, rows in tables:
        if tuple(headers[: len(first_cols)]) == first_cols:
            return [dict(zip(headers, row, strict=True)) for row in rows]
    raise AssertionError(f"Table with leading columns {first_cols!r} not found in README.md")


def test_all_receipts_referenced_valid_finite_and_opsec_clean() -> None:
    readme_text = README.read_text(encoding="utf-8")
    referenced = set(re.findall(r"benchmarks/receipts/[A-Za-z0-9_.-]+\.json", readme_text))
    assert referenced, "README.md must reference archived JSON receipts"

    on_disk = {f"benchmarks/receipts/{p.name}" for p in RECEIPTS_DIR.glob("*.json")}
    assert referenced == on_disk, f"Mismatch between README refs {referenced} and disk {on_disk}"

    for rel in sorted(referenced):
        path = ROOT / rel
        assert path.is_file(), f"Missing receipt referenced in README.md: {rel}"
        raw = path.read_text(encoding="utf-8")
        _load_receipt(path)
        assert opsec.scan_text(raw, source=rel) == []
        assert EXTRA_FORBIDDEN_RE.search(raw) is None, f"Forbidden string in {rel}"

    for doc in (README, UPSTREAM_PLAN):
        doc_text = doc.read_text(encoding="utf-8")
        assert opsec.scan_text(doc_text, source=doc.name) == []
        assert EXTRA_FORBIDDEN_RE.search(doc_text) is None, f"Forbidden string in {doc.name}"


def test_immutable_negative_control_receipt_intact() -> None:
    digest = hashlib.sha256(NEG_CTRL_PATH.read_bytes()).hexdigest()
    assert digest == NEG_CTRL_SHA256, "Immutable negative-control receipt was modified!"

    data = _load_receipt(NEG_CTRL_PATH)
    stall_runs = [
        r
        for r in data["runs"]
        if r["scheduler"] == "usbc_blest" and "node-b_to_node-a" in r["direction"]
    ]
    assert len(stall_runs) == 1
    stall = stall_runs[0]
    assert stall["bulk_gbps"] == 0.002
    assert stall["bulk_mbps"] == 1.5
    assert stall["bulk_mib"] == 2.8
    assert stall["wall_s"] == 15.019
    assert stall["tx_usbc_mib"] == 0.5
    assert stall["tx_eth_mib"] == 0.4

    fixed = _load_receipt(RECEIPTS_DIR / "physical_usbc_blest_v2_fixed.json")
    assert fixed["preserved_negative_control"]["sha256"] == NEG_CTRL_SHA256
    assert fixed["preserved_negative_control"]["bulk_gbps"] == 0.002


def test_readme_v1_historical_table_matches_receipts() -> None:
    tables = _parse_markdown_tables(README.read_text(encoding="utf-8"))
    rows = _find_table(tables, ("Mode & Direction", "Scheduler", "Bulk Goodput"))

    backup = _load_receipt(RECEIPTS_DIR / "physical_usbc_blest_backup.json")
    aa = _load_receipt(NEG_CTRL_PATH)

    def _lookup(receipt: dict[str, Any], sched: str, substr: str) -> dict[str, Any]:
        hits = [r for r in receipt["runs"] if r["scheduler"] == sched and substr in r["direction"]]
        assert len(hits) == 1, f"Expected 1 run for {sched}/{substr}, got {len(hits)}"
        return hits[0]

    assert len(rows) == 8
    for row in rows:
        label = row["Mode & Direction"]
        sched = row["Scheduler"]
        dir_key = "node-a_to_node-b" if "node-a -> node-b" in label else "node-b_to_node-a"
        src = backup if label.startswith("Backup Eth") else aa
        rec = _lookup(src, sched, dir_key)
        assert row["Bulk Goodput"] == f"{rec['bulk_gbps']:.3f} Gbps"
        assert row["USB-C TX"] == f"{rec['tx_usbc_mib']:.1f} MiB"
        assert row["Eth TX (Spillover)"] == f"{rec['tx_eth_mib']:.1f} MiB"
        assert row["RPC p50 / p99"] == f"{rec['rpc_p50_ms']:.3f} / {rec['rpc_p99_ms']:.3f} ms"


def test_readme_official_netns_table_matches_receipt() -> None:
    tables = _parse_markdown_tables(README.read_text(encoding="utf-8"))
    rows = _find_table(tables, ("Scenario", "Scheduler", "Goodput (Mbps)"))
    data = _load_receipt(RECEIPTS_DIR / "netns_asym_v2_receipt.json")
    assert data["measured"] is True
    assert len(rows) == len(data["results"]) == 9

    by_key = {(r["scenario"], r["scheduler"]): r for r in data["results"]}
    for row in rows:
        rec = by_key[(row["Scenario"], row["Scheduler"])]
        assert row["Goodput (Mbps)"] == f"{rec['goodput_mbps']:.2f}"
        expected_eth = "n/a" if rec["eth_spillover"] is None else str(rec["eth_spillover"]["eth_bytes_sent"])
        assert row["Eth TX (B)"] == expected_eth
        assert row["RPC p50 / p99 (ms)"] == f"{rec['rpc']['p50_ms']:.3f} / {rec['rpc']['p99_ms']:.3f}"
        assert row["Retransmits"] == str(rec["retransmits"])


def test_readme_netns_4modes_table_matches_receipt_and_mp_join_verified() -> None:
    tables = _parse_markdown_tables(README.read_text(encoding="utf-8"))
    rows = _find_table(tables, ("Scenario", "Config", "Goodput (Gbps)"))
    data = _load_receipt(RECEIPTS_DIR / "netns_inverted_and_4modes_receipt.json")

    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in data["joined_mp_join_verified_runs"]:
        by_key[(rec["scenario"], rec["config"])] = rec
        # Positive control: every *_joined / mixed_3path_sym_delay run must verify MP_JOIN.
        join_rx = rec["bulk"]["srv_nstat_delta"].get("MPTcpExtMPJoinAckRx", 0)
        expected_min = 4 if rec["scenario"] == "mixed_3path_sym_delay" else 3
        assert join_rx >= expected_min, f"Missing MP_JOIN on {rec['scenario']}/{rec['config']}: {join_rx}"

    for rec in data["extended_suite_runs"]:
        if rec["scenario"] in {"asym_fwd", "flap_recovery", "tight_rcvbuf_guard"}:
            by_key[(rec["scenario"], rec["config"])] = rec

    assert len(rows) == len(by_key) == 36
    for row in rows:
        rec = by_key[(row["Scenario"], row["Config"])]
        bulk = rec["bulk"]
        tx = bulk["per_path_tx_mib"]
        assert row["Goodput (Gbps)"] == f"{bulk['goodput_gbps']:.3f}"
        assert row["USB-C1 TX (MiB)"] == f"{tx['usbc1']:.2f}"
        assert row["Eth TX (MiB)"] == (f"{tx['eth']:.2f}" if "eth" in tx else "n/a")
        assert row["USB-C3 TX (MiB)"] == (f"{tx['usbc3']:.2f}" if "usbc3" in tx else "n/a")
        rpc = rec["rpc"]
        assert row["RPC p50 / p95 / p99 (ms)"] == f"{rpc['p50_ms']:.3f} / {rpc['p95_ms']:.3f} / {rpc['p99_ms']:.3f}"
        rtx = bulk["cli_nstat_delta"].get("MPTcpExtMPTCPRetrans", 0)
        assert row["MPTCP Retrans"] == str(rtx)
        assert row["CPU (%)"] == f"{bulk['cpu_util_pct']:.2f}"


def test_readme_physical_v2_table_matches_receipt() -> None:
    tables = _parse_markdown_tables(README.read_text(encoding="utf-8"))
    rows = _find_table(tables, ("Endpoint Mode", "Direction", "Config"))
    data = _load_receipt(RECEIPTS_DIR / "physical_usbc_blest_v2_fixed.json")
    assert len(data["runs"]) == 24
    assert len(rows) == 24

    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rec in data["runs"]:
        assert rec["rcvbuf_bytes"] == 4194304
        assert rec["cli_err"] is None
        dir_label = "node-a -> node-b" if rec["direction"].startswith("node-a_to_node-b") else "node-b -> node-a"
        by_key[(rec["endpoint_mode"], dir_label, rec["config"])] = rec

    for row in rows:
        rec = by_key[(row["Endpoint Mode"], row["Direction"], row["Config"])]
        assert row["Bulk (Gbps)"] == f"{rec['bulk_gbps']:.3f}"
        assert row["USB-C TX (MiB)"] == f"{rec['tx_usbc_mib']:.2f}"
        assert row["Eth TX (MiB)"] == f"{rec['tx_eth_mib']:.2f}"
        rpc = rec["rpc"]
        assert row["RPC p50 / p95 / p99 (ms)"] == f"{rpc['p50_ms']:.3f} / {rpc['p95_ms']:.3f} / {rpc['p99_ms']:.3f}"
        rtx = rec["cli_nstat_delta"].get("MPTcpExtMPTCPRetrans", 0)
        assert row["MPTCP Retrans"] == str(rtx)
        assert row["Sender CPU (%)"] == f"{rec['sender_cpu_pct']:.2f}"


def test_hardware_correction_and_dual_root_cause_documented() -> None:
    allowed_25g_contexts = (
        "not",
        "originally labeled",
        "netns",
        "inverted",
        "eth > usb-c",
        "2.5g eth > 2.2g usb-c",
        "2.5 gbps `tbf`",
        "25gbe",
        "formerly",
    )
    for doc in (README, UPSTREAM_PLAN):
        text = doc.read_text(encoding="utf-8")
        assert "1000Mb/s" in text, f"{doc.name} missing 1000Mb/s hardware fact"
        assert "9000" in text, f"{doc.name} missing MTU 9000 hardware fact"
        assert "backlog_list" in text, f"{doc.name} missing core backlog_list root cause"
        assert "a7ba9265ff" in text, f"{doc.name} missing mptcp_net-next a7ba9265ff ref"
        assert "773-780" in text and "2445-2455" in text, f"{doc.name} missing protocol.c line refs"
        for idx, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if "2.5g" in low or "2.5 gbps" in low:
                assert any(ctx in low for ctx in allowed_25g_contexts), (
                    f"Uncontextualized stale 2.5G claim in {doc.name}:{idx}: {line}"
                )
