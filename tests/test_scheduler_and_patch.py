# SPDX-License-Identifier: GPL-2.0-only
"""Static invariant & patch-sync checks for scheduler/mptcp_usbc_blest.c and patch 0003."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHED_C = ROOT / "scheduler" / "mptcp_usbc_blest.c"
PATCH_0003 = ROOT / "scheduler" / "patches" / "0003-mptcp-export-sched-ops-and-add-usbc-blest.patch"
KBUILD = ROOT / "scheduler" / "Kbuild"
MAKEFILE = ROOT / "scheduler" / "Makefile"

EXPECTED_AUTHOR = 'MODULE_AUTHOR("Matthew Boyle <132790785+mcboyle@users.noreply.github.com>");'
EXPECTED_EXPORTS = (
    "EXPORT_SYMBOL_GPL(mptcp_sched_find);",
    "EXPORT_SYMBOL_GPL(mptcp_register_scheduler);",
    "EXPORT_SYMBOL_GPL(mptcp_unregister_scheduler);",
    "EXPORT_SYMBOL_GPL(mptcp_subflow_set_scheduled);",
    "EXPORT_SYMBOL_GPL(mptcp_subflow_active);",
)


def test_scheduler_spdx_and_author() -> None:
    text = SCHED_C.read_text(encoding="utf-8")
    assert text.startswith("// SPDX-License-Identifier: GPL-2.0-only\n")
    assert EXPECTED_AUTHOR in text
    assert "@gmail.com" not in text
    assert 'MODULE_LICENSE("GPL");' in text


def test_scheduler_key_design_guards() -> None:
    text = SCHED_C.read_text(encoding="utf-8")
    for token in (
        "USBC_BLEST_RPC_THRESH_BYTES\t65536ULL",
        "USBC_BLEST_1GBE_SPILL_CAP\t262144U",
        "USBC_BLEST_USBC_MIN_MTU\t\t16384U",
        "USBC_BLEST_LAMBDA_NUM\t\t11ULL",
        "USBC_BLEST_LAMBDA_DEN\t\t10ULL",
        "BUILD_BUG_ON(sizeof(struct mptcp_sched_ops) != 128);",
        "MPTCP_USBC_BLEST_VERIFY_BTF_ABI();",
        "tcp_rtx_and_write_queues_empty",
        "usbc_blest_set_timeout",
        "after64(wnd_end, snd_nxt)",
        "check_mul_overflow",
        "check_add_overflow",
        'no snd_wnd == 0 filter',
        "return mptcp_register_scheduler(&mptcp_sched_usbc_blest);",
    ):
        assert token in text, f"missing invariant token: {token}"


def test_kbuild_and_makefile_decoupled_from_xhci() -> None:
    for path in (KBUILD, MAKEFILE):
        text = path.read_text(encoding="utf-8")
        assert "GPL-2.0-only" in text
        assert "mptcp_usbc_blest.o" in text
        assert "xhci-dbgnet" not in text


def test_patch_0003_exports_and_matches_scheduler_source() -> None:
    patch_text = PATCH_0003.read_text(encoding="utf-8")
    assert "From: Matthew Boyle <132790785+mcboyle@users.noreply.github.com>" in patch_text
    assert ".local>" not in patch_text
    assert "@gmail.com" not in patch_text
    assert EXPECTED_AUTHOR in patch_text
    for sym in EXPECTED_EXPORTS:
        assert f"+{sym}" in patch_text, f"missing export in patch 0003: {sym}"

    # Extract added lines of net/mptcp/mptcp_usbc_blest.c hunk and assert exact match.
    marker = "+++ b/net/mptcp/mptcp_usbc_blest.c\n"
    assert marker in patch_text
    after = patch_text.split(marker, 1)[1]
    lines: list[str] = []
    for raw in after.splitlines():
        if raw.startswith("diff --git "):
            break
        if raw.startswith("@@ "):
            continue
        if raw.startswith("+"):
            lines.append(raw[1:])
    expected_lines = SCHED_C.read_text(encoding="utf-8").splitlines()
    assert lines == expected_lines

    # Regression guard (N1): tristate (=m) builds calling non-inline
    # mptcp_subflow_active() require EXPORT_SYMBOL_GPL(mptcp_subflow_active).
    if "tristate" in patch_text and "mptcp_subflow_active(" in "\n".join(expected_lines):
        assert "+EXPORT_SYMBOL_GPL(mptcp_subflow_active);" in patch_text
