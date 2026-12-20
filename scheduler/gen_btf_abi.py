#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate a BTF-verified standalone ABI header for mptcp_usbc_blest.c.

Extracts exact struct sizes, byte offsets, and bitfield positions from a target
kernel's vmlinux BTF via ``bpftool -j btf dump``. Fails closed (non-zero exit)
if any required struct, field, width, or bitfield invariant is missing or
inconsistent.

The emitted header defines shadow ``struct mptcp_sock`` and
``struct mptcp_subflow_context`` layouts using the target kernel's exact BTF
offsets, plus ``MPTCP_USBC_BLEST_VERIFY_BTF_ABI()`` which emits compile-time
``BUILD_BUG_ON()`` checks across ``inet_connection_sock``, ``sock``,
``tcp_sock``, ``mptcp_sched_ops``, ``mptcp_sock``, and
``mptcp_subflow_context``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class FieldSpec:
    name: str
    c_decl: str
    expected_size: int | None
    expected_kind: str | None = None
    expected_struct_name: str | None = None


@dataclass(frozen=True)
class BitFieldSpec:
    name: str
    expected_bits: int = 1


@dataclass(frozen=True)
class MemberInfo:
    name: str
    bits_offset: int
    bitfield_size: int
    type_id: int


REQUIRED_ICSK_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("icsk_rto", "", 4),
    FieldSpec("icsk_retransmits", "", 1),
    FieldSpec("icsk_pending", "", 1),
)

REQUIRED_SOCK_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("sk_wmem_queued", "", 4),
    FieldSpec("sk_pacing_rate", "", 8),
    FieldSpec("sk_dst_cache", "", 8, expected_kind="PTR"),
)

REQUIRED_TCP_SOCK_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("snd_wnd", "", 4),
    FieldSpec("mss_cache", "", 4),
    FieldSpec("srtt_us", "", 4),
    FieldSpec("rcv_tstamp", "", 4),
    FieldSpec("rate_delivered", "", 4),
    FieldSpec("rate_interval_us", "", 4),
)

REQUIRED_SCHED_OPS_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("get_send", "", 8, expected_kind="PTR"),
    FieldSpec("get_retrans", "", 8, expected_kind="PTR"),
    FieldSpec("name", "", 16),
    FieldSpec("owner", "", 8, expected_kind="PTR"),
    FieldSpec("list", "", 16, expected_kind="STRUCT", expected_struct_name="list_head"),
    FieldSpec("init", "", 8, expected_kind="PTR"),
    FieldSpec("release", "", 8, expected_kind="PTR"),
)

REQUIRED_MSK_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("bytes_sent", "u64 bytes_sent;", 8),
    FieldSpec("snd_nxt", "u64 snd_nxt;", 8),
    FieldSpec("snd_burst", "int snd_burst;", 4),
    FieldSpec("snd_una", "u64 snd_una;", 8),
    FieldSpec("wnd_end", "u64 wnd_end;", 8),
    FieldSpec("timer_ival", "unsigned long timer_ival;", 8),
    FieldSpec("conn_list", "struct list_head conn_list;", 16, "STRUCT", "list_head"),
)

REQUIRED_SF_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("node", "struct list_head node;", 16, "STRUCT", "list_head"),
    FieldSpec("avg_pacing_rate", "unsigned long avg_pacing_rate;", 8),
    FieldSpec("data_avail", "bool data_avail;", 1),
    FieldSpec("scheduled", "bool scheduled;", 1),
    FieldSpec("fully_established", "bool fully_established;", 1),
    FieldSpec("stale_count", "u8 stale_count;", 1),
    FieldSpec("stale", "u8 stale;", 1),
    FieldSpec("stale_rcv_tstamp", "u32 stale_rcv_tstamp;", 4),
    FieldSpec("tcp_sock", "struct sock *tcp_sock;", 8, "PTR"),
)

REQUIRED_SF_BITFIELDS: tuple[BitFieldSpec, ...] = (
    BitFieldSpec("request_join", 1),
    BitFieldSpec("request_bkup", 1),
    BitFieldSpec("backup", 1),
    BitFieldSpec("closing", 1),
)

QUALIFIER_KINDS = frozenset({"TYPEDEF", "CONST", "VOLATILE", "RESTRICT", "TYPE_TAG"})


def _resolve_type(types_by_id: dict[int, dict[str, Any]], type_id: int) -> dict[str, Any]:
    seen: set[int] = set()
    cur_id = type_id
    while cur_id not in seen:
        seen.add(cur_id)
        node = types_by_id.get(cur_id)
        if node is None:
            raise ValueError(f"BTF type id {cur_id} not found")
        if node.get("kind") in QUALIFIER_KINDS:
            cur_id = int(node["type_id"])
            continue
        return node
    raise ValueError(f"Cyclic BTF type chain at type id {type_id}")


def _type_byte_size(types_by_id: dict[int, dict[str, Any]], type_id: int) -> int:
    node = _resolve_type(types_by_id, type_id)
    kind = node.get("kind")
    if kind == "PTR":
        return 8
    if kind == "ARRAY":
        elem_size = _type_byte_size(types_by_id, int(node["type_id"]))
        return elem_size * int(node["nr_elems"])
    if "size" in node:
        return int(node["size"])
    raise ValueError(f"Cannot determine size for BTF kind={kind!r} id={node.get('id')}")


def _find_struct(types: list[dict[str, Any]], name: str) -> dict[str, Any]:
    matches = [t for t in types if t.get("kind") == "STRUCT" and t.get("name") == name]
    if not matches:
        raise ValueError(f"Required BTF struct {name!r} not found")
    if len(matches) > 1:
        # Prefer the largest concrete definition if multiple exist, else fail if ambiguous.
        sizes = {int(m.get("size", -1)) for m in matches}
        if len(sizes) > 1:
            raise ValueError(f"Ambiguous BTF definitions for struct {name!r}: sizes={sorted(sizes)}")
    return matches[0]


def _collect_members(
    types_by_id: dict[int, dict[str, Any]],
    struct_type: dict[str, Any],
    base_bits: int = 0,
    out: dict[str, MemberInfo] | None = None,
) -> dict[str, MemberInfo]:
    if out is None:
        out = {}
    for member in struct_type.get("members", []):
        name = str(member.get("name", ""))
        bits_offset = base_bits + int(member.get("bits_offset", 0))
        bitfield_size = int(member.get("bitfield_size", 0))
        type_id = int(member["type_id"])
        if name in ("", "(anon)"):
            target = _resolve_type(types_by_id, type_id)
            if target.get("kind") in ("STRUCT", "UNION"):
                _collect_members(types_by_id, target, bits_offset, out)
            continue
        if name in out:
            prev = out[name]
            if prev.bits_offset != bits_offset or prev.bitfield_size != bitfield_size:
                raise ValueError(
                    f"Duplicate conflicting member {name!r}: "
                    f"{prev.bits_offset}/{prev.bitfield_size} vs {bits_offset}/{bitfield_size}"
                )
            continue
        out[name] = MemberInfo(
            name=name,
            bits_offset=bits_offset,
            bitfield_size=bitfield_size,
            type_id=type_id,
        )
    return out


def _validate_byte_field(
    struct_name: str,
    struct_size: int,
    members: dict[str, MemberInfo],
    types_by_id: dict[int, dict[str, Any]],
    spec: FieldSpec,
) -> tuple[int, int]:
    info = members.get(spec.name)
    if info is None:
        raise ValueError(f"Missing required field {struct_name}.{spec.name} in BTF")
    if info.bitfield_size != 0:
        raise ValueError(f"Expected byte-aligned field {struct_name}.{spec.name}, got bitfield_size={info.bitfield_size}")
    if info.bits_offset % 8 != 0:
        raise ValueError(f"Field {struct_name}.{spec.name} not byte-aligned: bits_offset={info.bits_offset}")
    byte_off = info.bits_offset // 8
    resolved = _resolve_type(types_by_id, info.type_id)
    size = _type_byte_size(types_by_id, info.type_id)
    if spec.expected_kind is not None and resolved.get("kind") != spec.expected_kind:
        raise ValueError(
            f"Field {struct_name}.{spec.name} kind mismatch: got {resolved.get('kind')!r}, "
            f"expected {spec.expected_kind!r}"
        )
    if spec.expected_struct_name is not None and resolved.get("name") != spec.expected_struct_name:
        raise ValueError(
            f"Field {struct_name}.{spec.name} struct mismatch: got {resolved.get('name')!r}, "
            f"expected {spec.expected_struct_name!r}"
        )
    if spec.expected_size is not None and size != spec.expected_size:
        raise ValueError(
            f"Field {struct_name}.{spec.name} size mismatch: got {size}, expected {spec.expected_size}"
        )
    if byte_off < 0 or byte_off + size > struct_size:
        raise ValueError(
            f"Field {struct_name}.{spec.name} out of bounds: [{byte_off}, {byte_off + size}) > {struct_size}"
        )
    return byte_off, size


def _validate_bitfield(
    struct_name: str,
    struct_size: int,
    members: dict[str, MemberInfo],
    spec: BitFieldSpec,
) -> tuple[int, int]:
    info = members.get(spec.name)
    if info is None:
        raise ValueError(f"Missing required bitfield {struct_name}.{spec.name} in BTF")
    if info.bitfield_size != spec.expected_bits:
        raise ValueError(
            f"Bitfield {struct_name}.{spec.name} width mismatch: "
            f"got {info.bitfield_size}, expected {spec.expected_bits}"
        )
    byte_off, bit_off = divmod(info.bits_offset, 8)
    if bit_off + spec.expected_bits > 8:
        raise ValueError(
            f"Bitfield {struct_name}.{spec.name} spans byte boundary: "
            f"byte={byte_off} bit={bit_off} width={spec.expected_bits}"
        )
    if byte_off < 0 or byte_off >= struct_size:
        raise ValueError(f"Bitfield {struct_name}.{spec.name} out of bounds: byte={byte_off} >= {struct_size}")
    return byte_off, bit_off


def _emit_padded_struct_body(
    struct_name: str,
    struct_size: int,
    start_cursor: int,
    initial_lines: list[str],
    byte_fields: list[tuple[int, int, str, str]],
    bitfields_by_byte: dict[int, list[tuple[int, int, str]]],
) -> list[str]:
    lines = list(initial_lines)
    cursor = start_cursor
    pad_idx = 0

    items: list[tuple[int, str, Any]] = []
    for off, size, name, c_decl in byte_fields:
        items.append((off, "field", (size, name, c_decl)))
    for byte_off, bfs in bitfields_by_byte.items():
        items.append((byte_off, "bitbyte", sorted(bfs, key=lambda x: x[0])))
    items.sort(key=lambda x: x[0])

    for off, kind, payload in items:
        if off < cursor:
            raise ValueError(f"Overlapping layout in {struct_name}: offset {off} < cursor {cursor}")
        if off > cursor:
            lines.append(f"\tu8 _btf_pad_{pad_idx}[{off - cursor}];\t/* {cursor}..{off - 1} */")
            pad_idx += 1
            cursor = off
        if kind == "field":
            size, name, c_decl = payload
            lines.append(f"\t{c_decl}\t/* {off}..{off + size - 1} ({name}) */")
            cursor += size
        else:
            bf_list: list[tuple[int, int, str]] = payload
            bit_cursor = 0
            parts: list[str] = []
            for bit_off, width, bf_name in bf_list:
                if bit_off < bit_cursor:
                    raise ValueError(f"Overlapping bitfield in {struct_name} byte {off}: {bf_name}")
                if bit_off > bit_cursor:
                    parts.append(f"_btf_bf_{off}_{bit_cursor}:{bit_off - bit_cursor}")
                parts.append(f"{bf_name}:{width}")
                bit_cursor = bit_off + width
            if bit_cursor < 8:
                parts.append(f"_btf_bf_{off}_{bit_cursor}:{8 - bit_cursor}")
            lines.append(f"\tu8 {', '.join(parts)};\t/* {off} */")
            cursor += 1

    if cursor > struct_size:
        raise ValueError(f"Struct {struct_name} overflow: cursor={cursor} > size={struct_size}")
    if cursor < struct_size:
        lines.append(f"\tu8 _btf_pad_tail[{struct_size - cursor}];\t/* {cursor}..{struct_size - 1} */")
    return lines


def generate_header_from_btf_types(types: list[dict[str, Any]], source_label: str) -> str:
    """Validate BTF types and render the standalone shadow ABI header."""
    types_by_id = {int(t["id"]): t for t in types if "id" in t}

    s_icsk = _find_struct(types, "inet_connection_sock")
    s_sock = _find_struct(types, "sock")
    s_tcp = _find_struct(types, "tcp_sock")
    s_ops = _find_struct(types, "mptcp_sched_ops")
    s_msk = _find_struct(types, "mptcp_sock")
    s_sf = _find_struct(types, "mptcp_subflow_context")

    icsk_size = int(s_icsk["size"])
    sock_size = int(s_sock["size"])
    tcp_size = int(s_tcp["size"])
    ops_size = int(s_ops["size"])
    msk_size = int(s_msk["size"])
    sf_size = int(s_sf["size"])

    icsk_members = _collect_members(types_by_id, s_icsk)
    sock_members = _collect_members(types_by_id, s_sock)
    tcp_members = _collect_members(types_by_id, s_tcp)
    ops_members = _collect_members(types_by_id, s_ops)
    msk_members = _collect_members(types_by_id, s_msk)
    sf_members = _collect_members(types_by_id, s_sf)

    # Validate mptcp_sock.sk is at offset 0 and equals inet_connection_sock.
    sk_info = msk_members.get("sk")
    if sk_info is None or sk_info.bits_offset != 0 or sk_info.bitfield_size != 0:
        raise ValueError("mptcp_sock.sk must exist at byte offset 0")
    sk_resolved = _resolve_type(types_by_id, sk_info.type_id)
    if sk_resolved.get("kind") != "STRUCT" or sk_resolved.get("name") != "inet_connection_sock":
        raise ValueError(f"mptcp_sock.sk must be struct inet_connection_sock, got {sk_resolved!r}")
    if _type_byte_size(types_by_id, sk_info.type_id) != icsk_size:
        raise ValueError("mptcp_sock.sk size does not match struct inet_connection_sock size")

    icsk_offs = {
        spec.name: _validate_byte_field("inet_connection_sock", icsk_size, icsk_members, types_by_id, spec)[0]
        for spec in REQUIRED_ICSK_FIELDS
    }
    sock_offs = {
        spec.name: _validate_byte_field("sock", sock_size, sock_members, types_by_id, spec)[0]
        for spec in REQUIRED_SOCK_FIELDS
    }
    tcp_offs = {
        spec.name: _validate_byte_field("tcp_sock", tcp_size, tcp_members, types_by_id, spec)[0]
        for spec in REQUIRED_TCP_SOCK_FIELDS
    }
    ops_offs = {
        spec.name: _validate_byte_field("mptcp_sched_ops", ops_size, ops_members, types_by_id, spec)[0]
        for spec in REQUIRED_SCHED_OPS_FIELDS
    }

    msk_byte_fields: list[tuple[int, int, str, str]] = []
    msk_offs: dict[str, int] = {}
    for spec in REQUIRED_MSK_FIELDS:
        off, size = _validate_byte_field("mptcp_sock", msk_size, msk_members, types_by_id, spec)
        msk_byte_fields.append((off, size, spec.name, spec.c_decl))
        msk_offs[spec.name] = off

    sf_byte_fields: list[tuple[int, int, str, str]] = []
    sf_offs: dict[str, int] = {}
    for spec in REQUIRED_SF_FIELDS:
        off, size = _validate_byte_field("mptcp_subflow_context", sf_size, sf_members, types_by_id, spec)
        sf_byte_fields.append((off, size, spec.name, spec.c_decl))
        sf_offs[spec.name] = off

    sf_bfs_by_byte: dict[int, list[tuple[int, int, str]]] = {}
    for bf_spec in REQUIRED_SF_BITFIELDS:
        byte_off, bit_off = _validate_bitfield("mptcp_subflow_context", sf_size, sf_members, bf_spec)
        sf_bfs_by_byte.setdefault(byte_off, []).append((bit_off, bf_spec.expected_bits, bf_spec.name))

    msk_body = _emit_padded_struct_body(
        "mptcp_sock",
        msk_size,
        icsk_size,
        [f"\tstruct inet_connection_sock sk;\t/* 0..{icsk_size - 1} */"],
        msk_byte_fields,
        {},
    )
    sf_body = _emit_padded_struct_body(
        "mptcp_subflow_context",
        sf_size,
        0,
        [],
        sf_byte_fields,
        sf_bfs_by_byte,
    )

    lines: list[str] = [
        "/* SPDX-License-Identifier: GPL-2.0-only */",
        "/* Auto-generated by scheduler/gen_btf_abi.py - do not edit by hand. */",
        f"/* BTF source: {source_label} */",
        "#ifndef _MPTCP_USBC_BLEST_BTF_ABI_H",
        "#define _MPTCP_USBC_BLEST_BTF_ABI_H",
        "",
        "#if defined(__BIG_ENDIAN_BITFIELD) || \\",
        "    (defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)",
        '#error "Standalone BTF bitfield shadow layout requires little-endian bitfields"',
        "#endif",
        "",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_INET_CONNECTION_SOCK\t{icsk_size}",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_SOCK\t\t\t{sock_size}",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_TCP_SOCK\t\t{tcp_size}",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SCHED_OPS\t{ops_size}",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SOCK\t\t{msk_size}",
        f"#define MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SUBFLOW_CTX\t{sf_size}",
        "",
    ]

    for prefix, mapping in (
        ("MPTCP_USBC_BLEST_BTF_OFF_ICSK_", icsk_offs),
        ("MPTCP_USBC_BLEST_BTF_OFF_SOCK_", sock_offs),
        ("MPTCP_USBC_BLEST_BTF_OFF_TCP_", tcp_offs),
        ("MPTCP_USBC_BLEST_BTF_OFF_SCHED_OPS_", ops_offs),
        ("MPTCP_USBC_BLEST_BTF_OFF_MSK_", msk_offs),
        ("MPTCP_USBC_BLEST_BTF_OFF_SF_", sf_offs),
    ):
        for name, off in mapping.items():
            lines.append(f"#define {prefix}{name.upper()}\t{off}")
    lines.append("")

    lines.append("struct mptcp_sock {")
    lines.extend(msk_body)
    lines.append("};")
    lines.append("")
    lines.append("struct mptcp_subflow_context {")
    lines.extend(sf_body)
    lines.append("};")
    lines.append("")

    checks: list[str] = [
        "BUILD_BUG_ON(sizeof(struct inet_connection_sock) != MPTCP_USBC_BLEST_BTF_SIZE_INET_CONNECTION_SOCK);",
        "BUILD_BUG_ON(sizeof(struct sock) != MPTCP_USBC_BLEST_BTF_SIZE_SOCK);",
        "BUILD_BUG_ON(sizeof(struct tcp_sock) != MPTCP_USBC_BLEST_BTF_SIZE_TCP_SOCK);",
        "BUILD_BUG_ON(sizeof(struct mptcp_sched_ops) != MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SCHED_OPS);",
        "BUILD_BUG_ON(sizeof(struct mptcp_sock) != MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SOCK);",
        "BUILD_BUG_ON(sizeof(struct mptcp_subflow_context) != MPTCP_USBC_BLEST_BTF_SIZE_MPTCP_SUBFLOW_CTX);",
        "BUILD_BUG_ON(offsetof(struct mptcp_sock, sk) != 0);",
    ]
    for struct_c, prefix, mapping in (
        ("struct inet_connection_sock", "MPTCP_USBC_BLEST_BTF_OFF_ICSK_", icsk_offs),
        ("struct sock", "MPTCP_USBC_BLEST_BTF_OFF_SOCK_", sock_offs),
        ("struct tcp_sock", "MPTCP_USBC_BLEST_BTF_OFF_TCP_", tcp_offs),
        ("struct mptcp_sched_ops", "MPTCP_USBC_BLEST_BTF_OFF_SCHED_OPS_", ops_offs),
        ("struct mptcp_sock", "MPTCP_USBC_BLEST_BTF_OFF_MSK_", msk_offs),
        ("struct mptcp_subflow_context", "MPTCP_USBC_BLEST_BTF_OFF_SF_", sf_offs),
    ):
        for name in mapping:
            checks.append(f"BUILD_BUG_ON(offsetof({struct_c}, {name}) != {prefix}{name.upper()});")

    lines.append("#define MPTCP_USBC_BLEST_VERIFY_BTF_ABI()\t\t\t\\")
    lines.append("\tdo {\t\t\t\t\t\t\t\\")
    for chk in checks:
        lines.append(f"\t\t{chk}\t\\")
    lines.append("\t} while (0)")
    lines.append("")
    lines.append("#endif /* _MPTCP_USBC_BLEST_BTF_ABI_H */")
    lines.append("")
    return "\n".join(lines)


def load_btf_types_from_file(btf_path: Path, bpftool: str = "bpftool") -> list[dict[str, Any]]:
    if not btf_path.is_file():
        raise FileNotFoundError(f"BTF file not found: {btf_path}")
    proc = subprocess.run(
        [bpftool, "-j", "btf", "dump", "file", str(btf_path), "format", "raw"],
        check=True,
        capture_output=True,
        text=True,
    )
    data = json.loads(proc.stdout)
    types = data.get("types")
    if not isinstance(types, list):
        raise TypeError(f"Unexpected bpftool JSON output from {btf_path}: missing 'types' list")
    return types


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate BTF-verified ABI header for mptcp_usbc_blest.c")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--btf", type=Path, help="Path to vmlinux or /sys/kernel/btf/vmlinux")
    src.add_argument("--json", type=Path, help="Path to bpftool -j btf dump JSON file")
    parser.add_argument("--out", type=Path, required=True, help="Output header path")
    parser.add_argument("--bpftool", default="bpftool", help="bpftool executable name/path")
    args = parser.parse_args(argv)

    try:
        if args.json is not None:
            data = json.loads(args.json.read_text(encoding="utf-8"))
            types = data.get("types")
            if not isinstance(types, list):
                raise TypeError(f"Invalid BTF JSON file {args.json}: missing 'types' list")
            label = args.json.name
        else:
            types = load_btf_types_from_file(args.btf, bpftool=args.bpftool)
            label = args.btf.name

        header = generate_header_from_btf_types(types, source_label=label)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"gen_btf_abi: ERROR: {exc}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(header, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
