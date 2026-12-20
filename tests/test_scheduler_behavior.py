# SPDX-License-Identifier: GPL-2.0-only
"""Behavioral C-harness & BTF generator tests for scheduler/mptcp_usbc_blest.c.

Compiles the real scheduler C translation unit against minimal userspace kernel
shim headers (gcc -O2 -Wall -Wextra -Werror) to exercise S1..S10 directly, and
unit-tests scheduler/gen_btf_abi.py fail-closed validation on synthetic BTF.
"""

from __future__ import annotations

import copy
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHED_C = ROOT / "scheduler" / "mptcp_usbc_blest.c"
GEN_BTF_PY = ROOT / "scheduler" / "gen_btf_abi.py"

spec = importlib.util.spec_from_file_location("gen_btf_abi", GEN_BTF_PY)
assert spec is not None and spec.loader is not None
gen_btf = importlib.util.module_from_spec(spec)
sys.modules["gen_btf_abi"] = gen_btf
spec.loader.exec_module(gen_btf)


def _make_synthetic_btf(
    *,
    icsk_size: int = 1440,
    sock_size: int = 808,
    tcp_size: int = 2432,
    ops_size: int = 128,
    msk_shift: int = 16,
    backup_bits: int = 101 * 8 + 3,
) -> list[dict[str, Any]]:
    """Build a minimal valid bpftool-format BTF type list matching kernel 7.0 layouts."""
    types: list[dict[str, Any]] = [
        {"id": 1, "kind": "INT", "name": "unsigned char", "size": 1},
        {"id": 2, "kind": "INT", "name": "int", "size": 4},
        {"id": 3, "kind": "INT", "name": "unsigned int", "size": 4},
        {"id": 4, "kind": "INT", "name": "long unsigned int", "size": 8},
        {"id": 5, "kind": "INT", "name": "bool", "size": 1},
        {"id": 6, "kind": "TYPEDEF", "name": "u8", "type_id": 1},
        {"id": 7, "kind": "TYPEDEF", "name": "u32", "type_id": 3},
        {"id": 8, "kind": "TYPEDEF", "name": "u64", "type_id": 4},
        {"id": 9, "kind": "PTR", "name": "(anon)", "type_id": 0},
        {"id": 10, "kind": "STRUCT", "name": "list_head", "size": 16, "members": []},
        {"id": 11, "kind": "ARRAY", "name": "(anon)", "type_id": 1, "nr_elems": 16},
        {
            "id": 20,
            "kind": "STRUCT",
            "name": "inet_connection_sock",
            "size": icsk_size,
            "members": [
                {"name": "icsk_rto", "type_id": 7, "bits_offset": (1208 + msk_shift) * 8},
                {"name": "icsk_retransmits", "type_id": 6, "bits_offset": (1273 + msk_shift) * 8},
                {"name": "icsk_pending", "type_id": 6, "bits_offset": (1274 + msk_shift) * 8},
            ],
        },
        {
            "id": 21,
            "kind": "STRUCT",
            "name": "sock",
            "size": sock_size,
            "members": [
                {"name": "sk_wmem_queued", "type_id": 2, "bits_offset": (368 + msk_shift) * 8},
                {"name": "sk_pacing_rate", "type_id": 4, "bits_offset": (472 + msk_shift) * 8},
                {"name": "sk_dst_cache", "type_id": 9, "bits_offset": (536 + msk_shift) * 8},
            ],
        },
        {
            "id": 22,
            "kind": "STRUCT",
            "name": "tcp_sock",
            "size": tcp_size,
            "members": [
                {"name": "snd_wnd", "type_id": 7, "bits_offset": (1468 + msk_shift) * 8},
                {"name": "mss_cache", "type_id": 7, "bits_offset": (1472 + msk_shift) * 8},
                {"name": "srtt_us", "type_id": 7, "bits_offset": 1744 * 8},
                {"name": "rcv_tstamp", "type_id": 7, "bits_offset": 1788 * 8},
                {"name": "rate_delivered", "type_id": 7, "bits_offset": 1844 * 8},
                {"name": "rate_interval_us", "type_id": 7, "bits_offset": 1848 * 8},
            ],
        },
        {
            "id": 23,
            "kind": "STRUCT",
            "name": "mptcp_sched_ops",
            "size": ops_size,
            "members": [
                {"name": "get_send", "type_id": 9, "bits_offset": 0},
                {"name": "get_retrans", "type_id": 9, "bits_offset": 64},
                {"name": "name", "type_id": 11, "bits_offset": 128},
                {"name": "owner", "type_id": 9, "bits_offset": 256},
                {"name": "list", "type_id": 10, "bits_offset": 320},
                {"name": "init", "type_id": 9, "bits_offset": 448},
                {"name": "release", "type_id": 9, "bits_offset": 512},
            ],
        },
        {
            "id": 24,
            "kind": "STRUCT",
            "name": "mptcp_sock",
            "size": 2000 + msk_shift,
            "members": [
                {"name": "sk", "type_id": 20, "bits_offset": 0},
                {"name": "bytes_sent", "type_id": 8, "bits_offset": (1448 + msk_shift) * 8},
                {"name": "snd_nxt", "type_id": 8, "bits_offset": (1456 + msk_shift) * 8},
                {"name": "snd_burst", "type_id": 2, "bits_offset": (1512 + msk_shift) * 8},
                {"name": "snd_una", "type_id": 8, "bits_offset": (1536 + msk_shift) * 8},
                {"name": "wnd_end", "type_id": 8, "bits_offset": (1544 + msk_shift) * 8},
                {"name": "timer_ival", "type_id": 4, "bits_offset": (1568 + msk_shift) * 8},
                {"name": "conn_list", "type_id": 10, "bits_offset": (1680 + msk_shift) * 8},
            ],
        },
        {
            "id": 25,
            "kind": "STRUCT",
            "name": "(anon)",
            "size": 176,
            "members": [
                {"name": "request_join", "type_id": 7, "bits_offset": 84 * 8 + 1, "bitfield_size": 1},
                {"name": "request_bkup", "type_id": 7, "bits_offset": 84 * 8 + 2, "bitfield_size": 1},
                {"name": "backup", "type_id": 7, "bits_offset": backup_bits - 16 * 8, "bitfield_size": 1},
                {"name": "closing", "type_id": 7, "bits_offset": 86 * 8 + 2, "bitfield_size": 1},
                {"name": "data_avail", "type_id": 5, "bits_offset": 88 * 8},
                {"name": "scheduled", "type_id": 5, "bits_offset": 89 * 8},
                {"name": "fully_established", "type_id": 5, "bits_offset": 91 * 8},
                {"name": "stale_count", "type_id": 6, "bits_offset": 148 * 8},
                {"name": "stale", "type_id": 6, "bits_offset": 149 * 8},
            ],
        },
        {
            "id": 26,
            "kind": "STRUCT",
            "name": "mptcp_subflow_context",
            "size": 280,
            "members": [
                {"name": "node", "type_id": 10, "bits_offset": 0},
                {"name": "avg_pacing_rate", "type_id": 4, "bits_offset": 16 * 8},
                {"name": "(anon)", "type_id": 25, "bits_offset": 16 * 8},
                {"name": "stale_rcv_tstamp", "type_id": 7, "bits_offset": 212 * 8},
                {"name": "tcp_sock", "type_id": 9, "bits_offset": 224 * 8},
            ],
        },
    ]
    return types


def test_btf_generator_handles_1424_and_1440_variants() -> None:
    hdr_1424 = gen_btf.generate_header_from_btf_types(
        _make_synthetic_btf(icsk_size=1424, sock_size=792, tcp_size=2368, msk_shift=0),
        "synthetic-1424",
    )
    assert "MPTCP_USBC_BLEST_BTF_SIZE_INET_CONNECTION_SOCK\t1424" in hdr_1424
    assert "MPTCP_USBC_BLEST_BTF_OFF_MSK_SND_NXT\t1456" in hdr_1424
    assert "MPTCP_USBC_BLEST_BTF_OFF_MSK_TIMER_IVAL\t1568" in hdr_1424

    hdr_1440 = gen_btf.generate_header_from_btf_types(
        _make_synthetic_btf(icsk_size=1440, sock_size=808, tcp_size=2432, msk_shift=16),
        "synthetic-1440",
    )
    assert "MPTCP_USBC_BLEST_BTF_SIZE_INET_CONNECTION_SOCK\t1440" in hdr_1440
    assert "MPTCP_USBC_BLEST_BTF_OFF_MSK_SND_NXT\t1472" in hdr_1440
    assert "MPTCP_USBC_BLEST_BTF_OFF_MSK_TIMER_IVAL\t1584" in hdr_1440
    assert "BUILD_BUG_ON(sizeof(struct inet_connection_sock) != MPTCP_USBC_BLEST_BTF_SIZE_INET_CONNECTION_SOCK);" in hdr_1440
    assert "BUILD_BUG_ON(sizeof(struct tcp_sock) != MPTCP_USBC_BLEST_BTF_SIZE_TCP_SOCK);" in hdr_1440
    assert "BUILD_BUG_ON(offsetof(struct mptcp_sock, snd_nxt) != MPTCP_USBC_BLEST_BTF_OFF_MSK_SND_NXT);" in hdr_1440


def test_btf_generator_tracks_shifted_bitfield() -> None:
    hdr = gen_btf.generate_header_from_btf_types(
        _make_synthetic_btf(backup_bits=101 * 8 + 5),
        "shifted-bitfield",
    )
    assert "u8 _btf_bf_101_0:5, backup:1, _btf_bf_101_6:2;\t/* 101 */" in hdr


def test_btf_generator_fails_closed_on_invalid_layouts() -> None:
    base = _make_synthetic_btf()

    missing_struct = [t for t in base if t.get("name") != "mptcp_sock"]
    with pytest.raises(ValueError, match="mptcp_sock"):
        gen_btf.generate_header_from_btf_types(missing_struct, "missing-struct")

    missing_field = copy.deepcopy(base)
    msk = next(t for t in missing_field if t.get("name") == "mptcp_sock")
    msk["members"] = [m for m in msk["members"] if m["name"] != "timer_ival"]
    with pytest.raises(ValueError, match="timer_ival"):
        gen_btf.generate_header_from_btf_types(missing_field, "missing-field")

    wrong_size = copy.deepcopy(base)
    msk2 = next(t for t in wrong_size if t.get("name") == "mptcp_sock")
    for m in msk2["members"]:
        if m["name"] == "snd_nxt":
            m["type_id"] = 7  # u32 instead of u64
    with pytest.raises(ValueError, match="size mismatch"):
        gen_btf.generate_header_from_btf_types(wrong_size, "wrong-size")

    overlap = copy.deepcopy(base)
    msk3 = next(t for t in overlap if t.get("name") == "mptcp_sock")
    for m in msk3["members"]:
        if m["name"] == "snd_nxt":
            m["bits_offset"] = 1464 * 8  # overlaps bytes_sent
    with pytest.raises(ValueError, match="Overlapping"):
        gen_btf.generate_header_from_btf_types(overlap, "overlap")

    bad_sk_off = copy.deepcopy(base)
    msk4 = next(t for t in bad_sk_off if t.get("name") == "mptcp_sock")
    for m in msk4["members"]:
        if m["name"] == "sk":
            m["bits_offset"] = 64
    with pytest.raises(ValueError, match="offset 0"):
        gen_btf.generate_header_from_btf_types(bad_sk_off, "bad-sk")


def _write_shim_headers(inc_dir: Path, *, in_tree: bool) -> None:
    (inc_dir / "linux").mkdir(parents=True, exist_ok=True)
    (inc_dir / "net").mkdir(parents=True, exist_ok=True)

    (inc_dir / "linux" / "kernel.h").write_text(
        """#ifndef _SHIM_KERNEL_H
#define _SHIM_KERNEL_H
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint8_t __u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef uint64_t __u64;
typedef int64_t s64;
typedef int64_t __s64;
#ifndef READ_ONCE
#define READ_ONCE(x) (*(const volatile __typeof__(x) *)&(x))
#endif
#ifndef WRITE_ONCE
#define WRITE_ONCE(x, val) ((*(volatile __typeof__(x) *)&(x)) = (val))
#endif
#ifndef likely
#define likely(x) __builtin_expect(!!(x), 1)
#endif
#ifndef unlikely
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif
#ifndef max_t
#define max_t(type, x, y) ({ type __x = (x); type __y = (y); __x > __y ? __x : __y; })
#endif
#ifndef min_t
#define min_t(type, x, y) ({ type __x = (x); type __y = (y); __x < __y ? __x : __y; })
#endif
#ifndef BUILD_BUG_ON
#define BUILD_BUG_ON(cond) _Static_assert(!(cond), "BUILD_BUG_ON failed: " #cond)
#endif
#define HZ 250U
#define USEC_PER_SEC 1000000UL
#define U64_MAX UINT64_MAX
#define INT_MAX __INT_MAX__
struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *h) { h->next = h; h->prev = h; }
static inline void list_add_tail(struct list_head *n, struct list_head *h) {
    struct list_head *p = h->prev;
    n->next = h; n->prev = p; p->next = n; h->prev = n;
}
#define list_entry(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define list_for_each_entry(pos, head, member) \\
    for (pos = list_entry((head)->next, __typeof__(*pos), member); \\
         &pos->member != (head); \\
         pos = list_entry(pos->member.next, __typeof__(*pos), member))
extern unsigned long jiffies;
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "linux" / "limits.h").write_text("#include <limits.h>\n", encoding="utf-8")
    (inc_dir / "linux" / "math64.h").write_text(
        """#ifndef _SHIM_MATH64_H
#define _SHIM_MATH64_H
static inline u64 div64_u64(u64 dividend, u64 divisor) { return dividend / divisor; }
static inline u64 div64_u64_rem(u64 dividend, u64 divisor, u64 *rem) {
    *rem = dividend % divisor;
    return dividend / divisor;
}
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "linux" / "module.h").write_text(
        """#ifndef _SHIM_MODULE_H
#define _SHIM_MODULE_H
struct module { int dummy; };
#define THIS_MODULE ((struct module *)0)
#define __read_mostly
#define __init __attribute__((used))
#define __exit __attribute__((used))
#define module_init(fn)
#define module_exit(fn)
#define MODULE_AUTHOR(x)
#define MODULE_LICENSE(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_ALIAS(x)
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "linux" / "moduleparam.h").write_text(
        """#ifndef _SHIM_MODULEPARAM_H
#define _SHIM_MODULEPARAM_H
#define module_param_named(name, value, type, perm)
#define MODULE_PARM_DESC(parm, desc)
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "linux" / "overflow.h").write_text(
        """#ifndef _SHIM_OVERFLOW_H
#define _SHIM_OVERFLOW_H
#define check_mul_overflow(a, b, d) __builtin_mul_overflow(a, b, d)
#define check_add_overflow(a, b, d) __builtin_add_overflow(a, b, d)
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "linux" / "rcupdate.h").write_text(
        """#ifndef _SHIM_RCU_H
#define _SHIM_RCU_H
static inline void rcu_read_lock(void) {}
static inline void rcu_read_unlock(void) {}
#define rcu_dereference(p) (p)
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "net" / "dst.h").write_text(
        """#ifndef _SHIM_DST_H
#define _SHIM_DST_H
struct dst_entry { unsigned int mtu; };
static inline unsigned int dst_mtu(const struct dst_entry *dst) { return dst->mtu; }
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "net" / "sock.h").write_text(
        """#ifndef _SHIM_SOCK_H
#define _SHIM_SOCK_H
#include <net/dst.h>
enum { TCP_ESTABLISHED = 1, TCP_CLOSE_WAIT = 8, TCP_CLOSE = 7 };
#define TCPF_ESTABLISHED (1U << TCP_ESTABLISHED)
#define TCPF_CLOSE_WAIT (1U << TCP_CLOSE_WAIT)
struct sock {
    int sk_wmem_queued;
    int sk_state;
    bool mock_mem_free;
    bool mock_rtx_empty;
    bool mock_write_empty;
    unsigned long mock_rtx_expires;
    unsigned long sk_pacing_rate;
    struct dst_entry *sk_dst_cache;
};
static inline int inet_sk_state_load(const struct sock *sk) { return sk->sk_state; }
static inline bool sk_stream_memory_free(const struct sock *sk) { return sk->mock_mem_free; }
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "net" / "inet_connection_sock.h").write_text(
        """#ifndef _SHIM_ICSK_H
#define _SHIM_ICSK_H
#include <net/sock.h>
struct inet_connection_sock {
    struct sock icsk_sk;
    u32 icsk_rto;
    u8 icsk_retransmits;
    u8 icsk_pending;
};
static inline struct inet_connection_sock *inet_csk(const struct sock *sk) {
    return (struct inet_connection_sock *)sk;
}
static inline unsigned long tcp_timeout_expires(const struct sock *sk) {
    return sk->mock_rtx_expires;
}
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "net" / "tcp.h").write_text(
        """#ifndef _SHIM_TCP_H
#define _SHIM_TCP_H
#include <net/inet_connection_sock.h>
#define TCP_RTO_MIN ((unsigned)(HZ / 5))
struct tcp_sock {
    struct inet_connection_sock icsk;
    u32 snd_wnd;
    u32 mss_cache;
    u32 srtt_us;
    u32 rcv_tstamp;
    u32 rate_delivered;
    u32 rate_interval_us;
};
static inline struct tcp_sock *tcp_sk(const struct sock *sk) {
    return (struct tcp_sock *)sk;
}
static inline bool tcp_rtx_and_write_queues_empty(const struct sock *sk) {
    return sk->mock_rtx_empty && sk->mock_write_empty;
}
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "net" / "mptcp.h").write_text(
        """#ifndef _SHIM_MPTCP_H
#define _SHIM_MPTCP_H
#include <net/tcp.h>
struct mptcp_sock;
struct mptcp_subflow_context;
struct mptcp_sched_ops {
    int (*get_send)(struct mptcp_sock *msk);
    int (*get_retrans)(struct mptcp_sock *msk);
    char name[16];
    struct module *owner;
    struct list_head list;
    void (*init)(struct mptcp_sock *msk);
    void (*release)(struct mptcp_sock *msk);
    char _pad[56];
};
#endif
""",
        encoding="utf-8",
    )
    (inc_dir / "mock_btf_abi.h").write_text(
        """#ifndef _MOCK_BTF_ABI_H
#define _MOCK_BTF_ABI_H
struct mptcp_sock {
    struct inet_connection_sock sk;
    u64 bytes_sent;
    u64 snd_nxt;
    int snd_burst;
    u64 snd_una;
    u64 wnd_end;
    unsigned long timer_ival;
    struct list_head conn_list;
};
struct mptcp_subflow_context {
    struct list_head node;
    unsigned long avg_pacing_rate;
    u8 request_join:1, request_bkup:1, backup:1, closing:1, _pad:4;
    bool data_avail;
    bool scheduled;
    bool fully_established;
    u8 stale_count;
    u8 stale;
    u32 stale_rcv_tstamp;
    struct sock *tcp_sock;
};
#define MPTCP_USBC_BLEST_VERIFY_BTF_ABI() \\
    do { BUILD_BUG_ON(sizeof(struct mptcp_sched_ops) != 128); } while (0)
#endif
""",
        encoding="utf-8",
    )
    if in_tree:
        (inc_dir / "protocol.h").write_text(
            """#ifndef _SHIM_PROTOCOL_H
#define _SHIM_PROTOCOL_H
#include "mock_btf_abi.h"
static inline bool before64(__u64 seq1, __u64 seq2) { return (__s64)(seq1 - seq2) < 0; }
#define after64(seq2, seq1) before64(seq1, seq2)
#define mptcp_for_each_subflow(__msk, __sf) \\
    list_for_each_entry(__sf, &((__msk)->conn_list), node)
static inline struct sock *mptcp_subflow_tcp_sock(const struct mptcp_subflow_context *sf) {
    return sf->tcp_sock;
}
static inline bool __tcp_can_send(const struct sock *ssk) {
    return ((1 << inet_sk_state_load(ssk)) & (TCPF_ESTABLISHED | TCPF_CLOSE_WAIT));
}
static inline bool __mptcp_subflow_active(struct mptcp_subflow_context *sf) {
    if (!sf->tcp_sock) return false;
    if (sf->request_join && !READ_ONCE(sf->fully_established)) return false;
    return __tcp_can_send(sf->tcp_sock);
}
extern int g_subflow_recover_count;
static inline bool mptcp_subflow_active(struct mptcp_subflow_context *sf) {
    if (sf->stale) {
        u32 rt = tcp_sk(sf->tcp_sock)->rcv_tstamp;
        if (sf->stale_rcv_tstamp == rt) return false;
        sf->stale = 0;
        g_subflow_recover_count++;
    }
    return __mptcp_subflow_active(sf);
}
int mptcp_register_scheduler(struct mptcp_sched_ops *sched);
void mptcp_unregister_scheduler(struct mptcp_sched_ops *sched);
void mptcp_subflow_set_scheduled(struct mptcp_subflow_context *subflow, bool scheduled);
#endif
""",
            encoding="utf-8",
        )


def _compile_and_run_harness(tmp_path: Path, c_body: str, *, in_tree: bool = False) -> None:
    inc_dir = tmp_path / ("inc_intree" if in_tree else "inc_standalone")
    _write_shim_headers(inc_dir, in_tree=in_tree)
    harness_c = tmp_path / ("harness_intree.c" if in_tree else "harness_standalone.c")
    binary = tmp_path / ("harness_intree" if in_tree else "harness_standalone")
    harness_c.write_text(c_body, encoding="utf-8")

    cmd = [
        "gcc",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{inc_dir}",
        "-o",
        str(binary),
        str(harness_c),
    ]
    if not in_tree:
        cmd.insert(1, "-DMPTCP_USBC_BLEST_STANDALONE")
        cmd.insert(2, '-DMPTCP_USBC_BLEST_BTF_ABI_HEADER="mock_btf_abi.h"')
    proc_cc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    assert proc_cc.returncode == 0, f"gcc failed:\n{proc_cc.stderr}"
    proc = subprocess.run([str(binary)], check=True, capture_output=True, text=True)
    assert "ALL_CHECKS_PASSED" in proc.stdout


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc unavailable")
def test_scheduler_c_behavioral_s1_through_s10(tmp_path: Path) -> None:
    c_body = f"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "{SCHED_C.as_posix()}"

unsigned long jiffies = 1000UL;
static int g_register_rc = 0;

int mptcp_register_scheduler(struct mptcp_sched_ops *sched) {{
    (void)sched;
    return g_register_rc;
}}
void mptcp_unregister_scheduler(struct mptcp_sched_ops *sched) {{ (void)sched; }}
void mptcp_subflow_set_scheduled(struct mptcp_subflow_context *sf, bool scheduled) {{
    sf->scheduled = scheduled;
}}

static void init_subflow(struct mptcp_sock *msk,
                         struct mptcp_subflow_context *sf,
                         struct tcp_sock *tp,
                         struct dst_entry *dst,
                         unsigned int mtu,
                         u32 mss,
                         u32 srtt_us,
                         u64 pace_bps) {{
    memset(sf, 0, sizeof(*sf));
    memset(tp, 0, sizeof(*tp));
    memset(dst, 0, sizeof(*dst));
    dst->mtu = mtu;
    tp->icsk.icsk_sk.sk_state = TCP_ESTABLISHED;
    tp->icsk.icsk_sk.mock_mem_free = true;
    tp->icsk.icsk_sk.mock_rtx_empty = true;
    tp->icsk.icsk_sk.mock_write_empty = true;
    tp->icsk.icsk_sk.sk_pacing_rate = pace_bps;
    tp->icsk.icsk_sk.sk_dst_cache = dst;
    tp->snd_wnd = 65536;
    tp->mss_cache = mss;
    tp->srtt_us = srtt_us;
    sf->avg_pacing_rate = pace_bps;
    sf->tcp_sock = &tp->icsk.icsk_sk;
    list_add_tail(&sf->node, &msk->conn_list);
}}

static void reset_msk(struct mptcp_sock *msk, u64 bytes_sent, u64 snd_una, u64 snd_nxt, u64 wnd_end) {{
    memset(msk, 0, sizeof(*msk));
    INIT_LIST_HEAD(&msk->conn_list);
    msk->bytes_sent = bytes_sent;
    msk->snd_una = snd_una;
    msk->snd_nxt = snd_nxt;
    msk->wnd_end = wnd_end;
}}

int main(void) {{
    struct mptcp_sock msk;
    struct mptcp_subflow_context sf1, sf2, sf3;
    struct tcp_sock tp1, tp2, tp3;
    struct dst_entry dst1, dst2, dst3;

    /* S1: timeout refresh after ACK-all clears timer_ival to 0 */
    reset_msk(&msk, 100000, 1000, 2000, 200000);
    msk.timer_ival = 0;
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 1600, 1250000000ULL);
    init_subflow(&msk, &sf2, &tp2, &dst2, 9000, 8948, 16000, 125000000ULL);
    jiffies = 5000UL;
    tp1.icsk.icsk_pending = 1;
    tp1.icsk.icsk_sk.mock_rtx_expires = 5120UL; /* +120 jiffies */
    tp2.icsk.icsk_pending = 1;
    tp2.icsk.icsk_sk.mock_rtx_expires = 5500UL; /* ignored because stale_count > 0 */
    sf2.stale_count = 1;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(msk.timer_ival == 120UL);
    /* No subflow with mem_free => returns -EINVAL, still sets >= TCP_RTO_MIN */
    tp1.icsk.icsk_pending = 0;
    tp1.icsk.icsk_sk.mock_mem_free = false;
    tp2.icsk.icsk_sk.mock_mem_free = false;
    msk.timer_ival = 0;
    assert(usbc_blest_get_send(&msk) == -EINVAL);
    assert(msk.timer_ival == TCP_RTO_MIN);
    /* Jiffies wraparound delta */
    jiffies = 0UL - 50UL;
    tp1.icsk.icsk_pending = 1;
    tp1.icsk.icsk_sk.mock_rtx_expires = 40UL; /* +90 jiffies across wrap */
    assert(usbc_blest_get_send(&msk) == -EINVAL);
    assert(msk.timer_ival == 90UL);

    /* S2: get_retrans skips busy/stalled primary and honors stale_count */
    reset_msk(&msk, 100000, 0, 1000, 200000);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 1600, 1250000000ULL);
    init_subflow(&msk, &sf2, &tp2, &dst2, 9000, 8948, 8000, 125000000ULL);
    sf2.backup = 1;
    /* Busy primary with sk_wmem_queued == 0 but non-empty rtx queue, stale_count=0 => uses +150 timeout */
    tp1.icsk.icsk_sk.sk_wmem_queued = 0;
    tp1.icsk.icsk_sk.mock_rtx_empty = false;
    sf1.stale_count = 0;
    tp1.icsk.icsk_pending = 1;
    tp1.icsk.icsk_sk.mock_rtx_expires = jiffies + 150UL;
    msk.timer_ival = 0;
    assert(usbc_blest_get_retrans(&msk) == -EINVAL);
    assert(!sf1.scheduled && !sf2.scheduled);
    assert(msk.timer_ival == 150UL);
    /* stale_count=1 (still progressing): ignores stale timeout, does not trigger backup */
    sf1.stale_count = 1;
    msk.timer_ival = 0;
    assert(usbc_blest_get_retrans(&msk) == -EINVAL);
    assert(!sf1.scheduled && !sf2.scheduled);
    assert(msk.timer_ival == TCP_RTO_MIN);
    /* Now stalled primary (stale_count=2): selects idle backup */
    sf1.stale_count = 2;
    assert(usbc_blest_get_retrans(&msk) == 0);
    assert(!sf1.scheduled && sf2.scheduled);
    sf2.scheduled = false;
    /* Busy write queue also skips primary */
    tp1.icsk.icsk_sk.mock_rtx_empty = true;
    tp1.icsk.icsk_sk.mock_write_empty = false;
    assert(usbc_blest_get_retrans(&msk) == 0);
    assert(!sf1.scheduled && sf2.scheduled);
    sf2.scheduled = false;
    /* Idle primary beats idle backup; among two idle primaries picks lower est_us */
    init_subflow(&msk, &sf3, &tp3, &dst3, 65535, 16384, 800, 1250000000ULL);
    assert(usbc_blest_get_retrans(&msk) == 0);
    assert(sf3.scheduled && !sf1.scheduled && !sf2.scheduled);

    /* S4: window accounting must NOT double-count inflight bytes */
    reset_msk(&msk, 100000, 0, 61440, 102400); /* 100 KiB window, 60 KiB inflight => 40 KiB avail */
    /* 100 MB/s * 292 us = 29,200 B + 1,520 B MSS = 30,720 B (30 KiB) < 40,960 B avail */
    assert(usbc_blest_guard_ok(&msk, 100000000ULL, 292ULL, 1520U, 1ULL, 1ULL) == true);
    /* Demand == 40,960 B (exact boundary): must return false */
    assert(usbc_blest_guard_ok(&msk, 100000000ULL, 394ULL, 1560U, 1ULL, 1ULL) == false);
    /* Demand == 45,000 B: must return false */
    assert(usbc_blest_guard_ok(&msk, 100000000ULL, 435ULL, 1500U, 1ULL, 1ULL) == false);

    /* S5: low_lat mode enforces strict lambda = 1.0x BLEST guard against faster ready leg */
    usbc_blest_mode = USBC_BLEST_MODE_LOW_LAT;
    reset_msk(&msk, 100000, 0, 0, 1251500ULL);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 16000, 1250000000ULL); /* 10 Gbps, RTT/2=1000us */
    tp1.icsk.icsk_sk.sk_wmem_queued = 2000000; /* queued => higher est_us */
    init_subflow(&msk, &sf2, &tp2, &dst2, 9000, 1500, 15808, 125000000ULL);   /* 1 Gbps, RTT/2=988us, empty */
    /* raw_est_us(sf2) = 988 + (1500 * 1e6 / 125e6) = 988 + 12 = 1000 us.
     * 1.0x demand = 1,250,000,000 * 1000 / 1e6 + 1500 = 1,251,500 B.
     * wnd_end == 1,251,500 (not strictly > needed) => guard rejects sf2, picks sf1. */
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf1.scheduled && !sf2.scheduled);
    sf1.scheduled = false;
    /* Window between 1.0x (1,251,500) and 1.1x (1,376,500): picks sf2! */
    msk.wnd_end = 1300000ULL;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf2.scheduled && !sf1.scheduled);
    sf2.scheduled = false;
    /* Zero-window fast leg cannot act as blocking BLEST reference */
    msk.wnd_end = 10000ULL;
    tp1.snd_wnd = 0;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf2.scheduled && !sf1.scheduled);

    /* S6: Ethernet spillover cap at cap-1, cap, cap+1 and progress exception */
    usbc_blest_mode = USBC_BLEST_MODE_USBC_PREF;
    usbc_blest_spill_cap = 262144U;
    reset_msk(&msk, 100000, 0, 0, 50000000ULL);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 1600, 1250000000ULL);
    init_subflow(&msk, &sf2, &tp2, &dst2, 9000, 1500, 1600, 125000000ULL);
    tp1.icsk.icsk_sk.mock_mem_free = false; /* USB-C full */
    /* cap - 1: admitted and snd_burst clamped to 1 */
    tp2.icsk.icsk_sk.sk_wmem_queued = 262143;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf2.scheduled && msk.snd_burst == 1);
    sf2.scheduled = false;
    /* cap: only progress exception may schedule it, clamped to 1 MSS (1500) */
    tp2.icsk.icsk_sk.sk_wmem_queued = 262144;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf2.scheduled && msk.snd_burst == 1500);
    sf2.scheduled = false;
    /* cap + 1 with second under-cap Ethernet leg: prefers under-cap leg! */
    init_subflow(&msk, &sf3, &tp3, &dst3, 9000, 1500, 16000, 125000000ULL);
    tp2.icsk.icsk_sk.sk_wmem_queued = 262145;
    tp3.icsk.icsk_sk.sk_wmem_queued = 200000;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf3.scheduled && !sf2.scheduled);
    assert(msk.snd_burst == (int)(262144U - 200000U));

    /* S7: DSN rollover + wrapped wnd_end == 0 + stale snd_burst reset to 0 */
    reset_msk(&msk, 100000, U64_MAX - 10000ULL, U64_MAX - 1023ULL, 3072ULL); /* 4096 B free */
    assert(usbc_blest_guard_ok(&msk, 1000000ULL, 1000ULL, 1500U, 1ULL, 1ULL) == true);
    reset_msk(&msk, 100000, U64_MAX - 10000ULL, U64_MAX - 4095ULL, 0ULL); /* wrapped wnd_end == 0, 4096 B free */
    assert(usbc_blest_guard_ok(&msk, 1000000ULL, 1000ULL, 1500U, 1ULL, 1ULL) == true);
    assert(usbc_blest_guard_ok(&msk, 1000000ULL, 3000ULL, 1500U, 1ULL, 1ULL) == false);
    /* Closed window (wnd_end == snd_nxt == 0) must reject AND clear stale snd_burst */
    reset_msk(&msk, 100000, 0, 0, 0);
    assert(usbc_blest_guard_ok(&msk, 1000000ULL, 1000ULL, 1500U, 1ULL, 1ULL) == false);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 1600, 1250000000ULL);
    msk.snd_burst = 65400;
    assert(usbc_blest_get_send(&msk) == 0);
    assert(msk.snd_burst == 0);

    /* S8: Overflow exactness (no ms truncation) and negative sk_wmem_queued clamp */
    bool ovf = false;
    u64 exact = usbc_blest_mul_div_usec(10000000000ULL, 2000000000ULL, &ovf); /* 2e19 > U64_MAX */
    assert(!ovf && exact == 20000000000000ULL);
    exact = usbc_blest_mul_div_usec(10000000001ULL, 2000000500ULL, &ovf);
    assert(!ovf && exact == 20000005002000ULL);
    (void)usbc_blest_mul_div_usec(U64_MAX, U64_MAX, &ovf);
    assert(ovf);
    /* eff_rate overflow branch with sub-ms interval_us = 1999 */
    memset(&sf1, 0, sizeof(sf1));
    memset(&tp1, 0, sizeof(tp1));
    tp1.rate_delivered = 4000000000U;
    tp1.mss_cache = 10000U;
    tp1.rate_interval_us = 1999U;
    assert(usbc_blest_eff_rate(&sf1, &tp1.icsk.icsk_sk, &tp1) == USBC_BLEST_RATE_SANITY_CAP);
    /* Negative sk_wmem_queued clamped to 0 */
    tp1.icsk.icsk_sk.sk_wmem_queued = -4096;
    assert(usbc_blest_wmem_queued(&tp1.icsk.icsk_sk) == 0U);

    /* S9 (standalone): stale recovery & NULL tcp_sock */
    reset_msk(&msk, 100000, 0, 0, 200000);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 1600, 1250000000ULL);
    sf1.stale = 1;
    sf1.stale_rcv_tstamp = 42;
    tp1.rcv_tstamp = 42;
    assert(usbc_blest_get_send(&msk) == -EINVAL);
    tp1.rcv_tstamp = 43;
    assert(usbc_blest_get_send(&msk) == 0 && sf1.stale == 0);
    sf1.tcp_sock = NULL;
    assert(usbc_blest_get_send(&msk) == -EINVAL);

    /* S5 extra: modes agg & adaptive & unmeasured RTT prior */
    usbc_blest_mode = USBC_BLEST_MODE_ADAPTIVE;
    reset_msk(&msk, 100000, 0, 0, 50000000ULL);
    init_subflow(&msk, &sf1, &tp1, &dst1, 65535, 16384, 32000, 125000000ULL); /* slower 1G USB-C */
    init_subflow(&msk, &sf2, &tp2, &dst2, 9000, 1500, 8000, 312500000ULL);   /* faster 2.5G Eth */
    assert(usbc_blest_get_send(&msk) == 0 && sf2.scheduled);
    sf2.scheduled = false;
    usbc_blest_mode = USBC_BLEST_MODE_AGG;
    tp1.icsk.icsk_sk.sk_wmem_queued = 500000;
    tp2.icsk.icsk_sk.sk_wmem_queued = 1000;
    assert(usbc_blest_get_send(&msk) == 0 && sf2.scheduled);
    sf2.scheduled = false;
    /* Unmeasured RTT (srtt_us == 0) gets 500 us prior, loses to measured 100 us RTT */
    u64 one_way = 0;
    tp1.srtt_us = 0;
    (void)usbc_blest_est_us(&sf1, &tp1.icsk.icsk_sk, &tp1, 1U, NULL, &one_way, NULL);
    assert(one_way == USBC_BLEST_UNKNOWN_ONE_WAY_US);

    /* S10: usbc_blest_register preserves -EEXIST instead of collapsing to -EINVAL */
    g_register_rc = -EEXIST;
    assert(usbc_blest_register() == -EEXIST);
    g_register_rc = 0;
    assert(usbc_blest_register() == 0);

    puts("ALL_CHECKS_PASSED");
    return 0;
}}
"""
    _compile_and_run_harness(tmp_path, c_body, in_tree=False)


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc unavailable")
def test_scheduler_intree_calls_mptcp_subflow_active(tmp_path: Path) -> None:
    c_body = f"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
int g_subflow_recover_count = 0;
#include "{SCHED_C.as_posix()}"

unsigned long jiffies = 1000UL;
int mptcp_register_scheduler(struct mptcp_sched_ops *sched) {{ (void)sched; return 0; }}
void mptcp_unregister_scheduler(struct mptcp_sched_ops *sched) {{ (void)sched; }}
void mptcp_subflow_set_scheduled(struct mptcp_subflow_context *sf, bool scheduled) {{
    sf->scheduled = scheduled;
}}

int main(void) {{
    struct mptcp_sock msk;
    struct mptcp_subflow_context sf;
    struct tcp_sock tp;
    struct dst_entry dst;

    memset(&msk, 0, sizeof(msk));
    INIT_LIST_HEAD(&msk.conn_list);
    msk.wnd_end = 200000;
    memset(&sf, 0, sizeof(sf));
    memset(&tp, 0, sizeof(tp));
    memset(&dst, 0, sizeof(dst));
    dst.mtu = 65535;
    tp.icsk.icsk_sk.sk_state = TCP_ESTABLISHED;
    tp.icsk.icsk_sk.mock_mem_free = true;
    tp.icsk.icsk_sk.mock_rtx_empty = true;
    tp.icsk.icsk_sk.mock_write_empty = true;
    tp.icsk.icsk_sk.sk_pacing_rate = 1250000000ULL;
    tp.icsk.icsk_sk.sk_dst_cache = &dst;
    tp.snd_wnd = 65536;
    tp.mss_cache = 16384;
    tp.rcv_tstamp = 10;
    sf.stale = 1;
    sf.stale_rcv_tstamp = 9;
    sf.tcp_sock = &tp.icsk.icsk_sk;
    list_add_tail(&sf.node, &msk.conn_list);

    assert(usbc_blest_get_send(&msk) == 0);
    assert(sf.stale == 0);
    assert(g_subflow_recover_count == 1);
    assert(usbc_blest_register() == 0);
    puts("ALL_CHECKS_PASSED");
    return 0;
}}
"""
    _compile_and_run_harness(tmp_path, c_body, in_tree=True)
