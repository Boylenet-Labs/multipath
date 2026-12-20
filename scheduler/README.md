# `usbc_blest` MPTCP Scheduler

`mptcp_usbc_blest.c` implements a modular Linux `mptcp_sched_ops` scheduler tuned
for asymmetric **high-MTU USB-C + Ethernet** multipath links:

- **Four runtime objective modes (`mode` module param, `0644`):** `0=agg`
  (capacity-proportional aggregation across active non-backup legs),
  `1=usbc_pref` (default; USB-C aggregation with `sk_wmem_queued < 256 KiB`
  Ethernet spillover admission, burst clamped to remaining cap headroom, and
  `lambda = 1.1x` BLEST guard), `2=low_lat` (queue-penalized `RTT/2 + 2x drain`
  picker guarded by a strict `lambda = 1.0x` BLEST check against any faster
  ready non-backup leg using unweighted completion time), and `3=adaptive`
  (link-agnostic rate/RTT selection handling inverted asymmetry where Ethernet
  outpaces USB-C).
- **Short RPCs (`msk->bytes_sent < 64 KiB`):** steered onto the lowest
  estimated completion time (`RTT/2 + drain`, with a `500 us` prior when
  `srtt_us == 0`) ready non-backup subflow (still guarded by the `1.0x` BLEST
  check in `low_lat` mode).
- **Bulk flows (`>= 64 KiB`):** in `usbc_pref`, aggregates high-MTU USB-C
  subflows (`dst_mtu >= usbc_min_mtu`, default `16384`, or `mss_cache > 9000`)
  using overflow-safe measured delivery rates
  (`tp->rate_delivered * mss / tp->rate_interval_us`, exact quotient/remainder
  decomposition with zero millisecond truncation), wrap-safe `after64()` window
  accounting (comparing `wnd_end - snd_nxt` directly against projected
  additional demand without double-counting in-flight bytes), and always writes
  `msk->snd_burst` (including `0`) plus overflow-safe `sf->avg_pacing_rate` EWMA.
- **MPTCP retransmission timer maintenance:** refreshes `msk->timer_ival`
  unconditionally across active non-stale subflows (`max(tout, TCP_RTO_MIN)`) on
  both `get_send()` and `get_retrans()`, mirroring `mptcp_subflow_get_send()`.
- **Bounded forward progress & spillover cap:** Ethernet spillover requires
  `sk_wmem_queued < spill_cap_bytes` and clamps `snd_burst` to
  `spill_cap_bytes - sk_wmem_queued`. If no USB-C subflow is ready, under-cap
  Ethernet legs are tried first; only the explicit progress exception (no ready
  USB-C leg and all non-backup Ethernet legs at/above `spill_cap_bytes`) may
  schedule an at/over-cap Ethernet leg, clamped to one MSS burst, so `get_send()`
  never returns `-EINVAL` while a usable active subflow has send buffer room.
  `snd_wnd == 0` subflows are excluded only from acting as the blocking BLEST
  reference (never from probe scheduling). In-tree builds call
  `mptcp_subflow_active()` directly (preserving `MPTCP_MIB_SUBFLOWRECOVER`
  accounting); standalone builds mirror stale recovery because the out-of-tree
  shim avoids referencing unexported `mptcp_subflow_set_active()`.
- **Fast tail retransmits (`get_retrans`):** mirrors
  `mptcp_subflow_get_retrans()` by skipping subflows with outstanding TCP
  queues (`!tcp_rtx_and_write_queues_empty(ssk)`) while tracking
  `min_stale_count`, preferring the lowest-completion-time idle non-backup
  subflow and using an idle backup only when `min_stale_count > 1`.
- **Ethernet-only fallback:** when no active non-backup USB-C reference exists
  on a socket, no phantom BLEST block is applied.
- **Error propagation:** `usbc_blest_register()` returns the exact error code
  from `mptcp_register_scheduler()` (e.g. `-EEXIST` on duplicate registration).

## Why Stock Kernels Need Patch `0003`

Stock Ubuntu (`7.0.0-48-generic`) and upstream `net-next` kernels compile
`net/mptcp/` built-in (`CONFIG_MPTCP=y`) and **do not export** the five scheduler
symbols needed by a loadable module (`CONFIG_MPTCP_SCHED_USBC_BLEST=m`):

1. `mptcp_sched_find`
2. `mptcp_register_scheduler`
3. `mptcp_unregister_scheduler`
4. `mptcp_subflow_set_scheduled`
5. `mptcp_subflow_active`

For out-of-tree standalone compilation (`-DMPTCP_USBC_BLEST_STANDALONE`),
`scheduler/gen_btf_abi.py` extracts exact struct sizes, field byte offsets, and
bitfield positions directly from the target kernel's `vmlinux` BTF (via
`bpftool -j btf dump`) into `scheduler/mptcp_usbc_blest_btf_abi.h` (gitignored,
cleaned by `make clean`). This avoids brittle hardcoded offsets across kernel
builds that share the same release string yet differ in `struct
inet_connection_sock` / `struct mptcp_sock` layout (e.g. `1424` vs `1440` B
`inet_connection_sock`, shifting `snd_nxt` from `1456` to `1472`).
In `MPTCP_USBC_BLEST_VERIFY_BTF_ABI()`, the `BUILD_BUG_ON()` checks for
`inet_connection_sock`, `sock`, `tcp_sock`, and `mptcp_sched_ops` cross-check
the BTF offsets directly against the headers in `KDIR`, while the `mptcp_sock`
and `mptcp_subflow_context` `BUILD_BUG_ON()`s serve as internal consistency
checks on the generated shadow structs (since `net/mptcp/protocol.h` is not
exposed in `KDIR`). `scheduler/Makefile` defaults `BTF` to `$(KDIR)/vmlinux`
when present and falls back to `/sys/kernel/btf/vmlinux`; pass
`BTF=/path/to/vmlinux` explicitly when cross-checking against another kernel
build whose `KDIR` lacks `vmlinux`.

To load and select `usbc_blest` on a running kernel:

1. Apply [`patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch`](patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch)
   to your kernel tree (adds `EXPORT_SYMBOL_GPL` for the five hooks above and
   wires `CONFIG_MPTCP_SCHED_USBC_BLEST` into `net/mptcp/{Kconfig,Makefile}`).
2. Build and boot that kernel (or build `mptcp_usbc_blest.ko` against it).
3. Set `sysctl -w net.mptcp.scheduler=usbc_blest`.

See [`../docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md`](../docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md)
for the upstreaming path (including the alternative BPF `struct_ops` scheduler path).

## Standalone Compile Check

```bash
# Automatically runs gen_btf_abi.py against KDIR/vmlinux (if present) or
# /sys/kernel/btf/vmlinux, then compiles with -Wall -Wextra -Werror and
# compile-time BUILD_BUG_ON ABI verification.
make -C scheduler KDIR=/lib/modules/$(uname -r)/build all

# Override BTF explicitly when cross-checking against another kernel build:
make -C scheduler KDIR=/path/to/kernel-build BTF=/path/to/vmlinux all
```
