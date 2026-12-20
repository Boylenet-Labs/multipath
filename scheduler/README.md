# `usbc_blest` MPTCP Scheduler

`mptcp_usbc_blest.c` implements a modular Linux `mptcp_sched_ops` scheduler tuned
for asymmetric **high-MTU USB-C + Ethernet** multipath links:

- **Four runtime objective modes (`mode` module param, `0644`):** `0=agg`
  (capacity-proportional aggregation across active non-backup legs),
  `1=usbc_pref` (default; USB-C aggregation with `<= 256 KiB` Ethernet spillover
  cap and `lambda = 1.1x` BLEST guard), `2=low_lat` (queue-penalized RTT/2 + `2x`
  drain time), and `3=adaptive` (link-agnostic rate/RTT selection handling
  inverted asymmetry where Ethernet outpaces USB-C).
- **Short RPCs (`msk->bytes_sent < 64 KiB`):** steered onto the lowest
  estimated completion time (`RTT/2 + drain`, with a `500 us` prior when
  `srtt_us == 0`) ready non-backup subflow.
- **Bulk flows (`>= 64 KiB`):** in `usbc_pref`, aggregates high-MTU USB-C
  subflows (`dst_mtu >= usbc_min_mtu`, default `16384`, or `mss_cache > 9000`)
  using measured delivery rates (`tp->rate_delivered * mss / tp->rate_interval_us`)
  and updates `msk->snd_burst` + overflow-safe `sf->avg_pacing_rate` EWMA.
- **Bounded forward progress & safety:** fallback chain
  `t1_ready_fast -> t2_spill -> any_ready_fallback -> bkup_best` never returns
  `-EINVAL` when a usable active subflow has send buffer room; `snd_wnd == 0`
  subflows are excluded only from acting as the blocking BLEST reference (never
  from probe scheduling); `sf->stale` recovery mirrors `mptcp_subflow_active()`.
- **Fast tail retransmits (`get_retrans`):** prefers idle (`sk_wmem_queued == 0`)
  healthy non-backup subflows with lowest estimated completion time.
- **Ethernet-only fallback:** when no active non-backup USB-C reference exists
  on a socket, no phantom BLEST block is applied.

## Why Stock Kernels Need Patch `0003`

Stock Ubuntu (`7.0.0-48-generic`) and upstream `net-next` kernels compile
`net/mptcp/` built-in (`CONFIG_MPTCP=y`) and **do not export** the four scheduler
symbols needed by a loadable module:

1. `mptcp_sched_find`
2. `mptcp_register_scheduler`
3. `mptcp_unregister_scheduler`
4. `mptcp_subflow_set_scheduled`

`mptcp_usbc_blest.c` includes `MPTCP_USBC_BLEST_STANDALONE` shadow structures
verified against Ubuntu `7.0.0-48-generic` BTF (`BUILD_BUG_ON` asserts on
`sizeof(struct mptcp_sched_ops) == 128` and member offsets) **for out-of-tree
compile checking only**. To load and select `usbc_blest` on a running kernel:

1. Apply [`patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch`](patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch)
   to your kernel tree (adds `EXPORT_SYMBOL_GPL` for the four hooks above and
   wires `CONFIG_MPTCP_SCHED_USBC_BLEST` into `net/mptcp/{Kconfig,Makefile}`).
2. Build and boot that kernel (or build `mptcp_usbc_blest.ko` against it).
3. Set `sysctl -w net.mptcp.scheduler=usbc_blest`.

See [`../docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md`](../docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md)
for the upstreaming path (including the alternative BPF `struct_ops` scheduler path).

## Standalone Compile Check

```bash
make -C scheduler KDIR=/lib/modules/$(uname -r)/build all
```
