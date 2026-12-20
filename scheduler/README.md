# `usbc_blest` MPTCP Scheduler

`mptcp_usbc_blest.c` implements a modular Linux `mptcp_sched_ops` scheduler tuned
for asymmetric **high-MTU USB-C + Ethernet** multipath links:

- **Short RPCs (`msk->bytes_sent < 64 KiB`):** steered onto the lowest-`srtt_us`
  ready non-backup subflow (e.g., 1GbE or 1-hop USB-C).
- **Bulk flows (`>= 64 KiB`):** aggregates high-MTU USB-C subflows (`dst_mtu >= 16384`
  or `mss_cache > 9000`) with a BLEST head-of-line blocking guard (`lambda = 1.1x`)
  computed against the globally fastest active non-backup USB-C subflow.
- **1GbE spillover (`MTU <= 9000`):** allowed only when USB-C subflows lack send
  buffer room (or are BLEST-blocked), capped at `<= 256 KiB` `sk_wmem_queued` per
  1GbE subflow, and gated by receive-window headroom.
- **Fast tail retransmits (`get_retrans`):** selects the healthy ready subflow
  with the lowest estimated completion time immediately (no `snd_wnd == 0` skip,
  preserving zero-window probe progress).
- **Ethernet-only fallback:** when no USB-C subflows exist on a socket, no phantom
  BLEST block is applied.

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
