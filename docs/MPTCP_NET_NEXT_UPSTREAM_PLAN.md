# Upstream Roadmap: `mptcp_net-next` & `FRRouting/frr`

This document tracks the concrete engineering work and test plans needed to
upstream components from `boylenet-multipath` into:

1. [`multipath-tcp/mptcp_net-next`](https://github.com/multipath-tcp/mptcp_net-next)
2. [`FRRouting/frr`](https://github.com/FRRouting/frr)

---

## 1. Upstream Path for `usbc_blest` (`mptcp_net-next`)

### Why Two Paths Exist
Patch `scheduler/patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch`
adds `EXPORT_SYMBOL_GPL` for `mptcp_sched_find`, `mptcp_register_scheduler`,
`mptcp_unregister_scheduler`, and `mptcp_subflow_set_scheduled`. Upstream Linux
intentionally limits raw module exports in favor of **BPF `struct_ops` MPTCP
schedulers** (`CONFIG_BPF_JIT`, `SEC("struct_ops/mptcp_sched_ops")`).

| Track | Pros | Cons | Target |
|---|---|---|---|
| **Track A: BPF `struct_ops` port** | Matches `mptcp_net-next` direction; zero core `EXPORT_SYMBOL_GPL` churn; hot-swappable without kernel rebuild | Needs BPF verifier-friendly arithmetic & helper coverage for `sk_pacing_rate` / `sk_dst_cache` MTU | `tools/testing/selftests/net/mptcp/` & `bpf` examples |
| **Track B: In-tree C scheduler RFC** | Direct `dst_mtu()` / `sk_stream_memory_free()` access; zero verifier restrictions | High bar: must prove measurable gain over `default` / `blest` / `bpf_burst` across standard NICs & USB-C | `net/mptcp/mptcp_usbc_blest.c` (RFC patch series) |

### Root-Cause Findings & Hardware Correction (Completed)
- **Physical hardware correction:** Direct `ethtool` on `node-a` and `node-b`
  reports secondary Ethernet at **`1000Mb/s`, `Duplex: Full`, `MTU 9000`**
  (not `2.5GbE`, `MTU 1500` as originally labeled in immutable v1 receipts).
  True inverted asymmetry (`2.5G Eth > 2.2G USB-C`, `nobackup`, `MP_JOIN`
  verified) was tested in isolated `netns` with `sch_tbf` + `sch_netem`
  (`benchmarks/receipts/netns_inverted_and_4modes_receipt.json`).
- **(a) Core MPTCP `backlog_list` livelock (Ubuntu `7.0.0-48`):** Under
  `tcp_rmem[1]=131072` and `wmem/rmem_default=16 MiB`, `__mptcp_add_backlog()`
  had no memory cap (`Recv-Q` grew `11.6 MB -> 909 MB`) while
  `mptcp_can_spool_backlog()` refused to drain above `sk_rcvbuf`, reproducing
  with `default` + `backup` (`bbr 0.006 Gbps`, `cubic 0.004 Gbps`). Already
  addressed upstream in `mptcp_net-next` (verified at `export` HEAD
  `a7ba9265ff`: `net/mptcp/protocol.c:773-780` caps `backlog_len` via
  `MPTCP_MIB_BACKLOGDROP` and `2445-2455` removes the `sk_rmem_alloc_get >
  sk_rcvbuf` gate).
- **(b) Six scheduler defects fixed + 4 objective modes + BTF shadow structs:**
  Bounded forward progress (`t1_ready_fast -> t2_spill -> any_ready_fallback ->
  bkup_best`), zero-window `fast_ref` exclusion, measured delivery-rate
  estimator (avoiding BBR startup pacing spikes), `500 us` unmeasured `srtt_us`
  prior & queue-aware short-RPC selection, `msk->snd_burst` + overflow-safe
  `avg_pacing_rate` EWMA, `sf->stale` recovery + `sf->request_bkup` + idle-first
  `get_retrans()`, runtime `mode` (`0=agg`, `1=usbc_pref`, `2=low_lat`,
  `3=adaptive`), and corrected `7.0.0-48-boylenet-dbcnet-v6` standalone BTF
  offsets (`backup=101.3`, `tcp_sock=224`) + `__mptcp_subflow_active()` stub.

### Required Pre-Submission Gates (Track B)
- [x] **Diagnose & fix `0.002 Gbps` active-active stall and inverted-asymmetry starvation** — preserved immutable negative control `benchmarks/receipts/physical_usbc_blest_active_active.json` intact (`0.002 Gbps`); verified 24/24 zero-stall physical runs (`benchmarks/receipts/physical_usbc_blest_v2_fixed.json`, `v2_agg=3.120 Gbps` in `nobackup` `node-b -> node-a`) and `MP_JOIN`-verified `2.5G Eth > 2.2G USB-C` `netns` runs (`v2_agg=4.538 Gbps`, `v2_adaptive=4.537 Gbps` vs `v1=2.187 Gbps`).
- [x] **Promote `USBC_BLEST_USBC_MIN_MTU` (`16384`) to runtime tunable `usbc_min_mtu` and add link-agnostic modes (`0=agg`, `2=low_lat`, `3=adaptive`).**
- [ ] Rebase `0003` onto current `mptcp_net-next` `export` branch (`a7ba9265ff` or newer) and remove `MPTCP_USBC_BLEST_STANDALONE` shadow structs completely — use internal `protocol.h`.
- [ ] Replace `BUILD_BUG_ON` Ubuntu `7.0.0-48` ABI assertions with in-tree compilation against `net/mptcp/protocol.h`.
- [ ] Replace module parameters (`mode`, `usbc_min_mtu`, etc.) with netlink/BPF configuration if upstream reviewers prefer per-socket policy over module-wide knobs.
- [ ] Run `scripts/checkpatch.pl --strict`, `make C=1` (`sparse`), `KASAN`, and `KCSAN`.
- [ ] Submit clean `Signed-off-by:` DCO trailers and kerneldoc comments.

### `selftests/net/mptcp` Test Plan
Add `tools/testing/selftests/net/mptcp/mptcp_usbc_blest.sh` (or extend `mptcp_sched.c` BPF/C harness) covering:

1. **Short-RPC latency steering (`< 64 KiB`):**
   - Two `veth` paths: 0.12 ms vs 0.90 ms RTT (`tc netem`).
   - Assert short exchanges use the lower-RTT subflow and avoid HoL delay.
2. **Bulk aggregation with asymmetric capacity (`>= 64 KiB`):**
   - Path A: 3.4 Gbps / 2.2 Gbps asymmetric `tbf`, MTU `16384`.
   - Path B: 1.0 Gbps symmetric `tbf`, MTU `1500` (or `9000`).
   - Assert aggregate throughput improves over single-path in `mode=0`/`3` and 1GbE `sk_wmem_queued` remains capped at `<= 256 KiB` in `mode=1` while Path A has headroom.
3. **Inverted asymmetry (`Eth > USB-C`, `nobackup`):**
   - Path A: 2.2 Gbps `tbf`, MTU `16384`.
   - Path B: 2.5 Gbps `tbf`, MTU `1500`.
   - Assert `mode=0`/`2`/`3` aggregate both paths without starving Path B.
4. **BLEST HoL guard under tight receive window:**
   - Clamp `SO_RCVBUF` on receiver; verify slower subflow is suppressed in `mode=1` when `rcv_wnd_avail <= inflight + 1.1 * rate_fast * T_slow + slow_mss`, without stalling forward progress.
5. **Zero-window probe liveness:**
   - Drop receiver window to `0` and verify `get_send` still schedules a subflow so zero-window probes do not deadlock the MPTCP connection.
6. **Fast tail retransmit & link flap:**
   - Inject `ip link set dev ... down` mid-transfer on the 3-hop leg; assert `get_retrans` immediately selects the healthy leg with clean recovery.
7. **Non-USB-C fallback:**
   - Two standard MTU `1500` Ethernet links only; verify no phantom BLEST stall occurs.

---

## 2. Upstream Plan for `FRRouting/frr` Topotests

The ring/chord routing helpers in `routing/frr/` and `routing/chords/` enforce
two invariants that fit naturally into FRR's `tests/topotests/` pytest framework:

1. **`ospf_bfd_fast_spf_asymmetric_ring` topotest:**
   - 4-node (or 8-node) ring topology with asymmetric `ip ospf cost` and `bfd`
     profile `detect-multiplier 3`, `receive-interval 50`, `transmit-interval 50`,
     and `timers throttle spf 5 50 500`.
   - Assert `show ip ospf neighbor json` reports `Full` on both directions and
     `show bfd peers json` reports `up`.
   - Flap one ring link (`ip link set ... down`); verify convergence completes
     within the BFD detection window without blackholing loopback `/32` traffic.
2. **`ospf_unnumbered_ptp_json_schema` regression test:**
   - Verify `show ip ospf interface json` and `show ip route <lo>/32 json`
     handling when point-to-point links are unnumbered (`ifUnnumbered: true`)
     or omit `ipAddress` / emit `null`.
3. **`ospf_chord_cost_floor_guard` example:**
   - Demonstrate how backup chords with `cost < (N-1) * ring_cost + 1` steal
     shortest paths away from ECMP ring halves, and verify raising chord cost
     to `max(100, (N-1) * ring_cost + 1)` restores dual-path ring forwarding.

---

## 3. Execution Order

1. Keep archived `netns` (`netns_asym_v2_receipt.json`,
   `netns_inverted_and_4modes_receipt.json`) and physical
   (`physical_usbc_blest_v2_fixed.json`) receipts reproducible alongside the
   preserved negative control (`physical_usbc_blest_active_active.json`).
2. Prototype the BPF `struct_ops` equivalent of `usbc_blest` against
   `mptcp_net-next` `selftests/net/mptcp`.
3. Send RFC to `mptcp@lists.linux.dev` with reproducible `netns` receipts
   distinguishing simulated `veth`/`netem` runs from physical hardware runs.
