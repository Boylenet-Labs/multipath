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

### Required Pre-Submission Gates (Track B)
- [ ] **Fix active-active inverted-asymmetry stall bug** caught on physical 2-node hardware (`benchmarks/receipts/physical_usbc_blest_active_active.json`): when a non-backup `2.5GbE` subflow outpaces the slower USB-C host->target direction (`2.2 Gbps`), `usbc_blest` stalled at `0.002 Gbps` (vs `3.098 Gbps` under `default`), and short-RPC p99 rose from `0.525–1.253 ms` to `0.977–2.941 ms`. Add a regression test covering `eth_rate > usbc_rate` in `nobackup` mode before any RFC submission.
- [ ] Rebase `0003` onto current `mptcp_net-next` `export` branch (remove `MPTCP_USBC_BLEST_STANDALONE` shadow structs completely — use internal `protocol.h`).
- [ ] Replace `BUILD_BUG_ON` Ubuntu `7.0.0-48` ABI assertions with in-tree compilation against `net/mptcp/protocol.h`.
- [ ] Run `scripts/checkpatch.pl --strict`, `make C=1` (`sparse`), `KASAN`, and `KCSAN`.
- [ ] Replace the fixed `USBC_BLEST_USBC_MIN_MTU` (`16384`) heuristic with a sysctl or per-subflow link-tier knob (or `bpf_setsockopt`/netlink attribute) so non-jumbo high-speed links can opt in cleanly.
- [ ] Submit clean `Signed-off-by:` DCO trailers and kerneldoc comments.

### `selftests/net/mptcp` Test Plan
Add `tools/testing/selftests/net/mptcp/mptcp_usbc_blest.sh` (or extend `mptcp_sched.c` BPF/C harness) covering:

1. **Short-RPC latency steering (`< 64 KiB`):**
   - Two `veth` paths: 0.12 ms vs 0.90 ms RTT (`tc netem`).
   - Assert short exchanges use the lower-RTT subflow and avoid HoL delay.
2. **Bulk aggregation with asymmetric capacity (`>= 64 KiB`):**
   - Path A: 3.4 Gbps / 2.2 Gbps asymmetric `tbf`, MTU `16384`.
   - Path B: 1.0 Gbps symmetric `tbf`, MTU `1500`.
   - Assert aggregate throughput improves over single-path and 1GbE `sk_wmem_queued` remains capped at `<= 256 KiB` while Path A has headroom.
3. **BLEST HoL guard under tight receive window:**
   - Clamp `SO_RCVBUF` on receiver; verify slower subflow is suppressed when `rcv_wnd_avail <= inflight + 1.1 * rate_fast * T_slow + slow_mss`.
4. **Zero-window probe liveness:**
   - Drop receiver window to `0` and verify `get_send` still schedules a subflow so zero-window probes do not deadlock the MPTCP connection.
5. **Fast tail retransmit & link flap:**
   - Inject `ip link set dev ... down` mid-transfer on the 3-hop leg; assert `get_retrans` immediately selects the healthy leg with `0` `MPTcpExtMPFastcloseTx` / `MPTcpExtMPRstTx`.
6. **Non-USB-C fallback:**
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

1. Run `benchmarks/run_netns_bench.sh --execute` on a lab kernel patched with
   `0003` and archive reproducible JSON + Markdown receipts (comparing `default`,
   `blest` if available, and `usbc_blest`).
2. Prototype the BPF `struct_ops` equivalent of `usbc_blest` against
   `mptcp_net-next` `selftests/net/mptcp`.
3. Send RFC to `mptcp@lists.linux.dev` with reproducible `netns` receipts
   distinguishing simulated `veth`/`netem` runs from physical hardware runs.
