# Boylenet Multipath

[![CI](https://github.com/mcboyle/boylenet-multipath/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mcboyle/boylenet-multipath/actions/workflows/ci.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](LICENSE)

Asymmetric **USB-C + Ethernet MPTCP** multipath scheduler, transparent cgroup-v2
CO-RE eBPF TCP->MPTCP upgrader, FRR OSPF+BFD routing templates/guards, and a
reproducible Linux `netns`/`veth`/`tc` benchmark harness.

Licensed under **`GPL-2.0-only`** (see [`LICENSE`](LICENSE)).

## Components

| Directory | Purpose |
|---|---|
| [`scheduler/`](scheduler/) | `usbc_blest` Linux `mptcp_sched_ops` scheduler (`mptcp_usbc_blest.c`), standalone kbuild check, and kernel patch `0003` (`EXPORT_SYMBOL_GPL` hooks + `CONFIG_MPTCP_SCHED_USBC_BLEST`). |
| [`bpf/`](bpf/) | CO-RE eBPF transparent TCP->MPTCP upgrader (`fmod_ret/update_socket_protocol` + `lsm/mptcp_add_subflow` LPM allowlist), transactional `bpftool` CLI (`mptcp-upgrade-ctl.py`), and `mptcp.slice`. |
| [`routing/frr/`](routing/frr/) | FRR OSPF + BFD (`50ms x 3 = 150ms`, fast SPF `5 50 500`) template, selective in-place config patcher, and offline convergence guard. |
| [`routing/chords/`](routing/chords/) | Backup 1GbE Möbius chord Jinja2 templates, endpoint/policy-route reconciler (`fabric.py`), and 8-node graph proof + offline verifier (`mobius_chaos_verify.py`). |
| [`tools/`](tools/) | Dual-path CW/CCW single-flow MPTCP planner and fail-closed offline verifier (`dualpath-mptcp-planner.py`). |
| [`benchmarks/`](benchmarks/) | Executable Linux `netns` + `veth` + `tc tbf/netem` A/B harness comparing stock `default` vs `usbc_blest` (`netns_asym_bench.py`, `run_netns_bench.sh`) and archived receipts under [`benchmarks/receipts/`](benchmarks/receipts/). |
| [`examples/`](examples/) | RFC 5737 example topologies (`topology.example.json`, `mobius-hosts.example.json`) and generic `mptcpd` / `ip mptcp` configs. |
| [`docs/`](docs/) | Upstream plan for `mptcp_net-next` `selftests/net/mptcp` and `FRRouting/frr` topotests ([`docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md`](docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md)). |

## Scheduler Design: `usbc_blest` (v2)

Standard MPTCP schedulers assume relatively symmetric NICs. On a ring combining
high-MTU USB-C point-to-point links with lower-MTU 1GbE links, two pathologies
appear: small RPCs suffer head-of-line (HoL) stalls behind bulk queues, and
overflowing freely onto 1GbE exhausts the receive window while the faster USB-C
leg could drain it. Conversely, assuming USB-C is always faster than Ethernet
under-utilizes a faster secondary link under inverted asymmetry.

`scheduler/mptcp_usbc_blest.c` exposes four runtime-tunable objectives via
module parameter `mode` (`0644`):

| `mode` | Name | Policy |
|---:|---|---|
| `0` | `agg` | Maximum aggregate throughput: capacity-proportional drain-time balance across all active non-backup subflows (link-agnostic). |
| `1` | `usbc_pref` | **Default.** USB-C preference & Ethernet preservation: short RPCs (`< 64 KiB`) pick lowest `est_us`; bulk aggregates USB-C (`MTU >= usbc_min_mtu`) with BLEST HoL guard (`lambda = 1.1x`); Ethernet spillover is capped at `<= 256 KiB` `sk_wmem_queued` per leg while receive window permits. |
| `2` | `low_lat` | Low-tail-latency mode: queue-penalized RTT/2 + `2×` drain-time selection across active non-backup subflows (link-agnostic). |
| `3` | `adaptive` | Adaptive rate/RTT selection without assuming USB-C beats Ethernet; handles inverted asymmetry (`Eth > USB-C`) naturally. |

Additional runtime parameters: `rpc_thresh_bytes` (`65536`), `spill_cap_bytes`
(`262144`), `usbc_min_mtu` (`16384`), `lambda_num` (`11`), and `lambda_den`
(`10`). Whenever at least one usable active subflow has
`sk_stream_memory_free(ssk) == true`, `get_send()` guarantees bounded forward
progress and never returns `-EINVAL`; zero-window subflows are excluded only
from acting as the blocking BLEST `fast_ref`, never from probe scheduling
(`no snd_wnd == 0 filter`).

### Important Stock-Kernel ABI Caveat

Stock Ubuntu (`7.0.0-48-generic`) and upstream kernels compile `net/mptcp/`
built-in and **do not export** `mptcp_sched_find`, `mptcp_register_scheduler`,
`mptcp_unregister_scheduler`, or `mptcp_subflow_set_scheduled`. Out-of-tree
compilation verifies syntax and BTF-pinned ABI layout only; **loading
`usbc_blest` requires applying
[`scheduler/patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch`](scheduler/patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch)**
(or porting to BPF `struct_ops`; see [`scheduler/README.md`](scheduler/README.md)).

## Hardware Fact Correction & Dual Root-Cause Analysis

Direct `ethtool` inspection on both lab hosts (`node-a` and `node-b`) corrected
an earlier labeling error: the physical secondary Ethernet link negotiated
**`Speed: 1000Mb/s`, `Duplex: Full`, `MTU 9000`** — **not** `2.5GbE` (`MTU 1500`).
The immutable historical v1 receipts preserve their original metadata verbatim;
true inverted asymmetry (**`2.5G Eth > 2.2G USB-C`**, `nobackup`, `MP_JOIN`
verified) was evaluated in isolated Linux `netns` using `sch_tbf` + `sch_netem`.

Investigation of the `0.002 Gbps` `CLOSE-WAIT` stall captured in the preserved
immutable negative-control receipt
([`benchmarks/receipts/physical_usbc_blest_active_active.json`](benchmarks/receipts/physical_usbc_blest_active_active.json),
SHA-256 `852c52839d1f616f8c6cd1414202ab1f18abb305e093a71621229e2314c4a388`)
identified **two distinct, compounding root causes**:

### (a) Ubuntu `7.0.0-48` Core MPTCP `backlog_list` Livelock (Affects Both `default` and `usbc_blest`)
- Under `tcp_rmem[1]=131072` with `wmem_default`/`rmem_default=16 MiB`, bursting
  at `t=0` before `MP_JOIN`+`MP_PRIO` settle filled `sk_rcvbuf` on Ethernet
  (`rcv_wnd=0`) while USB-C kept `rcv_wnd=43,592`.
- In Ubuntu `7.0.0-48`, `__mptcp_add_backlog()` appended duplicate `len=20,836`
  retransmits without a memory cap (`Recv-Q` grew `11.6 MB -> 909 MB` in
  `FIN-WAIT-2`), while `mptcp_can_spool_backlog()` refused to drain above
  `sk_rcvbuf`, freezing `bytes_received=44,620`.
- Reproduced live with `default` + `backup` under both `bbr` (`0.006 Gbps`) and
  `cubic` (`0.004 Gbps`), and resolved by either `SO_RCVBUF=4 MiB`
  (`3.371 Gbps`) or a `50 ms` initial settle delay (`3.292 Gbps`).
- **Upstream status:** Already fixed upstream in
  [`multipath-tcp/mptcp_net-next`](https://github.com/multipath-tcp/mptcp_net-next)
  (verified at `export` HEAD `a7ba9265ff`: `net/mptcp/protocol.c:773-780` caps
  `backlog_len` and drops excess via `MPTCP_MIB_BACKLOGDROP`, and
  `net/mptcp/protocol.c:2445-2455` removes the `sk_rmem_alloc_get > sk_rcvbuf`
  gate from `mptcp_can_spool_backlog()`).

### (b) Six Defects Fixed in `scheduler/mptcp_usbc_blest.c` (+ Standalone BTF Shadow-Struct Fixes)
1. **Bounded forward progress:** `t1_ready_fast -> t2_spill -> any_ready_fallback -> bkup_best`
   eliminates `-EINVAL` starvation when `has_any_usbc` was true and Ethernet was writeable.
2. **Zero-window `fast_ref` exclusion & delivery-rate estimator:** `snd_wnd == 0`
   legs cannot act as the blocking BLEST reference (still eligible for probes);
   measured `tp->rate_delivered * mss / tp->rate_interval_us` -> `avg_pacing_rate`
   EWMA -> capped fallback replaces inflated BBR startup `sk_pacing_rate` spikes.
3. **Unmeasured `srtt_us == 0` prior & queue-aware short RPCs:** assigns a
   `500 us` one-way prior to unmeasured legs and ranks short RPCs by `est_us`.
4. **`msk->snd_burst` & overflow-safe `sf->avg_pacing_rate` EWMA:** updated in
   `usbc_blest_commit_pick()` (bursts up to `65400 B`) so `__subflow_push_pending()`
   batches writes instead of stopping after every `dfrag`.
5. **`sf->stale` recovery, `sf->request_bkup`, & idle-first `get_retrans()`:**
   mirrors `mptcp_subflow_active()` (`stale_rcv_tstamp != tp->rcv_tstamp`) and
   prefers idle (`sk_wmem_queued == 0`) healthy non-backup legs on retransmit.
6. **Runtime-tunable 4 objective modes & `usbc_min_mtu`:** replaces the rigid
   `USBC_BLEST_USBC_MIN_MTU = 16384` dominance assumption that starved a faster
   `2.5G` Ethernet leg at `2.187 Gbps` (vs `4.538 Gbps`) in inverted-asymmetry
   `netns`.
7. **Standalone BTF shadow-struct & `__mptcp_subflow_active()` fix:** corrected
   `7.0.0-48-boylenet-dbcnet-v6` offsets (`backup=101.3`, `tcp_sock=224`,
   enforced via `BUILD_BUG_ON`) and stopped rejecting initial `MP_CAPABLE`
   subflows where `request_join=0 && fully_established=0`.

## Archived Receipts: Historical v1 vs Fixed v2 (`netns` & Physical)

All numbers below are parsed directly from JSON files in `benchmarks/receipts/`
and enforced by `tests/test_readme_receipt_consistency.py`. Throughput is **not**
claimed as superior solely on isolation: `mode=1 (usbc_pref)` trades aggregate
Ethernet bandwidth for near-zero Ethernet TX, whereas `mode=0 (agg)` and
`mode=3 (adaptive)` aggregate both legs at parity with `default`.

### 1. Historical v1 Physical Receipts (Immutable Negative Control Preserved)

Receipts: [`benchmarks/receipts/physical_usbc_blest_backup.json`](benchmarks/receipts/physical_usbc_blest_backup.json)
and [`benchmarks/receipts/physical_usbc_blest_active_active.json`](benchmarks/receipts/physical_usbc_blest_active_active.json)
(originally labeled `2.5GbE` / `MTU 1500` before `ethtool` confirmed `1000Mb/s` / `MTU 9000`;
both files are kept untouched).

| Mode & Direction | Scheduler | Bulk Goodput | USB-C TX | Eth TX (Spillover) | RPC p50 / p99 | Status |
|---|---|---:|---:|---:|---:|---|
| Backup Eth, `node-a -> node-b` | `default` | `3.418 Gbps` | `2447.7 MiB` | `0.0 MiB` | `0.359 / 0.525 ms` | Baseline |
| Backup Eth, `node-a -> node-b` | `usbc_blest` | `3.382 Gbps` | `2452.0 MiB` | `0.0 MiB` | `0.945 / 0.977 ms` | Goodput parity |
| Backup Eth, `node-b -> node-a` | `default` | `2.219 Gbps` | `1588.7 MiB` | `0.1 MiB` | `0.629 / 1.012 ms` | Baseline |
| Backup Eth, `node-b -> node-a` | `usbc_blest` | `2.217 Gbps` | `1585.8 MiB` | `0.6 MiB` | `1.026 / 2.941 ms` | Goodput parity |
| Active-Active (`nobackup`), `node-a -> node-b` | `default` | `4.290 Gbps` | `2444.2 MiB` | `632.3 MiB` | `0.320 / 0.527 ms` | Aggregates both legs |
| Active-Active (`nobackup`), `node-a -> node-b` | `usbc_blest` | `3.426 Gbps` | `2450.3 MiB` | `0.4 MiB` | `0.446 / 1.502 ms` | USB-C isolation (`1,580×` less Eth TX) |
| Active-Active (`nobackup`), `node-b -> node-a` | `default` | `3.098 Gbps` | `1583.2 MiB` | `640.9 MiB` | `0.927 / 1.253 ms` | Aggregates both legs |
| Active-Active (`nobackup`), `node-b -> node-a` | `usbc_blest` | `0.002 Gbps` | `0.5 MiB` | `0.4 MiB` | `0.620 / 2.204 ms` | **Immutable negative control** (`CLOSE-WAIT` stall) |

### 2. Official `netns` Harness Receipt (`benchmarks/netns_asym_bench.py --execute`)

Receipt: [`benchmarks/receipts/netns_asym_v2_receipt.json`](benchmarks/receipts/netns_asym_v2_receipt.json)
(`7.0.0-48-boylenet-dbcnet-v6` with `sch_tbf` + `sch_netem`; `usbc_blest_v2` ran
in default `mode=1 usbc_pref`).

| Scenario | Scheduler | Goodput (Mbps) | Eth TX (B) | RPC p50 / p99 (ms) | Retransmits |
|---|---|---:|---:|---:|---:|
| `asym` | `default` | `3178.67` | `0` | `0.646 / 1.176` | `1` |
| `flap` | `default` | `3174.25` | `n/a` | `0.649 / 1.136` | `2` |
| `mixed-eth-usbc` | `default` | `3188.00` | `0` | `0.651 / 1.148` | `2` |
| `asym` | `usbc_blest` | `3213.55` | `28345064` | `0.648 / 1.125` | `55` |
| `flap` | `usbc_blest` | `3142.25` | `n/a` | `0.648 / 1.160` | `1` |
| `mixed-eth-usbc` | `usbc_blest` | `3173.93` | `0` | `0.653 / 1.123` | `0` |
| `asym` | `usbc_blest_v2` | `3184.74` | `0` | `0.653 / 1.150` | `2` |
| `flap` | `usbc_blest_v2` | `3173.79` | `n/a` | `0.658 / 1.156` | `1` |
| `mixed-eth-usbc` | `usbc_blest_v2` | `3181.54` | `0` | `0.657 / 1.152` | `3` |

### 3. Isolated `netns` Inverted Asymmetry (`2.5G Eth > 2.2G USB-C`) & 4 Objective Modes

Receipt: [`benchmarks/receipts/netns_inverted_and_4modes_receipt.json`](benchmarks/receipts/netns_inverted_and_4modes_receipt.json)
(`sch_tbf burst 2mbit + sch_netem`; `MPTcpExtMPJoinAckRx` = `3` on 2-path joined
scenarios and `4` on `mixed_3path_sym_delay`).

| Scenario | Config | Goodput (Gbps) | USB-C1 TX (MiB) | Eth TX (MiB) | USB-C3 TX (MiB) | RPC p50 / p95 / p99 (ms) | MPTCP Retrans | CPU (%) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `inverted_asym_joined` | `default` | `4.538` | `1045.54` | `1124.43` | `n/a` | `0.652 / 0.722 / 1.117` | `0` | `2.06` |
| `inverted_asym_joined` | `usbc_blest_v1` | `2.187` | `1045.49` | `0.10` | `n/a` | `0.647 / 0.723 / 1.117` | `0` | `1.16` |
| `inverted_asym_joined` | `v2_agg` | `4.538` | `1045.80` | `1124.50` | `n/a` | `0.652 / 0.742 / 1.421` | `0` | `2.22` |
| `inverted_asym_joined` | `v2_usbc_pref` | `2.189` | `1045.68` | `0.13` | `n/a` | `0.640 / 0.710 / 1.174` | `0` | `1.14` |
| `inverted_asym_joined` | `v2_low_lat` | `4.539` | `1045.62` | `1124.42` | `n/a` | `0.648 / 0.691 / 1.130` | `0` | `2.40` |
| `inverted_asym_joined` | `v2_adaptive` | `4.537` | `1045.66` | `1124.56` | `n/a` | `0.649 / 0.733 / 1.188` | `0` | `2.87` |
| `asym_rev_joined` | `default` | `3.127` | `1045.32` | `450.23` | `n/a` | `0.641 / 0.715 / 1.294` | `0` | `1.58` |
| `asym_rev_joined` | `usbc_blest_v1` | `2.187` | `1045.42` | `0.10` | `n/a` | `0.645 / 0.746 / 1.210` | `0` | `1.68` |
| `asym_rev_joined` | `v2_agg` | `3.128` | `1045.62` | `450.18` | `n/a` | `0.654 / 0.748 / 1.230` | `0` | `1.83` |
| `asym_rev_joined` | `v2_usbc_pref` | `2.189` | `1045.93` | `0.13` | `n/a` | `0.651 / 0.706 / 1.131` | `0` | `1.41` |
| `asym_rev_joined` | `v2_low_lat` | `3.128` | `1045.52` | `450.20` | `n/a` | `0.650 / 0.702 / 1.126` | `0` | `4.97` |
| `asym_rev_joined` | `v2_adaptive` | `3.129` | `1045.68` | `450.20` | `n/a` | `0.657 / 0.755 / 1.163` | `0` | `1.66` |
| `mixed_3path_sym_delay` | `default` | `7.671` | `1609.97` | `450.17` | `1608.00` | `0.650 / 0.691 / 1.132` | `0` | `2.79` |
| `mixed_3path_sym_delay` | `usbc_blest_v1` | `6.293` | `1549.29` | `0.10` | `1460.88` | `0.653 / 0.680 / 1.152` | `1` | `2.23` |
| `mixed_3path_sym_delay` | `v2_agg` | `7.695` | `1615.06` | `450.32` | `1614.57` | `0.655 / 0.752 / 1.201` | `0` | `3.41` |
| `mixed_3path_sym_delay` | `v2_usbc_pref` | `6.758` | `1614.98` | `0.13` | `1614.76` | `0.654 / 0.688 / 1.139` | `0` | `2.22` |
| `mixed_3path_sym_delay` | `v2_low_lat` | `7.656` | `1610.71` | `450.01` | `1600.00` | `0.649 / 0.670 / 1.134` | `0` | `2.40` |
| `mixed_3path_sym_delay` | `v2_adaptive` | `7.700` | `1615.57` | `450.36` | `1615.10` | `0.669 / 0.756 / 1.195` | `0` | `3.00` |
| `asym_fwd` | `default` | `4.311` | `1610.97` | `449.87` | `n/a` | `0.646 / 0.670 / 1.151` | `0` | `1.96` |
| `asym_fwd` | `usbc_blest_v1` | `3.380` | `1615.00` | `0.10` | `n/a` | `0.647 / 0.690 / 1.148` | `0` | `1.63` |
| `asym_fwd` | `v2_agg` | `4.322` | `1615.75` | `449.87` | `n/a` | `0.650 / 0.705 / 1.123` | `0` | `2.16` |
| `asym_fwd` | `v2_usbc_pref` | `3.382` | `1615.46` | `0.06` | `n/a` | `0.646 / 0.678 / 1.139` | `0` | `1.34` |
| `asym_fwd` | `v2_low_lat` | `4.322` | `1615.63` | `449.85` | `n/a` | `0.648 / 0.691 / 1.136` | `0` | `1.93` |
| `asym_fwd` | `v2_adaptive` | `4.321` | `1614.93` | `449.84` | `n/a` | `0.645 / 0.654 / 1.140` | `0` | `2.30` |
| `flap_recovery` | `default` | `4.131` | `1516.22` | `n/a` | `463.30` | `0.646 / 0.665 / 1.146` | `2` | `1.95` |
| `flap_recovery` | `usbc_blest_v1` | `3.469` | `1199.16` | `n/a` | `463.91` | `0.646 / 0.661 / 1.147` | `5` | `1.76` |
| `flap_recovery` | `v2_agg` | `4.304` | `1599.13` | `n/a` | `464.32` | `0.645 / 0.673 / 1.166` | `6` | `1.98` |
| `flap_recovery` | `v2_usbc_pref` | `4.306` | `1599.64` | `n/a` | `463.23` | `0.647 / 0.690 / 1.145` | `6` | `1.88` |
| `flap_recovery` | `v2_low_lat` | `4.306` | `1598.94` | `n/a` | `463.80` | `0.641 / 0.701 / 1.135` | `7` | `2.00` |
| `flap_recovery` | `v2_adaptive` | `4.313` | `1602.67` | `n/a` | `464.00` | `0.643 / 0.683 / 1.189` | `5` | `1.88` |
| `tight_rcvbuf_guard` | `default` | `3.167` | `1307.08` | `207.72` | `n/a` | `0.649 / 0.683 / 1.162` | `0` | `1.93` |
| `tight_rcvbuf_guard` | `usbc_blest_v1` | `3.378` | `1616.19` | `0.00` | `n/a` | `0.649 / 0.707 / 1.125` | `0` | `1.91` |
| `tight_rcvbuf_guard` | `v2_agg` | `3.058` | `1120.98` | `341.57` | `n/a` | `0.647 / 0.707 / 1.200` | `1` | `2.28` |
| `tight_rcvbuf_guard` | `v2_usbc_pref` | `3.379` | `1615.13` | `0.00` | `n/a` | `0.646 / 0.694 / 1.240` | `0` | `2.07` |
| `tight_rcvbuf_guard` | `v2_low_lat` | `3.404` | `1468.50` | `157.92` | `n/a` | `0.652 / 0.685 / 1.134` | `1` | `1.58` |
| `tight_rcvbuf_guard` | `v2_adaptive` | `3.384` | `1470.93` | `146.66` | `n/a` | `0.649 / 0.671 / 1.135` | `1` | `2.02` |

*Note:* The unswapped `asym_rev` / `inverted_asym` entries from the first batch
(`MPTcpExtMPJoinAckRx=0`) and asymmetric-delay `mixed_3path` are retained
verbatim inside `extended_suite_runs` of the JSON receipt and superseded by
`joined_mp_join_verified_runs` above.

### 4. Physical 2-Node Matrix: All 4 Objective Modes (24/24 Zero-Stall, `1000Mb/s` `MTU 9000` Ethernet)

Receipt: [`benchmarks/receipts/physical_usbc_blest_v2_fixed.json`](benchmarks/receipts/physical_usbc_blest_v2_fixed.json)
(`SO_RCVBUF=4 MiB`, `node-a <-> node-b`, USB-C `xhci_dbc` MTU `16384` + `1000Mb/s`
Ethernet MTU `9000`). In `backup` mode `node-b -> node-a`, `v2_adaptive` spilled
`91.38 MiB` onto Ethernet during initial `MP_PRIO` settle (`2.366 Gbps`); all
other backup runs stayed `<= 0.57 MiB` on Ethernet.

| Endpoint Mode | Direction | Config | Bulk (Gbps) | USB-C TX (MiB) | Eth TX (MiB) | RPC p50 / p95 / p99 (ms) | MPTCP Retrans | Sender CPU (%) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `nobackup` | `node-a -> node-b` | `default` | `4.314` | `2047.19` | `533.70` | `0.234 / 0.357 / 0.590` | `0` | `1.81` |
| `nobackup` | `node-a -> node-b` | `usbc_blest_v1` | `3.416` | `2040.94` | `0.18` | `0.253 / 0.372 / 0.526` | `0` | `1.80` |
| `nobackup` | `node-a -> node-b` | `v2_agg` | `4.322` | `2048.92` | `537.03` | `0.253 / 0.380 / 0.500` | `0` | `1.98` |
| `nobackup` | `node-a -> node-b` | `v2_usbc_pref` | `3.437` | `2052.28` | `0.40` | `0.253 / 0.370 / 0.559` | `0` | `1.47` |
| `nobackup` | `node-a -> node-b` | `v2_low_lat` | `4.312` | `2045.89` | `534.67` | `0.254 / 0.380 / 0.549` | `0` | `1.99` |
| `nobackup` | `node-a -> node-b` | `v2_adaptive` | `4.310` | `2045.18` | `534.08` | `0.253 / 0.353 / 0.571` | `0` | `1.89` |
| `nobackup` | `node-b -> node-a` | `default` | `3.100` | `1319.82` | `536.81` | `0.254 / 0.350 / 1.451` | `0` | `1.31` |
| `nobackup` | `node-b -> node-a` | `usbc_blest_v1` | `2.217` | `1323.90` | `0.19` | `0.253 / 0.373 / 0.882` | `0` | `0.86` |
| `nobackup` | `node-b -> node-a` | `v2_agg` | `3.120` | `1322.23` | `546.01` | `0.256 / 0.368 / 1.367` | `0` | `0.96` |
| `nobackup` | `node-b -> node-a` | `v2_usbc_pref` | `2.216` | `1323.25` | `0.65` | `0.258 / 0.419 / 0.940` | `0` | `1.17` |
| `nobackup` | `node-b -> node-a` | `v2_low_lat` | `3.066` | `1313.53` | `522.20` | `0.253 / 0.356 / 1.098` | `4` | `1.42` |
| `nobackup` | `node-b -> node-a` | `v2_adaptive` | `3.118` | `1321.93` | `544.88` | `0.254 / 0.389 / 1.206` | `0` | `1.20` |
| `backup` | `node-a -> node-b` | `default` | `3.425` | `2045.33` | `0.11` | `0.254 / 0.360 / 0.473` | `0` | `1.75` |
| `backup` | `node-a -> node-b` | `usbc_blest_v1` | `3.416` | `2040.54` | `0.34` | `0.254 / 0.349 / 0.475` | `0` | `1.79` |
| `backup` | `node-a -> node-b` | `v2_agg` | `3.437` | `2052.10` | `0.05` | `0.256 / 0.374 / 0.508` | `0` | `1.39` |
| `backup` | `node-a -> node-b` | `v2_usbc_pref` | `3.437` | `2052.11` | `0.04` | `0.253 / 0.358 / 0.557` | `0` | `1.31` |
| `backup` | `node-a -> node-b` | `v2_low_lat` | `3.429` | `2047.63` | `0.37` | `0.253 / 0.332 / 0.501` | `0` | `2.00` |
| `backup` | `node-a -> node-b` | `v2_adaptive` | `3.435` | `2050.84` | `0.04` | `0.253 / 0.378 / 0.505` | `0` | `1.79` |
| `backup` | `node-b -> node-a` | `default` | `2.217` | `1323.81` | `0.06` | `0.252 / 0.378 / 0.713` | `0` | `0.94` |
| `backup` | `node-b -> node-a` | `usbc_blest_v1` | `2.217` | `1323.97` | `0.18` | `0.256 / 0.382 / 0.955` | `0` | `1.01` |
| `backup` | `node-b -> node-a` | `v2_agg` | `2.216` | `1323.05` | `0.44` | `0.253 / 0.373 / 1.515` | `0` | `1.05` |
| `backup` | `node-b -> node-a` | `v2_usbc_pref` | `2.218` | `1323.92` | `0.57` | `0.253 / 0.369 / 1.119` | `0` | `0.94` |
| `backup` | `node-b -> node-a` | `v2_low_lat` | `2.218` | `1323.84` | `0.39` | `0.258 / 0.395 / 0.780` | `0` | `0.92` |
| `backup` | `node-b -> node-a` | `v2_adaptive` | `2.366` | `1322.87` | `91.38` | `0.255 / 0.364 / 1.385` | `0` | `0.72` |

- **`netns` harness prerequisite:** `benchmarks/netns_asym_bench.py` emits dry-run topology plans (`"measured": false`) in CI. Live `--execute` requires root (`CAP_NET_ADMIN`) **and** kernel modules `CONFIG_NET_SCH_TBF` + `CONFIG_NET_SCH_NETEM`.
- **Offline tools:** `tools/dualpath-mptcp-planner.py` and `routing/chords/mobius_chaos_verify.py` are read-only planners, graph proofs, and offline evidence verifiers — not live packet benchmarks.

## Build & Verification

```bash
# 1. Standalone scheduler compile check (0003-patched custom Linux 7.0.0-48 BTF:
#    inet_connection_sock=1424, bytes_sent=1448; stock Ubuntu 7.0.0-48-generic
#    is 1440 / 1464 (+16 B shift) and intentionally trips BUILD_BUG_ON unless
#    offsets are adjusted or compiled in-tree via patch 0003)
make -C scheduler KDIR=/lib/modules/$(uname -r)/build all

# 2. CO-RE eBPF TCP->MPTCP upgrader build
make -C bpf all

# 3. OPSEC hygiene gate (with positive control self-test)
python3 .github/scripts/opsec_hygiene_check.py --self-test
python3 .github/scripts/opsec_hygiene_check.py --root .

# 4. Unit tests (including README-vs-receipt consistency) & dry-run benchmark plan
pytest -q
./benchmarks/run_netns_bench.sh --dry-run --format markdown

# 5. Live netns A/B benchmark (requires root / CAP_NET_ADMIN + patch 0003 kernel)
sudo ./benchmarks/run_netns_bench.sh \
  --sched default,usbc_blest \
  --scenarios asym,flap,mixed-eth-usbc \
  --execute --out-dir benchmarks/out
```

## Documentation & Governance

- [Quick Start](docs/QUICKSTART.md)
- [Hardware Compatibility](docs/HARDWARE_COMPATIBILITY.md)
- [Changelog](CHANGELOG.md) · [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Related Repositories

- [`mcboyle/boylenet-usbc-net`](https://github.com/mcboyle/boylenet-usbc-net) — Linux `xhci_dbc` USB-C target/host networking drivers, XDP transit, and micro-benchmarks.
- [`mcboyle/boylenet-turing`](https://github.com/mcboyle/boylenet-turing) — Legacy NVIDIA Turing (SM75) Tensor Core kernels, inference patches, and 25GbE RoCEv2 KV-cache benchmarks.
- [`mcboyle/boylenet-security-showcase`](https://github.com/mcboyle/boylenet-security-showcase) — Security controls, OPSEC hygiene gates, and verification showcases.
