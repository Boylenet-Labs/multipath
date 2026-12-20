# boylenet-multipath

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
| [`benchmarks/`](benchmarks/) | Executable Linux `netns` + `veth` + `tc tbf/netem` A/B harness comparing stock `default` vs `usbc_blest` (`netns_asym_bench.py`, `run_netns_bench.sh`). |
| [`examples/`](examples/) | RFC 5737 example topologies (`topology.example.json`, `mobius-hosts.example.json`) and generic `mptcpd` / `ip mptcp` configs. |
| [`docs/`](docs/) | Upstream plan for `mptcp_net-next` `selftests/net/mptcp` and `FRRouting/frr` topotests ([`docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md`](docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md)). |

## Scheduler Design: `usbc_blest`

Standard MPTCP schedulers assume relatively symmetric NICs. On a ring combining
high-MTU USB-C point-to-point links with lower-MTU 1GbE links, two pathologies
appear: small RPCs suffer head-of-line (HoL) stalls behind bulk queues, and
overflowing freely onto 1GbE exhausts the receive window while the faster USB-C
leg could drain it.

`usbc_blest` handles this in four rules (`scheduler/mptcp_usbc_blest.c`):

1. **Short RPCs (`bytes_sent < 64 KiB`):** route to the lowest-`srtt_us` ready
   non-backup subflow.
2. **Bulk USB-C aggregation (`>= 64 KiB`):** schedule across high-MTU USB-C
   subflows (`dst_mtu >= 16384` or `mss_cache > 9000`) guarded by a BLEST HoL
   projection (`lambda = 1.1x`) against the globally fastest active USB-C leg.
3. **Capped 1GbE spillover (`MTU <= 9000`):** allowed only when USB-C subflows
   lack send buffer room (or are BLEST-blocked), capped at `<= 256 KiB`
   `sk_wmem_queued` per 1GbE subflow, and only when receive-window headroom fits
   the BLEST projection.
4. **Tail retransmits & safety:** `get_retrans` picks the lowest estimated
   completion healthy subflow immediately; `snd_wnd == 0` subflows are never
   skipped (preserving zero-window probes); sockets without USB-C subflows fall
   back directly without phantom BLEST blocks.

### Important Stock-Kernel ABI Caveat

Stock Ubuntu (`7.0.0-48-generic`) and upstream kernels compile `net/mptcp/`
built-in and **do not export** `mptcp_sched_find`, `mptcp_register_scheduler`,
`mptcp_unregister_scheduler`, or `mptcp_subflow_set_scheduled`. Out-of-tree
compilation verifies syntax and BTF-pinned ABI layout only; **loading
`usbc_blest` requires applying
[`scheduler/patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch`](scheduler/patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch)**
(or porting to BPF `struct_ops`; see [`scheduler/README.md`](scheduler/README.md)).

## Physical Lab Measurements vs `netns` Simulation (Honesty Note)

To avoid conflating simulated results with hardware measurements:

- **Physical 2-node hardware A/B (`default` vs `usbc_blest`) on a `0003`-patched Linux 7.0.0-48 kernel** (USB-C `xhci_dbc` MTU `16384` `0.052 ms` min RTT + 2.5GbE Ethernet MTU `1500` `0.110 ms` min RTT; receipts in [`benchmarks/receipts/physical_usbc_blest_backup.json`](benchmarks/receipts/physical_usbc_blest_backup.json) and [`benchmarks/receipts/physical_usbc_blest_active_active.json`](benchmarks/receipts/physical_usbc_blest_active_active.json)):

  | Mode & Direction | Scheduler | Bulk Goodput | USB-C TX | Eth TX (Spillover) | RPC p50 / p99 | Status / Observation |
  |---|---|---:|---:|---:|---:|---|
  | Backup Eth, `node-a -> node-b` (3.4G USB-C) | `default` | `3.418 Gbps` | `2,447.7 MiB` | `0.0 MiB` | `0.359 / 0.525 ms` | Baseline |
  | Backup Eth, `node-a -> node-b` (3.4G USB-C) | `usbc_blest` | `3.382 Gbps` | `2,452.0 MiB` | `0.0 MiB` | `0.945 / 0.977 ms` | Goodput parity |
  | Backup Eth, `node-b -> node-a` (2.2G USB-C) | `default` | `2.219 Gbps` | `1,588.7 MiB` | `0.1 MiB` | `0.629 / 1.012 ms` | Baseline |
  | Backup Eth, `node-b -> node-a` (2.2G USB-C) | `usbc_blest` | `2.217 Gbps` | `1,585.8 MiB` | `0.6 MiB` | `1.026 / 2.941 ms` | Goodput parity |
  | Active-Active (`nobackup`), `node-a -> node-b` | `default` | `4.290 Gbps` | `2,444.2 MiB` | `632.3 MiB` | `0.320 / 0.527 ms` | Aggregates both legs |
  | Active-Active (`nobackup`), `node-a -> node-b` | `usbc_blest` | `3.426 Gbps` | `2,450.3 MiB` | **`0.4 MiB`** | `0.446 / 1.502 ms` | **`1,580×` less Ethernet spillover** (`99.98%` USB-C isolation) |
  | Active-Active (`nobackup`), `node-b -> node-a` | `default` | `3.098 Gbps` | `1,583.2 MiB` | `640.9 MiB` | `0.927 / 1.253 ms` | Aggregates both legs |
  | Active-Active (`nobackup`), `node-b -> node-a` | `usbc_blest` | **`0.002 Gbps`** | `0.5 MiB` | `0.4 MiB` | `0.620 / 2.204 ms` | **PRE-UPSTREAM BUG CAUGHT:** stalls when non-backup 2.5GbE outpaces 2.2G USB-C host->target pipe |

- **What the hardware A/B caught before upstreaming:**
  1. When USB-C is faster than Ethernet (`3.4G > 2.5GbE`), `usbc_blest` achieves `99.98%` Ethernet isolation (`0.4 MiB` vs `632.3 MiB` under `default`, **`1,580×` reduction**).
  2. When non-backup Ethernet (`2.5GbE`) is *faster* than the asymmetric USB-C host->target direction (`2.2G`), `usbc_blest`'s BLEST projection / `sk_wmem_queued` cap stalls bulk delivery (`0.002 Gbps`). This is tracked as a mandatory fix in [`docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md`](docs/MPTCP_NET_NEXT_UPSTREAM_PLAN.md) before any RFC submission to `mptcp@lists.linux.dev`.
  3. Notice `default` also holds lower concurrent short-RPC p99 (`0.525–1.253 ms`) than `usbc_blest` (`0.977–2.941 ms`) on this sub-millisecond link, showing the `< 64 KiB` short-RPC rule needs tightening once a connection transitions into bulk state.
- **`netns` harness prerequisite:** `benchmarks/netns_asym_bench.py` emits dry-run topology plans (`"measured": false`) in CI. Live `--execute` requires root (`CAP_NET_ADMIN`) **and** kernel modules `CONFIG_NET_SCH_TBF` + `CONFIG_NET_SCH_NETEM` (stripped custom kernels with only `sch_fq`/`sch_fq_codel` cannot instantiate `tc tbf`/`netem`).
- **Offline tools:** `tools/dualpath-mptcp-planner.py` and `routing/chords/mobius_chaos_verify.py` are read-only planners, graph proofs, and offline evidence verifiers — not live packet benchmarks.

## Build & Verification

```bash
# 1. Standalone scheduler compile check (Linux 7.0.0-48 BTF ABI)
make -C scheduler KDIR=/lib/modules/$(uname -r)/build all

# 2. CO-RE eBPF TCP->MPTCP upgrader build
make -C bpf all

# 3. OPSEC hygiene gate (with positive control self-test)
python3 .github/scripts/opsec_hygiene_check.py --self-test
python3 .github/scripts/opsec_hygiene_check.py --root .

# 4. Unit tests & dry-run benchmark plan
pytest -q
./benchmarks/run_netns_bench.sh --dry-run --format markdown

# 5. Live netns A/B benchmark (requires root / CAP_NET_ADMIN + patch 0003 kernel)
sudo ./benchmarks/run_netns_bench.sh \
  --sched default,usbc_blest \
  --scenarios asym,flap,mixed-eth-usbc \
  --execute --out-dir benchmarks/out
```

## Related Repositories

- [`mcboyle/boylenet-usbc-net`](https://github.com/mcboyle/boylenet-usbc-net) — Linux `xhci_dbc` USB-C target/host networking drivers, XDP transit, and micro-benchmarks.
- [`mcboyle/boylenet-turing`](https://github.com/mcboyle/boylenet-turing) — Legacy NVIDIA Turing (SM75) Tensor Core kernels, inference patches, and 25GbE RoCEv2 KV-cache benchmarks.
- [`mcboyle/boylenet-security-showcase`](https://github.com/mcboyle/boylenet-security-showcase) — Security controls, OPSEC hygiene gates, and verification showcases.
