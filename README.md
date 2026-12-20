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

## Physical Lab vs `netns` Simulation (Honesty Note)

To avoid conflating simulated results with hardware measurements:

- **Physical lab reference envelope** (from sibling USB-C DbC target/host work
  in [`boylenet-usbc-net`](https://github.com/mcboyle/boylenet-usbc-net)):
  point-to-point USB-C links through a USB 3.1 Gen2 dock hub measured
  asymmetric throughput (~3.4 Gbps target->host, ~2.2 Gbps host->target) at
  sub-millisecond RTT. Those parameters inform the `tc tbf`/`netem` shaping
  defaults in `benchmarks/netns_asym_bench.py`.
- **`netns` harness status in this repository:** `benchmarks/netns_asym_bench.py`
  emits dry-run topology plans (`"measured": false`) when run unprivileged / in
  CI. **No live `default` vs `usbc_blest` throughput or latency comparison
  receipts are bundled yet** — run `--execute` as root on a `0003`-patched
  kernel to generate reproducible JSON and Markdown receipts.
- **Offline tools:** `tools/dualpath-mptcp-planner.py` and
  `routing/chords/mobius_chaos_verify.py` are read-only planners, graph proofs,
  and offline evidence verifiers — not live packet benchmarks.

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
- [`mcboyle/boylenet-turing`](https://github.com/mcboyle/boylenet-turing) — Formal verification and scheduling infrastructure.
- [`mcboyle/boylenet-security-showcase`](https://github.com/mcboyle/boylenet-security-showcase) — Security controls, OPSEC hygiene gates, and verification showcases.
