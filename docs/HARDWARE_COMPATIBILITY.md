# Hardware Compatibility Matrix — Boylenet Multipath

Every entry is strictly grounded in `README.md` and JSON receipts under `benchmarks/receipts/`. Hardware without receipts in this repository is explicitly marked **UNTESTED**.

## Verified Physical & Virtual Environments

| Environment / Link | Exact Verified Configuration | Status | Receipt Source |
| --- | --- | :---: | --- |
| Physical 2-node (`node-a`, `node-b`) USB-C link | USB-C `xhci_dbc` point-to-point, `MTU 16384`, `~3.4 Gbps` target->host / `~2.2 Gbps` host->target (`ping` min `0.052 ms`) | **VERIFIED** | `benchmarks/receipts/physical_usbc_blest_v2_fixed.json` |
| Physical 2-node secondary Ethernet link | **`1000Mb/s`, `Duplex: Full`, `MTU 9000`** (`ethtool` fact correction; earlier immutable v1 receipts were labeled `2.5GbE / MTU 1500`) | **VERIFIED** | `benchmarks/receipts/physical_usbc_blest_v2_fixed.json` |
| Custom patched kernel | Linux `7.0.0-48-boylenet-dbcnet-v6` with patch `0003-mptcp-export-sched-ops-and-add-usbc-blest.patch` (`SO_RCVBUF=4 MiB` for 24/24 zero-stall physical matrix) | **VERIFIED** | `physical_usbc_blest_v2_fixed.json`, `netns_asym_v2_receipt.json` |
| Isolated Linux `netns` / `veth` / `tc` | `sch_tbf` (`burst 2mbit`) + `sch_netem` modeling `2.5G Eth > 2.2G USB-C` inverted asymmetry and 3-path symmetric delay (`MP_JOIN` verified) | **VERIFIED** | `netns_asym_v2_receipt.json`, `netns_inverted_and_4modes_receipt.json` |
| CI offline suite | `ubuntu-latest`, Python 3.12, `pytest`, `ruff`, `bash -n`, OPSEC `--self-test`, `netns --dry-run` (optional Clang eBPF/kbuild checks) | **VERIFIED** | `.github/workflows/ci.yml` |

## Known Kernel & Receipt Caveats

| Item | Status | Detail |
| --- | :---: | --- |
| Stock Ubuntu `7.0.0-48-generic` kernel | **NOT LOADABLE OUT-OF-TREE** | `net/mptcp/` is built-in without exporting `mptcp_register_scheduler` et al.; BTF offsets (`inet_connection_sock=1440`, `bytes_sent=1464`) differ by `+16 B` from patched `7.0.0-48-boylenet-dbcnet-v6` (`1424`/`1448`), intentionally tripping `BUILD_BUG_ON`. |
| Ubuntu `7.0.0-48` core MPTCP `backlog_list` livelock | **KNOWN BUG (UPSTREAM FIXED)** | Affects both `default` and `usbc_blest` at `t=0` under tight `tcp_rmem[1]` before `MP_JOIN`+`MP_PRIO` settle; fixed upstream in `mptcp_net-next` `a7ba9265ff` (`net/mptcp/protocol.c:773-780`, `2445-2455`). |
| Historical v1 `node-b -> node-a` active-active (`0.002 Gbps`) | **IMMUTABLE NEGATIVE CONTROL** | Preserved untouched at `benchmarks/receipts/physical_usbc_blest_active_active.json` (SHA-256 `852c52839d1f616f8c6cd1414202ab1f18abb305e093a71621229e2314c4a388`). |

## Untested Hardware (PRs Welcome)

| Configuration | Status | Notes |
| --- | :---: | --- |
| Physical `2.5GbE` / `10GbE` / `25GbE` NICs paired with USB-C | **UNTESTED** | Inverted asymmetry (`2.5G Eth > 2.2G USB-C`) was verified in `netns`, not on physical `2.5GbE` NICs. |
| Wi-Fi / cellular / Thunderbolt / USB4 multi-link topologies | **UNTESTED** | No receipts in this repository. |
| Upstream `mptcp_net-next` BPF `struct_ops` scheduler port | **UNTESTED** | Out-of-tree C module uses patch `0003` only. |
