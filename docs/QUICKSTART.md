# Quick Start — Boylenet Multipath

Reproducible local verification (OPSEC self-test, receipt integrity, README-vs-receipt consistency, shell checks, `netns` dry-run) plus optional kernel/eBPF builds.

## Prerequisites

- Linux host with Python `>= 3.10`, `bash`, `pytest`, and `ruff`.
- Optional BPF build: `clang`, `bpftool`, and readable `/sys/kernel/btf/vmlinux`.
- Optional live `netns` A/B benchmark: root (`CAP_NET_ADMIN`), kernel modules `CONFIG_NET_SCH_TBF` + `CONFIG_NET_SCH_NETEM`, and `0003`-patched kernel for loading `usbc_blest`.

## 1. Clone & Install Verification Tools

```bash
git clone https://github.com/mcboyle/boylenet-multipath.git
cd boylenet-multipath
python3 -m pip install pytest ruff
```

## 2. OPSEC, Receipt SHA-256, Lint & Pytest Verification

```bash
# Built-in OPSEC self-test + repo scan
python3 .github/scripts/opsec_hygiene_check.py --self-test
python3 .github/scripts/opsec_hygiene_check.py --root .

# Receipt RFC 8259, pinned SHA-256 manifest, binary unit & OPSEC verifier
python3 scripts/verify_benchmarks.py --self-test
python3 scripts/verify_benchmarks.py

# Shell syntax & Ruff lint
bash -n benchmarks/run_netns_bench.sh
bash -n examples/mptcpd/setup-mptcp-endpoints.sh.example
ruff check bpf/mptcp-upgrade-ctl.py routing scheduler/gen_btf_abi.py tools benchmarks tests .github/scripts scripts

# Full pytest suite (including README-vs-receipt consistency & immutable negative-control SHA-256 check)
pytest -q
```

## 3. Dry-Run `netns` Benchmark Harness

```bash
./benchmarks/run_netns_bench.sh --dry-run --format both --out-dir /tmp/netns-dryrun
```

## 4. Optional Kernel Scheduler & CO-RE eBPF Builds

See [`scheduler/README.md`](../scheduler/README.md) and [`docs/HARDWARE_COMPATIBILITY.md`](HARDWARE_COMPATIBILITY.md) for the stock Ubuntu `7.0.0-48-generic` BTF ABI offset caveat before running:

```bash
make -C scheduler KDIR=/lib/modules/$(uname -r)/build all
make -C bpf all
```
