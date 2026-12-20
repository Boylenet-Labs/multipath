# Changelog

All notable changes to **Boylenet Multipath** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Reproducible quick-start guide (`docs/QUICKSTART.md`), receipt-grounded hardware compatibility matrix (`docs/HARDWARE_COMPATIBILITY.md`), benchmark verification script (`scripts/verify_benchmarks.py`) with SHA-256 manifest (`benchmarks/receipts/SHA256SUMS`), and `.github/workflows/benchmark-verify.yml`.
- Repository-local governance and metadata pack: `CITATION.cff`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, YAML GitHub issue forms (`.github/ISSUE_TEMPLATE/`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- Initial public extraction (`083bd48`): `usbc_blest` Linux `mptcp_sched_ops` scheduler, CO-RE eBPF transparent TCP-to-MPTCP upgrader, FRR OSPF/BFD templates and ring guards, backup chord reconciler, dual-path planner, and reproducible `netns`/`veth`/`tc` benchmark harness.
- Physical 2-node `default` vs `usbc_blest` MPTCP hardware receipts and pre-upstream bug note (PR #2, `95247ad`).
- Four scheduler modes, netns/physical receipts, and README-vs-receipt CI verification (PR #3, `791c47d`).
- CI pipeline running OPSEC hygiene `--self-test` + repo scan, shell syntax checks, `ruff`, `pytest`, netns dry-run, and optional Clang eBPF / scheduler header compile checks.

### Changed

- Standardized Boylenet project names in `README.md` (PR #5, `a65369b`).
- Added CI and GPL-2.0-only license badges and documentation navigation links in `README.md`.

### Security

- Added explicit least-privilege `permissions: { contents: read }` to `.github/workflows/ci.yml`.

### Fixed

- Handled `PermissionError` on unreadable `/sys/fs/bpf` in `cmd_status` (PR #1, `38c144d`).
- Fixed `usbc_blest` scheduler behavior and added 4 objective modes (PR #3, `791c47d`).
- Added build-time BTF ABI verification and S1-S10 scheduler correctness fixes (PR #4, `9191eb0`).

[Unreleased]: https://github.com/mcboyle/boylenet-multipath/compare/main...HEAD
