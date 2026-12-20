#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Convenience wrapper around benchmarks/netns_asym_bench.py.
# Defaults to --dry-run unless --execute is explicitly passed (with root).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/netns_asym_bench.py" "$@"
