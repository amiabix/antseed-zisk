#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mode="${1:-emu}"
case "$mode" in native|emu|full) ;; *) echo 'Usage: ./run.sh [native|emu|full]' >&2; exit 2;; esac
./scripts/bootstrap.sh
./scripts/replay.sh
if [[ "$mode" == native ]]; then
  node scripts/verify-journal.mjs out/native-replay.json out/native-journal.bin
  exit
fi
if [[ -z ${AUDIT_ELF:-} ]]; then (cd guest; "${CARGO_ZISK:-cargo-zisk}" build --release); fi
./scripts/emulate.sh
if [[ "$mode" == full ]]; then
  ./scripts/prove.sh
  ./scripts/evm.sh audit
fi
