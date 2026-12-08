#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export UCX_VFS_ENABLE=n
export AUDIT_ELF="${AUDIT_ELF:-prebuilt/antseed-kbf-guest.elf}"
export ZISK_MINIMAL_MEMORY="${ZISK_MINIMAL_MEMORY:-1}"
test -r "$AUDIT_ELF"
sha256sum -c provenance/prepared.sha256
./scripts/emulate.sh
node scripts/negative.mjs
./scripts/prove.sh
./scripts/evm.sh audit
