#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
runner="${ZISK_EMULATOR:-ziskemu}"
elf="${AUDIT_ELF:-guest/target/elf/riscv64ima-zisk-zkvm-elf/release/antseed-kbf-guest}"
mkdir -p out
rm -f out/guest-journal.bin
if ! "$runner" -e "$elf" -i out/input.bin -o out/guest-journal.bin -m >out/ziskemu.log 2>&1; then
  tail -30 out/ziskemu.log >&2
  exit 1
fi
cmp out/native-journal.bin out/guest-journal.bin
node scripts/verify-journal.mjs out/native-replay.json out/guest-journal.bin
cat out/ziskemu.log
