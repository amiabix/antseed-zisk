#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZISK_STARK_KEY:?set the matching v1.4.0-alpha BLAKE3 VADCOP setup directory}"
: "${ZISK_SNARK_KEY:?set the matching v1.4.0-alpha BLAKE3 Pilfflonk setup directory}"
dev="${ZISK_DEV:-cargo-zisk-dev}"
elf="${MOONSHOT_ELF:-prebuilt/moonshot-guest.elf}"
mkdir -p out
(cd zktls && RUSTFLAGS='--cfg getrandom_backend="unsupported"' cargo +stable build -q --release --bin check)
mkdir -p out/moonshot
zktls/target/release/check out/moonshot out/input.bin evidence/zkTLS/moonshot/pass1/b*.bin
cmp out/moonshot/journal.bin evidence/moonshot-proof/journal.bin
args=()
if [[ ${ZISK_GPU:-0} == 1 ]]; then args+=(--gpu); fi
prove_flags=()
if [[ ${ZISK_MINIMAL_MEMORY:-0} == 1 ]]; then prove_flags+=(--minimal-memory); fi
if [[ "$(uname -sm)" == "Linux x86_64" ]]; then prove_flags+=(--asm --unlock-mapped-memory); fi
run_timed() {
  local phase="$1" start end
  shift
  start="$(date +%s%N)"
  "$@" >"out/$phase.log" 2>&1 || { tail -50 "out/$phase.log" >&2; return 1; }
  end="$(date +%s%N)"
  printf '%s wall_ns=%s\n' "$phase" "$((end - start))" | tee "out/$phase.time"
}
run_timed moonshot-program-setup "$dev" program-setup -e "$elf" -k "$ZISK_STARK_KEY"
run_timed moonshot-leaf "$dev" prove "${prove_flags[@]}" -e "$elf" -i out/moonshot/input.bin -k "$ZISK_STARK_KEY" -w "$ZISK_SNARK_KEY" -y -o out/moonshot/leaf.bin "${args[@]}"
run_timed moonshot-wrap "$dev" wrap-proof -p out/moonshot/leaf.bin -k "$ZISK_STARK_KEY" -w "$ZISK_SNARK_KEY" --pilfflonk -o out/moonshot/wrapped.bin "${args[@]}"
"$dev" export-solidity-calldata -p out/moonshot/wrapped.bin -o out/moonshot/solidity.json
wc -c out/moonshot/leaf.bin out/moonshot/wrapped.bin
echo "verify: MOONSHOT_PROOF_DIR=out/moonshot ./scripts/evm.sh moonshot"
