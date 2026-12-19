#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZISK_STARK_KEY:?set the matching v1.4.0-alpha BLAKE3 VADCOP setup directory}"
: "${ZISK_SNARK_KEY:?set the matching v1.4.0-alpha BLAKE3 Pilfflonk setup directory}"
[[ -d "$ZISK_STARK_KEY" && -d "$ZISK_SNARK_KEY" ]]
dev="${ZISK_DEV:-cargo-zisk-dev}"
elf="${AUDIT_ELF:-guest/target/elf/riscv64ima-zisk-zkvm-elf/release/antseed-kbf-guest}"
test -r "$elf"; test -s out/input.bin
cmp out/native-journal.bin out/guest-journal.bin
args=()
if [[ ${ZISK_GPU:-0} == 1 ]]; then args+=(--gpu); fi
run_timed() {
  local phase="$1" start end
  shift
  start="$(date +%s%N)"
  "$@" >"out/$phase.log" 2>&1 || { tail -50 "out/$phase.log" >&2; return 1; }
  end="$(date +%s%N)"
  printf '%s wall_ns=%s\n' "$phase" "$((end - start))" | tee "out/$phase.time"
}
run_timed program-setup "$dev" program-setup -e "$elf" -k "$ZISK_STARK_KEY"
root="$(grep -o 'Root hash: \[[0-9, ]*\]' out/program-setup.log)"
node -e 'const w=process.argv[1].match(/\d+/g);if(w?.length!==4)throw Error("expected one 4-word program root");console.log("0x"+w.map(x=>BigInt(x).toString(16).padStart(16,"0")).join(""))' "$root" >out/program-vk.txt
grep -q "auditVK = '$(cat out/program-vk.txt)'" evm/verify.cjs || { echo "Program key $(cat out/program-vk.txt) is not the pinned audit key in evm/verify.cjs." >&2; exit 1; }
prove_flags=()
if [[ ${ZISK_MINIMAL_MEMORY:-0} == 1 ]]; then prove_flags+=(--minimal-memory); fi
if [[ "$(uname -sm)" == "Linux x86_64" ]]; then prove_flags+=(--asm --unlock-mapped-memory); fi
run_timed leaf "$dev" prove "${prove_flags[@]}" -e "$elf" -i out/input.bin -k "$ZISK_STARK_KEY" -w "$ZISK_SNARK_KEY" -y -o out/leaf.bin "${args[@]}"
run_timed wrap "$dev" wrap-proof -p out/leaf.bin -k "$ZISK_STARK_KEY" -w "$ZISK_SNARK_KEY" --pilfflonk -o out/wrapped.bin "${args[@]}"
"$dev" export-solidity-calldata -p out/wrapped.bin -o out/solidity.json
wc -c out/leaf.bin out/wrapped.bin
