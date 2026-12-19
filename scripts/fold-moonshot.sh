#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZISK_STARK_KEY:?set the matching v1.4.0-alpha BLAKE3 VADCOP setup directory}"
: "${ZISK_SNARK_KEY:?set the matching v1.4.0-alpha BLAKE3 Pilfflonk setup directory}"
zisk="${ZISK:-cargo-zisk}"
dev="${ZISK_DEV:-cargo-zisk-dev}"
jobs="${JOBS:-24}"
per="${PER_LEAF:-8}"
leaves=$(((jobs + per - 1) / per))
agg=zktls/aggregations/moonshot.toml
elf=zktls/target/elf/riscv64ima-zisk-zkvm-elf/release/moonshot-leaf
d=out/fold
gpu=()
if [[ ${ZISK_GPU:-0} == 1 ]]; then gpu+=(--gpu); fi
key=(-k "$ZISK_STARK_KEY")
remote=()
if [[ -n ${ZISK_COORDINATOR:-} ]]; then remote=(remote --coordinator "$ZISK_COORDINATOR"); gpu=(); key=(); fi
if [[ ! -r $elf ]]; then mkdir -p "$(dirname "$elf")" && cp prebuilt/moonshot-leaf.elf "$elf"; fi
rm -rf "$d" && mkdir -p "$d"
run_timed() {
  local phase="$1" start end
  shift
  start="$(date +%s%N)"
  "$@" >"$d/$phase.log" 2>&1 || { tail -50 "$d/$phase.log" >&2; return 1; }
  end="$(date +%s%N)"
  printf '%s wall_ns=%s\n' "$phase" "$((end - start))" >>"$d/times.txt"
}
(cd zktls && RUSTFLAGS='--cfg getrandom_backend="unsupported"' cargo +stable build -q --release --bin check)
zktls/target/release/check leaves "$d" "$jobs" "$per" out/input.bin evidence/zkTLS/moonshot/pass1/b*.bin
if ((${#remote[@]})); then
  marker="$HOME/.zisk/cache/antseed-leaf-key-$(sha256sum "$elf" | cut -c1-64)"
  if [[ ! -e $marker ]]; then run_timed leaf-key "$zisk" setup -e "$elf" -k "$ZISK_STARK_KEY" && touch "$marker"; fi
  run_timed upload "$zisk" "${remote[@]}" upload -e "$elf"
  run_timed upload-agg "$zisk" "${remote[@]}" upload --aggregation "$agg"
fi
run_timed leaf-setup "$zisk" "${remote[@]}" setup -e "$elf" "${key[@]}"
run_timed setup "$zisk" "${remote[@]}" setup --aggregation "$agg" "${key[@]}"
level=()
for ((i = 0; i < leaves; i++)); do
  n=$(printf '%05d' "$i")
  run_timed "leaf$n" "$zisk" "${remote[@]}" prove -e "$elf" -i "file://$d/leaf$n.in" "${key[@]}" -o "$d/leaf$n.proof" "${gpu[@]}"
  level+=("$d/leaf$n.proof")
done
depth=0
while ((${#level[@]} > 1)); do
  next=()
  for ((i = 0; i + 1 < ${#level[@]}; i += 2)); do
    out="$d/fold$depth-$((i / 2)).proof"
    run_timed "fold$depth-$((i / 2))" "$zisk" "${remote[@]}" aggregate --aggregation "$agg" --proof-a "${level[i]}" --proof-b "${level[i + 1]}" "${key[@]}" -o "$out" "${gpu[@]}"
    next+=("$out")
  done
  if ((${#level[@]} % 2)); then next+=("${level[-1]}"); fi
  level=("${next[@]}")
  depth=$((depth + 1))
done
cp "${level[0]}" "$d/final.proof"
if ((${#remote[@]})); then
  run_timed wrap "$zisk" "${remote[@]}" wrap -p "$d/final.proof" --pilfflonk -o "$d/final-wrapped.proof"
else
  run_timed wrap "$zisk" wrap -p "$d/final.proof" -k "$ZISK_STARK_KEY" -w "$ZISK_SNARK_KEY" --pilfflonk -o "$d/final-wrapped.proof" "${gpu[@]}"
fi
"$dev" export-solidity-calldata -p "$d/final-wrapped.proof" -o "$d/solidity.json"
awk '{split($2, a, "="); t[$1 ~ /^leaf[0-9]/ ? "leaves" : $1 ~ /^fold/ ? "folds" : $1] += a[2]} END {for (k in t) printf "%s total_s=%.1f\n", k, t[k] / 1e9}' "$d/times.txt"
node - "$d" "$jobs" "$leaves" <<'JS'
const fs = require('node:fs');
const [d, jobs, leaves] = [process.argv[2], Number(process.argv[3]), Number(process.argv[4])];
const leaf = (i) => fs.readFileSync(`${d}/leaf${String(i).padStart(5, '0')}.publics`);
const first = leaf(0), last = leaf(leaves - 1), out = Buffer.alloc(116);
let answers = 0, misses = 0, scored = 0;
for (let i = 0; i < leaves; i++) {
  answers += leaf(i).readUInt32LE(72);
  misses += leaf(i).readUInt32LE(108);
  scored += leaf(i).readUInt32LE(112);
}
out.writeUInt32LE(0, 0);
out.writeUInt32LE(jobs, 4);
last.copy(out, 40, 40, 72);
out.writeUInt32LE(answers, 72);
first.copy(out, 76, 76, 108);
out.writeUInt32LE(misses, 108);
out.writeUInt32LE(scored, 112);
fs.writeFileSync(`${d}/journal.bin`, out);
JS
