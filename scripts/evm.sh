#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
mkdir -p out/hardhat-{config,cache,data}
export XDG_CONFIG_HOME="$root/out/hardhat-config" XDG_CACHE_HOME="$root/out/hardhat-cache" XDG_DATA_HOME="$root/out/hardhat-data" HARDHAT_DISABLE_TELEMETRY_PROMPT=true
pin=64a1f1664184e76053686745d50c6b9aaa51b034
src="${ZISK_SOURCE:-$root/upstream-zisk}"
if [[ ! -d "$src" && -z ${ZISK_SOURCE:-} ]]; then
  git init -q "$src"
  git -C "$src" remote add origin https://github.com/0xPolygonHermez/zisk.git
  git -C "$src" sparse-checkout set zisk-contracts
  git -C "$src" fetch --depth=1 origin "$pin"
  git -C "$src" checkout -q --detach FETCH_HEAD
fi
src="$(realpath "$src")"
[[ "$(git -C "$src" rev-parse HEAD)" == "$pin" ]]
npm ci --prefix evm --ignore-scripts --no-audit --no-fund
case "${1:-audit}" in
  control)
    proof="$src/zisk-contracts/test/blake3_pilfflonk.bin"
    echo "002e1c53bd52a05f733835d10d12b7506e215e33e9be08e4d5c210245596ad8b  $proof" | sha256sum -c
    "${ZISK_DEV:-cargo-zisk-dev}" export-solidity-calldata -p "$proof" -o out/evm-control.json
    (cd evm; node verify.cjs control "$src" ../out/evm-control.json) | tee out/evm-control-result.json
    ;;
  audit)
    (cd evm; node verify.cjs audit "$src" ../out/solidity.json ../out/native-journal.bin) | tee out/evm-audit-result.json
    ;;
  moonshot)
    proof="${MOONSHOT_PROOF_DIR:-evidence/moonshot-proof}"
    (cd evm; node verify.cjs moonshot "$src" "../$proof/solidity.json" "../$proof/journal.bin") | tee out/evm-moonshot-result.json
    ;;
  fold)
    proof="${FOLD_PROOF_DIR:-evidence/fold-proof}"
    (cd evm; node verify.cjs fold "$src" "../$proof/solidity.json" "../$proof/journal.bin") | tee out/evm-fold-result.json
    ;;
  *) echo 'usage: evm.sh [audit|moonshot|fold|control]' >&2; exit 2 ;;
esac
