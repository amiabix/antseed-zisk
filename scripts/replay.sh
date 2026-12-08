#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
fixture=fixtures/epoch34-kimi-k3
commitment=d289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb
node --experimental-transform-types replay/replay.mjs "$fixture" "$commitment" 1167745 >out/native-replay.json
node --experimental-transform-types scripts/pack-bound.mjs "$fixture" out/native-replay.json out
cargo run --quiet --locked --manifest-path core/Cargo.toml -- out/scoring.bin out/native-journal.bin out/auth.bin out/bound.bin
