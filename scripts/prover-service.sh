#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZISK_STARK_KEY:?set the matching v1.4.0-alpha BLAKE3 VADCOP setup directory}"
: "${ZISK_SNARK_KEY:?set the matching v1.4.0-alpha BLAKE3 Pilfflonk setup directory}"
mkdir -p out
"${ZISK_COORDINATOR_BIN:-zisk-coordinator}" --api-port 7000 --cluster-port 7001 --metrics-port 7002 >out/coordinator.log 2>&1 &
sleep 3
worker=("${ZISK_WORKER_BIN:-zisk-worker-gpu}" --coordinator-url http://127.0.0.1:7001 -k "$ZISK_STARK_KEY" -s "$ZISK_SNARK_KEY" --snark --preload-snark --unlock-mapped-memory)
if [[ ${ZISK_GPU:-1} == 1 ]]; then worker+=(--gpu); fi
"${worker[@]}" >out/worker.log 2>&1 &
echo "coordinator on http://127.0.0.1:7000; run: ZISK_COORDINATOR=http://127.0.0.1:7000 ./scripts/fold-moonshot.sh"
