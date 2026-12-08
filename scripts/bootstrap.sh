#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
pin=80d10197b95c3af62b9f9c9190c184463918d67b
if [[ ! -d upstream/.git ]]; then
  git init -q upstream
  git -C upstream remote add origin https://github.com/AntSeed/antseed.git
fi
if [[ "$(git -C upstream rev-parse -q --verify HEAD 2>/dev/null)" != "$pin" ]]; then
  git -C upstream fetch --depth=1 origin "$pin"
  git -C upstream checkout -q --detach FETCH_HEAD
fi
[[ "$(git -C upstream rev-parse HEAD)" == "$pin" ]] || {
  echo "Use a clean Antseed checkout pinned to $pin." >&2
  exit 1
}
git -C upstream diff --quiet HEAD -- || { echo "Antseed source has uncommitted edits." >&2; exit 1; }
npm ci --prefix replay --ignore-scripts --no-audit --no-fund
./scripts/fetch-fixture.sh
