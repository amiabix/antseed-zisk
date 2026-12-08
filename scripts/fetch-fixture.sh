#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:-fixtures/epoch34-kimi-k3}"
mkdir -p "$dest"; cd "$dest"
root=https://gateway.pinata.cloud/ipfs/bafybeibx6szuhlittre3raovzyrpxgmyf3seodnfvgbe5eg4kveusife6i
sub=submissions/0xcb2a4821b65fba8a12d12ec8a2fdba3d581044e2b89f1d0843e51fe76379e500
audit=epochs/34/kimi-k3/audits/0x8e8b4525596d0ead53a9c1ea99e14ed54b51e2da32655add980cbab07d39086f/sellers/0da66a4e5f2a47c24396a790cffa93b8ae69cd0c
fetch() {
  local expected="$1" path="$2" tmp
  mkdir -p "$(dirname "$path")"
  if printf '%s  %s\n' "$expected" "$path" | sha256sum -c --status 2>/dev/null; then return; fi
  tmp="$(mktemp "$(dirname "$path")/.fixture.XXXXXX")"
  if ! curl -fLsS --retry 2 --max-time 100 "$root/$path" -o "$tmp" ||
    ! printf '%s  %s\n' "$expected" "$tmp" | sha256sum -c --status; then
    rm -f "$tmp"; echo "Could not fetch hash-matching $path" >&2; return 1
  fi
  mv "$tmp" "$path"
}
fetch 903d52c507eb26870a9812c362932b298a5d57067c6f196bd94e409802622cc2 publication.json
fetch d289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb "$sub/kimi-k3.evidence.json"
fetch 73bb7fd9cbfe5b09dfc6d93d5f808609933df00f9a727013c55a4f98a8c4c213 "$audit/evidence.json"
fetch 9fc7c6c36dc7d72d3949744d58324e4884c9c5518f87076e6a21ba5e4660123a "$sub/references/bcb0c8f66a3fe2071df36bdbfca3a2ac43c94bc8b91b0af1c1a499fb3e2ff955.json"
fetch 435f8cd735779ced39b07f953743f15fdfd3e2641f326e154e79189d41d62bd6 "$sub/reference-evidence/sha256:bcb0c8f66.exchanges.json"
