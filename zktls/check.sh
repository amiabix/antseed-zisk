#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg getrandom_backend=\"unsupported\""
cargo +stable test --locked
cargo +stable run --locked --bin native -- fixtures/presentation.bin out/native-journal.bin
if [[ ${1:-} == native ]]; then exit; fi

export CC_riscv64ima_zisk_zkvm_elf=${CC_riscv64ima_zisk_zkvm_elf:-clang}
export CFLAGS_riscv64ima_zisk_zkvm_elf="${CFLAGS_riscv64ima_zisk_zkvm_elf:---target=riscv64-unknown-elf -march=rv64ima -mabi=lp64 -ffreestanding -nostdlibinc -DRING_CORE_NOSTDLIBINC=1}"
export AR_riscv64ima_zisk_zkvm_elf=${AR_riscv64ima_zisk_zkvm_elf:-ar}
elf=${ZKTLS_ELF:-target/elf/riscv64ima-zisk-zkvm-elf/release/zktls-guest}
if [[ -z ${ZKTLS_ELF:-} ]]; then
  "${CARGO_ZISK:-cargo-zisk-cpu}" build --release --features guest --bin zktls-guest
fi
node - <<'JS'
const fs = require('node:fs');
const fixture = fs.readFileSync('fixtures/presentation.bin');
const frame = (bytes) => {
  const out = Buffer.alloc(8 + 8 * Math.ceil(bytes.length / 8));
  out.writeBigUInt64LE(BigInt(bytes.length));
  bytes.copy(out, 8);
  return out;
};
fs.writeFileSync('out/input.bin', frame(fixture));
const changedSignature = Buffer.from(fixture);
changedSignature[9] ^= 1;
fs.writeFileSync('out/tampered-signature.bin', frame(changedSignature));
const changedReply = Buffer.from(fixture);
const marker = changedReply.indexOf(Buffer.from('"bazz": 123'));
if (marker === -1) throw new Error('missing fixture response');
changedReply[marker + 8] ^= 1;
fs.writeFileSync('out/tampered-response.bin', frame(changedReply));
JS

emu=${ZISK_EMULATOR:-ziskemu}
rm -f out/guest-journal.bin
if ! "$emu" -e "$elf" -i out/input.bin -o out/guest-journal.bin -m >out/guest.log 2>&1; then
  cat out/guest.log >&2
  exit 1
fi
{ cat out/native-journal.bin; head -c 128 /dev/zero; } | cmp - out/guest-journal.bin
cat out/guest.log
for test in tampered-signature tampered-response; do
  rm -f "out/$test.journal"
  status=0
  "$emu" -e "$elf" -i "out/$test.bin" -o "out/$test.journal" >"out/$test.log" 2>&1 || status=$?
  if [[ -s "out/$test.journal" ]] || ! grep -q 'invalid zkTLS fixture: "attestation verification failed"' "out/$test.log"; then
    echo "Did not observe guest rejection of $test (status $status)" >&2
    cat "out/$test.log" >&2
    exit 1
  fi
  printf 'Guest rejected %s\n' "$test"
done
