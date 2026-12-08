# zkTLS: Moonshot answers with proof of origin

Records `kimi-k3` chat completions from `api.moonshot.ai` with TLSNotary (alpha.15, MPC-TLS; local notary, used for local testing), then verifies the recordings inside ZisK and reads the answers.

| Path | Purpose |
|---|---|
| `notarize/` | Sends one request through TLSNotary and writes a presentation. The API key comes from `MOONSHOT_API_KEY` and is redacted from the presentation. |
| `src/lib.rs` | Verifier: notary signature, server name `api.moonshot.ai`, certificate chain, a single redacted range located at the `Authorization` header value, then the request (`POST /v1/chat/completions`, `kimi-k3`, 1–10 numbered questions) and the response (HTTP 200, strict headers, chunked or fixed-length body, one completion with `finish_reason: stop`, plain numeric answers, no repeated JSON keys). |
| `src/bin/moonshot-guest.rs` | ZisK guest. Verifies the 24 recordings in one run (the 24 pinned request bodies, in order), then scores the answers against the audit's answer key (`src/reference.rs`: same pinned hashes and scoring code as the audit guest). Outputs 126 bytes: notary key hash, hash of all per-call results, hash of all answers, call and answer counts, then the scorer's counts, verdict and pending flag. |
| `src/bin/moonshot-leaf.rs`, `src/leaf.rs` | Aggregation leaf: one recording per proof. Publishes the job range, the previous and next hash-chain values, the answer count, the notary key hash, and its misses and scored count against the audit's answer key. |
| `aggregations/` | Fold rule for ZisK's recurser: ranges must be contiguous, the chain must link, the notary must match; answers, misses and scored counts are added. |
| `src/bin/check.rs` | The same checks natively; writes the guest input and expected output (`check leaves …` writes chained leaf inputs). |
| `src/bin/crypto-selftest.rs` | Checks the patched RSA and ECDSA paths inside ZisK accept a valid signature and reject altered ones. |
| `patches/` | `ring`, `sha2`, `blake3`, `k256`, patched on the ZisK target only to use ZisK precompiles (RSA modexp, SHA-256, BLAKE3, secp256k1). The patched `ring` is for verification only. |

Requests use Moonshot's fixed `kimi-k3` settings: `temperature` omitted, `max_completion_tokens: 1800`, `reasoning_effort: low`. Question text is identical to the audit's.

## Run

From this directory:

```sh
export RUSTFLAGS='--cfg getrandom_backend="unsupported"'
cargo +stable test --release --locked
mkdir -p out && cargo +stable run --release --locked --bin check -- out ../out/input.bin ../evidence/zkTLS/moonshot/pass1/b*.bin
ziskemu -e ../prebuilt/moonshot-guest.elf -i out/input.bin   # output starts with the 126 bytes in out/journal.bin
```

Building the guest needs `cargo-zisk` and a RISC-V capable clang in `CC_riscv64ima_zisk_zkvm_elf` (see `check.sh`). Proving: `../scripts/prove-moonshot.sh`. Aggregation: `../scripts/prover-service.sh`, then `../scripts/fold-moonshot.sh`.

New recordings: `MOONSHOT_API_KEY=… cargo run --release --manifest-path notarize/Cargo.toml -- POST /v1/chat/completions OUT_DIR REQUEST.json`. The notary key is created in `~/.config/antseed-test-notary.key`; the guest only accepts the key in `fixtures/local-notary.sec1`.
