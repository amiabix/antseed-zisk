# zkTLS: Moonshot answers with proof of origin

Records chat-completion calls to `api.moonshot.ai` with TLSNotary (alpha.15, MPC-TLS), then checks the recordings inside ZisK and reads the answers.

## Pieces

| Path | Purpose |
|---|---|
| `notarize/` | Sends one request through TLSNotary and writes a presentation. Only the `Authorization` value is hidden. The API key is read from `MOONSHOT_API_KEY` and never written to disk. |
| `src/lib.rs` | Verifier. Checks the notary signature, the server name, the certificate chain, and that only the `Authorization` value is hidden. Then parses the request (`POST /v1/chat/completions`, `kimi-k3`, 1–10 numbered questions) and the response (HTTP 200, chunked or fixed-length body, one completion with `finish_reason: stop`, plain numeric answers). |
| `src/bin/moonshot-guest.rs` | ZisK guest. Verifies a batch of presentations in one run and outputs 104 bytes: notary key hash, hash of all per-call results, hash of all answers in order, call count, answer count. |
| `src/bin/check.rs` | Same checks natively; writes the guest input and the expected output. |
| `src/bin/crypto-selftest.rs` | ZisK self-test of the patched RSA and ECDSA paths (valid signature accepted, bad ones rejected). |
| `patches/` | `ring`, `sha2`, `blake3` and `k256`, patched only for the ZisK target to use ZisK precompiles (RSA modexp, SHA-256, BLAKE3, secp256k1 ECDSA). All checks of the original crates still run. |

## Results

- 24 calls (the audit's 160 questions) verified in one guest run. Output matches native byte for byte.
- Cost: 29,225,633 steps, total 3,423,694,766 (`ziskemu -X`), down from 140,597,412 / 14,224,181,329 before the patches.
- The guest pins the 24 request bodies in order (`PASS1_REQUESTS`). Changed answer, changed signature or a dropped call: rejected.
- HTTP parsing is strict (header-name tokens, no control characters, digits-only `Content-Length`, exact chunk framing); repeated JSON keys are rejected.
- Codex reviewed the four patches against ZisK's source and constraints and found no case where the patched guest accepts what the original crates reject.
- Requests use Moonshot's fixed `kimi-k3` settings: `temperature` omitted, `max_completion_tokens: 1800`, `reasoning_effort: low`. Question text matches the audit.

## Run

```sh
RUSTFLAGS='--cfg getrandom_backend="unsupported"' cargo +stable test --release
./target/release/check OUT_DIR ../evidence/zkTLS/moonshot/pass1/b*.bin
cargo-zisk build --release --features guest --bin moonshot-guest   # needs a RISC-V clang in CC_riscv64ima_zisk_zkvm_elf
ziskemu -e target/elf/riscv64ima-zisk-zkvm-elf/release/moonshot-guest -i OUT_DIR/input.bin
```

`./check.sh` still runs the older offline check against TLSNotary's own sample.
