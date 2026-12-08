# Antseed audit in ZisK — proof of concept

An initial attempt at making an Antseed model audit checkable by anyone, using the ZisK zkVM.

Repository: <https://github.com/amiabix/antseed-zisk>

Antseed is a marketplace where sellers sell access to AI models. To check that a seller really runs the model they claim, an auditor sends the seller a quiz and compares the answers with an answer key from the real model. The verdict (SAME, DIFF or UNDETERMINED) is published on Base.

This PoC takes **one** published audit (epoch 34, agent 1167745, `kimi-k3`, verdict SAME, [Base transaction](https://basescan.org/tx/0xf474544bb7c4f58fba7f87bc82a632fc9bc568721e358f418dd5a80b303dfe12)) and proves two things:

1. **The audit was scored honestly.** The seller's signed replies were checked, the answers read from them, and the verdict computed correctly.
2. **The answer key holds up against the official model.** The same 160 questions were sent to Moonshot's own API through TLSNotary, and the recorded answers score SAME against the audit's answer key.

## How it fits together

```mermaid
flowchart LR
    subgraph Audit["1. Audit proof"]
        S[Seller] -- "24 signed replies<br/>(160 questions)" --> AG["Audit guest<br/>guest/ + core/"]
        K["Answer key<br/>(pinned hash)"] --> AG
        AG -- "verdict SAME<br/>256-byte journal" --> P1[ZisK proof]
    end
    subgraph Ref["2. Reference check"]
        M["api.moonshot.ai<br/>kimi-k3"] -- "24 HTTPS replies" --> N["TLSNotary<br/>(local notary)"]
        N -- presentations --> MG["Moonshot guest<br/>zktls/"]
        MG -- "160 answers<br/>104-byte journal" --> P2[ZisK proof]
    end
    P1 --> V["Solidity verifier<br/>(local chain)"]
    P2 --> V
    MG -. "answers scored vs key:<br/>11 misses vs 10 → SAME" .- K
```

## What was done

| Step | Result |
|---|---|
| Replay the audit with Antseed's own code | 160 questions; seller 16 misses, answer key's own baseline 10; SAME |
| Audit guest in the ZisK emulator | 3,533,920 steps; output matches the native replay byte for byte |
| Tampered inputs | Changed seller, request, reply, request plan or answer: rejected |
| Audit proof | STARK 46 min + SNARK wrap 5 min (32-core, 30 GiB machine, CPU) |
| Audit proof on a local chain | Accepted, 444,171 gas; changed journal or proof rejected |
| Moonshot recordings | 24 calls, 160 questions, `kimi-k3`, API key hidden; about $0.19 (estimate from token counts) |
| Moonshot answers vs answer key | 11 misses (key's baseline 10, seller 16) → SAME |
| Moonshot guest | Verifies all 24 recordings and reads the answers in one run: 29,225,633 steps, 76% cheaper after routing RSA, SHA-256, BLAKE3 and secp256k1 to ZisK precompiles |
| Moonshot proof | STARK 16 min + wrap 4 min; accepted on a local chain, 442,887 gas |
| Review | Codex reviewed the guests and the crypto patches; its fixes are applied |

## Run

Needs Bash, Git, curl, `sha256sum`, Node 24, Rust, and ZisK v1.4.0-alpha.

```sh
./run.sh native   # fetch the pinned audit data and replay it with Antseed's code
./run.sh emu      # also build the audit guest and compare its output with native
./run.sh full     # also prove and verify on a local chain (needs Linux for the SNARK key)
./scripts/evm.sh moonshot   # verify the Moonshot proof on a local chain
```

`full` needs the ZisK v1.4.0-alpha BLAKE3 proving key and Pilfflonk key in `ZISK_STARK_KEY` and `ZISK_SNARK_KEY`. `./scripts/run-prepared.sh` skips the download and build and uses `prebuilt/antseed-kbf-guest.elf`. The Moonshot side is described in `zktls/README.md`.

Audit guest output (256 bytes):

| Bytes | Contents |
|---|---|
| 0–195 | Format tag, epoch, agent ID, seller address, service and model hashes, publication and seller-evidence hashes |
| 196–227 | SHA-256 over the scoring input, signed replies and request plan |
| 228–247 | Answer-key misses and total, questions, seller misses and scored (u32 little-endian) |
| 248–255 | Verdict (1 SAME, 2 DIFF, 3 UNDETERMINED), pending flag, signed reply count, format version 2, padding |

## Layout

| Path | Purpose |
|---|---|
| `guest/` | Audit guest: seller signature checks and answer parsing |
| `core/` | Scoring and verdict, shared by the guest and a native CLI |
| `replay/` | Native replay using Antseed's code at commit `80d1019` |
| `zktls/` | Moonshot recordings: notarize tool, verifier, batch guest, crypto patches |
| `scripts/` | Fetch, pack, emulate, prove, tamper tests |
| `evm/` | Local Solidity verifier test |
| `prebuilt/` | The exact ELFs that were proved |
| `evidence/`, `provenance/` | Proofs, recordings, logs and pinned hashes |

Licensed GPL-3.0; see `LICENSE` and `NOTICE`.
