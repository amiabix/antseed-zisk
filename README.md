# Antseed audit in ZisK — proof of concept

Repository: <https://github.com/amiabix/antseed-zisk>

[Antseed](https://github.com/AntSeed/antseed) is a marketplace where sellers sell access to AI models. To check that a seller runs the model they claim, an auditor sends the seller a quiz and compares the answers with an answer key from the real model. The verdict (SAME, DIFF or UNDETERMINED) is published on Base.

This proof of concept takes one published audit — epoch 34, agent 1167745, model `kimi-k3`, verdict SAME ([Base transaction](https://basescan.org/tx/0xf474544bb7c4f58fba7f87bc82a632fc9bc568721e358f418dd5a80b303dfe12)) — and uses the [ZisK](https://github.com/0xPolygonHermez/zisk) zkVM (v1.4.0-alpha) to produce two proofs that a Solidity verifier accepts:

1. **Audit proof.** The seller's 24 signed replies (160 questions) are checked against the seller's key, the answers are read from the signed text, and the score and verdict are recomputed.
2. **Reference proof.** The same 160 questions were sent to Moonshot's API (`api.moonshot.ai`, `kimi-k3`) and recorded with TLSNotary. The proof verifies all 24 recordings, reads Moonshot's answers and scores them against the audit's own answer key, with the same pinned hash and the same scoring code as the audit proof. Moonshot's `kimi-k3` gets SAME.

## Architecture

```mermaid
flowchart LR
    classDef src fill:#eef2ff,stroke:#6366f1,color:#1e1b4b
    classDef work fill:#f8fafc,stroke:#64748b,color:#0f172a
    classDef zk fill:#ecfdf5,stroke:#059669,color:#064e3b
    classDef out fill:#fff7ed,stroke:#ea580c,color:#431407

    subgraph Audit["Audit proof"]
        direction LR
        S["Antseed seller"]:::src -- "signed replies" --> AUD["Antseed auditor<br/>sends the quiz"]:::src
        AUD -- "publishes evidence" --> PUB["Published audit<br/>Base + IPFS"]:::src
        PUB --> RP["Native replay<br/>replay/"]:::work
        RP -- "24 signed replies<br/>160 questions" --> AG["Audit guest<br/>guest/ + core/<br/>check signatures, read answers<br/>score: SAME / DIFF / UNDETERMINED"]:::zk
    end

    KEY["Audit answer key<br/>pinned SHA-256"]:::src
    PUB -- "reference answers" --> KEY

    M["api.moonshot.ai<br/>kimi-k3"]:::src --> N["TLSNotary<br/>local notary, used for local testing"]:::work
    N --> REC["24 recordings<br/>160 questions"]:::src

    subgraph Ref["Reference proof"]
        direction LR
        MG["Moonshot guest<br/>zktls/<br/>verify recordings, read answers<br/>score against the same key"]:::zk
    end

    subgraph Agg["Aggregation (ZisK recurser)"]
        direction LR
        L["Leaf proofs<br/>moonshot-leaf, one job each<br/>score own questions"]:::zk --> F["Folds<br/>contiguous range, hash chain, same notary<br/>add answers, misses, scored"]:::zk
    end

    REC -- "all 24" --> MG
    REC -- "one per job" --> L
    KEY --> AG
    KEY --> MG
    KEY --> L
    AG --> W1["STARK proof<br/>SNARK wrap"]:::zk
    MG --> W2["STARK proof<br/>SNARK wrap"]:::zk
    F --> W3["Final proof<br/>SNARK wrap"]:::zk
    W1 --> V["Solidity verifier<br/>ZiskVerifier, local chain<br/>evm/verify.cjs"]:::out
    W2 --> V
    W3 --> V

    style Audit fill:#ffffff,stroke:#cbd5e1,color:#334155
    style Ref fill:#ffffff,stroke:#cbd5e1,color:#334155
    style Agg fill:#ffffff,stroke:#cbd5e1,color:#334155
```

## Results

Measured on one RTX 5090 (32 GB) with 96 CPU cores, from a fresh clone of this repository.

| | Audit proof | Reference proof |
|---|---|---|
| Guest work | 24 signed replies, 160 answers, verdict | 24 TLSNotary recordings, 160 answers, verdict |
| ZisK steps | 3,533,920 | 31,703,648 |
| Program setup | 12.8 s | 30.0 s |
| STARK proof | 22.5–22.9 s | 26.1 s |
| SNARK wrap | 31.4–31.8 s | 31.1 s |
| Peak memory (RAM / GPU) | 24 GB / 31 GB | 24 GB / 31 GB |
| Solidity verification | 444,099 gas | 442,959 gas |

Audit times are three warm runs. Both proofs pass ZisK's own verification, and the Solidity verifier rejects a changed proof or a changed public output.

| Scored against the audit's answer key | Misses of 160 | Verdict |
|---|---|---|
| Answer key's own baseline | 10 | — |
| Seller (audit proof) | 16 | SAME |
| Moonshot `kimi-k3` (reference proof) | 11 | SAME |

## Aggregation

The reference work can also be split into one small proof per call and folded with ZisK's recurser into a single proof. Each leaf proves one recording and extends a hash chain; each fold checks that the two job ranges are contiguous, that the chain links up and that the notary is the same, and adds the answer counts. The final proof states the full range, the chain head, the answer total and the notary — and the Solidity verifier checks it at the same cost as a single proof.

Each leaf also scores its own questions against the audit's answer key, and the folds add up the misses, so the final proof carries the score for the whole range.

Measured on the same RTX 5090 through ZisK's prover service, which keeps the prover and the SNARK prover loaded (`scripts/prover-service.sh`, then `scripts/fold-moonshot.sh`):

| Jobs | Leaf proofs | Folds | Wrap | Total | Final proof states | Solidity verification |
|---|---|---|---|---|---|---|
| 24 | 97.9 s (4.1 s each) | 7.7 s (23 × 0.33 s) | 2.3 s | 1.8 min | 160 answers, 11 misses | 442,455 gas |
| 240 | 980 s (4.1 s each) | 79.9 s (239 × 0.33 s) | 2.2 s | 17.7 min | 1,600 answers, 110 misses | 442,599 gas |

One-time setup when the leaf program changes: 5 min (leaf key 28 s, leaf setup 32 s, recurser 246 s). The 240-job run reuses the 24 recordings as synthetic jobs.

The guests also reject tampered inputs: a changed seller, signed request, signed reply, request plan or answer in the audit; a changed answer, changed signature or missing call in the Moonshot recordings.

## Run

Needs Linux, Bash, Git, curl, `sha256sum`, Node 24, Rust, and ZisK v1.4.0-alpha with its BLAKE3 STARK key and Pilfflonk SNARK key (`ZISK_STARK_KEY`, `ZISK_SNARK_KEY`). Set `ZISK_GPU=1` to prove on a GPU.

```sh
./run.sh native                  # replay the published audit with Antseed's code
./run.sh emu                     # also run the audit guest in the ZisK emulator
./scripts/run-prepared.sh        # prove the audit with the prebuilt ELF and verify it on a local chain
./scripts/prove-moonshot.sh      # prove the reference recordings
./scripts/evm.sh moonshot        # verify the shipped reference proof on a local chain
./scripts/prover-service.sh      # start a warm ZisK prover (coordinator + GPU worker)
ZISK_COORDINATOR=http://127.0.0.1:7000 ./scripts/fold-moonshot.sh   # one leaf per call, fold, wrap
./scripts/evm.sh fold            # verify the shipped 24-job folded proof on a local chain
```

`prebuilt/` holds the three ELFs that were proved (audit, reference, aggregation leaf); their program keys are pinned in `evm/verify.cjs`. The reference side is described in [`zktls/README.md`](zktls/README.md).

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
| `zktls/` | Reference side: TLSNotary recording tool, verifier, guests (batch and aggregation leaf), fold rule, crypto patches |
| `scripts/` | Fetch, pack, emulate, prove, score, tamper tests |
| `evm/` | Local Solidity verifier test |
| `prebuilt/` | The exact ELFs that were proved |
| `evidence/`, `provenance/` | Proofs, recordings, logs and pinned hashes |

Licensed GPL-3.0; see `LICENSE` and `NOTICE`.
