# Native question replay

This isolated Node 24 harness loads the pinned Antseed TypeScript scoring and ResponseAuth functions from the adjacent `upstream` checkout. It does not need the Antseed CLI, an account, an API key, a buyer process or a chain transaction. From the project root:

```sh
npm ci --prefix replay --ignore-scripts
npm run --silent --prefix replay replay -- ../fixtures/epoch34-kimi-k3 d289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb 1167745
npm test --prefix replay
```

The command checks the publication against the independently pinned on-chain hash, resolves the per-seller file against its expected hash, verifies native seller signatures and signed request/response data, rebuilds the single supported signed Chat Completions request shape, and uses Antseed’s KBF parser, calibration baseline and verdict math. Answer text and signed bodies are not part of its normalized output. Unsupported profiles and close calls fail closed.

This replays the KBF question component. The captured audit is a KBF-only confirmation; Antseed’s confirmation rule makes its overall verdict SAME when that repeated check passes, regardless of other tests. The harness recomputes that narrow branch, without independently replaying tokenizer, output cap, echo or FLIPS checks or authenticating the prior report. Its reference baseline comes from the committed artifact; it is not authenticated as originating from the official API. Native signature checks are not a claim about which checks the ZisK guest runs.
