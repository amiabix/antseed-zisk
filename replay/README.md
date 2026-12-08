# Native replay

Replays the published audit with Antseed's own TypeScript code (pinned commit `80d1019`): checks the published hashes, verifies every seller signature, rebuilds each signed request, parses the answers, and recomputes the verdict. No Antseed account, API key or chain transaction is needed.

From the project root:

```sh
./scripts/bootstrap.sh   # pinned Antseed checkout, npm packages, published audit files
npm run --silent --prefix replay replay -- ../fixtures/epoch34-kimi-k3 d289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb 1167745
npm test --prefix replay
```

`./run.sh native` does the same and also packs the result into the guest input.
