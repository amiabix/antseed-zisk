import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { replay } from '../replay/replay.mjs';
import { upstream } from '../replay/upstream.mjs';

const [dir, replayFile, destination, ...extra] = process.argv.slice(2);
assert(dir && replayFile && destination && !extra.length, 'usage: pack-bound.mjs FIXTURE REPLAY_JSON OUT_DIR');
const read = (path) => JSON.parse(readFileSync(path, 'utf8'));
const publication = read(join(dir, 'publication.json'));
const modelPath = join(dir, publication.evidencePath);
const model = read(modelPath);
assert.equal(model.results.length, 1, 'expected one seller');
const row = model.results[0];
const report = read(replayFile);
const commitment = '0xd289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb';
assert.deepEqual(report, replay(dir, commitment, row.agentId), 'report differs from the pinned native replay');
const seller = read(resolve(dirname(modelPath), row.audit.evidencePath));
const probes = seller.reference.probes;
const indexes = new Map(probes.map(({ id }, index) => [id, index]));
assert.equal(indexes.size, probes.length, 'duplicate reference probe');

const { decodeHttpRequest, decodeHttpResponse } = await upstream('packages/protocol/src/request-codec.ts');
const { scoreQuestionBatch } = await upstream('apps/cli/src/verifier/question-scoring.ts');
const u32 = (n) => {
  assert(Number.isSafeInteger(n) && n >= 0 && n <= 0xffff_ffff, 'value outside u32');
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(n);
  return bytes;
};
const field = (bytes) => [u32(bytes.length), bytes];
const seen = new Set();
const bound = Buffer.concat([
  Buffer.from('ASBOUND1', 'ascii'),
  u32(seller.exchanges.length),
  ...seller.exchanges.flatMap((exchange) => {
    assert.equal(exchange.status, 'succeeded');
    assert.equal(exchange.responseAuth.status, 'verified');
    const { requestBase64, responseBase64 } = exchange.responseAuth.signedPreimages;
    const request = decodeHttpRequest(Buffer.from(requestBase64, 'base64'));
    const response = decodeHttpResponse(Buffer.from(responseBase64, 'base64'));
    const batch = exchange.probeIds.map((id) => {
      const index = indexes.get(id);
      assert.notEqual(index, undefined, 'batch references an unknown probe');
      assert(!seen.has(index), 'probe appears in more than one batch');
      seen.add(index);
      return index;
    });
    const scored = scoreQuestionBatch(response.body, batch.map((index) => probes[index]));
    assert.equal(typeof scored.completion, 'string', 'missing completion text');
    assert.equal(scored.truncated, false, 'truncated completion cannot be scored');
    assert.deepEqual(scored.answers, batch.map((index) => report.probes[index].answer));
    return [
      u32(batch.length),
      ...batch.map(u32),
      ...field(Buffer.from(request.body)),
      ...field(Buffer.from(scored.completion, 'utf8')),
    ];
  }),
]);
assert.equal(seen.size, probes.length, 'not every reference probe is covered by a signed batch');

const pack = fileURLToPath(new URL('./pack.mjs', import.meta.url));
const original = JSON.parse(execFileSync(process.execPath, [pack, dir, replayFile, destination], { encoding: 'utf8' }));
const inputFile = join(destination, 'input.bin');
const frame = Buffer.alloc(8 + 8 * Math.ceil(bound.length / 8));
frame.writeBigUInt64LE(BigInt(bound.length));
bound.copy(frame, 8);
writeFileSync(join(destination, 'bound.bin'), bound);
writeFileSync(inputFile, Buffer.concat([readFileSync(inputFile), frame]));
console.log(JSON.stringify({
  ...original,
  boundSha256: createHash('sha256').update(bound).digest('hex'),
  boundBytes: bound.length,
  boundProbeCount: seen.size,
}));
