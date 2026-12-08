import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const [dir, replayFile, destination] = process.argv.slice(2);
assert(dir && replayFile && destination, 'usage: pack.mjs FIXTURE REPLAY_JSON OUT_DIR');
const read = (path) => JSON.parse(readFileSync(path));
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const expectedHash = 'd289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb';
const sellerHash = '73bb7fd9cbfe5b09dfc6d93d5f808609933df00f9a727013c55a4f98a8c4c213';
const hex = (str, bytes) => {
  const val = str.replace(/^0x/,'');
  assert.match(val, new RegExp('^[0-9a-fA-F]{'+(2*bytes)+'}$'));
  return Buffer.from(val,'hex');
};
const pub = read(join(dir,'publication.json'));
const modelPath = join(dir,pub.evidencePath);
assert.equal(sha(readFileSync(modelPath)),expectedHash,'wrong publication bytes');
const model = read(modelPath);
assert.equal(model.results.length,1);
const row = model.results[0];
const sellerPath = resolve(dirname(modelPath),row.audit.evidencePath);
assert.equal(sha(readFileSync(sellerPath)),sellerHash,'wrong seller evidence bytes');
const seller = read(sellerPath);
const report = read(replayFile);
assert.equal(report.schema,'antseed-kbf-questions-replay-v1');
assert.equal(report.upstream,'80d10197b95c3af62b9f9c9190c184463918d67b');
for (const [got, want] of [[report.epoch, model.epoch],[report.seller,row.agentId],[report.peerId,row.peerId],[report.service,row.service],[report.modelHash,model.modelHash],[report.serviceHash,row.serviceHash],[report.sellerEvidenceHash,row.audit.evidenceHash],[report.publicationHash,pub.evidenceHash],[report.coverageRule,'kbf-coverage-v1'],[report.decisionRule,'kbf-extension-v2'],[report.questionsVerdict,'SAME']]) assert.equal(got,want);
assert.equal(report.batchCounts.authenticated, seller.exchanges.length);
assert.equal(report.batchCounts.failed + report.batchCounts.unauthenticated, 0);
assert.equal(report.probes.length, seller.reference.probes.length);
const input = Buffer.alloc(210 + report.probes.length * 42);
input.write('ASKBF001',0,'ascii');
input.writeBigUInt64LE(BigInt(report.epoch),8);
let offset=16;
const ids = [
  hex(BigInt(report.seller).toString(16).padStart(64,'0'),32), hex(report.peerId,20),
  hex(report.serviceHash,32), hex(report.modelHash,32),
  hex(report.publicationHash,32), hex(report.sellerEvidenceHash,32),
];
for(const field of ids) { field.copy(input,offset); offset+=field.length; }
assert.equal(offset,196);
input.writeUInt32LE(report.stats.selfHamming,196);
input.writeUInt32LE(report.stats.selfTotal,200);
input.writeUInt32LE(report.probes.length,204);
input[208]=1; input[209]=1;
for(const [i,p] of report.probes.entries()) {
  assert(p.tolerance.mode === 'absolute' || p.tolerance.mode === 'relative');
  const off=210+i*42;
  input[off]=Number(p.answer!==null) | (Number(p.range!==null)<<1);
  input[off+1]=Number(p.tolerance.mode==='relative');
  [p.answer??0,p.consensus,p.tolerance.value,p.range?.[0]??0,p.range?.[1]??0].forEach((n,j) => {
    assert(Number.isFinite(n));
    input.writeDoubleLE(n,off+2+j*8);
  });
}
const field = (buf) => {
  const len=Buffer.alloc(4); len.writeUInt32BE(buf.length); return Buffer.concat([len,buf]);
};
const count=Buffer.alloc(2); count.writeUInt16BE(seller.exchanges.length);
const b64=(text)=>{const bytes=Buffer.from(text,'base64');assert.equal(bytes.toString('base64'),text);return bytes;};
const auth=Buffer.concat([Buffer.from('ASAUTH01'),field(Buffer.from(report.service)),count,...seller.exchanges.flatMap(x => {
  assert.equal(x.status,'succeeded');
  const a=x.responseAuth;
  assert.equal(a.status,'verified');
  return ['requestBase64','responseBase64','responseAuthSigningBase64'].map(k=>field(b64(a.signedPreimages[k]))).concat(hex(a.record.signature,65));
})]);
const frame=(bytes)=>{
  const chunk=Buffer.alloc(8+8*Math.ceil(bytes.length/8));
  chunk.writeBigUInt64LE(BigInt(bytes.length)); bytes.copy(chunk,8); return chunk;
};
mkdirSync(destination,{recursive:true});
writeFileSync(join(destination,'scoring.bin'),input);
writeFileSync(join(destination,'auth.bin'),auth);
writeFileSync(join(destination,'input.bin'),Buffer.concat([frame(input),frame(auth)]));
console.log(JSON.stringify({scoringSha256:sha(input),wireEvidenceSha256:sha(auth),signedExchanges:count.readUInt16BE()}));
