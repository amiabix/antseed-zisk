import assert from 'node:assert/strict';
import test from 'node:test';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { replay } from './replay.mjs';
import { upstream } from './upstream.mjs';

const dir = fileURLToPath(new URL('../fixtures/epoch34-kimi-k3/',import.meta.url));
const hash = '0xd289adc555ed50e76a5e93479c8cbb9fbee3e146f2c5360522b7fb7fece98abb';
const { canonicalHashBytes32 } = await upstream('packages/fingerprints/src/index.ts');

test('real fixture reproduces all signed question scores and verdict',()=>{
  const r = replay(dir,hash,'1167745');
  assert.equal(r.questionsVerdict,'SAME');
  assert.equal(r.replayedCompositeVerdict,'SAME');
  assert.equal(r.probes.length,160);
  assert.equal(r.stats.selfHamming,10);
  assert.equal(r.stats.targetHamming,16);
  assert.equal(r.stats.pValueBinomial,0.8335036264209081);
  assert.deepEqual(r.batchCounts,{total:24,authenticated:24,failed:0,unauthenticated:0});
});

test('rejects a changed chain anchor',()=>{
  assert.throws(()=>replay(dir,'0x'+'bb'.repeat(32)),/differs from the chain pin/);
});

test('rejects a different seller selection',()=>{
  assert.throws(()=>replay(dir,hash,'42'),/choose an explicit seller/);
});

test('rejects a changed verdict against the original chain anchor',()=>{
  withFixture(({pub,model,modelPath})=>{
    model.results[0].questionsVerdict='DIFF';
    writeFileSync(modelPath,JSON.stringify(model));
    assert.throws(()=>replay(pub,hash),/differs from the chain pin/);
  });
});

test('rejects modified signed response bytes even against an updated manifest hash',()=>{
  withFixture(({pub,publication,model,modelPath,sellerPath})=>{
    const seller=JSON.parse(readFileSync(sellerPath,'utf8'));
    const signed=seller.exchanges[0].responseAuth.signedPreimages;
    const bytes=Buffer.from(signed.responseBase64,'base64');
    bytes[bytes.length-1]^=1;
    signed.responseBase64=bytes.toString('base64');
    writeFileSync(sellerPath,JSON.stringify(seller));
    model.results[0].audit.evidenceHash=canonicalHashBytes32(seller);
    writeFileSync(modelPath,JSON.stringify(model));
    publication.evidenceHash=canonicalHashBytes32(model);
    writeFileSync(join(pub,'publication.json'),JSON.stringify(publication));
    assert.throws(()=>replay(pub,publication.evidenceHash),/invalid seller ResponseAuth/);
  });
});

function withFixture(fn){
  const pub=mkdtempSync(join(tmpdir(),'antseed-replay-test-'));
  try {
    cpSync(dir,pub,{recursive:true});
    const publication=JSON.parse(readFileSync(join(pub,'publication.json'),'utf8'));
    const modelPath=resolve(pub,publication.evidencePath);
    const model=JSON.parse(readFileSync(modelPath,'utf8'));
    const sellerPath=resolve(dirname(modelPath),model.results[0].audit.evidencePath);
    fn({pub,publication,model,modelPath,sellerPath});
  } finally { rmSync(pub,{recursive:true,force:true}); }
}
