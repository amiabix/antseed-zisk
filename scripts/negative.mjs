import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const runner=process.env.ZISK_EMULATOR || 'ziskemu';
const elf=process.env.AUDIT_ELF || 'guest/target/elf/riscv64ima-zisk-zkvm-elf/release/antseed-kbf-guest';
const filename='out/input.bin';
const base=readFileSync(filename);
const auth=8+8*Math.ceil(Number(base.readBigUInt64LE(0))/8)+8;
const serviceLength=base.readUInt32BE(auth+8);
const req=auth+8+4+serviceLength+2;
const resp=req+4+base.readUInt32BE(req);
const plan=auth+8*Math.ceil(Number(base.readBigUInt64LE(auth-8))/8)+8;
const expected=readFileSync('out/native-journal.bin');
const dir=mkdtempSync(join(tmpdir(),'antseed-mutations-'));
try {
  for(const [label,i,reason] of [
    ['seller',8+48,/invalid Antseed ResponseAuth evidence/],
    ['signed-request',req+4+base.readUInt32BE(req)-1,/invalid Antseed ResponseAuth evidence/],
    ['signed-response',resp+4+base.readUInt32BE(resp)-1,/invalid Antseed ResponseAuth evidence/],
    ['request-plan',plan+12,/signed replies do not match the pinned audit requests and scores/],
    ['scored-answer',8+210+2,/signed replies do not match the pinned audit requests and scores/],
  ]) {
    const modified=Buffer.from(base);
    modified[i]^=1;
    const input=join(dir,label+'.bin'), journal=join(dir,label+'.journal');
    writeFileSync(input,modified);
    const run=spawnSync(runner,['-e',elf,'-i',input,'-o',journal,'-m'],{encoding:'utf8',timeout:120_000});
    assert.ifError(run.error);
    assert.notEqual(run.status,0,label+' was not rejected');
    assert.match(run.stdout+'\n'+run.stderr,reason,label+' did not reach the expected check');
    assert(!existsSync(journal),label+' produced a journal');
    console.log(label+': rejected by guest');
  }
  const verdict=Buffer.from(expected);
  verdict[248]^=1;
  const bad=join(dir,'verdict.journal');
  writeFileSync(bad,verdict);
  const check=spawnSync(process.execPath,['scripts/verify-journal.mjs','out/native-replay.json',bad],{encoding:'utf8'});
  assert.ifError(check.error);
  assert.notEqual(check.status,0);
  console.log('verdict: rejected by native journal check (not an EVM proof test)');
} finally { rmSync(dir,{recursive:true,force:true}); }
