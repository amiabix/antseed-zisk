const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { BrowserProvider, ContractFactory, hexlify, getBytes } = require('ethers');
const solc = require('solc');
const { network } = require('hardhat');

const pin = '64a1f1664184e76053686745d50c6b9aaa51b034';
const leafRoot = '0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d';
const auditVK = '0x4cf4ea4c0ef0bbff52bec6473d118ce541f10d3b2b78aa5ef48c3fa171d317a9';
const moonshotVK = '0x6ed881d59b12bce47efaa113d9c8e85423bd4e7c818a64469fbeb197e793d1a3';
const moonshotJournalHash = 'c47e25399e61291daa10cf9efe4f2881e3478ca210686a68257ee71c84ee5a7d';
const controlVK = '0xed39a4bf37fadea5ad27fd5d35d04411ccc1aeb852a7a178634d41e7f253bb0b';
const fixtureJournalHash = '3d9b69a405b66e30aa96babb7a92126a75efd7c442ba8275d8999e5237a2624b';
const [mode, zisk, fixture, journalFile] = process.argv.slice(2);

function paddedPublics(journal) {
  assert.equal(journal.length,256,'require all native public bytes');
  const out = Buffer.alloc(512);
  for(let i=0;i<64;i++) journal.copy(out,8*i,4*i,4*i+4);
  return hexlify(out);
}

async function main() {
  assert(['audit','moonshot','control'].includes(mode),'expected audit, moonshot or control');
  const rev = execFileSync('git',['-C',zisk,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
  assert.equal(rev,pin);
  execFileSync('git',['-C',zisk,'diff','--quiet','HEAD','--','zisk-contracts/blake3']);
  const f=JSON.parse(fs.readFileSync(fixture));
  const raw = mode === 'control' ? Buffer.from('64e90200'.padEnd(512,'0'),'hex') : fs.readFileSync(journalFile);
  if (mode !== 'control') {
    const want = mode === 'audit' ? fixtureJournalHash : moonshotJournalHash;
    assert.equal(createHash('sha256').update(raw).digest('hex'),want,'only the pinned journal is admitted');
  }
  const journal = Buffer.concat([raw,Buffer.alloc(256-raw.length)]);
  const expectedPub = paddedPublics(journal);
  const vk = {audit:auditVK,moonshot:moonshotVK,control:controlVK}[mode];
  assert.equal(f.programVK.toLowerCase(),vk.toLowerCase());
  assert.equal(f.rootCVadcopFinal.toLowerCase(),leafRoot);
  assert.equal(f.publicValues.toLowerCase(),expectedPub);
  assert.equal(getBytes(f.proofBytes).length,6752);
  const names=['IZiskVerifier.sol','PilfflonkVerifier.sol','ZiskVerifier.sol'];
  const sources = Object.fromEntries(names.map(name=>[name,{content:fs.readFileSync(path.join(zisk,'zisk-contracts/blake3',name),'utf8')}]));
  const predicate = {
    content:`// SPDX-License-Identifier: AGPL-3.0
pragma solidity ^0.8.20;
import {IZiskVerifier} from "./IZiskVerifier.sol";
contract PinnedAudit {
    IZiskVerifier private immutable verifier;
    bytes32 private immutable programKey;
    bytes32 private immutable stageRoot;
    bytes32 private immutable expectedPublicsHash;
    constructor(IZiskVerifier v, bytes32 key, bytes32 root, bytes32 journalHash) {
        verifier = v;
        programKey = key;
        stageRoot = root;
        expectedPublicsHash = journalHash;
    }
    function verify(bytes calldata journal, bytes calldata proof) external view {
        require(journal.length == 512 && sha256(journal) == expectedPublicsHash, "wrong journal");
        require(proof.length == 6752, "wrong proof length");
        verifier.verifySnarkProof(programKey, stageRoot, journal, proof);
    }
}`};
  sources['PinnedAudit.sol']=predicate;
  const comp=JSON.parse(solc.compile(JSON.stringify({language:'Solidity',sources,settings:{optimizer:{enabled:true,runs:200},outputSelection:{'*':{'*':['abi','evm.bytecode.object']}}}})));
  assert(!comp.errors?.some(e=>e.severity==='error'),comp.errors?.map(e=>e.formattedMessage).join('\n'));
  const provider=new BrowserProvider(network.provider);
  const signer=await provider.getSigner();
  const deploy=async name=>{
    const o=comp.contracts[name+'.sol'][name];
    return new ContractFactory(o.abi,'0x'+o.evm.bytecode.object,signer);
  };
  const verifier=await (await deploy('ZiskVerifier')).deploy();
  await verifier.waitForDeployment();
  assert.equal(await verifier.getRootCVadcopFinal(),leafRoot);
  const wrapped=await (await deploy('PinnedAudit')).deploy(await verifier.getAddress(),vk,leafRoot,'0x'+createHash('sha256').update(getBytes(expectedPub)).digest('hex'));
  await wrapped.waitForDeployment();
  await wrapped.verify.staticCall(expectedPub,f.proofBytes);
  function changed(bytes,offset) {
    const patch=getBytes(bytes); patch[offset]^=1; return hexlify(patch);
  }
  for (const i of {audit:[96,392,496],moonshot:[0,96,200],control:[0]}[mode]) {
    const changedPub=changed(expectedPub,i);
    await assert.rejects(wrapped.verify.staticCall(changedPub,f.proofBytes));
    await assert.rejects(verifier.verifySnarkProof.staticCall(vk,leafRoot,changedPub,f.proofBytes));
  }
  await assert.rejects(wrapped.verify.staticCall(expectedPub,changed(f.proofBytes,0)));
  const data=wrapped.interface.encodeFunctionData('verify',[expectedPub,f.proofBytes]);
  const receipt=await (await signer.sendTransaction({to:await wrapped.getAddress(),data})).wait();
  assert.equal(receipt.status,1);
  console.log(JSON.stringify({mode,localChainId:8453,rawProofBytes:6752,publicValuesBytes:512,wrapperTransactionGas:Number(receipt.gasUsed),proofTamper:'rejected',journalTamper:'rejected'}));
}
main().catch(e=>{console.error(e);process.exitCode=1;});
