import assert from 'node:assert/strict';
import { readFileSync, realpathSync } from 'node:fs';
import { dirname, resolve, sep } from 'node:path';
import { id } from 'ethers';
import { PIN, upstream } from './upstream.mjs';

const fp = await upstream('packages/fingerprints/src/index.ts');
const { scoreQuestionBatch } = await upstream('apps/cli/src/verifier/question-scoring.ts');
const { sellerSignatureProblem } = await upstream('apps/cli/src/verifier/seller-signature.ts');
const { decodeHttpRequest, decodeHttpResponse } = await upstream('packages/protocol/src/request-codec.ts');
const norm = (text) => text.toLowerCase().replace(/^0x/,'');
const read = (path) => JSON.parse(readFileSync(path,'utf8'));

export function replay(dir, hash, agent) {
  assert.match(hash,/^(?:0x)?[a-fA-F0-9]{64}$/,'expected an independently pinned on-chain evidence hash');
  const root = realpathSync(dir);
  const pathIn = (from, target) => {
    const path = realpathSync(resolve(from,target));
    assert(path.startsWith(root+sep),'evidence file is outside the fixture');
    return path;
  };
  const publication = read(pathIn(root,'publication.json'));
  assert.equal(publication.kind,'antseed-verifier-ipfs-publication');
  const modelPath = pathIn(root,publication.evidencePath);
  const model = read(modelPath);
  assert.equal(model.version,1);
  assert.equal(model.kind,'antseed-verifier-model-audit-evidence');
  const commitment = fp.canonicalHashBytes32(model);
  assert.equal(norm(commitment),norm(hash),'model evidence hash differs from the chain pin');
  assert.equal(norm(commitment),norm(publication.evidenceHash),'publication hash differs');
  assert.equal(id(model.model.trim().toLowerCase()),model.modelHash,'model hash differs');
  const rows = model.results.filter((row) => agent === undefined || row.agentId === agent);
  assert.equal(rows.length,1,'choose an explicit seller agent ID for a single service');
  const row = rows[0];
  assert.equal(id(row.service.trim().toLowerCase()),row.serviceHash,'service hash differs');
  assert(!row.extension && !row.extension2 && !row.questionsClosed,'unsupported multi-look or closed close call');
  const seller = read(pathIn(dirname(modelPath),row.audit.evidencePath));
  assert.equal(seller.version,1);
  assert.equal(seller.kind,'antseed-buyer-proxy-kbf-audit');
  assert.equal(norm(fp.canonicalHashBytes32(seller)),norm(row.audit.evidenceHash),'seller evidence hash differs');
  assert.equal(seller.target.agentId,row.agentId);
  assert.equal(norm(seller.target.peerId),norm(row.peerId));
  assert.equal(seller.target.service,row.service);
  assert.equal(seller.reference.referenceId,row.referenceId);
  assert.equal(id(seller.reference.referenceModel.trim().toLowerCase()),model.modelHash);
  assert(model.references.some((ref)=>ref.referenceId===row.referenceId),'reference absent from manifest');

  const probes = new Map(seller.reference.probes.map(p=>[p.id,p]));
  assert.equal(probes.size,seller.reference.probes.length,'duplicate probes in reference');
  const answers = new Map(), matches = new Map();
  let authenticated = 0, failed = 0, unauthenticated = 0;
  for (const x of seller.exchanges) {
    assert(['succeeded','failed'].includes(x.status),'unsupported batch status');
    const batch = x.probeIds.map(p=>{
      assert(probes.has(p),'batch names an unknown probe');
      assert(!answers.has(p),'duplicate probe across batches');
      answers.set(p,null);
      return probes.get(p);
    });
    assert.equal(x.matches.length,batch.length);
    assert.equal(x.answers.length,batch.length);
    if (x.status === 'failed') {
      assert(x.matches.every(m=>m===null),'a failed request cannot score');
      failed++;
      continue;
    }
    const auth = x.responseAuth;
    if (auth.status !== 'verified') { unauthenticated++; continue; }
    assert.equal(sellerSignatureProblem(auth),null,'invalid seller ResponseAuth');
    assert.equal(norm(auth.record.sellerPeerId),norm(row.peerId),'authentication is for another seller');
    assert.equal(auth.record.advertisedService.toLowerCase(),row.service.toLowerCase(),'authentication is for another service');
    assert.equal(auth.requestId,auth.record.requestId,"exchange ResponseAuth request ID differs");
    assert(x.requestIds.includes(auth.record.requestId),'authenticated request not part of this batch');
    const request = decodeHttpRequest(Buffer.from(auth.signedPreimages.requestBase64,'base64'));
    const response = decodeHttpResponse(Buffer.from(auth.signedPreimages.responseBase64,'base64'));
    assert.equal(request.requestId,auth.record.requestId,'signed request ID differs');
    assert.equal(response.requestId,auth.record.requestId,'signed response request ID differs');
    assert.equal(response.statusCode,auth.record.statusCode,'signed response status differs');
    assert.equal(request.method,"POST","unsupported signed request method");
    assert.equal(request.path,"/v1/chat/completions","unsupported signed request API");
    assert.equal(seller.sellerThinking?.rule,"audit-thinking-table-v1","unsupported thinking rule");
    assert(!x.omittedSamplingFields?.length && !x.omittedThinkingSuppression,"unsupported adjusted request");
    const strategy = fp.thinkingStrategyRequest(seller.sellerThinking.strategy);
    assert(!strategy.assistantPrefill,"unsupported signed assistant prefill");
    const expectedRequest = {
      ...fp.buildKbfChatRequestBody(row.service,batch,{maxTokens:seller.sellerThinking.maxTokens,variantId:x.promptVariantId}),
      ...strategy.overrides,temperature:seller.reference.queryProfile.auditTemperature,stream:false,
    };
    assert.deepEqual(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(request.body)),expectedRequest,"signed request differs from expected question batch");
    const scored = scoreQuestionBatch(response.body,batch);
    assert.deepEqual(scored.answers,x.answers,'recorded answers differ from signed bytes');
    assert.deepEqual(scored.matches,x.matches,'recorded scores differ from signed bytes');
    for (const [i,p] of x.probeIds.entries()) {
      answers.set(p,scored.answers[i]);
      matches.set(p,scored.matches[i]);
    }
    authenticated++;
  }
  const targetMatchVector = seller.reference.probes.map(p=>matches.get(p.id) ?? null);
  const stats = fp.kbfAuditBaseline(seller.reference,seller.reference.probes.map(p=>p.id));
  const coverageId = seller.result.coverageRule;
  const coverageRule = coverageId === undefined ? undefined : fp.kbfCoverageRuleById(coverageId);
  assert(coverageId === undefined || coverageRule,'unknown KBF coverage rule');
  const computed = fp.computeKbfVerdict({
    selfHamming:stats.hamming,selfTotal:stats.total,targetMatchVector,
    ...fp.KBF_AUDIT_VERIFY_OPTIONS,coverageRule,
  });
  const unfinished = seller.result.unfinished;
  const backedSkip = unfinished && seller.exchanges.some(x=>x.batchIndex===unfinished.batchIndex &&
    x.status==='failed' && x.matches.every(m=>m===null) &&
    typeof x.outcomeReason?.summary==='string' && x.outcomeReason.summary===unfinished.reason);
  const verdict = !unauthenticated && !backedSkip && computed.verdict!=='UNKNOWN' ? computed.verdict : 'UNDETERMINED';
  assert.equal(verdict,seller.result.verdict,'replayed first-look questions verdict differs');
  if (!unauthenticated) {
    assert.deepEqual(targetMatchVector,seller.result.matchVector,'recorded full vector differs');
    assert.equal(fp.canonicalHash(targetMatchVector),row.matchVectorHash,'recorded verdict-vector hash differs');
    assert.deepEqual({...computed.stats,selfCoverage:stats.coverage},seller.result.stats,'recorded statistics differ');
    assert.deepEqual(seller.result.stats,row.stats,'model publication statistics differ');
  }
  if (row.decisionRule !== undefined) {
    const rule = fp.kbfExtensionRuleById(row.decisionRule);
    assert(rule,'unknown KBF extension rule');
    assert(unauthenticated || seller.result.outcomeReason?.code==='request_profile_incompatible' ||
      fp.classifyKbfFirstLook(computed.stats,{rule})==='clear','unsupported pending close call');
  }
  assert.equal(verdict,row.questionsVerdict ?? row.verdict,'published questions verdict differs');
  assert.deepEqual(seller.confirming ?? null,row.confirming ?? null,'published confirmation context differs');
  const confirmedOnKbf = seller.tests === 'all-tests-v1' && seller.confirming?.checks.length === 1
    && seller.confirming.checks[0] === 'kbf' && verdict === 'SAME';
  const replayedCompositeVerdict = confirmedOnKbf ? 'SAME' : null;
  if (replayedCompositeVerdict !== null) {
    assert.equal(row.verdict,replayedCompositeVerdict,'published confirmation verdict differs');
  }
  return {
    schema:'antseed-kbf-questions-replay-v1',upstream:PIN,epoch:model.epoch,
    seller:row.agentId,peerId:row.peerId,service:row.service,serviceHash:row.serviceHash,
    model:model.model,modelHash:model.modelHash,publicationHash:commitment,sellerEvidenceHash:row.audit.evidenceHash,
    referenceId:row.referenceId,coverageRule:coverageId ?? null,decisionRule:row.decisionRule ?? null,
    questionsVerdict:verdict,replayedCompositeVerdict,publishedCompositeVerdict:row.verdict,stats:{...computed.stats,selfCoverage:stats.coverage},
    probes:seller.reference.probes.map(p=>({answer:answers.get(p.id)??null,consensus:p.consensus,tolerance:p.tolerance,range:p.range??null})),
    batchCounts:{total:seller.exchanges.length,authenticated,failed,unauthenticated},
    scope:'KBF question scoring and seller ResponseAuth checked natively; signed Chat Completions requests reconstructed for the supported fixture; additional checks and reference endpoint provenance not independently replayed',
  };
}

if (process.argv[1]?.endsWith('/replay.mjs')) {
  try { console.log(JSON.stringify(replay(...process.argv.slice(2)),null,2)); }
  catch (error) { console.error(error.message); process.exitCode=1; }
}
