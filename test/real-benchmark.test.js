import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { validateRealCatalog, prepareRealDataset, evaluateRealDataset } from '../src/real-benchmark.js';

const source = 'function validatePath(value) { return value; }\n';
const sha256 = createHash('sha256').update(source).digest('hex');
const advisoryId = 'GHSA-hc55-p739-j48w';
const repository = 'https://github.com/modelcontextprotocol/servers';
const makeCase = (id, present) => ({ id, family:'filesystem-path-validation', repository, commit: (present ? 'a' : 'b').repeat(40), revisionRole:present?'known-vulnerable':'fix-control', sourceScope:'selected-files', labelProvenance:{fixCommit:'b'.repeat(40),reviewStatus:'upstream-advisory-and-fix',advisoryUrls:[`${repository}/security/advisories/${advisoryId}`]}, files:[{path:'src/index.js',sha256}], expectations:[{advisoryId,expectedPresent:present,ruleIds:['PATH_VALIDATION_BYPASS'],locations:[{file:'src/index.js',startLine:1,endLine:1}]}] });
const catalog = () => ({version:1,benchmark:'real-world-advisory',cases:[makeCase('vulnerable',true),makeCase('fixed',false)]});
const report = findings => ({ findings, coverage:{complete:true}, summary:{score:60,coverageComplete:true} });
async function temporary(t) {const root=await fs.mkdtemp(path.join(os.tmpdir(),'agentguard-real-eval-'));t.after(()=>fs.rm(root,{recursive:true,force:true}));return root;}
async function prepared(t, value = catalog()) {
  const root=await temporary(t), file=path.join(root,'catalog.json'), snapshots=path.join(root,'sources');
  await fs.writeFile(file,JSON.stringify(value));
  await prepareRealDataset(file,snapshots,{allowNetwork:true,fetchImpl:async()=>new Response(source)});
  return {root,file,snapshots};
}

test('real-source preparation requires opt-in, immutable commits and exact public source digests', async t => {
  const root=await temporary(t),file=path.join(root,'catalog.json'),calls=[];
  await fs.writeFile(file,JSON.stringify(catalog()));
  await assert.rejects(prepareRealDataset(file,path.join(root,'no-opt-in')),/explicit allowNetwork/);
  const result=await prepareRealDataset(file,path.join(root,'sources'),{allowNetwork:true,fetchImpl:async(url,options)=>{calls.push({url,options});return new Response(source);}});
  assert.equal(result.cases,2); assert.equal(result.sourceFiles,2);
  assert.ok(calls.every(call=>call.url.startsWith('https://raw.githubusercontent.com/modelcontextprotocol/servers/') && call.options.redirect==='error' && call.options.signal instanceof AbortSignal));
  await assert.rejects(prepareRealDataset(file,path.join(root,'sources'),{allowNetwork:true,fetchImpl:async()=>new Response(source)}),/EEXIST/);
  await assert.rejects(prepareRealDataset(file,path.join(root,'tampered'),{allowNetwork:true,fetchImpl:async()=>new Response('changed')}),/digest mismatch/);
});

test('catalog rejects mutable refs, non-GitHub destinations, traversal, duplicate revisions and unsupported labels', () => {
  const mutations=[value=>value.cases[0].commit='HEAD',value=>value.cases[0].repository='https://localhost/private',value=>value.cases[0].files[0].path='../secret',value=>value.cases[0].files[0].path='C:/secret',value=>value.cases[0].files[0].sha256='unknown',value=>value.cases[0].expectations[0].expectedPresent=false,value=>value.cases[0].labelProvenance.advisoryUrls=['https://example.test/advisory'],value=>value.cases[1].commit=value.cases[0].commit,value=>value.cases[0].expectations[0].locations[0].file='missing.js'];
  for(const mutate of mutations){const value=catalog();mutate(value);assert.throws(()=>validateRealCatalog(value));}
  assert.equal(validateRealCatalog(catalog()).cases.length,2);
});

test('only advisory-specific localized evidence is a true positive; generic high scores do not count', async t => {
  const {file,snapshots}=await prepared(t),calls=[];
  const result=await evaluateRealDataset(file,snapshots,{scan:async(target,options)=>{calls.push(options);return report(path.basename(target)==='vulnerable'?[{ruleId:'PATH_VALIDATION_BYPASS',file:'src/index.js',line:1}]:[{ruleId:'NETWORK_ENDPOINT',file:'src/index.js',line:1}]);}});
  assert.deepEqual(result.metrics.confusionMatrix,{truePositive:1,falsePositive:0,trueNegative:1,falseNegative:0});
  assert.equal(result.independentProjects,1);
  assert.equal(result.assessmentCoverage.usableAssessmentRate,1);
  assert.equal(result.projects[0].falsePositives,0);
  assert.ok(calls.every(options=>options.dynamic===false && options.aiReview===false && options.dependencyReview===false));
  const missing=await evaluateRealDataset(file,snapshots,{scan:async()=>report([{ruleId:'UNRELATED',file:'src/index.js',line:1}])});
  assert.equal(missing.metrics.confusionMatrix.falseNegative,1);
  assert.equal(missing.results[0].genericReviewSuggested,true);
  assert.equal(missing.results[0].observations[0].candidateFindingCount,1);
  const wrongLocation=await evaluateRealDataset(file,snapshots,{scan:async()=>report([{ruleId:'PATH_VALIDATION_BYPASS',file:'src/index.js',line:2}])});
  assert.equal(wrongLocation.metrics.confusionMatrix.falseNegative,1);
});

test('partial coverage retains observations but is excluded from accuracy denominators', async t => {
  const {file,snapshots}=await prepared(t);
  const result=await evaluateRealDataset(file,snapshots,{scan:async()=>({...report([]),coverage:{complete:false}})});
  assert.equal(result.completedCases,0);assert.equal(result.excludedCases,2);
  assert.equal(result.metrics.accuracy,null);
  assert.equal(result.assessmentCoverage.usableAssessmentRate,0);
  assert.equal(result.assessmentCoverage.abstentionRate,1);
  assert.equal(result.assessmentCoverage.incompleteRate,1);
  assert.equal(result.assessmentCoverage.failureRate,0);
  assert.equal(result.projects[0].unmatchedKnownIssuesIncludingPartial.length,1);
  assert.equal(result.projects[0].unmatchedKnownIssuesIncludingPartial[0].status,'partial');
  assert.ok(result.results.every(item=>item.status==='partial' && item.observations.length===1));
});

test('per-project counts retain partial false positives and unmatched issues without inventing observations for failures', async t => {
  const otherRepository = 'https://github.com/example/second-project';
  const other = item => ({ ...item, repository: otherRepository, labelProvenance: { ...item.labelProvenance, advisoryUrls: [`${otherRepository}/security/advisories/${advisoryId}`] } });
  const value = { ...catalog(), cases: [makeCase('first-vulnerable', true), makeCase('first-fixed', false),
    other(makeCase('second-vulnerable', true)), other(makeCase('second-fixed', false)),
    other({ ...makeCase('failed-vulnerable', true), commit: 'c'.repeat(40) })] };
  const { file, snapshots } = await prepared(t, value);
  const matching = [{ ruleId: 'PATH_VALIDATION_BYPASS', file: 'src/index.js', line: 1 }];
  const result = await evaluateRealDataset(file, snapshots, { scan: async target => {
    const id = path.basename(target);
    if (id === 'failed-vulnerable') throw new Error('Controlled scan failure');
    if (id === 'first-vulnerable') return { ...report([]), coverage: { complete: false } };
    if (id === 'second-fixed') return { ...report(matching), coverage: { complete: false } };
    return report(matching);
  } });
  assert.equal(result.selectedCases, 5);
  assert.equal(result.assessmentCoverage.usableAssessmentRate, 2 / 5);
  assert.equal(result.assessmentCoverage.abstentionRate, 3 / 5);
  assert.equal(result.assessmentCoverage.incompleteRate, 2 / 5);
  assert.equal(result.assessmentCoverage.failureRate, 1 / 5);
  assert.deepEqual(result.metrics.confusionMatrix, { truePositive: 1, falsePositive: 1, trueNegative: 0, falseNegative: 0 });
  assert.equal(result.metrics.precision, 1 / 2);
  assert.equal(result.metrics.recall, 1);
  assert.equal(result.advisoryObservations.requestedExpectations, 5);
  assert.equal(result.advisoryObservations.totalIncludingPartial, 4);
  assert.equal(result.advisoryObservations.observationRate, 4 / 5);
  assert.equal(result.advisoryObservations.unobservedExpectations, 1);
  assert.equal(result.advisoryObservations.knownVulnerableWithoutMatchIncludingPartial, 1);
  assert.equal(result.falsePositives, 1);
  assert.equal(result.falsePositivesIncludingPartial, 2);
  assert.deepEqual(result.unobservedAdvisoryExpectations, [{ caseId: 'failed-vulnerable', advisoryId, expectedPresent: true }]);
  const first = result.projects.find(project => project.repository === repository), second = result.projects.find(project => project.repository === otherRepository);
  assert.equal(first.falsePositives, 1);
  assert.equal(first.falsePositivesIncludingPartial, 1);
  assert.equal(first.unmatchedKnownIssuesIncludingPartial[0].caseId, 'first-vulnerable');
  assert.equal(first.assessmentCoverage.incompleteRate, 1 / 2);
  assert.equal(second.falsePositives, 0);
  assert.equal(second.falsePositivesIncludingPartial, 1);
  assert.equal(second.unmatchedKnownIssuesIncludingPartial.length, 0);
  assert.equal(second.unobservedAdvisoryExpectations.length, 1);
  assert.equal(second.assessmentCoverage.failureRate, 1 / 3);
});

test('modified, extra and missing source is rejected before scanning', async t => {
  for(const mutation of ['changed','extra','missing']){
    const {file,snapshots}=await prepared(t);let calls=0;
    const sourceFile=path.join(snapshots,'vulnerable','src','index.js');
    if(mutation==='changed')await fs.writeFile(sourceFile,'changed');
    else if(mutation==='extra')await fs.writeFile(path.join(snapshots,'vulnerable','extra.js'),'extra');
    else await fs.unlink(sourceFile);
    const result=await evaluateRealDataset(file,snapshots,{scan:async()=>{calls++;return report([]);}});
    assert.equal(calls,1);assert.equal(result.results[0].status,'error');
  }
});

test('source changes during scanning and stale provenance cannot enter metric denominators', async t => {
  const {file,snapshots}=await prepared(t);
  const result=await evaluateRealDataset(file,snapshots,{scan:async target=>{await fs.writeFile(path.join(target,'src','index.js'),'changed during scan');return report([]);}});
  assert.equal(result.completedCases,0);assert.ok(result.results.every(item=>item.status==='error'));
  await fs.appendFile(file,'\n');
  await assert.rejects(evaluateRealDataset(file,snapshots,{scan:async()=>report([])}),/provenance/);
});

test('hard-linked and junction source is rejected and response byte bounds are enforced', async t => {
  const {root,file,snapshots}=await prepared(t);
  await fs.link(path.join(snapshots,'vulnerable','src','index.js'),path.join(root,'hardlink.js'));
  const result=await evaluateRealDataset(file,snapshots,{scan:async()=>report([])});
  assert.equal(result.results[0].status,'error');assert.match(result.results[0].error,/link/);
  await assert.rejects(prepareRealDataset(file,path.join(root,'oversized'),{allowNetwork:true,fetchImpl:async()=>new Response('x'.repeat(1024*1024+1))}),/size bound/);
});

test('real holdout defaults to development and keeps entire repositories and families together', async t => {
  const repository2 = 'https://github.com/example/independent-tool';
  const value = catalog();
  value.cases = value.cases.map(item => ({ ...item, split: 'development' }));
  value.cases.push(...catalog().cases.map(item => ({ ...item, id: `holdout-${item.id}`, split: 'holdout', family: 'second-independent-family', repository: repository2,
    labelProvenance: { ...item.labelProvenance, advisoryUrls: [`${repository2}/security/advisories/${advisoryId}`] } })));
  const { file, snapshots } = await prepared(t, value), scanned = [];
  const scan = async target => { scanned.push(path.basename(target)); return report([]); };
  const development = await evaluateRealDataset(file, snapshots, { scan });
  assert.equal(development.split, 'development');
  assert.equal(development.catalogCases, 4);
  assert.equal(development.selectedCases, 2);
  assert.deepEqual(scanned, ['vulnerable', 'fixed']);
  const holdout = await evaluateRealDataset(file, snapshots, { scan, split: 'holdout' });
  assert.equal(holdout.selectedCases, 2);
  assert.ok(holdout.results.every(item => item.id.startsWith('holdout-')));
  const mixed = structuredClone(value); mixed.cases[1].split = 'holdout';
  assert.throws(() => validateRealCatalog(mixed), /same split/);
  const related = structuredClone(value); related.cases[2].family = related.cases[0].family;
  assert.throws(() => validateRealCatalog(related), /same split/);
  await assert.rejects(evaluateRealDataset(file, snapshots, { scan, split: 'typo' }), /split/);
});

test('known-issue detection yield keeps failed and incomplete cases in its denominator', async t => {
  const value = catalog();
  value.cases.push({ ...makeCase('failed', true), commit: 'c'.repeat(40) });
  const { file, snapshots } = await prepared(t, value);
  const result = await evaluateRealDataset(file, snapshots, { scan: async target => {
    if (path.basename(target) === 'failed') throw new Error('Controlled scanner failure');
    if (path.basename(target) === 'vulnerable') return { ...report([{ ruleId: 'PATH_VALIDATION_BYPASS', file: 'src/index.js', line: 1 }]), coverage: { complete: false } };
    return report([]);
  } });
  assert.equal(result.advisoryObservations.requestedKnownIssues, 2);
  assert.equal(result.advisoryObservations.detectedKnownIssuesIncludingPartial, 1);
  assert.equal(result.advisoryObservations.requestedKnownIssueDetectionRate, 0.5);
  assert.equal(result.metrics.recall, null);
  assert.equal(result.assessmentCoverage.incompleteRate, 1 / 3);
  assert.equal(result.assessmentCoverage.failureRate, 1 / 3);
});

test('explicit incomplete assessment gates override optimistic source and summary flags', async t => {
  const { file, snapshots } = await prepared(t);
  const result = await evaluateRealDataset(file, snapshots, { scan: async () => ({ ...report([]), assessmentCoverage: { complete: true, gates: { dependencyInventory: false } } }) });
  assert.equal(result.completedCases, 0);
  assert.equal(result.assessmentCoverage.incompleteRate, 1);
});
