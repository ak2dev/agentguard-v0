import test from 'node:test';
import assert from 'node:assert/strict';
import { assessSecurity, PROFILE, PROFILE_HASH } from '../src/scoring-model.js';
import { scoreFindings } from '../src/risk.js';
import { wilson, digest } from '../src/scoring-evidence.js';
import { input, finding, envelope, assertion } from './fixtures/scoring.js';
import { compareReports } from '../src/risk-diff.js';
test('clean checks earn analysis maturity, never proof of security',()=>{
  const r=assessSecurity(input());assert.equal(r.score,50);assert.equal(r.scanCoverage.percent,100);assert.equal(r.evidenceStrength.percent,0);
  assert.equal(r.calibration.assessmentConfidencePercent,null);assert.equal(r.perfectScoreEligible,false);assert.equal(scoreFindings([]).score,0);assert.equal(scoreFindings([]).risk,'Unassessed');
});
test('100 requires all obligations and qualified signed evidence',()=>{
  const r=assessSecurity(input({attested:true}));assert.equal(r.score,100);assert.equal(r.perfectScoreEligible,true);assert.equal(r.ledger.length,48);
  assert.ok(r.ledger.every(row=>row.credited));assert.equal(r.evidenceStrength.percent,100);assert.equal(r.methodology.profileHash,PROFILE_HASH);assert.match(r.methodology.implementationHash,/^[a-f0-9]{64}$/);
});
for(const [certainty,confidence,extra,caps] of [
  ['demonstrated','high',{evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}},[99,75,50,25]],
  ['substantiated','high',{},[99,99,75,50]],['indicator','low',{},[99,99,99,75]],
])test(`${certainty}: severity gates are monotone`,()=>{
  const scores=['low','medium','high','critical'].map((severity,i)=>{const r=assessSecurity(input({attested:true,findings:[finding({severity,confidence,...extra})]}));assert.equal(r.explanation.riskCeiling,caps[i]);assert.ok(r.score<=caps[i]);return r.score;});
  assert.ok(scores.every((score,i)=>i===0||score<=scores[i-1]));
});
test('confirmed harm outweighs weak suspicion; observation alone does not prove harm',()=>{
  const score=extra=>assessSecurity(input({attested:true,findings:[finding({severity:'critical',...extra})]})).score;
  assert.equal(score({confidence:'low'}),75);assert.equal(score({evidence_kind:'observed'}),50);assert.equal(score({evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}}),25);
});
for(const status of ['not_executed','failed','partial','unsupported'])test(`${status} withholds analysis credit visibly`,()=>{
  const data=input({attested:true});data.runs.find(row=>row.name==='gitleaks').status=status;const r=assessSecurity(data);
  assert.ok(r.score<100);assert.ok(r.scanCoverage.percent<100);assert.equal(r.scanCoverage.requirements.find(row=>row.alternatives.includes('gitleaks')).status,status);assert.equal(r.ledger.find(row=>row.id==='secrets.analysis').credited,false);
});
test('check padding and harmless repository size cannot compensate for critical risk',()=>{
  const small=input({attested:true,findings:[finding({severity:'critical'})]}),large=structuredClone(small);large.scope.fileCount=100000;
  large.findings.push(...Array.from({length:500},(_,line)=>finding({severity:'info',ruleId:'HARMLESS',line:line+1})));
  large.runs.push(...Array.from({length:40},(_,i)=>({name:'harmless-'+i,status:'completed',version:'1',ruleVersion:'1',provenanceVerified:true})));
  assert.equal(assessSecurity(small).score,assessSecurity(large).score);
  assert.equal(assessSecurity(input({attested:true,scope:{complete:true,fileCount:1}})).score,assessSecurity(input({attested:true,scope:{complete:true,fileCount:100000}})).score);
});
test('multiple risk domains contradict multiple obligations; repeated alerts do not multiply penalties',()=>{
  const one=assessSecurity(input({attested:true,findings:[finding({severity:'low'})]}));
  const many=assessSecurity(input({attested:true,findings:PROFILE.domains.map(row=>finding({category:row.id,severity:'low',ruleId:row.id}))}));
  assert.ok(many.score<one.score);assert.equal(many.score,50);
  assert.equal(assessSecurity(input({attested:true,findings:Array(1000).fill(finding({severity:'low'}))})).score,one.score);
});
test('exact location mechanisms correlate; independent locations stay distinct',()=>{
  const data=input({attested:true,findings:[finding(),finding({ruleId:'B602',source:'bandit',analyzer:'bandit'})]});assert.equal(assessSecurity(data).contributions.length,1);
  data.findings[1].line++;assert.equal(assessSecurity(data).contributions.length,2);
});
test('advisory aliases merge only the same installed component version',()=>{
  const context={package:{name:'Example_Pkg',version:'1.0',ecosystem:'PyPI'},aliases:['CVE-2026-12345','GHSA-abcd-1234-abcd']};
  const rows=[finding({category:'dependencies',ruleId:'OSV',risk_context:context}),finding({category:'dependencies',ruleId:'CVE-2026-12345',analyzer:'trivy',risk_context:{...context,package:{...context.package,name:'example-pkg'}}})];
  assert.equal(assessSecurity(input({findings:rows})).contributions.length,1);rows[1].risk_context.package.version='2.0';assert.equal(assessSecurity(input({findings:rows})).contributions.length,2);
});
test('conflicting evidence cannot combine weak critical impact with confirmed low impact',()=>{
  const rows=[finding({severity:'critical',confidence:'low'}),finding({severity:'low',evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}})];
  const r=assessSecurity(input({attested:true,findings:rows}));assert.equal(r.explanation.riskCeiling,75);assert.ok(r.ledger.some(row=>row.status==='contradicted'));
});
test('LLM advice cannot change scores or erase detector evidence',()=>{
  const data=input({attested:true,findings:[finding()]}),before=assessSecurity(data);data.findings.push(finding({source:'ai',severity:'critical'}));assert.equal(assessSecurity(data).score,before.score);
  assert.equal(assessSecurity(input({attested:true,findings:[finding({source:'llm',analyzer:'llm',severity:'critical'})]})).score,100);
});
test('unverified imports cannot claim confirmed exploitation',()=>{
  const r=assessSecurity(input({attested:true,findings:[finding({source:'external',severity:'critical',evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true,known_exploited:true,aliases:['CVE-2026-12345']}})]}));
  assert.equal(r.explanation.riskCeiling,75);assert.equal(r.contributions[0].certainty,'indicator');
});
test('known exploitation gates priority; unknown exposure and low EPSS never discount risk',()=>{
  const context={known_exploited:true,aliases:['CVE-2026-12345'],epss:{score:0.01,date:'2026-09-25',cve:'CVE-2026-12345'}};
  const r=assessSecurity(input({attested:true,findings:[finding({risk_context:context})]}));assert.equal(r.score,50);assert.equal(r.contributions[0].members[0].context.likelihood,'not estimated for this project');
  assert.equal(assessSecurity(input({attested:true,findings:[finding({risk_context:{exposure:'verified-contained'}})]})).score,75);
});
for(const category of ['permissions','prompt-injection','mcp','execution','purpose-mismatch','network','supply-chain'])test(`${category} critical behavior cannot be offset`,()=>{
  const r=assessSecurity(input({attested:true,findings:[finding({category,severity:'critical',evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}})]}));assert.equal(r.score,25);assert.ok(r.ledger.some(row=>row.status==='contradicted'));
});
test('all points, caps and rounding reconcile exactly',()=>{
  const data=input({attested:true});data.runs.find(row=>row.name==='gitleaks').status='partial';data.findings=[finding()];const r=assessSecurity(data),e=r.explanation;
  assert.equal(e.evidenceScore,100*r.ledger.filter(row=>row.credited).length/48);assert.equal(e.evidenceScore-e.gateDeduction-e.roundingDeduction,r.score);assert.equal(e.verifiedObligations+e.withheldObligations,48);
});
test('immutable model and deterministic output under permutation',()=>{
  assert.throws(()=>{PROFILE.version='bad';});const data=input({attested:true,findings:[finding(),finding({line:20,category:'network'})]});const expected=assessSecurity(data),other=structuredClone(data);other.findings.reverse();other.runs.reverse();assert.deepEqual(assessSecurity(other),expected);assert.deepEqual(assessSecurity(data),expected);
});
for(const override of [{artifactHash:digest('other')},{policyHash:digest('other')},{profileHash:digest('other')},{boundary:'other-host'},{expiresAt:'2026-09-25T00:30:00Z'},{issuedAt:'2026-09-26T00:00:00Z'},{issuedAt:'2026-09-20T00:00:00Z'}])test(`invalid binding: ${JSON.stringify(override)}`,()=>{
  const data=input();data.envelopes=[envelope(data,[assertion('secrets','controls')],override)];const r=assessSecurity(data);assert.equal(r.evidence.rejected.length,1);assert.equal(r.score,50);
});
test('forgery and unauthorized signer roles cannot earn points',()=>{
  const data=input({attested:true});data.envelopes[0].payload.assertions[0].domain='network';assert.equal(assessSecurity(data).score,50);
  const valid=input({attested:true});valid.keys={test:{...valid.keys.test,roles:[]}};assert.equal(assessSecurity(valid).score,50);
});
test('a tiny perfect benchmark is insufficient qualification',()=>{
  const data=input(),claim=assertion('secrets','validation');claim.qualification={...claim.qualification,positives:1,truePositives:1,negatives:1};data.envelopes=[envelope(data,[claim])];assert.equal(assessSecurity(data).evidence.rejected.length,1);assert.ok(wilson(100,100).lower>.95);assert.ok(wilson(0,100).upper<.05);assert.equal(wilson(-1,4),null);
});
test('signed external verification fills absent checks but cannot hide failures',()=>{
  const data=input({attested:true});data.runs=data.runs.filter(row=>row.name!=='host-controls');assert.ok(assessSecurity(data).score<100);data.envelopes.push(envelope(data,[assertion('governance','analysis')]));assert.equal(assessSecurity(data).score,100);data.runs.push({name:'host-controls',status:'failed'});assert.ok(assessSecurity(data).score<100);
});
test('inapplicability needs a signed absence proof; denominator stays fixed',()=>{
  const data=input({attested:true});data.runs.find(row=>row.name==='cisco-mcp').status='unsupported';const claim=assertion('mcp','analysis');claim.checks=[{name:'cisco-mcp',status:'not_applicable',version:'1',ruleVersion:'1',evidenceHash:digest('absence'),absenceVerified:true,reason:'Independent verification found no MCP configuration, catalog, implementation or host grant.'}];data.envelopes.push(envelope(data,[claim]));assert.equal(assessSecurity(data).score,100);assert.equal(assessSecurity(data).ledger.length,48);
});
test('completed duplicates cannot hide failed checks; invalid inputs fail closed',()=>{
  const data=input({attested:true});data.runs.push({name:'gitleaks',status:'failed'});assert.ok(assessSecurity(data).score<100);assert.throws(()=>assessSecurity(input({findings:[finding({severity:'supercritical'})]})));assert.throws(()=>assessSecurity(input({runs:[{name:'x',status:'safe'}]})));assert.equal(assessSecurity(input({attested:true,scope:{complete:false}})).score,0);
});
test('persisted scoring input reproduces the exact score, evidence and input identity',()=>{
  const r=assessSecurity(input({attested:true,findings:[finding()]}));assert.deepEqual(assessSecurity(JSON.parse(JSON.stringify(r.replay))),r);
});
test('requested extra failures prevent perfection even when every mandatory check ran',()=>{
  const data=input({attested:true});data.runs.push({name:'additional-security-check',status:'failed'});const r=assessSecurity(data);assert.equal(r.score,99);assert.equal(r.explanation.administrativeGates[0].id,'incomplete-requested-checks');
});
test('deployment evidence cannot be replayed onto a different host',()=>{
  const data=input({attested:true});data.deploymentHash=digest('other deployment');const r=assessSecurity(data);assert.equal(r.score,50);assert.match(r.evidence.rejected[0].reason,/Deployment/);
});
test('private signing material and unknown scoring configuration are rejected before persistence',()=>{
  const data=input({attested:true});data.keys={test:{...data.keys.test,privateKey:'must never persist'}};assert.throws(()=>assessSecurity(data),/public assurance registry/);
  assert.throws(()=>assessSecurity({...input(),weights:{critical:0}}),/Unknown scoring input/);
});
test('CVSS supports conservative severity escalation but invalid observations cannot invent impact',()=>{
  const calculate=cvss=>assessSecurity(input({attested:true,findings:[finding({severity:'low',risk_context:{cvss}})]}));
  assert.equal(calculate({version:'4.0',score:9.5,vector:'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'}).score,50);
  assert.equal(calculate({version:'4.0',score:11,vector:'CVSS:4.0/AV:N'}).highestFindingSeverity,'low');
  assert.equal(calculate({version:'3.1',score:9.5,vector:'CVSS:4.0/AV:N'}).highestFindingSeverity,'low');
});
test('each retained EPSS observation is dated and bound to the CVE alias',()=>{
  const calculate=epss=>assessSecurity(input({findings:[finding({risk_context:{aliases:['CVE-2026-12345'],epss}})]})).contributions[0].members[0].context.epss;
  assert.equal(calculate({score:.5,date:'2026-09-25',cve:'CVE-2026-99999'}),null);
  assert.equal(calculate({score:2,date:'2026-09-25',cve:'CVE-2026-12345'}),null);
  assert.equal(calculate({score:.5,date:'invalid',cve:'CVE-2026-12345'}),null);
});
test('claimed completion with missing scanner provenance is unverified, not completed coverage',()=>{
  const data=input({attested:true});data.runs.find(row=>row.name==='gitleaks').version='unknown';const r=assessSecurity(data);assert.equal(r.scanCoverage.requirements.find(row=>row.alternatives.includes('gitleaks')).status,'unverified');assert.ok(r.score<100);
});
test('successful analysis that found risk is never labelled evidence of pattern absence',()=>{
  const r=assessSecurity(input({findings:[finding()]}));assert.equal(r.ledger.find(row=>row.id==='execution.analysis').evidenceKind,'completed_analysis_with_findings');assert.equal(r.ledger.find(row=>row.id==='network.analysis').evidenceKind,'absence_of_detected_patterns');
});
test('historical opposite-direction scores cannot produce a misleading numerical change',()=>{
  const before={summary:{score:80,scoringVersion:'1.3'},findings:[],metadata:{},manifest:{}};
  const after={...before,summary:assessSecurity(input())};const diff=compareReports(before,after);
  assert.equal(diff.score.change,null);assert.ok(diff.reasons.some(reason=>reason.includes('Scoring methodology')));
});
