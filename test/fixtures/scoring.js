import { generateKeyPairSync, sign } from 'node:crypto';
import { PROFILE, PROFILE_HASH } from '../../src/scoring-model.js';
import { canonical, digest } from '../../src/scoring-evidence.js';
const {publicKey,privateKey}=generateKeyPairSync('ed25519'); // In-memory, test only.
export const keys={test:{publicKey:publicKey.export({type:'spki',format:'pem'}),roles:['analysis','controls','validation']}};
export const quality={independent:true,datasetHash:digest('independent synthetic fixture'),truePositives:100,positives:100,falsePositives:0,negatives:100};
export const finding=(overrides={})=>({ruleId:'SHELL_DYNAMIC_INPUT',title:'Unsafe execution',severity:'high',confidence:'high',category:'execution',source:'static',file:'server.py',line:10,evidence:'redacted test evidence',...overrides});
export function envelope(input, assertions, overrides={}) {
  const payload={artifactHash:input.artifactHash,policyHash:input.policyHash,profileHash:PROFILE_HASH,boundary:input.boundary,deploymentHash:input.deploymentHash,issuedAt:'2026-09-25T00:00:00Z',expiresAt:'2026-09-26T00:00:00Z',threatModelHash:digest('test threat model'),assertions,...overrides};
  return {keyId:'test',payload,signature:sign(null,Buffer.from(canonical(payload)),privateKey).toString('base64')};
}
export const assertion=(domain,layer)=>({domain,layer,result:'pass',evidenceKind:layer==='controls'?'enforced':'observed',evidenceHash:digest(domain+layer),verifier:'independent-test-verifier',verifierVersion:'fixture-1',
  ...(layer==='validation'?{method:'adversarial-test',testsRequired:100,testsPassed:100,qualification:quality}:{}),
  ...(layer==='analysis'?{checks:PROFILE.domains.find(row=>row.id===domain).checks.map(row=>({name:row[0],status:'completed',version:'fixture-1',ruleVersion:'fixture-1',evidenceHash:digest(row[0])}))}:{})});
export function input({attested=false,findings=[],...overrides}={}) {
  const data={findings,runs:[...new Set(PROFILE.domains.flatMap(row=>row.checks.flat())),'bandit'].map(name=>({name,status:'completed',version:'fixture-1',ruleVersion:'fixture-1',provenanceVerified:true})),artifactHash:digest('bounded test artifact'),policyHash:digest('test policy'),boundary:'supplied-artifact',assessedAt:'2026-09-25T01:00:00Z',scope:{complete:true},languages:['python'],requestedComplete:true,keys,envelopes:[],...overrides};
  data.deploymentHash=digest('fixture deployment');
  if(attested)data.envelopes=[envelope(data,PROFILE.domains.flatMap(row=>['controls','validation'].map(layer=>assertion(row.id,layer))))];
  return data;
}
