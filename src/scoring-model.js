import { readFileSync } from 'node:fs';
import { canonical, digest, sha256, verifyEvidence } from './scoring-evidence.js';

const freeze = value => { if(value && typeof value==='object'){Object.values(value).forEach(freeze);Object.freeze(value);}return value; };
export const PROFILE = freeze(JSON.parse(readFileSync(new URL('./scoring-profile.json',import.meta.url),'utf8')));
export const PROFILE_HASH = digest(PROFILE);
const sourceFiles = ['scoring-model.js','scoring-evidence.js','scoring-adapters.js','risk.js'];
const IMPLEMENTATION_HASH=digest(sourceFiles.map(name=>[name,readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n')]));
export function methodologyIdentity(){
  return {version:PROFILE.version,profileId:PROFILE.id,profileHash:PROFILE_HASH,
    implementationHash:IMPLEMENTATION_HASH};
}
const compare = (a,b) => a<b?-1:a>b?1:0;
const levels = ['info','low','medium','high','critical'];
const statuses = new Set(['completed','partial','failed','unsupported','not_executed']);
const text = value => typeof value==='string' ? value.slice(0,1000) : '';
const unique = values => [...new Set(values)].sort();
const aliases = {
  secrets:'secrets',credentials:'secrets','credential-access':'secrets',permissions:'permissions','excessive-permission':'permissions',
  dependencies:'dependencies','dependency-risk':'dependencies','prompt-injection':'prompt',prompt:'prompt',network:'network','insecure-network':'network',
  execution:'execution','command-injection':'execution',obfuscation:'execution',purpose:'purpose','purpose-mismatch':'purpose',
  configuration:'mcp',mcp:'mcp','supply-chain':'supply-chain',supply_chain:'supply-chain',isolation:'isolation',runtime:'isolation',
  code:'code',security:'code','code-security':'code',governance:'governance','cross-tool-composition':'network','cross-skill-interaction':'network',unicode:'prompt',coverage:'governance','agent-threat':'prompt',
};
const mechanisms = {SHELL_DYNAMIC_INPUT:'shell-input',B602:'shell-input',AI_COMMAND_INJECTION:'shell-input',
  CREDENTIAL_PATH:'credential-path',CREDENTIAL_ENV:'credential-env',ENV_BULK_ACCESS:'bulk-environment',
  MCP_EXCESSIVE_PERMISSIONS:'broad-permissions',PERMISSION_BROAD:'broad-permissions'};

function normalizeFinding(row) {
  if (!row || !levels.includes(row.severity)) throw new Error('Invalid finding severity');
  const rule = text(row.rule_id || row.ruleId);
  if(!rule) throw new Error('Finding identity required');
  const source = text(row.analyzer || row.provenance?.scanner || row.source) || 'unknown';
  const advisory = row.source==='ai' || source==='llm';
  const unverified = row.source==='external' && row.provenance?.verified!==true;
  const confidence = ['high','medium','low'].includes(row.confidence) ? row.confidence : 'low';
  const data = row.risk_context || {};
  const epss=data.epss && Number.isFinite(data.epss.score) && data.epss.score>=0 && data.epss.score<=1 && /^\d{4}-\d\d-\d\d$/.test(data.epss.date) && Number.isFinite(Date.parse(data.epss.date)) && /^CVE-\d{4}-\d{4,}$/.test(data.epss.cve) ? data.epss : null;
  const pkg = data.package || row.package;
  const packageIdentity = pkg && typeof pkg.name==='string' && typeof pkg.version==='string' && typeof pkg.ecosystem==='string'
    ? {name:pkg.ecosystem==='PyPI'?pkg.name.toLowerCase().replace(/[-_.]+/g,'-'):pkg.name,version:pkg.version,ecosystem:pkg.ecosystem} : null;
  const ids = unique([row.advisoryId,rule,...(Array.isArray(data.aliases)?data.aliases:[])].filter(id=>typeof id==='string' && /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|PYSEC-\d{4}-\d+|MAL-\d{4}-\d+)$/.test(id)));
  const kind = row.evidence_kind || (row.source==='dynamic'?'observed':'inferred');
  // Observing an attempt is not proof of harmful execution. The dedicated
  // assertion is emitted only by a trusted behavioral verifier, never an import.
  const certainty = advisory?'advisory':unverified||confidence==='low'?'indicator':
    kind==='observed' && confidence==='high' && data.harm_demonstrated===true && data.evidence_verified===true?'demonstrated':
    confidence==='high'?'substantiated':'indicator';
  let severity = row.severity;
  const cvss = data.cvss;
  const cvssValid = cvss && ['3.1','4.0'].includes(cvss.version) && Number.isFinite(cvss.score) && cvss.score>=0 && cvss.score<=10 && typeof cvss.vector==='string' && cvss.vector.startsWith('CVSS:'+cvss.version+'/');
  if(cvssValid && !advisory){
    const cvssSeverity = cvss.score>=9?'critical':cvss.score>=7?'high':cvss.score>=4?'medium':cvss.score>0?'low':'info';
    severity=levels[Math.max(levels.indexOf(severity),levels.indexOf(cvssSeverity))];
  }
  const scanner=source.toLowerCase();
  const domain = aliases[row.category] || (scanner==='gitleaks'?'secrets':scanner==='bandit'||scanner==='semgrep'?'code':scanner.startsWith('cisco')?'prompt':'governance');
  const file = text(row.file).replaceAll('\\','/'), line = Number.isSafeInteger(row.line)&&row.line>0?row.line:null;
  const nativeRule = text(row.provenance?.originalRuleId || rule);
  const evidenceHash = digest(text(row.evidence));
  const identity = {source,rule,file,line,event:text(row.event),packageIdentity,evidenceHash};
  let ceiling = PROFILE.ceilings[certainty][severity];
  const kev = data.known_exploited===true && ids.some(id=>id.startsWith('CVE-')) && !advisory && !unverified;
  const exposure = ['verified-reachable','verified-contained'].includes(data.exposure) && data.evidence_verified===true ? data.exposure : 'unknown';
  if(kev && ['high','critical'].includes(severity)) ceiling=Math.min(ceiling,50);
  if(exposure==='verified-reachable' && data.exploit_reproduced===true && data.evidence_verified===true && !advisory && !unverified) ceiling=Math.min(ceiling,PROFILE.ceilings.demonstrated[severity]);
  // Borrowed IDs and loose category/CWE similarities never select a root cause.
  const correlationKeys = packageIdentity && ids.length ? ids.map(id=>'advisory:'+canonical(packageIdentity)+':'+id) :
    file && line && !file.startsWith('(') ? ['location:'+canonical([file,line,mechanisms[nativeRule] || source+':'+nativeRule])] : ['exact:'+digest(identity)];
  return {...identity,id:digest(identity),title:text(row.title)||rule,domain,reportedSeverity:row.severity,severity,confidence,certainty,ceiling,
    evidenceKind:kind,package:packageIdentity,aliases:ids,correlationKeys,knownExploited:kev,
    context:{impact:severity,impactBasis:cvssValid?'reported CVSS severity and scanner severity':'scanner severity; environmental loss is unknown',
      cvss:cvssValid?cvss:null,cwe:unique((Array.isArray(data.cwe)?data.cwe:[]).filter(x=>/^CWE-\d+$/.test(x))),
      exposure,exploitability:data.exploit_reproduced===true && data.evidence_verified===true?'reproduced':'unknown',
      likelihood:'not estimated for this project',epss:epss&&ids.includes(epss.cve)?{score:epss.score,date:epss.date,cve:epss.cve,scope:'CVE exploitation in the wild over 30 days; not deployment compromise'}:null},advisory,unverified};
}

function groupFindings(rows) {
  const normalized = rows.map(normalizeFinding).sort((a,b)=>compare(canonical(a),canonical(b)));
  const parents=normalized.map((_,i)=>i), keys=new Map();
  const root=i=>{while(parents[i]!==i){parents[i]=parents[parents[i]];i=parents[i];}return i;};
  normalized.forEach((finding,i)=>{
    for(const key of finding.correlationKeys){
      if(keys.has(key)) parents[root(i)]=root(keys.get(key)); else keys.set(key,i);
    }
  });
  const groups=new Map(); normalized.forEach((row,i)=>{const id=root(i);if(!groups.has(id))groups.set(id,[]);groups.get(id).push(row);});
  return [...groups.values()].map(members=>{
    const active=members.filter(row=>!row.advisory), binding=[...(active.length?active:members)].sort((a,b)=>a.ceiling-b.ceiling || levels.indexOf(b.severity)-levels.indexOf(a.severity) || compare(a.id,b.id))[0];
    return {id:digest(unique(members.flatMap(row=>row.correlationKeys))),ruleId:binding.rule,ruleIds:unique(members.map(row=>row.rule)),title:binding.title,
      sources:unique(members.map(row=>row.source)),domains:unique(active.map(row=>row.domain)),severity:binding.severity,certainty:binding.certainty,
      ceiling:binding.ceiling,occurrences:members.length,evidenceIds:unique(members.map(row=>row.id)),members,
      correlationBasis:members[0].package?'Exact package/version and advisory alias':'Exact location and scanner-owned mechanism, or exact evidence identity'};
  }).sort((a,b)=>a.ceiling-b.ceiling || compare(a.id,b.id));
}

export function assessSecurity(input) {
  if(!input || !Array.isArray(input.findings) || input.findings.length>20000 || !Array.isArray(input.runs) || input.runs.length>100) throw new Error('Invalid bounded scoring input');
  // Reject accidental private material instead of persisting arbitrary registry fields.
  const registry=input.keys||{};
  if(typeof registry!=='object'||Array.isArray(registry)||Object.keys(registry).length>100||Object.values(registry).some(key=>!key || Object.keys(key).some(name=>!['publicKey','roles'].includes(name)) || typeof key.publicKey!=='string' || key.publicKey.includes('PRIVATE KEY') || !Array.isArray(key.roles) || key.roles.some(role=>!['analysis','controls','validation'].includes(role))))throw new Error('Invalid public assurance registry');
  if(Object.keys(input).some(name=>!['findings','runs','artifactHash','policyHash','deploymentHash','boundary','assessedAt','scope','languages','requestedComplete','dynamicStatus','keys','envelopes'].includes(name)))throw new Error('Unknown scoring input property');
  const methodology=methodologyIdentity(), groups=groupFindings(input.findings);
  const runs=new Map();
  for(const run of input.runs){
    if(typeof run.name!=='string'||!statuses.has(run.status))throw new Error('Invalid analyzer status');
    if(!runs.has(run.name))runs.set(run.name,[]); runs.get(run.name).push(run);
  }
  const scopeReady = input.scope?.complete===true && sha256(input.artifactHash) && typeof input.boundary==='string' && !!input.boundary;
  const evidence=verifyEvidence(input.envelopes||[],input.keys||{}, {...input,profileHash:PROFILE_HASH},PROFILE);
  const certified = domain => evidence.assertions.filter(row=>row.domain===domain&&row.layer==='analysis').flatMap(row=>row.checks.map(check=>({...check,envelopeHash:row.envelopeHash})));
  const complete = (name,domain) => {
    const recorded=runs.get(name)||[], external=certified(domain).filter(row=>row.name===name);
    // A recorded failure/partial run cannot be erased by an attestation. A
    // verified absence proof can explain an unsupported (inapplicable) scanner.
    if(recorded.some(row=>['failed','partial'].includes(row.status))) return false;
    if(external.some(row=>row.status==='not_applicable')) return recorded.every(row=>row.status!=='completed');
    if(recorded.length) return recorded.every(run=>run.status==='completed' && run.provenanceVerified===true && text(run.version) && !['unknown','unavailable'].includes(run.version) && text(run.ruleVersion) && !['unknown','unavailable'].includes(run.ruleVersion));
    return external.some(row=>row.status==='completed');
  };
  const ledger=[], requirements=[];
  const globalMaterial=groups.some(group=>group.members.some(row=>!row.advisory&&row.severity!=='info'));
  for(const domain of PROFILE.domains){
    const checks=[...domain.checks,...(domain.id==='code' && input.languages?.includes('python') ? [['bandit']] : [])];
    const required=checks.map(alternatives=>({domain:domain.id,alternatives,evidence:certified(domain.id).filter(row=>alternatives.includes(row.name)),status:alternatives.some(name=>complete(name,domain.id))?'completed':
      alternatives.flatMap(name=>runs.get(name)||[]).some(row=>row.status==='failed')?'failed':
      alternatives.flatMap(name=>runs.get(name)||[]).some(row=>row.status==='partial')?'partial':
      alternatives.flatMap(name=>runs.get(name)||[]).some(row=>row.status==='unsupported')?'unsupported':
      alternatives.flatMap(name=>runs.get(name)||[]).some(row=>row.status==='completed')?'unverified':'not_executed'}));
    requirements.push(...required);
    let prerequisite=true;
    for(const layer of PROFILE.layers){
      const signed=evidence.assertions.filter(row=>row.domain===domain.id&&row.layer===layer).sort((a,b)=>compare(a.envelopeHash,b.envelopeHash));
      const automatic=layer==='scope'?scopeReady:layer==='analysis'?scopeReady && required.every(row=>row.status==='completed'):false;
      // An assertion cannot paper over a failed/missing mandatory analyzer.
      const supported = layer==='scope'?scopeReady:layer==='analysis'?automatic:signed.length>0;
      const blockers=groups.filter(group=>group.domains.includes(domain.id)&&group.members.some(row=>!row.advisory && row.severity!=='info' &&
        (layer==='validation' || layer==='controls' && row.certainty!=='indicator'))).map(row=>row.id);
      const credited=supported&&prerequisite&&!blockers.length;
      ledger.push({id:domain.id+'.'+layer,domain:domain.id,layer,credited,status:credited?'verified':blockers.length?'contradicted':!prerequisite?'prerequisite_missing':'unknown',
        reason:credited?(automatic?'Bounded scanner evidence; no control guarantee':'Signed independently supplied evidence'):blockers.length?'Unresolved findings contradict this assurance claim':!prerequisite?'An earlier obligation in this domain is not established':'Required evidence is unavailable',
        evidenceKind:credited?(automatic?layer==='analysis'?(groups.some(group=>group.domains.includes(domain.id)&&group.members.some(row=>!row.advisory&&row.severity!=='info'))?'completed_analysis_with_findings':'absence_of_detected_patterns'):'scope_inventory':signed[0].evidenceKind):'absence_of_evidence',
        evidenceRefs:credited?(automatic?layer==='analysis'?required.flatMap(row=>row.evidence.map(item=>item.envelopeHash+':'+item.evidenceHash)):[]:unique(signed.map(row=>row.envelopeHash+':'+row.evidenceHash))):[],blockingGroups:blockers,pointsNumerator:100,pointsDenominator:48});
      prerequisite=credited;
    }
  }
  const credits=ledger.filter(row=>row.credited).length, base=100*credits/ledger.length;
  const incompleteRuns=input.runs.filter(row=>!['llm','ai'].includes(row.name) && row.status!=='completed' && !(row.name==='bandit'&&!input.languages?.includes('python')) && !evidence.assertions.some(claim=>claim.layer==='analysis'&&claim.checks.some(check=>check.name===row.name&&check.status==='not_applicable')&&['unsupported','not_executed'].includes(row.status)));
  const administrativeGates=[...(evidence.rejected.length?[{id:'rejected-evidence',ceiling:99,reason:'Unresolved invalid assurance evidence'}]:[]),...(incompleteRuns.length?[{id:'incomplete-requested-checks',ceiling:99,reason:'Requested non-advisory analyzer did not complete',analyzers:unique(incompleteRuns.map(row=>row.name))}]:[])];
  const ceiling=Math.min(100,...groups.map(row=>row.ceiling),...administrativeGates.map(row=>row.ceiling));
  const raw=Math.min(base,ceiling), score=Math.floor(raw);
  const counts=Object.fromEntries([...levels].reverse().map(level=>[level,input.findings.filter(row=>row.severity===level).length]));
  const severity=levels.findLast(level=>groups.some(group=>group.members.some(row=>!row.advisory&&row.severity===level)))||'none';
  const ready=requirements.filter(row=>row.status==='completed').length;
  const qualifying=ledger.filter(row=>row.layer==='validation'&&row.credited).length;
  const risk=severity==='none'||severity==='info'?(input.requestedComplete===true?'No known patterns matched':'Unassessed'):severity[0].toUpperCase()+severity.slice(1);
  const inputs={...input,keys:input.keys||{},languages:unique(input.languages||[]),findings:[...input.findings].sort((a,b)=>compare(canonical(a),canonical(b))),runs:[...input.runs].sort((a,b)=>compare(canonical(a),canonical(b))),envelopes:[...(input.envelopes||[])].sort((a,b)=>compare(digest(a),digest(b)))};
  return {status:'completed',score,scoreDirection:'higher-is-better',scoreMeaning:'Evidence-supported security assurance, constrained by unresolved risk; not probability of safety',
    band:PROFILE.bands.find(band=>score>=band.minimum).label,scoringVersion:PROFILE.version,methodology,inputHash:digest(inputs),replay:inputs,
    calibration:{status:'not_empirically_calibrated',assessmentConfidencePercent:null,reason:'Independent representative outcome data is unavailable; categorical confidence is not a probability.'},
    scanCoverage:{percent:Math.floor(100*ready/requirements.length),completed:ready,required:requirements.length,requirements,definition:'Completed mandatory check obligations in the fixed profile; not a percentage of all possible attacks.'},
    evidenceStrength:{validatedDomains:qualifying,requiredDomains:PROFILE.domains.length,percent:Math.floor(100*qualifying/PROFILE.domains.length),definition:'Domains with admissible independently qualified adversarial validation; not a confidence probability.'},
    ledger,contributions:groups,evidence:{accepted:evidence.accepted,rejected:evidence.rejected},
    explanation:{availableObligations:ledger.length,verifiedObligations:credits,withheldObligations:ledger.length-credits,
      evidenceScore:base,riskCeiling:ceiling,gateDeduction:Math.max(0,base-ceiling),roundingDeduction:raw-score,
      administrativeGates,bindingGroups:groups.filter(row=>row.ceiling===ceiling&&ceiling<100).map(row=>row.id),formula:'floor(min(100 × verified obligations / 48, minimum unresolved-risk ceiling))'},
    perfectScoreEligible:score===100&&!globalMaterial&&evidence.rejected.length===0,
    risk,highestFindingSeverity:severity,totalFindings:input.findings.length,counts,
    recommendation:['high','critical'].includes(severity)?'Do Not Install':'Review Before Installation',
    recommendationReason:['high','critical'].includes(severity)?'Resolve or independently adjudicate the material risk evidence before installation.':
      input.requestedComplete!==true?'Requested analysis is incomplete; missing evidence is not a secure result.':'Evaluate the assurance ledger, runtime controls and remaining uncertainty before installation.',
    coverageComplete:input.requestedComplete===true,assessmentStatus:input.requestedComplete===true?'complete':'incomplete',dynamicStatus:input.dynamicStatus||'not_run',
    formula:'Security assurance = floor(min(100 × verified obligations / 48, unresolved-risk ceiling)). Higher is better. Fixed evidence obligations prevent checklist padding; risk gates cannot be offset. Not an empirically calibrated breach probability.'};
}
