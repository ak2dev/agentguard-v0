import { assessSecurity, methodologyIdentity } from '../src/scoring-model.js';
import { input, finding } from '../test/fixtures/scoring.js';
import { writeArtifact } from '../src/output.js';
const scenarios=[];
function record(name,data){const r=assessSecurity(data);scenarios.push({name,score:r.score,band:r.band,highestFindingSeverity:r.highestFindingSeverity,coverage:r.scanCoverage.percent,evidence:r.explanation,groups:r.contributions.length});return r.score;}
record('No evidence',input({scope:{complete:false},runs:[]}));
record('Every scanner clean; controls unverified',input());
record('Full independently attested assurance (synthetic)',input({attested:true}));
for(const certainty of ['indicator','substantiated','demonstrated'])for(const severity of ['info','low','medium','high','critical'])record(`${certainty} ${severity}`,input({attested:true,findings:[finding({severity,confidence:certainty==='indicator'?'low':'high',...(certainty==='demonstrated'?{evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}}:{})})]}));
for(const status of ['completed','not_executed','partial','failed','unsupported']){const data=input({attested:true});data.runs.find(row=>row.name==='gitleaks').status=status;record('Gitleaks '+status,data);}
for(const count of [1,10,100,1000])record(`${count} duplicate high findings`,input({attested:true,findings:Array(count).fill(finding())}));
for(const count of [1,10000])record(`Clean repository, ${count} files`,input({attested:true,scope:{complete:true,fileCount:count}}));
record('Several high findings in separate domains',input({attested:true,findings:['secrets','permissions','network','execution'].map(category=>finding({category,ruleId:category}))}));
record('Many independent low findings',input({attested:true,findings:Array.from({length:100},(_,i)=>finding({severity:'low',line:i+1}))}));
record('Dangerous MCP permissions',input({attested:true,findings:[finding({category:'permissions',ruleId:'MCP_EXCESSIVE_PERMISSIONS'})]}));
record('Prompt injection indicator',input({attested:true,findings:[finding({category:'prompt-injection',confidence:'low',severity:'critical'})]}));
record('Malicious skill with demonstrated critical execution',input({attested:true,findings:[finding({severity:'critical',evidence_kind:'observed',risk_context:{harm_demonstrated:true,evidence_verified:true}})]}));
const output={methodology:methodologyIdentity(),kind:'synthetic_sensitivity_not_empirical_calibration',scenarios,conclusions:[
  'Severity and evidence-strength increases never improve scores. Confirmed critical behavior caps assurance at 25.',
  'One missing mandatory check withholds analysis and subsequent control/validation credit in affected domains; failures remain visible.',
  'Duplicate findings and benign file volume do not change the score.',
  'Risk gates create intentional discontinuities. Scores are an ordinal assurance rubric, not linear expected loss.',
  'Additional same-domain findings can leave the score unchanged; the evidence ledger and risk list must accompany the number.',
  'Evidence-limited static scans can share a score despite different vulnerabilities. Highest severity and risk ceilings remain separate.']};
await writeArtifact(process.argv[2]||'data/scoring/sensitivity-v2.json',JSON.stringify(output,null,2)+'\n');
console.log(JSON.stringify({scenarios:scenarios.length,methodology:output.methodology}));
