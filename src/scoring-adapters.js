import { assessSecurity } from './scoring-model.js';
import { operatorEvidence, digest } from './scoring-evidence.js';

const run=(name,status,version,ruleVersion,verified=true)=>({name,status,version:version||'unavailable',ruleVersion:ruleVersion||'unavailable',provenanceVerified:verified});

export function legacyScoringInput(report, {includeRuntime=true, evidence={envelopes:[],keys:{}}}={}) {
  const source = report.manifest?.scanner;
  const staticComplete=report.coverage?.complete===true && report.assessmentCoverage?.gates?.capabilityGraph!==false;
  const dependency=report.dependencyReview;
  const runs=[run('agentguard',staticComplete&&report.composition?.coverage?.complete!==false?'completed':'partial',source?.sourceSha256,source?.sourceSha256),
    run('inventory',dependency?.coverage?.inventoryComplete?'completed':'partial',source?.sourceSha256,source?.sourceSha256)];
  if(['completed','partial','failed'].includes(dependency?.status)){
    const revision=report.manifest?.advisorySnapshotSha256 || dependency.checkedAt;
    runs.push(run('threat-db',dependency.coverage?.complete?'completed':dependency.status==='failed'?'failed':'partial',revision,source?.sourceSha256));
  }
  for(const imported of report.unified?.runs||[])runs.push(run(imported.scanner,'unsupported',imported.scannerVersion,imported.sha256,false));
  if(includeRuntime && report.dynamic?.status!=='not_run')runs.push(run('sandbox',report.dynamic?.status==='completed'&&report.dynamic?.analysisComplete!==false?'completed':report.dynamic?.status==='unavailable'?'unsupported':report.dynamic?.status==='failed'?'failed':'partial',report.dynamic?.imageId,'observer-v2',!!report.dynamic?.imageId));
  return {findings:includeRuntime?report.findings:report.findings.filter(row=>!['dynamic','ai'].includes(row.source)),runs,
    artifactHash:report.manifest?.inspectedContentSha256,policyHash:report.manifest?.policySha256 || digest({policy:'default-assessment'}),
    boundary:'supplied-artifact',assessedAt:report.createdAt,scope:{complete:staticComplete&&report.manifest?.complete===true},
    languages:(report.manifest?.files||[]).some(row=>/\.py$/i.test(row.file))?['python']:[],
    requestedComplete:includeRuntime?report.assessmentCoverage?.complete===true:staticComplete&&['sourceAnalysis','composition','dependencyInventory','advisoryLookup','scannerImports','capabilityGraph'].every(name=>report.assessmentCoverage?.gates?.[name]!==false),dynamicStatus:includeRuntime?report.dynamic?.status:'not_run',...evidence};
}

export function scoreLegacyReport(report,{loadOperatorEvidence=true}={}){
  const evidence=loadOperatorEvidence?operatorEvidence():{envelopes:[],keys:{}};
  const summary=assessSecurity(legacyScoringInput(report,{evidence}));
  return {summary,staticSummary:assessSecurity(legacyScoringInput(report,{includeRuntime:false,evidence}))};
}

export function scoreCoreReport(report,evidence={envelopes:[],keys:{}}){
  const versions=new Map(report.identity.analyzers.map(row=>[row.name,row]));
  const runs=report.coverage.map(row=>{
    const version=versions.get(row.analyzer);
    return run(row.analyzer,row.status,version?.version,version?.rule_version);
  });
  const inventory=report.coverage.find(row=>row.analyzer==='threat-db');
  if(inventory?.metadata?.inventory_scanner){
    const version=inventory.metadata.inventory_scanner.sourceSha256;
    runs.push(run('inventory',inventory.metadata.inventory_issues?.length?'partial':'completed',version,version));
  }
  return assessSecurity({findings:report.findings,runs,artifactHash:report.identity.artifact_sha256,policyHash:report.identity.policy_version,
    boundary:'supplied-artifact',assessedAt:report.identity.timestamp,
    scope:{complete:report.coverage.some(row=>row.analyzer==='agentguard'&&row.status==='completed')},
    languages:report.scoring_context?.languages||[],requestedComplete:report.status==='completed',
    dynamicStatus:report.coverage.find(row=>row.analyzer==='sandbox')?.status||'not_run',...evidence});
}
