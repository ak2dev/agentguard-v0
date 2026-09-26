import { digest, sha256, wilson } from './scoring-evidence.js';
import { PROFILE } from './scoring-model.js';

/** Evaluate a frozen model on independent audit outcomes; never fit on holdout.
 * Scores measure assurance, so score/100 is deliberately never used as p(safe).
 */
export function evaluateAssurance(dataset) {
  const frozen=Date.parse(dataset?.frozenAt);
  if(dataset?.version!==1 || !sha256(dataset.methodologyHash) || !Number.isFinite(frozen) || !dataset.endpoint || !dataset.population || !dataset.selection || !Array.isArray(dataset.records) || !dataset.records.length || dataset.records.length>10000 || !Array.isArray(dataset.trainingGroups))throw new Error('A bounded, frozen dataset with population, selection and outcome definition is required');
  const groups=new Set(dataset.trainingGroups), artifacts=new Set();
  for(const row of dataset.records){
    if(!row || typeof row.group!=='string' || !row.group || groups.has(row.group) || !sha256(row.artifactHash) || artifacts.has(row.artifactHash))throw new Error('Duplicate artifact, correlated group, or training/holdout leakage');
    if(!Number.isInteger(row.score)||row.score<0||row.score>100||typeof row.materialIssue!=='boolean'||row.independentlyAudited!==true||!Number.isFinite(Date.parse(row.assessedAt))||!Number.isFinite(Date.parse(row.auditedAt))||Date.parse(row.assessedAt)<frozen||Date.parse(row.auditedAt)<Date.parse(row.assessedAt))throw new Error('Invalid score, independent outcome, or temporal holdout');
    if(row.predictedRisk!==undefined && (!Number.isFinite(row.predictedRisk)||row.predictedRisk<0||row.predictedRisk>1||!sha256(dataset.predictorHash)))throw new Error('Probability requires a separately frozen predictor identity');
    groups.add(row.group);artifacts.add(row.artifactHash);
  }
  const rows=dataset.records, positives=rows.filter(row=>row.materialIssue), negatives=rows.filter(row=>!row.materialIssue);
  const bands=PROFILE.bands.map((band,i)=>{
    const maximum=i===0?100:PROFILE.bands[i-1].minimum-1, sample=rows.filter(row=>row.score>=band.minimum&&row.score<=maximum), events=sample.filter(row=>row.materialIssue).length;
    return {minimum:band.minimum,maximum,label:band.label,count:sample.length,materialIssues:events,observedFraction:sample.length?events/sample.length:null,wilson95:wilson(events,sample.length)};
  });
  // AUC: lower assurance should rank an independently found issue above a clean audit.
  let concordant=0;
  const histogram=Array.from({length:101},()=>({positive:0,negative:0}));
  rows.forEach(row=>histogram[row.score][row.materialIssue?'positive':'negative']++);
  let higherNegatives=negatives.length;
  for(const bin of histogram){higherNegatives-=bin.negative;concordant+=bin.positive*(higherNegatives+0.5*bin.negative);}
  const predicted=rows.filter(row=>row.predictedRisk!==undefined);
  if(predicted.length && predicted.length!==rows.length)throw new Error('Probability evaluation cannot silently omit outcomes');
  const reliability=predicted.length?Array.from({length:10},(_,i)=>{
    const sample=predicted.filter(row=>Math.min(9,Math.floor(row.predictedRisk*10))===i), count=sample.length;
    return {lower:i/10,upper:(i+1)/10,count,predicted:count?sample.reduce((s,row)=>s+row.predictedRisk,0)/count:null,observed:count?sample.filter(row=>row.materialIssue).length/count:null};
  }):[];
  return {version:1,datasetHash:digest(dataset),methodologyHash:dataset.methodologyHash,endpoint:dataset.endpoint,population:dataset.population,selection:dataset.selection,
    status:'evaluation_only_not_production_calibration',count:rows.length,materialIssues:positives.length,bands,
    issueRankingAuc:positives.length&&negatives.length?concordant/(positives.length*negatives.length):null,
    probabilityMetrics:predicted.length?{predictorHash:dataset.predictorHash,brier:predicted.reduce((s,row)=>s+(row.predictedRisk-Number(row.materialIssue))**2,0)/rows.length,ece10:reliability.reduce((s,row)=>s+(row.count?row.count/rows.length*Math.abs(row.predicted-row.observed):0),0),reliability}:null,
    limitations:['This evaluates the supplied audit endpoint, not deployment breach probability. Representativeness and label quality require independent review.','One independent group per row and a temporal holdout are required. These checks cannot detect undisclosed related projects or fabricated labels.','Wilson intervals describe sampled binary audit outcomes, not individual-project confidence. Sparse or missing bands must not be extrapolated.','Brier and ECE apply only to a separately frozen probability model supplied explicitly; assurance/100 is never treated as a probability. No thresholds are fitted on this holdout.']};
}
