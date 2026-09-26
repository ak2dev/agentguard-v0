import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateAssurance } from '../src/scoring-evaluation.js';
import { digest } from '../src/scoring-evidence.js';
import { calculateMetrics } from '../src/evaluate.js';
const dataset=()=>({version:1,methodologyHash:digest('method'),frozenAt:'2026-09-01T00:00:00Z',endpoint:'Independent audit found a material vulnerability',population:'Synthetic regression only',selection:'Hand constructed',trainingGroups:['training'],records:[true,false].map((materialIssue,i)=>({group:'group-'+i,artifactHash:digest('artifact-'+i),score:i?90:20,materialIssue,independentlyAudited:true,assessedAt:'2026-09-02T00:00:00Z',auditedAt:'2026-09-03T00:00:00Z'}))});
test('evaluation never invents a probability or fills empty score bands',()=>{const r=evaluateAssurance(dataset());assert.equal(r.issueRankingAuc,1);assert.equal(r.probabilityMetrics,null);assert.equal(r.bands.find(row=>row.minimum===50).observedFraction,null);assert.match(r.status,/not_production_calibration/);});
test('independent probability predictions have hand-calculated Brier and calibration errors',()=>{const data=dataset();data.predictorHash=digest('predictor');data.records[0].predictedRisk=.8;data.records[1].predictedRisk=.2;const r=evaluateAssurance(data);assert.ok(Math.abs(r.probabilityMetrics.brier-.04)<1e-10);assert.ok(Math.abs(r.probabilityMetrics.ece10-.2)<1e-10);});
test('training, duplicate artifact, family and temporal leakage fail closed',()=>{
  for(const mutate of [d=>{d.records[0].group='training';},d=>{d.records[1].group=d.records[0].group;},d=>{d.records[1].artifactHash=d.records[0].artifactHash;},d=>{d.records[0].assessedAt='2026-08-01T00:00:00Z';},d=>{d.records[0].independentlyAudited=false;},d=>{d.records[0].auditedAt='2026-01-01';}]){const data=dataset();mutate(data);assert.throws(()=>evaluateAssurance(data));}
});
test('undefined AUC is retained; probabilities cannot omit cases or lack frozen identity',()=>{const data=dataset();data.records[1].materialIssue=true;assert.equal(evaluateAssurance(data).issueRankingAuc,null);data.records[0].predictedRisk=.1;assert.throws(()=>evaluateAssurance(data));data.predictorHash=digest('model');assert.throws(()=>evaluateAssurance(data));});
test('screening never treats high assurance or missing detection evidence as a risk classifier',()=>{
  const base={label:'benign',status:'completed',score:100,scoreDirection:'higher-is-better'};
  assert.equal(calculateMetrics([base]).evaluated,0);
  assert.equal(calculateMetrics([{...base,detected:false}]).confusionMatrix.trueNegative,1);
  assert.equal(calculateMetrics([{...base,label:'suspicious',score:0,detected:true}]).confusionMatrix.truePositive,1);
});
