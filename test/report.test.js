import test from 'node:test';
import assert from 'node:assert/strict';
import { renderHtml, renderText, renderSarif, escapeHtml } from '../src/report.js';
import { scoreFindings } from '../src/risk.js';
import { readFileSync } from 'node:fs';
import { AI_DIAGNOSTICS, AI_DIAGNOSTIC_FALLBACK } from '../src/ai-diagnostics.js';
import { COMPOSITION_NO_SERVER_DETAIL, RISK_BAND_EXPLANATION } from '../src/report-copy.js';
import { analyzeComposition } from '../src/composition.js';
const attack = '</script><img src=x onerror=alert(1)>';
function fixture() {
  const findings = [{ruleId:'AG-TEST',title:attack,severity:'high',category:'test',file:'folder/<script>.py',line:3,evidence:attack,description:'Untrusted example',recommendation:'Review',source:'static',confidence:'high'}];
  const summary = scoreFindings(findings);
  return {id:'test-id',createdAt:'2026-09-05T12:00:00Z',tool:{name:'AgentGuard',version:'0.1.0'},metadata:{name:attack,purpose:attack,purposeSource:'SKILL.md'},acquisition:{kind:'local'},target:attack,durationMs:10,summary,staticSummary:summary,findings,capabilities:[{name:'filesystem',evidence:[{file:'tool.py',line:3,detail:attack}]}],permissions:[],endpoints:[],dependencies:[],coverage:{filesScanned:1,filesSkipped:0,bytesScanned:10,complete:true,skipped:[]},dynamic:{status:'not_run',observations:[],limitations:[]},limitations:['Test limit']};
}
test('HTML escapes hostile metadata, evidence, and embedded JSON',()=>{
  const html = renderHtml(fixture());
  assert.ok(!html.includes(attack));
  assert.ok(html.includes('&lt;/script&gt;'));
  assert.ok(!html.includes('<img'));
  const serialized = html.match(/<script type="application\/json" id="report-data">([\s\S]*?)<\/script>/)[1];
  assert.equal(JSON.parse(serialized).metadata.name,attack);
  assert.ok(html.includes("connect-src &#39;none&#39;"));
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  assert.doesNotThrow(()=>new Function(script));
});
test('standalone HTML embeds the supplied OpenType faces with offline-only font access',()=>{
  const html = renderHtml(fixture());
  assert.match(html, /font-src data:;/);
  assert.match(html, /connect-src &#39;none&#39;/);
  const faces = [...html.matchAll(/@font-face\{[^}]*font-weight:(\d+);[^}]*src:url\("data:font\/otf;base64,([A-Za-z0-9+/=]+)"\)[^}]*\}/g)];
  assert.deepEqual(faces.map(face=>Number(face[1])), [400, 500, 700]);
  for (const [index, style] of ['Regular','Medium','Bold'].entries()) {
    const embedded = Buffer.from(faces[index][2], 'base64');
    const original = readFileSync(new URL(`../src/fonts/FTKunstGroteskTrial-${style}.otf`, import.meta.url));
    assert.equal(embedded.toString('ascii',0,4), 'OTTO');
    assert.deepEqual(embedded, original);
  }
  assert.ok(!/@font-face\{[^}]*https?:/.test(html));
});
test('SARIF uses escaped relative file URIs and source evidence',()=>{
  const sarif = renderSarif(fixture());
  assert.equal(sarif.version,'2.1.0');
  assert.equal(sarif.runs[0].results[0].level,'error');
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,'folder/%3Cscript%3E.py');
});
test('text report gives conclusions, action, and coverage',()=>{
  const text = renderText(fixture());
  assert.match(text,/Finding risk: High/);
  assert.match(text,/Action: Review/);
  assert.match(text,/Runtime: not_run/);
  assert.equal(escapeHtml('"\'<>&'),'&quot;&#39;&lt;&gt;&amp;');
});

test('older reports derive highest severity from retained findings', () => {
  const report = fixture();
  delete report.summary.highestFindingSeverity;
  assert.match(renderText(report), /Highest finding severity: high/);
  assert.match(renderHtml(report), /Highest finding severity<\/span><strong>high/);
});

test('AI content is escaped, advisory reviews preserve findings and scores, and exports retain review metadata',()=>{
  const report = fixture();
  report.ai = {
    status: 'partial', provider: attack, model: attack, durationMs: 2200,
    findings: [], staticReviews: [{ruleId:attack,file:attack,line:4,verdict:'likely_false_positive',reason:attack}],
    coverage: {filesReviewed:1,totalFiles:3,bytesReviewed:450,complete:false},
    requests:1,usage:{inputTokens:80,outputTokens:40},limitations:[attack],error:attack
  };
  const original = structuredClone(report);
  const html = renderHtml(report), text = renderText(report), sarif = renderSarif(report);
  assert.ok(!html.includes(attack));
  assert.match(html,/id="tab-ai-review-panel"/);
  assert.match(html,/AI Review partially completed/);
  assert.match(html,/Recorded coverage incomplete/);
  assert.match(html,/Likely false positive/);
  assert.match(html,/do not remove static findings or lower their score/);
  assert.match(text,/AI Review: partial/);
  assert.match(text,/AI coverage: 1\/3 files \| 450 bytes \| incomplete/);
  assert.match(text,/likely false positive/);
  assert.deepEqual(sarif.runs[0].properties.ai,report.ai);
  assert.equal(sarif.runs[0].results.length,report.findings.length);
  assert.deepEqual(report,original);
  const embedded = JSON.parse(html.match(/<script type="application\/json" id="report-data">([\s\S]*?)<\/script>/)[1]);
  assert.deepEqual(embedded.ai,report.ai);
});

test('AI statuses remain explicit and old reports do not imply a completed review',()=>{
  const report = fixture();
  assert.match(renderHtml(report),/AI Review not requested/);
  assert.match(renderText(report),/AI Review: not_requested/);
  assert.equal(renderSarif(report).runs[0].properties.ai.status,'not_requested');
  for (const [status, label] of [['unavailable','unavailable'],['failed','failed'],['completed','completed'],['partial','partially completed']]) {
    report.ai = {status,provider:'OpenAI',model:'configured-model',coverage:{filesReviewed:0,totalFiles:1,bytesReviewed:0,complete:false},staticReviews:[],findings:[],limitations:[]};
    const html = renderHtml(report);
    assert.ok(html.includes(`AI Review ${label}`));
    assert.equal(renderSarif(report).runs[0].properties.ai.status,status);
    if (status === 'failed' || status === 'unavailable') {
      assert.match(html,/static findings remain available/);
      assert.ok(!html.includes('AI Review completed'));
    }
  }
});

test('accepted AI findings remain in scored HTML and SARIF with AI provenance',()=>{
  const report = fixture();
  const finding = {...report.findings[0],ruleId:'AG-AI-001',title:'Evidence-matched candidate',source:'ai'};
  report.findings.push(finding);
  report.ai = {status:'completed',provider:'OpenAI',model:'configured-model',findings:[finding],staticReviews:[],coverage:{filesReviewed:1,totalFiles:1,bytesReviewed:100,complete:true},requests:1,usage:{inputTokens:10,outputTokens:10},limitations:[]};
  const html = renderHtml(report), sarif = renderSarif(report);
  assert.match(html,/Accepted AI findings/);
  assert.match(html,/Evidence-matched candidate/);
  assert.match(html,/ai analysis/);
  assert.equal(sarif.runs[0].results.find(f=>f.ruleId==='AG-AI-001').properties.source,'ai');
});

test('AI failure guidance comes from allowlisted codes, never provider error text',()=>{
  const report = fixture();
  for (const code of [...Object.keys(AI_DIAGNOSTICS), '__proto__', 'DO_NOT_EXPOSE', undefined]) {
    report.ai = { status:'failed', errorCode:code, error:'DO_NOT_EXPOSE', staticReviews:[], findings:[], limitations:[] };
    const html = renderHtml(report), text = renderText(report);
    const visibleHtml = html.split('<script type="application/json" id="report-data">')[0];
    const diagnostic = Object.hasOwn(AI_DIAGNOSTICS, code) ? AI_DIAGNOSTICS[code] : AI_DIAGNOSTIC_FALLBACK;
    assert.ok(visibleHtml.includes(escapeHtml(diagnostic)));
    assert.ok(text.includes(diagnostic));
    assert.equal(visibleHtml.includes('DO_NOT_EXPOSE'),false);
    assert.equal(text.includes('DO_NOT_EXPOSE'),false);
    assert.match(visibleHtml,/static findings remain available/);
    assert.match(visibleHtml,/Untrusted example/);
  }
});

test('AI report disclosure names the configured review destination without guessing for legacy reports',()=>{
  const report = fixture();
  for (const [provider, destination] of [['OpenAI','OpenAI'],['OpenRouter','OpenRouter and its OpenAI model provider'],[undefined,'the configured AI provider'],['Unknown service','the configured AI provider']]) {
    report.ai = {status:'failed',provider,errorCode:'credentials',findings:[],staticReviews:[],limitations:[]};
    const html = renderHtml(report);
    assert.ok(html.includes(`Selected source excerpts are sent to ${destination} only when AI Review is requested.`));
    assert.ok(html.includes(AI_DIAGNOSTICS.credentials));
  }
});

test('composition reports preserve server/tool evidence across HTML, text and SARIF without trusting markup', () => {
  const report = fixture();
  report.composition = { version: '1.0', status: 'partial', coverage: { complete: false }, limitations: [attack], findings: [], servers: [
    { id: 'server-1', name: attack, file: 'server.js', line: 2, purpose: 'Document helper', purposeSource: attack,
      tools: [{ id: 'reader', name: attack, capabilities: [{ category: 'data_access', evidence: [{ file: 'server.js', line: 6, detail: attack }] }] }, { id: 'sender', name: 'publish', capabilities: [] }],
      combinations: [{ sourceTool: 'reader', targetTool: 'sender', sourceCategory: 'data_access', targetCategory: 'network_egress', severity: 'high', bindingStrength: 'shared_state_payload', sharedBindings: [{ name: attack, file: 'server.js', assignmentLine: 6, targetLine: 9 }], declarationStatus: 'not_recognized', declarationNote: `Purpose text did not match known vocabulary. ${attack}`, status: 'review', missingDeclarations: ['network_egress'], evidence: [{ file: 'server.js', line: 6, detail: attack }, { file: 'server.js', line: 9, detail: 'fetch(url, {method: POST, body: data})' }] }]
    }
  ] };
  const original = structuredClone(report);
  const html = renderHtml(report), text = renderText(report), sarif = renderSarif(report);
  assert.ok(!html.includes(attack));
  assert.match(html, /id="tab-composition"/);
  assert.match(html, /id="composition" role="tabpanel"/);
  assert.match(html, /Some bindings could not be analyzed/);
  assert.match(html, /server.js:9/);
  assert.match(html, /does not establish data flow/);
  assert.match(html, /Purpose text did not match known vocabulary/);
  assert.match(html, /Shared payload:/);
  assert.match(html, /shared state payload/);
  assert.match(text, /Cross-tool composition: partial/);
  assert.match(text, /\[data_access\] -> publish \[network_egress\]/);
  assert.match(text, /severity: high \| binding: shared_state_payload/);
  assert.deepEqual(sarif.runs[0].properties.composition, report.composition);
  assert.deepEqual(report, original);
});

test('legacy reports never imply composition coverage was analyzed', () => {
  const report = fixture();
  assert.match(renderHtml(report), /Not recorded in this report/);
  assert.match(renderText(report), /Cross-tool composition: not recorded/);
  assert.equal(renderSarif(report).runs[0].properties.composition, undefined);
});

test('no recognized MCP construct is reported as an explicit scope limit in current and legacy reports', () => {
  const report = fixture();
  report.composition = analyzeComposition([{file: 'empty.mjs', text: '', isCode: true}]);
  for (const legacy of [false, true]) {
    if (legacy) delete report.composition.scope;
    const visibleHtml = renderHtml(report).split('<script type="application/json" id="report-data">')[0];
    assert.ok(visibleHtml.includes(COMPOSITION_NO_SERVER_DETAIL));
    assert.ok(renderText(report).includes(COMPOSITION_NO_SERVER_DETAIL));
    if (!legacy) assert.equal(renderSarif(report).runs[0].properties.composition.scope.detail, COMPOSITION_NO_SERVER_DETAIL);
    assert.equal(report.composition.coverage.complete, true);
    assert.equal(report.composition.status, 'not_applicable');
  }
});

test('text and HTML distinguish evidence absence from finding severity', () => {
  for (const rules of [['ONE'],['ONE','TWO'],['ONE','TWO','THREE'],['ONE','ONE','ONE']]) {
    const report=fixture(); report.findings=rules.map(ruleId=>({...report.findings[0],ruleId,severity:'medium'}));
    report.summary=scoreFindings(report.findings);report.staticSummary=report.summary;
    assert.equal(report.summary.score,0);assert.equal(report.summary.risk,'Medium');
    const text=renderText(report),html=renderHtml(report).split('<script type="application/json" id="report-data">')[0];
    assert.ok(text.includes(RISK_BAND_EXPLANATION));assert.ok(html.includes(escapeHtml(RISK_BAND_EXPLANATION)));
    assert.match(text,/Highest finding severity: medium/);assert.match(text,/Security assurance: 0\/100/);
    assert.match(html,/Explain every point/);assert.match(html,/not empirically calibrated/);
  }
});
test('historical risk numbers retain their original meaning',()=>{
  const report=fixture();report.summary={...report.summary,score:80,scoreDirection:undefined,scoringVersion:'1.3',rawScore:45,severityFloor:80,formula:'Old risk formula'};
  assert.match(renderHtml(report),/Historical risk score/);assert.match(renderText(report),/80\/100 .*higher meant more risk/);
});
