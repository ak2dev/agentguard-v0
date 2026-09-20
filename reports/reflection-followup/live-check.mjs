// Verify the local application's report contract with an inert configuration.
// The configured npx command is input text only; runtime/GPT/advisories are off.
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
const origin = 'http://127.0.0.1:43188';
const response = await fetch(`${origin}/api/session`);
assert.equal(response.status, 200);
const cookie = response.headers.get('set-cookie').split(';')[0];
const session = await response.json();
const headers = { Cookie: cookie, 'X-AgentGuard-CSRF': session.csrfToken, 'Content-Type': 'application/json', Origin: origin };
const started = await fetch(`${origin}/api/scans`, { method: 'POST', headers, body: JSON.stringify({ kind: 'text', filename: 'mcp.json', content: JSON.stringify({ mcpServers: { fixture: { command: 'npx', args: ['-y', 'arbitrary-package@1.2.3'] } } }), aiReview: false, dependencyReview: false }) });
assert.equal(started.status, 202);
const job = await started.json();
let result;
try {
  const deadline = Date.now() + 30000;
  let state;
  do {
    const status = await fetch(`${origin}/api/scans/${job.id}`, { headers });
    assert.equal(status.status, 200);
    state = await status.json();
    if (['completed', 'failed', 'cancelled'].includes(state.status)) break;
    await new Promise(resolve => setTimeout(resolve, 200));
  } while (Date.now() < deadline);
  assert.equal(state.status, 'completed');
  const reportResponse = await fetch(`${origin}/api/scans/${job.id}/report`, { headers });
  assert.equal(reportResponse.status, 200);
  const report = await reportResponse.json();
  assert.equal(report.schemaVersion, '1.1');
  assert.equal(report.assessmentCoverage.complete, false);
  assert.equal(report.summary.coverageComplete, false);
  assert.equal(report.coverage.complete, report.coverage.sourceAnalysisComplete);
  assert.equal(report.scope.implementation.status, 'incomplete');
  assert.equal(report.ai.status, 'not_requested');
  assert.equal(report.dynamic.status, 'not_run');
  const html = await (await fetch(`${origin}/api/scans/${job.id}/report?format=html`, { headers })).text();
  assert.match(html, /Source analysis<\/span>/);
  assert.match(html, /Coverage is incomplete/);
  result = { status: 'passed', recordedAt: new Date().toISOString(), schemaVersion: report.schemaVersion, risk: report.summary.risk, assessmentCoverage: report.assessmentCoverage, implementation: report.scope.implementation.status, ai: report.ai.status, runtime: report.dynamic.status, htmlSourceLabel: true, testJobRemoved: true };
} finally {
  const removed = await fetch(`${origin}/api/scans/${job.id}`, { method: 'DELETE', headers });
  assert.ok([200, 204].includes(removed.status));
}
await writeFile(new URL('live-check.json', import.meta.url), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
