import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scanTarget } from '../src/scan.js';
import { renderText, renderHtml, renderSarif, escapeHtml } from '../src/report.js';

async function source(t, content) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-coverage-contract-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'server.mjs'), content);
  return root;
}

test('complete source processing cannot hide an unresolved composition gate in reports or CLI', async t => {
  const root = await source(t, `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
const server = new McpServer({name:'fixture', version:'1.0.0'});
server.registerTool('unresolved', {}, chooseHandler());
`);
  const report = await scanTarget(root, { isolatedStatic: true });
  assert.equal(report.schemaVersion, '1.1');
  assert.equal(report.coverage.sourceAnalysisComplete, true);
  assert.equal(report.coverage.complete, true);
  assert.equal(report.coverage.scope, 'source-analysis');
  assert.equal(report.assessmentCoverage.gates.composition, false);
  assert.equal(report.assessmentCoverage.complete, false);
  assert.equal(report.summary.coverageComplete, false);
  assert.equal(report.summary.assessmentStatus, 'incomplete');
  assert.equal(report.summary.risk, 'Unassessed');
  assert.match(renderText(report), /Source analysis coverage: complete/);
  assert.match(renderText(report), /Assessment coverage: incomplete/);
  assert.match(renderHtml(report), /Source analysis<\/span><strong>Complete/);
  assert.match(renderHtml(report), /Coverage is incomplete/);
  const sarif = renderSarif(report);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
  assert.equal(sarif.runs[0].properties.coverage.sourceAnalysisComplete, true);
  assert.equal(sarif.runs[0].properties.assessmentCoverage.gates.composition, false);
  const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
  const result = spawnSync(process.execPath, [cli, 'scan', root, '--format', 'json'], { encoding: 'utf8', timeout: 30000, windowsHide: true });
  assert.equal(result.status, 2, result.stderr);
});

test('unrequested optional gates are not reported as assessed, while requested failures lower overall coverage', async t => {
  const root = await source(t, 'console.log("fixture");\n');
  const offline = await scanTarget(root);
  assert.equal(offline.assessmentCoverage.complete, true);
  for (const phase of ['advisoryLookup', 'runtimeWorkload', 'aiExcerpts']) assert.equal(offline.assessmentCoverage.gates[phase], null);
  const requested = await scanTarget(root, { aiReview: true, aiConfig: { ready: false }, aiFetchImpl: () => { throw new Error('No provider call allowed'); } });
  assert.equal(requested.coverage.sourceAnalysisComplete, true);
  assert.equal(requested.assessmentCoverage.gates.aiExcerpts, false);
  assert.equal(requested.assessmentCoverage.complete, false);
  assert.equal(requested.summary.coverageComplete, false);
});

test('non-skip configuration failures and failed phase reasons appear in visible report limitations', async t => {
  const root = await source(t, 'console.log("fixture");\n');
  await fs.writeFile(path.join(root, 'settings.json'), '{ invalid JSON');
  const report = await scanTarget(root);
  assert.equal(report.coverage.complete, false);
  const sourceIssue = report.coverage.issues.find(issue => issue.code === 'invalid-json');
  assert.ok(sourceIssue, JSON.stringify(report.coverage));
  assert.ok(!report.coverage.skipped.some(item => item.reason === sourceIssue.reason));
  const sourceLimit = `${sourceIssue.file}: ${sourceIssue.reason}`;
  assert.ok(report.limitations.includes(sourceLimit));
  const phaseIssue = report.assessmentCoverage.issues.find(issue => issue.phase === 'sourceAnalysis');
  assert.ok(phaseIssue);
  const text = renderText(report), html = renderHtml(report);
  assert.ok(text.includes(sourceLimit));
  assert.ok(html.includes(escapeHtml(sourceLimit)));
  for (const reason of phaseIssue.reasons) {
    assert.ok(report.limitations.some(limit => limit.includes(phaseIssue.phase) && limit.includes(reason)));
    assert.ok(text.includes(reason));
    assert.ok(html.includes(escapeHtml(reason)));
  }
});
