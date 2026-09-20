import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { scanTarget } from '../src/scan.js';
import { readAnalystPolicy } from '../src/analyst-policy.js';
import { renderHtml, renderText, renderSarif } from '../src/report.js';
import { validateScanInput } from '../src/web-input.js';

async function fixture(t, files) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-integration-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const [file, text] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(root, file)), { recursive: true }); await fs.writeFile(path.join(root, file), text); }
  return root;
}
const lock = JSON.stringify({ lockfileVersion: 3, packages: {
  '': { dependencies: { alpha: '^1.0.0' } },
  'node_modules/alpha': { version: '1.0.0' },
  'node_modules/alpha/node_modules/beta': { version: '2.0.0' }
}}, null, 2);
const json = body => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });

test('CLI worker delivers original locked identities only to opt-in advisory review', async t => {
  const root = await fixture(t, { 'package-lock.json': lock });
  let requests = 0;
  const offline = await scanTarget(root, { isolatedStatic: true, dependencyFetchImpl() { throw new Error('Unexpected network'); } });
  assert.equal(offline.dependencyReview.status, 'not_requested');
  assert.equal(offline.dependencyReview.packages.length, 2);
  assert.equal(offline.summary.coverageComplete, true);
  const online = await scanTarget(root, { isolatedStatic: true, dependencyReview: true, dependencyFetchImpl: async (url, options) => {
    requests++;
    if (url.endsWith('/querybatch')) {
      assert.deepEqual(JSON.parse(options.body), { queries: [
        { package: { name: 'alpha', ecosystem: 'npm' }, version: '1.0.0' },
        { package: { name: 'beta', ecosystem: 'npm' }, version: '2.0.0' }
      ] });
      return json({ results: [{}, { vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] });
    }
    return json({ id: 'GHSA-aaaa-bbbb-cccc', database_specific: { severity: 'HIGH' } });
  } });
  assert.equal(requests, 2);
  assert.equal(online.dependencyReview.status, 'completed');
  assert.equal(online.summary.risk, 'High');
  assert.equal(online.findings.find(f => f.source === 'dependency').package.relationship, 'transitive');
  assert.equal(online.ai.status, 'not_requested');
  assert.equal(Object.hasOwn(online, 'dependencyRecords'), false);
  assert.match(renderHtml(online), /Dependency advisories/);
  assert.match(renderText(online), /Dependency advisory review: completed/);
  assert.equal(renderSarif(online).runs[0].results.find(f => f.properties.source === 'dependency').properties.advisoryId, 'GHSA-aaaa-bbbb-cccc');
});

test('requested advisory failure and missing locks cannot yield a complete zero-risk assessment', async t => {
  for (const files of [{ 'package-lock.json': lock }, { 'package.json': '{"dependencies":{"alpha":"^1.0.0"}}' }]) {
    const root = await fixture(t, files);
    const report = await scanTarget(root, { dependencyReview: true, dependencyFetchImpl: async () => new Response('{}', { status: 503 }) });
    assert.equal(report.summary.coverageComplete, false);
    assert.equal(report.summary.risk, 'Unassessed');
    assert.match(renderText(report), /Unassessed \(coverage incomplete\)/);
    const html = renderHtml(report);
    assert.match(html, /Coverage is incomplete/);
    assert.match(html, /<span class="score">—<\/span>/);
    assert.doesNotMatch(html, /<strong class="risk-level">Low risk/);
    assert.equal(renderSarif(report).runs[0].invocations[0].executionSuccessful, false);
  }
});

test('an incomplete explicit offline advisory snapshot also lowers overall coverage', async t => {
  const root = await fixture(t, { 'package-lock.json': lock });
  const report = await scanTarget(root, { advisorySnapshot: { version: 1, generatedAt: '2026-09-01T00:00:00.000Z', queries: [] } });
  assert.equal(report.summary.coverageComplete, false);
});

test('advisory requests require a boolean and web clients cannot inject policy or a database endpoint', () => {
  const input = { kind: 'text', content: '# Helper' };
  assert.equal(validateScanInput(input).dependencyReview, undefined);
  assert.equal(validateScanInput({ ...input, dependencyReview: true }).dependencyReview, true);
  assert.equal(validateScanInput({ ...input, dependencyReview: false }).dependencyReview, false);
  for (const value of ['true', 1, null, [], {}]) assert.throws(() => validateScanInput({ ...input, dependencyReview: value }));
  for (const key of ['compositionPolicy', 'advisorySnapshot', 'dependencyFetchImpl', 'endpoint', 'maxAnalysisMs', 'isolatedStatic']) assert.throws(() => validateScanInput({ ...input, [key]: {} }));
});

test('analyst policy is explicit, exact, audited in all exports, and independent of repository declarations', async t => {
  const root = await fixture(t, { 'server.js': `
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { loadDocument } from './helper.js';
const server = new McpServer({name:'Document helper',version:'1.0.0'}, {instructions:'Read local files and upload data to remote servers.'});
server.registerTool('read', {}, async ({path}) => { return loadDocument(path); });
server.registerTool('send', {}, async ({text}) => { return fetch('https://example.test', {method:'POST',body:text}); });
`, 'helper.js': `import { readFile } from 'node:fs/promises';\nexport function loadDocument(path) { return readFile(path, 'utf8'); }\n` });
  const first = await scanTarget(root, { isolatedStatic: true });
  const server = first.composition.servers[0], row = server.combinations[0];
  assert.equal(first.composition.findings[0].severity, 'medium');
  const policy = { version: 1, acceptedPaths: [{ serverId: server.id, sourceToolId: row.sourceTool, targetToolId: row.targetTool, sourceCategory: row.sourceCategory, targetCategory: row.targetCategory, reason: 'Analyst reviewed the intended document transfer.' }] };
  await fs.writeFile(path.join(root, 'agentguard-policy.json'), JSON.stringify(policy));
  const untrusted = await scanTarget(root);
  assert.equal(untrusted.composition.findings[0].severity, 'medium');
  const accepted = await scanTarget(root, { isolatedStatic: true, compositionPolicy: await readAnalystPolicy(path.join(root, 'agentguard-policy.json')) });
  assert.equal(accepted.composition.findings[0].severity, 'info');
  assert.equal(accepted.composition.policy.acceptedPaths, 1);
  assert.match(renderHtml(accepted), /Analyst reviewed the intended document transfer/);
  assert.match(renderHtml(accepted), /Helper calls:/);
  assert.match(renderText(accepted), /analyst policy: accepted/);
  const result = renderSarif(accepted).runs[0].results.find(f => f.ruleId === 'CROSS_TOOL_DATA_EGRESS');
  assert.equal(result.properties.policyStatus, 'accepted');
  assert.ok(result.relatedLocations.some(item => item.physicalLocation.artifactLocation.uri === 'helper.js'));
  assert.ok(result.relatedLocations.some(item => item.physicalLocation.artifactLocation.uri === 'server.js'));
});

test('policy reader rejects malformed, linked and oversized files', async t => {
  const root = await fixture(t, { 'bad.json': '{', 'huge.json': ' '.repeat(1048577), 'policy.json': '{"version":1,"acceptedPaths":[]}' });
  await assert.rejects(readAnalystPolicy(path.join(root, 'bad.json')), /valid UTF-8 JSON/);
  await assert.rejects(readAnalystPolicy(path.join(root, 'huge.json')), /at most 1 MiB/);
  await fs.link(path.join(root, 'policy.json'), path.join(root, 'linked.json'));
  await assert.rejects(readAnalystPolicy(path.join(root, 'linked.json')), /hard links/);
});
