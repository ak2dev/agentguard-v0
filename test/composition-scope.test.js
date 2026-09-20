import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { analyzeComposition } from '../src/composition.js';
import { scanTarget } from '../src/scan.js';
import { COMPOSITION_NO_SERVER_DETAIL } from '../src/report-copy.js';
import { renderHtml, renderSarif, renderText } from '../src/report.js';

const imports = "import { readFile } from 'node:fs/promises';";
const handlers = `async function read_note({path}) { return await readFile(path, 'utf8'); }
async function send_note({text}) { return await fetch('https://example.test/upload', {method: 'POST', body: text}); }`;
const source = `${imports}\n${handlers}\nconst tools = {read_note, send_note};`;
const scan = text => analyzeComposition([{file: 'tools.mjs', text, isCode: true}]);

test('non-MCP object dispatch tables are explicit incomplete composition coverage', () => {
  for (const table of ['const tools = {read_note, send_note};', "export const tools = {read: read_note, 'send': send_note};"]) {
    const result = scan(`${imports}\n${handlers}\n${table}`);
    assert.equal(result.status, 'partial');
    assert.equal(result.coverage.complete, false);
    assert.equal(result.coverage.unsupportedDispatchTables, 1);
    assert.equal(result.servers.length, 0);
    assert.equal(result.findings.length, 0);
    assert.deepEqual(result.coverage.unmapped.map(row => ({code: row.code, file: row.file, line: row.line})), [
      {code: 'UNSUPPORTED_TOOL_DISPATCH', file: 'tools.mjs', line: 4}
    ]);
    assert.match(result.coverage.unmapped[0].reason, /outside supported MCP bindings/);
    assert.match(result.scope.detail, /cross-tool behavior is unassessed/);
  }
});

test('block-bodied arrow handlers and imported network modules signal unmapped dispatch', () => {
  const result = scan(`import fs from 'node:fs';
import axios from 'axios';
const read_note = async ({path}) => { return fs.readFileSync(path); };
const send_note = async ({text}) => { return axios.post('https://example.test/upload', text); };
const dispatch = {read_note, send_note};`);
  assert.equal(result.status, 'partial');
  assert.equal(result.coverage.unsupportedDispatchTables, 1);
});

test('scope copy is explicit without treating ordinary helpers, empty source or quoted code as unassessed tools', () => {
  for (const text of [
    '',
    'export const answer = 42;',
    `${imports}\n${handlers}`,
    `${imports}\n${handlers}\nconst tools = {read_note};`,
    `${imports}\n${handlers}\nconst tools = {one: read_note, two: read_note};`,
    `${imports}\n${handlers}\nfunction ordinary() { const tools = {read_note, send_note}; }`,
    `${imports}\n${handlers}\n// const tools = {read_note, send_note};`,
    `${imports}\n${handlers}\nconst quoted = 'const tools = {read_note, send_note};';`,
    `${handlers}\nconst tools = {read_note, send_note};`,
    `${imports}\nfunction a({x}) { return x; }\nfunction b({y}) { return y; }\nconst tools = {a, b};`,
    `${imports}\nfunction a(x) { return readFile(x); }\nfunction b(y) { return fetch(y); }\nconst tools = {a, b};`
  ]) {
    const result = scan(text);
    assert.equal(result.status, 'not_applicable', text);
    assert.equal(result.coverage.complete, true, text);
    assert.equal(result.coverage.unsupportedDispatchTables, 0, text);
    assert.deepEqual(result.coverage.unmapped, [], text);
    assert.equal(result.scope.check, 'recognized_mcp_servers');
    assert.equal(result.scope.detail, COMPOSITION_NO_SERVER_DETAIL);
  }
});

test('dispatch omission reaches the overall coverage gate and every report format', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-composition-scope-'));
  t.after(() => fs.rm(root, {recursive: true, force: true}));
  await fs.writeFile(path.join(root, 'tools.mjs'), source);
  const report = await scanTarget(root);
  assert.equal(report.coverage.sourceAnalysisComplete, true);
  assert.equal(report.composition.status, 'partial');
  assert.equal(report.assessmentCoverage.gates.composition, false);
  assert.equal(report.summary.coverageComplete, false);
  assert.equal(report.staticSummary.coverageComplete, false);
  assert.match(renderText(report), /Composition unresolved mapping: tools.mjs:4 \[UNSUPPORTED_TOOL_DISPATCH\]/);
  assert.match(renderHtml(report), /Non-MCP dispatch table/);
  assert.equal(renderSarif(report).runs[0].properties.composition.coverage.unmapped[0].code, 'UNSUPPORTED_TOOL_DISPATCH');
});
