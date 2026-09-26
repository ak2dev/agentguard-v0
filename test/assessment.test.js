import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scanTarget } from '../src/scan.js';
import { renderHtml, renderText, renderSarif } from '../src/report.js';
const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, windowsHide: true });
const sha = value => createHash('sha256').update(value).digest('hex');
async function fixture(t, files) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-assessment-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const [file, content] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await fs.writeFile(path.join(root, file), content);
  }
  return root;
}

test('pinned MCP configuration visibly excludes its remote implementation in every report format', async t => {
  const root = await fixture(t, { 'mcp.json': JSON.stringify({ mcpServers: { example: { command: 'npx', args: ['-y', 'arbitrary-package@1.2.3'] } } }) });
  for (const target of [root, path.join(root, 'mcp.json')]) {
    const report = await scanTarget(target, { isolatedStatic: true });
    assert.equal(report.summary.coverageComplete, false);
    assert.equal(report.summary.risk, 'Unassessed');
    assert.equal(report.scope.configuration.status, 'inspected');
    assert.equal(report.scope.implementation.filesInspected, 0);
    assert.equal(report.scope.implementation.status, 'incomplete');
    assert.equal(report.scope.advisoryLookup.status, 'not_applicable');
    assert.equal(report.scope.aiExcerpts.status, 'not_requested');
    assert.equal(report.scope.runtimeWorkload.status, 'not_run');
    assert.match(renderHtml(report), /Referenced implementation was not inspected/);
    assert.match(renderText(report), /Referenced implementation was not inspected/);
    const sarif = renderSarif(report);
    assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
    assert.deepEqual(sarif.runs[0].properties.scope, report.scope);
  }
  const result = run('scan', root, '--format', 'json');
  assert.equal(result.status, 2, result.stderr);
});

test('manifest hashes bytes actually read, including encoding and local changes, with worker parity', async t => {
  const bytes = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('print("ready")\r\n', 'utf16le')]);
  const commit = 'e'.repeat(40);
  const root = await fixture(t, { 'main.py': bytes, '.git/HEAD': 'ref: refs/heads/main\n', '.git/refs/heads/main': commit + '\n' });
  const first = await scanTarget(root);
  const isolated = await scanTarget(root, { isolatedStatic: true });
  assert.equal(first.manifest.files.find(file => file.file === 'main.py').sha256, sha(bytes));
  assert.deepEqual(first.manifest.files, isolated.manifest.files);
  assert.equal(first.manifest.inspectedContentSha256, isolated.manifest.inspectedContentSha256);
  assert.equal(first.manifest.repository.resolvedCommit, commit);
  assert.match(first.manifest.scanner.sourceSha256, /^[a-f0-9]{64}$/);
  assert.equal(first.scope.implementation.status, 'inspected');
  await fs.writeFile(path.join(root, 'main.py'), 'print("changed")\n');
  const changed = await scanTarget(root);
  assert.notEqual(changed.manifest.inspectedContentSha256, first.manifest.inspectedContentSha256);
  assert.equal(changed.manifest.repository.resolvedCommit, commit);
  assert.deepEqual(renderSarif(changed).runs[0].properties.manifest, changed.manifest);
});

test('a digest matching a secret is withheld and cannot claim complete provenance', async t => {
  const content = 'console.log("ready");\n', secret = sha(content);
  const root = await fixture(t, { 'helper.js': content, 'config.py': `api_key = "${secret}"\nprint("ready")\n` });
  const report = await scanTarget(root);
  assert.equal(report.manifest.files.find(file => file.file === 'helper.js').sha256, null);
  assert.equal(report.manifest.complete, false);
  assert.equal(JSON.stringify(report).includes(secret), false);
});

test('unknown MCP commands cannot borrow implementation coverage from unrelated code', async t => {
  const root = await fixture(t, { 'helper.js': 'console.log("unrelated");', 'mcp.json': JSON.stringify({ mcpServers: { example: { command: 'unseen-mcp-server', args: [] } } }) });
  const report = await scanTarget(root);
  assert.equal(report.scope.implementation.status, 'incomplete');
  assert.ok(report.scope.implementation.filesInspected > 0);
  assert.equal(report.summary.coverageComplete, false);
});

test('severity CI policy rejects a medium finding with Low aggregate score and preserves incomplete exit 2', async t => {
  const root = await fixture(t, { 'main.js': 'const options = {shell: true};\n' });
  const scored = run('scan', root, '--format', 'json', '--fail-on', 'medium');
  assert.equal(scored.status, 1, scored.stderr);
  const report = JSON.parse(scored.stdout);
  assert.equal(report.summary.risk, 'Medium');
  assert.equal(report.summary.highestFindingSeverity, 'medium');
  assert.match(renderText(report), /Highest finding severity: medium/);
  assert.match(renderHtml(report), /Highest finding severity<\/span><strong>medium/);
  assert.equal(run('scan', root, '--fail-on-severity', 'medium').status, 1);
  assert.equal(run('scan', root, '--fail-on-severity', 'high').status, 0);
  assert.equal(run('scan', root, '--fail-on-severity', 'bogus').status, 2);
  await fs.writeFile(path.join(root, 'extra.js'), 'console.log("extra");');
  assert.equal(run('scan', root, '--fail-on-severity', 'medium', '--max-files', '1').status, 2);
});

test('runtime parser incompleteness propagates through scan summary, scope and SARIF', async t => {
  const root = await fixture(t, { 'main.py': 'print("ready")\n' });
  const imageId = `sha256:${'a'.repeat(64)}`;
  let token;
  const output = stdout => ({ code: 0, stdout, stderr: '', timedOut: false, overflow: false });
  const execute = async args => {
    if (args[0] === 'info') return output(args.includes('{{json .Runtimes}}') ? '{"runsc":{}}' : 'linux\n');
    if (args[0] === 'image') return output(JSON.stringify([{ Id: imageId, Os: 'linux', Config: { Labels: { 'org.agentguard.sandbox': '2' } } }]));
    if (args[0] === 'create') { token = args.find(arg => arg.startsWith('AGENTGUARD_MONITOR_TOKEN=')).split('=')[1]; return output('container-id\n'); }
    if (args[0] === 'rm') return output('');
    if (args[0] === 'start') return output(`AGENTGUARD_MONITOR_V2:${token}:${JSON.stringify({
      status: 'ok', exitCode: 0, trace: '42 execve("/usr/bin/python3", ["python3", "main.py"], 0x0) = 0\n42 openat(9, "main.py", O_WRONLY) = -1 EACCES (Permission denied)\n',
      truncated: false, environmentReads: [], environmentStatus: 'complete',
      isolation: { version: 2, verified: true, observerUid: 0, targetUid: 65532, targetGid: 65532, capabilities: 'none', noNewPrivileges: true }
    })}\n`);
    throw new Error('Unexpected operation');
  };
  const report = await scanTarget(root, { dynamic: true, entry: 'main.py', runtime: 'python', execute });
  assert.equal(report.dynamic.analysisComplete, false);
  assert.equal(report.summary.coverageComplete, false);
  assert.equal(report.scope.runtimeWorkload.analysisComplete, false);
  assert.equal(renderSarif(report).runs[0].invocations[0].executionSuccessful, false);
  assert.match(renderText(report), /Assessment coverage: incomplete/);
  assert.equal(report.manifest.runtime.imageId, imageId);
});
