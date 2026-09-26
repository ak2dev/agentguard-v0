import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { createJobManager } from '../src/web-jobs.js';
import { ACQUISITION_ERRORS } from '../src/acquire-errors.js';
import { AI_DIAGNOSTICS } from '../src/ai-diagnostics.js';

const testToken = `ghp_${'a'.repeat(30)}`;
const upload = { kind: 'file', filename: 'tool.js', content: `throw new Error('This submitted source must never run');\nconst secret = process.env.GITHUB_TOKEN;\nconst token = '${testToken}';\n` };
const hangingWorker = new URL(`data:text/javascript,${encodeURIComponent(`
  import { parentPort, workerData } from 'node:worker_threads';
  import fs from 'node:fs/promises';
  import path from 'node:path';
  await fs.writeFile(path.join(workerData.jobDir, 'worker-marker.txt'), 'private temporary source');
  parentPort.postMessage({ type: 'stage', stage: 'analyzing' });
  setInterval(() => {}, 1000);
`)}`);
async function fixture(t, options = {}) {
  const parent = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-jobs-test-'));
  const manager = await createJobManager({ tempParent: parent, ...options });
  const [rootName] = await fs.readdir(parent);
  const root = path.join(parent, rootName);
  t.after(async () => { await manager.close(); await fs.rm(parent, { recursive: true, force: true }); });
  return { manager, parent, root };
}
async function until(read, predicate, timeout = 10000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = read();
    if (predicate(value)) return value;
    await delay(10);
  }
  assert.fail('Job did not reach the expected state within the test limit.');
}
const finished = job => job && ['completed', 'failed'].includes(job.status);

test('real worker stages uploads above the old folder and per-file limits with honest coverage', async t => {
  const { manager } = await fixture(t);
  const contentBase64 = Buffer.alloc(11 * 1024 * 1024, 32).toString('base64');
  const job = manager.submit('alice', { kind: 'files', filename: 'large-skill', files: [
    { path: 'SKILL.md', contentBase64: Buffer.from('# Summarize supplied text.').toString('base64') },
    ...Array.from({ length: 3 }, (_, i) => ({ path: `${i}.bin`, contentBase64 }))
  ] });
  const result = await until(() => manager.get('alice', job.id), finished, 30000);
  assert.equal(result.status, 'completed', result.error);
  const report = manager.getReport('alice', job.id);
  assert.equal(report.summary.coverageComplete, false, 'Accepting assets does not claim they were analyzed');
});

test('queue input memory budget rejects overload and recovers after queued and running cancellations', async t => {
  const { manager } = await fixture(t, { concurrency: 1, maxInputBytes: 20, workerUrl: hangingWorker });
  const input = { kind: 'text', filename: 'SKILL.md', content: '1234567890' };
  const first = manager.submit('alice', input);
  const second = manager.submit('alice', input);
  assert.throws(() => manager.submit('alice', input), error => error.statusCode === 429 && /memory budget/.test(error.message));
  await manager.remove('alice', second.id);
  const third = manager.submit('alice', input);
  await manager.remove('alice', first.id);
  const fourth = manager.submit('alice', input);
  assert.ok(third.id && fourth.id);
});

test('queue preserves independent scanner attachments and baseline through the real worker', async t => {
  const { manager } = await fixture(t);
  const initial = manager.submit('alice', { kind: 'text', filename: 'SKILL.md', content: '# Helper\nSummarize documents.' });
  await until(() => manager.get('alice', initial.id), finished);
  const baseline = JSON.stringify(manager.getReport('alice', initial.id));
  const externalReports = [{ name: 'semgrep.json', content: JSON.stringify({ paths: { scanned: ['SKILL.md'] }, results: [{ check_id: 'fixture', path: 'SKILL.md', start: { line: 1 }, extra: { message: 'Fixture finding', severity: 'ERROR' } }] }) }];
  const current = manager.submit('alice', { kind: 'text', filename: 'SKILL.md', content: '# Helper\nSummarize documents.', baseline, externalReports });
  externalReports[0].content = '{}';
  const completed = await until(() => manager.get('alice', current.id), finished);
  assert.equal(completed.status, 'completed', completed.error);
  const report = manager.getReport('alice', current.id);
  assert.equal(report.unified.runs.length, 1); assert.equal(report.unified.findings.length, 1);
  assert.equal(report.riskDiff.status, 'compared'); assert.equal(report.riskDiff.findings.added.length, 1);
  assert.equal(report.dynamic.status, 'not_run');
});

test('uploaded source is statically scanned, redacted, private and cleaned before completion', async t => {
  const { manager, root, parent } = await fixture(t);
  const submitted = manager.submit('alice', { ...upload, dynamic: true, entry: 'tool.js' });
  assert.equal(submitted.status, 'running');
  assert.equal(manager.getReport('alice', submitted.id), null);
  assert.equal(manager.get('bob', submitted.id), null);
  assert.equal(manager.getReport('bob', submitted.id), null);
  assert.deepEqual(manager.list('bob'), []);
  assert.equal(await manager.remove('bob', submitted.id), false);
  const completed = await until(() => manager.get('alice', submitted.id), finished);
  assert.equal(completed.status, 'completed', completed.error);
  assert.equal('owner' in completed, false);
  assert.equal(completed.label, 'tool.js');
  assert.ok(completed.summary.totalFindings > 0);
  const report = manager.getReport('alice', submitted.id);
  assert.equal(report.target, 'tool.js');
  assert.equal(report.metadata.name, 'tool.js');
  assert.equal(report.acquisition.kind, 'upload');
  assert.equal(report.dynamic.status, 'not_run');
  assert.equal(report.coverage.filesScanned, 1);
  assert.equal(JSON.stringify(report).includes(parent), false);
  assert.equal(JSON.stringify(report).includes(testToken), false);
  assert.deepEqual(await fs.readdir(root), []);
  report.metadata.name = 'caller mutation';
  completed.summary.score = -99;
  assert.equal(manager.getReport('alice', submitted.id).metadata.name, 'tool.js');
  assert.notEqual(manager.get('alice', submitted.id).summary.score, -99);
});

test('pasted skill scans use their public filename and retain no source files', async t => {
  const { manager, root } = await fixture(t);
  const job = manager.submit('alice', { kind: 'text', filename: 'SKILL.md', content: '# Document helper\nSummarize documents.', purpose: 'Summarize documents' });
  const completed = await until(() => manager.get('alice', job.id), finished);
  assert.equal(completed.status, 'completed', completed.error);
  const report = manager.getReport('alice', job.id);
  assert.equal(report.target, 'SKILL.md');
  assert.equal(report.acquisition.kind, 'text');
  assert.equal(report.metadata.purpose, 'Summarize documents');
  assert.deepEqual(await fs.readdir(root), []);
});

test('folder workers revalidate paths and clean all staged subfolders after completion', async t => {
  const { manager, root, parent } = await fixture(t);
  const input = { kind: 'files', filename: 'Extracted folder', files: [
    { path: 'SKILL.md', contentBase64: Buffer.from('# Local helper').toString('base64') },
    { path: 'src/nested/tool.js', contentBase64: Buffer.from('throw new Error("Never run this source");').toString('base64') }
  ] };
  const good = manager.submit('alice', input);
  input.files[1].path = '../outside.js'; // Submission owns a copy.
  assert.equal((await until(() => manager.get('alice', good.id), finished)).status, 'completed');
  assert.equal(manager.getReport('alice', good.id).target, 'Extracted folder');
  assert.deepEqual(await fs.readdir(root), []);
  const bad = manager.submit('alice', input);
  assert.equal((await until(() => manager.get('alice', bad.id), finished)).status, 'failed');
  assert.deepEqual(await fs.readdir(root), []);
  assert.doesNotMatch(JSON.stringify(manager.get('alice', bad.id)), /outside|agentguard-web-/);
  assert.deepEqual(await fs.readdir(parent), [path.basename(root)]);
});

test('worker timeout ends processing and removes temporary source', async t => {
  const { manager, root } = await fixture(t, { workerUrl: hangingWorker, timeoutMs: 250 });
  const job = manager.submit('alice', upload);
  const result = await until(() => manager.get('alice', job.id), finished);
  assert.equal(result.status, 'failed');
  assert.match(result.error, /time limit/);
  assert.equal(manager.getReport('alice', job.id), null);
  assert.deepEqual(await fs.readdir(root), []);
});

test('queue limit is enforced and active removal frees a slot', async t => {
  const { manager, root } = await fixture(t, { concurrency: 1, maxQueued: 1, maxJobs: 6, workerUrl: hangingWorker, timeoutMs: 5000 });
  const first = manager.submit('alice', upload);
  const second = manager.submit('bob', upload);
  assert.equal(second.status, 'queued');
  assert.throws(() => manager.submit('charlie', upload), error => error.statusCode === 429);
  await until(() => manager.get('alice', first.id), job => job.stage === 'analyzing');
  assert.equal(await manager.remove('alice', first.id), true);
  assert.equal(manager.get('alice', first.id), null);
  await assert.rejects(fs.access(path.join(root, first.id)), { code: 'ENOENT' });
  await until(() => manager.get('bob', second.id), job => job.stage === 'analyzing');
  assert.equal(await manager.remove('bob', second.id), true);
  assert.deepEqual(await fs.readdir(root), []);
});

test('removing queued work does not run it and shutdown cancels running work', async t => {
  const { manager, parent, root } = await fixture(t, { concurrency: 1, workerUrl: hangingWorker, timeoutMs: 5000 });
  const first = manager.submit('alice', upload);
  const queued = manager.submit('alice', upload);
  assert.equal(queued.status, 'queued');
  assert.equal(await manager.remove('alice', queued.id), true);
  await assert.rejects(fs.access(path.join(root, queued.id)), { code: 'ENOENT' });
  await until(() => manager.get('alice', first.id), job => job.stage === 'analyzing');
  await Promise.all([manager.remove('alice', first.id), manager.close()]);
  assert.deepEqual(await fs.readdir(parent), []);
  assert.deepEqual(manager.list('alice'), []);
  assert.throws(() => manager.submit('alice', upload), error => error.statusCode === 503);
  await manager.close();
});

test('completed reports count toward retention capacity and expire automatically', async t => {
  const { manager, root } = await fixture(t, { maxJobs: 1, retentionMs: 80 });
  const job = manager.submit('alice', upload);
  const completed = await until(() => manager.get('alice', job.id), finished);
  assert.equal(completed.status, 'completed');
  assert.throws(() => manager.submit('alice', upload), error => error.statusCode === 429);
  await delay(110);
  assert.equal(manager.get('alice', job.id), null);
  assert.equal(manager.getReport('alice', job.id), null);
  assert.deepEqual(manager.list('alice'), []);
  assert.deepEqual(await fs.readdir(root), []);
  const next = manager.submit('alice', upload);
  assert.ok(next.id);
});

test('worker rejects unsafe filenames and exposes no internal exception text', async t => {
  const { manager, parent, root } = await fixture(t);
  const job = manager.submit('alice', { ...upload, filename: '../escaped.js' });
  const result = await until(() => manager.get('alice', job.id), finished);
  assert.equal(result.status, 'failed');
  assert.equal(result.error.includes(parent), false);
  await assert.rejects(fs.access(path.join(root, 'escaped.js')), { code: 'ENOENT' });
  assert.deepEqual(await fs.readdir(root), []);
});

test('real scan worker reports blocked GitHub networking without leaking exceptions', async t => {
  // A local bootstrap replaces fetch before loading the real worker; no request leaves this test.
  const workerUrl = new URL(`data:text/javascript,${encodeURIComponent(`
    globalThis.fetch = async () => {
      const cause = Object.assign(new Error('C:\\private\\source api_token=DO_NOT_EXPOSE'), { code: 'EACCES', syscall: 'connect' });
      throw new TypeError('https://private.example/token=DO_NOT_EXPOSE', { cause: new AggregateError([cause]) });
    };
    await import(${JSON.stringify(new URL('../src/web-worker.js', import.meta.url).href)});
  `)}`);
  const { manager, root } = await fixture(t, { workerUrl });
  const job = manager.submit('alice', { kind: 'github', url: 'https://github.com/example/public-repo', ref: 'HEAD' });
  const result = await until(() => manager.get('alice', job.id), finished);
  assert.equal(result.status, 'failed');
  assert.equal(result.errorCode, 'acquire_network_denied');
  assert.equal(result.error, ACQUISITION_ERRORS.acquire_network_denied);
  assert.equal(/DO_NOT_EXPOSE|private\.example|private.*source/.test(JSON.stringify(result)), false);
  assert.equal(manager.getReport('alice', job.id), null);
  assert.deepEqual(await fs.readdir(root), []);
});

test('worker failure codes are allowlisted and unknown diagnostics remain private', async t => {
  const workerUrl = new URL(`data:text/javascript,${encodeURIComponent(`
    import { parentPort, workerData } from 'node:worker_threads';
    parentPort.postMessage({ type: 'error', code: workerData.input.purpose, message: 'DO_NOT_EXPOSE', path: workerData.jobDir });
    parentPort.close();
  `)}`);
  const { manager, root } = await fixture(t, { workerUrl });
  for (const code of ['acquire_not_found', 'acquire_download_limit', 'acquire_expanded_limit', 'acquire_unsafe_archive', 'acquire_corrupt_archive', '__proto__', 'DO_NOT_EXPOSE']) {
    const job = manager.submit('alice', { ...upload, purpose: code });
    const result = await until(() => manager.get('alice', job.id), finished);
    assert.equal(result.status, 'failed');
    const expected = Object.hasOwn(ACQUISITION_ERRORS, code) ? code : 'scan';
    assert.equal(result.errorCode, expected);
    if (expected !== 'scan') assert.equal(result.error, ACQUISITION_ERRORS[expected]);
    assert.equal(JSON.stringify(result).includes('DO_NOT_EXPOSE'), false);
    assert.equal(JSON.stringify(result).includes(root), false);
    assert.deepEqual(await fs.readdir(root), []);
  }
});

test('AI failure summaries expose only fixed allowlisted diagnostics and retain static reports', async t => {
  const workerUrl = new URL(`data:text/javascript,${encodeURIComponent(`
    import { parentPort, workerData } from 'node:worker_threads';
    parentPort.postMessage({ type: 'result', report: {
      summary: { score: 35, risk: 'Medium', totalFindings: 2, coverageComplete: false, aiStatus: 'failed', aiDiagnostic: 'DO_NOT_EXPOSE' },
      ai: { status: 'failed', errorCode: workerData.input.purpose, error: 'DO_NOT_EXPOSE', path: workerData.jobDir },
      findings: [{ ruleId: 'AG-STATIC', source: 'static' }]
    } });
    parentPort.close();
  `)}`);
  const { manager, root } = await fixture(t, { workerUrl });
  for (const code of [...Object.keys(AI_DIAGNOSTICS), '__proto__', 'DO_NOT_EXPOSE', undefined]) {
    const job = manager.submit('alice', { ...upload, purpose: code, aiReview: true });
    const result = await until(() => manager.get('alice', job.id), finished);
    assert.equal(result.status, 'completed');
    assert.equal(result.summary.aiStatus, 'failed');
    assert.equal(result.summary.score, 35);
    if (Object.hasOwn(AI_DIAGNOSTICS, code)) {
      assert.equal(result.summary.aiErrorCode, code);
      assert.equal(result.summary.aiDiagnostic, AI_DIAGNOSTICS[code]);
    } else {
      assert.equal(Object.hasOwn(result.summary, 'aiErrorCode'), false);
      assert.equal(Object.hasOwn(result.summary, 'aiDiagnostic'), false);
    }
    assert.equal(JSON.stringify(result).includes('DO_NOT_EXPOSE'), false);
    assert.equal(JSON.stringify(manager.list('alice')).includes('DO_NOT_EXPOSE'), false);
    assert.equal(JSON.stringify(result).includes(root), false);
    assert.equal(manager.getReport('alice', job.id).findings[0].source, 'static');
    assert.deepEqual(await fs.readdir(root), []);
  }
});
