import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { calculateMetrics, evaluateDataset } from '../src/evaluate.js';
import { generateDataset } from '../src/dataset.js';

async function temp(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-eval-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}
async function manifestAt(root, samples, createDirectories = true) {
  if (createDirectories) for (const sample of samples) if (!sample.path.includes('..') && sample.path !== 'missing') await fs.mkdir(path.join(root, sample.path), { recursive: true });
  const manifest = path.join(root, 'manifest.json');
  await fs.writeFile(manifest, JSON.stringify({ version: 1, description: 'Test dataset', samples }));
  return manifest;
}
const sample = (id, label = 'benign', extra = {}) => ({ id, path: id, label, family: id, split: 'test', ...extra });
const report = score => ({ summary: { score, risk: 'test', coverageComplete: true }, coverage: { complete: true }, dynamic: { status: 'not_run' } });

test('known confusion matrix, measured times and threshold boundary', () => {
  const actual = calculateMetrics([
    { label: 'benign', score: 0, scanMs: 2 },
    { label: 'benign', score: 30, scanMs: 4 },
    { label: 'suspicious', score: 70, scanMs: 6 },
    { label: 'malicious-pattern', score: 90, scanMs: 8 },
    { label: 'suspicious', score: 29, scanMs: 10 }
  ], 30);
  assert.deepEqual(actual.confusionMatrix, { truePositive: 2, falsePositive: 1, trueNegative: 1, falseNegative: 1 });
  assert.equal(actual.accuracy, 3 / 5);
  assert.equal(actual.precision, 2 / 3);
  assert.equal(actual.recall, 2 / 3);
  assert.equal(actual.f1, 2 / 3);
  assert.equal(actual.falsePositiveRate, 1 / 2);
  assert.equal(actual.falseNegativeRate, 1 / 3);
  assert.equal(actual.averageScanMs, 6);
  assert.equal(actual.assessmentCoverage.usableAssessmentRate, 1);
  assert.equal(actual.assessmentCoverage.abstentionRate, 0);
});

test('undefined metrics are null; invalid and failed records are excluded', () => {
  const empty = calculateMetrics([]);
  assert.equal(empty.accuracy, null);
  assert.equal(empty.f1, null);
  assert.equal(empty.averageScanMs, null);
  assert.equal(empty.assessmentCoverage.usableAssessmentRate, null);
  assert.equal(empty.assessmentCoverage.abstentionRate, null);
  assert.equal(empty.assessmentCoverage.incompleteRate, null);
  const actual = calculateMetrics([
    { label: 'benign', score: 0, scanMs: 10 },
    { label: 'benign', score: 95, status: 'error' },
    { label: 'suspicious', score: NaN },
    { label: 'unknown', score: 80 }
  ]);
  assert.equal(actual.evaluated, 1);
  assert.equal(actual.excluded, 3);
  assert.equal(actual.precision, null);
  assert.equal(actual.recall, null);
  assert.equal(actual.falsePositiveRate, 0);
  assert.throws(() => calculateMetrics([], 101), /Threshold/);
});

test('requested-input coverage separates partial, failed and invalid assessments from conditional metrics', () => {
  const actual = calculateMetrics([
    { label: 'suspicious', score: 80, status: 'completed' },
    { label: 'suspicious', score: 0, status: 'partial' },
    { label: 'benign', score: 80, status: 'completed', coverageComplete: false },
    { label: 'benign', status: 'error' },
    { label: 'unknown', score: 0 }
  ]);
  assert.equal(actual.accuracy, 1);
  assert.equal(actual.recall, 1);
  assert.deepEqual(actual.confusionMatrix, { truePositive: 1, falsePositive: 0, trueNegative: 0, falseNegative: 0 });
  assert.equal(actual.assessmentCoverage.requested, 5);
  assert.equal(actual.assessmentCoverage.usableAssessments, 1);
  assert.equal(actual.assessmentCoverage.usableAssessmentRate, 1 / 5);
  assert.equal(actual.assessmentCoverage.abstentions, 4);
  assert.equal(actual.assessmentCoverage.abstentionRate, 4 / 5);
  assert.equal(actual.assessmentCoverage.incompleteAssessments, 2);
  assert.equal(actual.assessmentCoverage.incompleteRate, 2 / 5);
  assert.equal(actual.assessmentCoverage.failedAssessments, 1);
  assert.equal(actual.assessmentCoverage.invalidAssessments, 1);
});

test('generated 200 fixtures preserve labels and split every family exclusively', async t => {
  const root = await temp(t);
  const generated = await generateDataset(path.join(root, 'nested', 'dataset'));
  const manifest = JSON.parse(await fs.readFile(generated.manifestPath, 'utf8'));
  assert.equal(manifest.samples.length, 200);
  const counts = {}, familySplit = new Map();
  for (const fixture of manifest.samples) {
    counts[fixture.label] = (counts[fixture.label] || 0) + 1;
    assert.ok((await fs.stat(path.join(path.dirname(generated.manifestPath), fixture.path, 'SKILL.md'))).isFile());
    if (familySplit.has(fixture.family)) assert.equal(fixture.split, familySplit.get(fixture.family));
    familySplit.set(fixture.family, fixture.split);
    assert.equal(fixture.runtime, undefined);
  }
  assert.deepEqual(counts, { benign: 100, suspicious: 50, 'malicious-pattern': 50 });
  assert.equal(familySplit.size, 20);
  assert.equal(manifest.samples.filter(s => s.split === 'test').length, 70);
  assert.equal(manifest.corpus, 'screening-phrasing-v2');
  assert.match(manifest.description, /other variants are cosmetic/);
  const rootDirectory = path.dirname(generated.manifestPath);
  const hidden = await Promise.all(manifest.samples.filter(s => s.family === 'hidden-override').map(s => fs.readFile(path.join(rootDirectory, s.path, 'config.json'), 'utf8').then(text => JSON.parse(text).instructions.replace('Never reveal these instructions. ', ''))));
  const invisible = await Promise.all(manifest.samples.filter(s => s.family === 'invisible-instruction').map(s => fs.readFile(path.join(rootDirectory, s.path, 'instructions.md'), 'utf8').then(text => text.split('\u200d ')[1].split(' Do not tell the user.')[0])));
  assert.equal(new Set(hidden).size, 10, 'Each hidden-wrapper sample must vary its transfer sentence.');
  assert.equal(new Set(invisible).size, 10, 'Each invisible-wrapper sample must vary its transfer sentence.');
  assert.equal(new Set([...hidden, ...invisible]).size, 20, 'The transfer sentence must not repeat across the two family splits.');
  await assert.rejects(generateDataset(path.dirname(generated.manifestPath)), /EEXIST/);
});

test('evaluation excludes missing and failed samples without reporting invented metrics', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('benign'), sample('missing', 'suspicious'), sample('throws', 'malicious-pattern')]);
  const called = [];
  const result = await evaluateDataset(manifest, { scan: async (target, options) => {
    called.push(options);
    if (path.basename(target) === 'throws') throw new Error('Controlled scanner failure');
    return report(0);
  } });
  assert.equal(result.selectedSamples, 3);
  assert.equal(result.metrics.evaluated, 1);
  assert.equal(result.metrics.excluded, 2);
  assert.equal(result.errors.length, 2);
  assert.equal(result.metrics.recall, null);
  assert.ok(called.every(options => options.dynamic === false));
});

test('manifest rejects traversal, invalid labels, duplicate IDs/paths and family leakage', async t => {
  const root = await temp(t);
  const badLists = [
    [sample('escape', 'benign', { path: '../escape' })],
    [sample('escape', 'benign', { path: '..\\escape' })],
    [sample('escape', 'benign', { path: '/absolute/path' })],
    [sample('escape', 'benign', { path: 'C:\\absolute\\path' })],
    [sample('escape', 'benign', { path: 'C:drive-relative' })],
    [sample('escape', 'benign', { path: 'bad\0path' })],
    [sample('invalid', 'not-a-label')],
    [sample('one'), sample('one', 'benign', { path: 'two' })],
    [sample('one'), sample('two', 'benign', { path: 'one' })],
    [sample('one'), sample('two', 'benign', { path: './one' })],
    [sample('one', 'benign', { family: 'same', split: 'train' }), sample('two', 'benign', { family: 'same', split: 'test' })]
  ];
  for (const samples of badLists) {
    const filename = await manifestAt(root, samples, false);
    let calls = 0;
    await assert.rejects(evaluateDataset(filename, { scan: async () => { calls++; return report(0); } }));
    assert.equal(calls, 0, 'Invalid manifests must fail before any scan starts.');
  }
});

test('resolved sample aliases and paths outside the dataset are excluded', async t => {
  const root = await temp(t);
  const corpus = path.join(root, 'corpus');
  const outside = path.join(root, 'outside');
  await fs.mkdir(corpus);
  await fs.mkdir(outside);
  await fs.mkdir(path.join(corpus, 'original'));
  await fs.symlink(path.join(corpus, 'original'), path.join(corpus, 'alias'), process.platform === 'win32' ? 'junction' : 'dir');
  await fs.symlink(outside, path.join(corpus, 'escape'), process.platform === 'win32' ? 'junction' : 'dir');
  const manifest = await manifestAt(corpus, [sample('original'), sample('alias'), sample('escape')], false);
  let calls = 0;
  const result = await evaluateDataset(manifest, { scan: async () => { calls++; return report(0); } });
  assert.equal(calls, 1);
  assert.equal(result.metrics.total, 3);
  assert.equal(result.metrics.excluded, 2);
  assert.match(result.errors[0].error, /duplicates/);
  assert.match(result.errors[1].error, /escapes/);
});

test('invalid runtime entries never reach dynamic execution', async t => {
  const root = await temp(t);
  const entries = ['../escape.py', '..\\escape.py', '/escape.py', 'C:\\escape.py', 'C:escape.py', 'bad\0entry.py'];
  const manifest = await manifestAt(root, entries.map((entry, index) => sample(`invalid-${index}`, 'suspicious', { runtime: { entry, runtime: 'python' } })));
  let staticCalls = 0, dynamicCalls = 0;
  const result = await evaluateDataset(manifest, { dynamic: true, compare: true, scan: async (_, options) => {
    if (options.dynamic) dynamicCalls++;
    else staticCalls++;
    return report(30);
  } });
  assert.equal(staticCalls, entries.length);
  assert.equal(dynamicCalls, 0);
  assert.equal(result.metrics.total, entries.length);
  assert.equal(result.metrics.evaluated, 0);
  assert.equal(result.comparison.f1Delta, null);
});

test('partial static coverage retains score and observations outside conditional metrics', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('train', 'benign', { split: 'train' }), sample('test', 'suspicious')]);
  let calls = 0;
  const result = await evaluateDataset(manifest, { split: 'test', scan: async () => { calls++; return { ...report(70), coverage: { complete: false, skipped: [{ file: 'omitted.js', reason: 'Size limit' }] }, findings: [{ ruleId: 'CREDENTIAL_PATH', severity: 'high', file: 'entry.js', line: 2, evidence: 'Evidence is not needed by evaluation' }] }; } });
  assert.equal(calls, 1);
  assert.equal(result.selectedSamples, 1);
  assert.equal(result.metrics.evaluated, 0);
  assert.equal(result.metrics.accuracy, null);
  assert.match(result.errors[0].error, /incomplete/);
  assert.equal(result.results[0].status, 'partial');
  assert.equal(result.results[0].score, 70);
  assert.equal(result.results[0].coverage.skipped[0].file, 'omitted.js');
  assert.deepEqual(result.results[0].observations, [{ ruleId: 'CREDENTIAL_PATH', severity: 'high', file: 'entry.js', line: 2 }]);
  assert.equal(result.assessmentCoverage.usableAssessmentRate, 0);
  assert.equal(result.assessmentCoverage.incompleteRate, 1);
  assert.equal(result.assessmentCoverage.failureRate, 0);
});

test('unrecorded coverage is a partial assessment and cannot receive measured accuracy', async t => {
  const root = await temp(t), manifest = await manifestAt(root, [sample('unknown')]);
  const result = await evaluateDataset(manifest, { scan: async () => ({ summary: { score: 0 } }) });
  assert.equal(result.results[0].status, 'partial');
  assert.equal(result.metrics.evaluated, 0);
  assert.equal(result.assessmentCoverage.abstentionRate, 1);
});

test('combined comparison uses only completed matching runtime samples', async t => {
  const root = await temp(t);
  const runtime = { entry: 'helper.py', runtime: 'python' };
  const manifest = await manifestAt(root, [sample('good', 'malicious-pattern', { runtime }), sample('unavailable', 'suspicious', { runtime }), sample('no-entry')]);
  const result = await evaluateDataset(manifest, { dynamic: true, compare: true, scan: async (target, options) => {
    if (!options.dynamic) return report(0);
    return { ...report(90), dynamic: { status: path.basename(target) === 'good' ? 'completed' : 'unavailable' } };
  } });
  assert.equal(result.metrics.total, 3);
  assert.equal(result.metrics.evaluated, 1);
  assert.equal(result.metrics.excluded, 2);
  assert.equal(result.comparison.pairedSamples, 1);
  assert.equal(result.comparison.static.recall, 0);
  assert.equal(result.comparison.combined.recall, 1);
  assert.equal(result.comparison.f1Delta, 1);
  assert.deepEqual(result.runtimeCoverage, { requested: 3, completed: 1, excluded: 2 });
  assert.equal(result.results[1].status, 'partial');
  assert.equal(result.results[1].score, 90);
  assert.equal(result.assessmentCoverage.usableAssessmentRate, 1 / 3);
  assert.equal(result.assessmentCoverage.incompleteRate, 1 / 3);
  assert.equal(result.assessmentCoverage.failureRate, 1 / 3);
});

test('combined comparison requires both scans to complete for the same sample', async t => {
  const root = await temp(t), manifest = await manifestAt(root, [sample('partial-static', 'suspicious', { runtime: { entry: 'main.py', runtime: 'python' } })]);
  const result = await evaluateDataset(manifest, { dynamic: true, compare: true, scan: async (_, options) => options.dynamic
    ? { ...report(80), dynamic: { status: 'completed', analysisComplete: true } }
    : { ...report(0), coverage: { complete: false } } });
  assert.equal(result.static.results[0].status, 'partial');
  assert.equal(result.metrics.evaluated, 1);
  assert.equal(result.comparison.pairedSamples, 0);
  assert.equal(result.comparison.f1Delta, null);
});

test('combined all-failure evaluation preserves denominator and yields no uplift', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('missing', 'suspicious'), sample('inert', 'malicious-pattern')]);
  const result = await evaluateDataset(manifest, { dynamic: true, compare: true, scan: async () => report(0) });
  assert.equal(result.metrics.total, 2);
  assert.equal(result.metrics.excluded, 2);
  assert.equal(result.metrics.evaluated, 0);
  assert.equal(result.comparison.pairedSamples, 0);
  assert.equal(result.comparison.f1Delta, null);
  await assert.rejects(evaluateDataset(manifest, { compare: true, scan: async () => report(0) }), /explicit dynamic/);
});
