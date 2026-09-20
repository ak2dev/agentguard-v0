import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { COMPOSITION_BENCHMARK_RULE, calculateCompositionMetrics, generateCompositionDataset, evaluateCompositionDataset } from '../src/composition-benchmark.js';

async function temp(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-composition-eval-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}
const sample = (id, expectedComposition = false, extra = {}) => ({ id, path: id, family: id, split: 'test', expectedComposition, ...extra });
const finding = { ruleId: COMPOSITION_BENCHMARK_RULE, category: 'cross-tool-composition' };
const report = (findings = [], score = 0) => ({ findings, summary: { score, coverageComplete: true }, coverage: { complete: true }, composition: { coverage: { complete: true }, status: 'complete' } });
async function manifestAt(root, samples, create = true) {
  if (create) for (const item of samples) if (item.path !== 'missing') await fs.mkdir(path.join(root, item.path), { recursive: true });
  const filename = path.join(root, 'manifest.json');
  await fs.writeFile(filename, JSON.stringify({ version: 1, benchmark: 'cross-tool-composition', samples }));
  return filename;
}

test('composition metrics measure the independent boolean endpoint, including false positives and false negatives', () => {
  const metric = calculateCompositionMetrics([
    { status: 'completed', expectedComposition: true, predictedComposition: true, scanMs: 2 },
    { status: 'completed', expectedComposition: true, predictedComposition: true, scanMs: 4 },
    { status: 'completed', expectedComposition: true, predictedComposition: false, scanMs: 6 },
    { status: 'completed', expectedComposition: false, predictedComposition: true, scanMs: 8 },
    { status: 'completed', expectedComposition: false, predictedComposition: false, scanMs: 10 },
    { status: 'error', expectedComposition: false, predictedComposition: false, scanMs: 999 }
  ]);
  assert.deepEqual(metric.confusionMatrix, { truePositive: 2, falsePositive: 1, trueNegative: 1, falseNegative: 1 });
  assert.equal(metric.accuracy, 3 / 5);
  assert.equal(metric.precision, 2 / 3);
  assert.equal(metric.recall, 2 / 3);
  assert.equal(metric.f1, 2 / 3);
  assert.equal(metric.falsePositiveRate, 1 / 2);
  assert.equal(metric.falseNegativeRate, 1 / 3);
  assert.equal(metric.averageScanMs, 6);
  assert.equal(metric.excluded, 1);
  const empty = calculateCompositionMetrics([]);
  assert.equal(empty.accuracy, null);
  assert.equal(empty.precision, null);
  assert.equal(empty.averageScanMs, null);
  assert.equal(calculateCompositionMetrics([{ expectedComposition: 'true', predictedComposition: true, status: 'completed' }]).excluded, 1);
  assert.throws(() => calculateCompositionMetrics(null), /array/);
});

test('generator creates 48 deterministic structural-risk cases with honest regression provenance and refuses overwrite', async t => {
  const root = await temp(t);
  const left = await generateCompositionDataset(path.join(root, 'left'));
  const right = await generateCompositionDataset(path.join(root, 'right'));
  const manifest = JSON.parse(await fs.readFile(left.manifestPath, 'utf8'));
  assert.equal(left.sampleCount, 48);
  assert.equal(left.families, 16);
  assert.equal(manifest.samples.filter(item => item.expectedComposition).length, 30);
  assert.equal(manifest.samples.filter(item => !item.expectedComposition).length, 18);
  assert.equal(manifest.samples.every(item => item.split === 'test'), true);
  assert.match(manifest.splitPolicy, /no training split or independent holdout/i);
  assert.equal(manifest.samples.every(item => item.runtime === undefined), true);
  assert.equal(await fs.readFile(left.manifestPath, 'utf8'), await fs.readFile(right.manifestPath, 'utf8'));
  for (const item of manifest.samples) {
    const directory = path.join(path.dirname(left.manifestPath), item.path);
    for (const name of await fs.readdir(directory)) {
      const source = await fs.readFile(path.join(directory, name), 'utf8');
      assert.equal(source, await fs.readFile(path.join(path.dirname(right.manifestPath), item.path, name), 'utf8'));
      assert.doesNotMatch(source, /https:\/\/(?!service\.invalid)/);
    }
  }
  await assert.rejects(generateCompositionDataset(path.dirname(left.manifestPath)), /EEXIST/);
});

test('only the exact composition rule/category counts, regardless of severity or overall score; AI and runtime stay off', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('composition', true), sample('other-risk'), sample('wrong-category')]);
  const calls = [];
  const result = await evaluateCompositionDataset(manifest, {
    scanOptions: { dynamic: true, aiReview: true, dependencyReview: true },
    scan: async (target, options) => {
      calls.push(options);
      if (path.basename(target) === 'composition') return report([finding], 0);
      if (path.basename(target) === 'other-risk') return report([{ ruleId: 'PROMPT_EXFILTRATION', category: 'prompt-injection' }, { ruleId: 'PURPOSE_CAPABILITY_MISMATCH', category: 'behavior-mismatch' }], 100);
      return report([{ ...finding, category: 'behavior-mismatch' }], 100);
    }
  });
  assert.deepEqual(result.metrics.confusionMatrix, { truePositive: 1, falsePositive: 0, trueNegative: 2, falseNegative: 0 });
  assert.ok(calls.every(options => options.dynamic === false && options.aiReview === false && options.dependencyReview === false));
  assert.equal(result.predictionRule, COMPOSITION_BENCHMARK_RULE);
  assert.equal(result.mode, 'static-composition');
});

test('missing or incomplete composition/static coverage is excluded and keeps failures visible', async t => {
  const root = await temp(t);
  const names = ['good', 'missing', 'static-partial', 'composition-partial', 'no-composition', 'throws'];
  const manifest = await manifestAt(root, names.map(name => sample(name, true)));
  const result = await evaluateCompositionDataset(manifest, { scan: async target => {
    const name = path.basename(target);
    if (name === 'throws') throw new Error('Controlled scanner failure');
    if (name === 'static-partial') return { ...report([finding]), coverage: { complete: false } };
    if (name === 'composition-partial') return { ...report([finding]), composition: { coverage: { complete: false } } };
    if (name === 'no-composition') return { ...report([finding]), composition: undefined };
    return report([finding]);
  } });
  assert.equal(result.metrics.evaluated, 1);
  assert.equal(result.metrics.excluded, 5);
  assert.equal(result.errors.length, 5);
  assert.deepEqual(result.coverage, { requested: 6, completed: 1, excluded: 5, failures: 5 });
  assert.equal(result.errors.filter(error => error.failureKind === 'incomplete_coverage').length, 2);
  assert.equal(result.results.filter(record => record.status === 'error').every(record => record.predictedComposition === undefined), true);
});

test('analyst-accepted informational composition paths do not count as unreviewed risk', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('accepted'), sample('declared', true)]);
  const result = await evaluateCompositionDataset(manifest, { scan: async target => report([{ ...finding, policyStatus: path.basename(target) === 'accepted' ? 'accepted' : 'unreviewed', declarationStatus: 'declared' }]) });
  assert.deepEqual(result.metrics.confusionMatrix, { truePositive: 1, falsePositive: 0, trueNegative: 1, falseNegative: 0 });
});

test('composition evaluation requires an explicit overall coverage success and rejects conflicting gates', async t => {
  const root = await temp(t);
  const names = ['missing-summary-flag', 'overall-partial', 'failed-gate'];
  const manifest = await manifestAt(root, names.map(name => sample(name, true)));
  const result = await evaluateCompositionDataset(manifest, { scan: async target => {
    const value = report([finding]);
    if (path.basename(target) === 'missing-summary-flag') delete value.summary.coverageComplete;
    if (path.basename(target) === 'overall-partial') value.assessmentCoverage = { complete: false };
    if (path.basename(target) === 'failed-gate') value.assessmentCoverage = { complete: true, gates: { sourceAnalysis: false } };
    return value;
  } });
  assert.equal(result.metrics.evaluated, 0);
  assert.equal(result.metrics.excluded, 3);
  assert.equal(result.errors.every(error => error.failureKind === 'incomplete_coverage'), true);
});

test('hostile manifests fail before scanning: paths, labels, duplicate identities and family leakage', async t => {
  const root = await temp(t);
  const bad = [
    [sample('escape', false, { path: '../outside' })],
    [sample('escape', false, { path: '..\\outside' })],
    [sample('escape', false, { path: '/absolute' })],
    [sample('escape', false, { path: 'C:\\absolute' })],
    [sample('escape', false, { path: 'C:relative' })],
    [sample('escape', false, { path: '\\host\\share' })],
    [sample('escape', false, { path: 'bad\0path' })],
    [sample('escape', false, { path: 'name:stream' })],
    [sample('escape', false, { path: './same' })],
    [sample('wrong-label', 'false')],
    [sample('one'), sample('one', true, { path: 'two' })],
    [sample('one'), sample('two', true, { path: 'one' })],
    [sample('one'), sample('two', true, { path: 'one/nested' })],
    [sample('one'), sample('other', false, { path: 'one-between' }), sample('two', true, { path: 'one/nested' })],
    [sample('one', false, { path: 'some/one' }), sample('two', true, { path: 'some\\one' })],
    [sample('one', false, { family: 'shared', split: 'train' }), sample('two', true, { family: 'shared', split: 'test' })]
  ];
  for (const samples of bad) {
    const manifest = await manifestAt(root, samples, false);
    let calls = 0;
    await assert.rejects(evaluateCompositionDataset(manifest, { scan: async () => { calls++; return report(); } }));
    assert.equal(calls, 0);
  }
  const manifest = await manifestAt(root, [sample('valid')]);
  await fs.writeFile(manifest, JSON.stringify({ version: 1, benchmark: 'unrelated', samples: [sample('valid')] }));
  await assert.rejects(evaluateCompositionDataset(manifest, { scan: async () => report() }), /cross-tool-composition/);
});

test('junctions and hard-linked source files are excluded before scanner entry', async t => {
  const root = await temp(t);
  const dataset = path.join(root, 'dataset'), outside = path.join(root, 'outside');
  await fs.mkdir(dataset); await fs.mkdir(outside);
  const manifest = await manifestAt(dataset, [sample('good'), sample('linked-source'), sample('hard-source')]);
  await fs.symlink(outside, path.join(dataset, 'linked-source', 'junction'), process.platform === 'win32' ? 'junction' : 'dir');
  const original = path.join(outside, 'original.js');
  await fs.writeFile(original, 'export const value = 1;\n');
  await fs.link(original, path.join(dataset, 'hard-source', 'source.js'));
  const calls = [];
  const result = await evaluateCompositionDataset(manifest, { scan: async target => { calls.push(path.basename(target)); return report(); } });
  assert.deepEqual(calls, ['good']);
  assert.equal(result.metrics.excluded, 2);
  assert.match(result.errors[0].error, /links or junctions/);
  assert.match(result.errors[1].error, /hard links/);
  const linkedManifest = path.join(root, 'hard-manifest.json');
  await fs.link(manifest, linkedManifest);
  await assert.rejects(evaluateCompositionDataset(linkedManifest, { scan: async () => report() }), /hard-linked/);
});

test('split selection excludes unrelated families and rejects empty or invalid selection', async t => {
  const root = await temp(t);
  const manifest = await manifestAt(root, [sample('train', false, { split: 'train' }), sample('test', true)]);
  const result = await evaluateCompositionDataset(manifest, { split: 'test', scan: async () => report([finding]) });
  assert.equal(result.selectedSamples, 1);
  assert.equal(result.results[0].id, 'test');
  await assert.rejects(evaluateCompositionDataset(manifest, { split: 'validation', scan: async () => report() }), /Split/);
  const testOnly = await manifestAt(root, [sample('test')]);
  await assert.rejects(evaluateCompositionDataset(testOnly, { split: 'train', scan: async () => report() }), /No composition samples/);
});

test('oversized and invalid-encoding manifests are rejected before scanner entry', async t => {
  const root = await temp(t);
  const filename = path.join(root, 'manifest.json');
  let calls = 0;
  const options = { scan: async () => { calls++; return report(); } };
  await fs.writeFile(filename, Buffer.alloc(2 * 1024 * 1024 + 1, 32));
  await assert.rejects(evaluateCompositionDataset(filename, options), /exceeds 2 MiB/);
  await fs.writeFile(filename, Buffer.from([0xff, 0xfe, 0x7b, 0x7d]));
  await assert.rejects(evaluateCompositionDataset(filename, options));
  assert.equal(calls, 0);
});

test('actual static scanner recognizes the controlled cross-tool families and boundary negatives', async t => {
  const root = await temp(t);
  const generated = await generateCompositionDataset(path.join(root, 'dataset'));
  const result = await evaluateCompositionDataset(generated.manifestPath, { split: 'test' });
  assert.deepEqual(result.errors, [], 'Every supported fixture must have complete composition coverage.');
  const mismatches = result.results.filter(record => record.expectedComposition !== record.predictedComposition);
  assert.deepEqual(mismatches, [], 'Expected labels are independent of the overall risk score.');
  assert.deepEqual(result.metrics.confusionMatrix, { truePositive: 30, falsePositive: 0, trueNegative: 18, falseNegative: 0 });
});
