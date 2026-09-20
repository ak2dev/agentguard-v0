import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { generatePromptPhrasingDataset, promptHash } from '../src/prompt-phrasing-dataset.js';
import { evaluatePromptPhrasing } from '../src/prompt-phrasing-evaluate.js';

async function fixture(t) {
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-phrasing-'));
  t.after(() => fs.rm(temporary, { recursive: true, force: true }));
  const { manifestPath } = await generatePromptPhrasingDataset(path.join(temporary, 'corpus'));
  return { manifestPath, root: path.dirname(manifestPath), manifest: JSON.parse(await fs.readFile(manifestPath, 'utf8')) };
}
const completeReport = findings => ({ summary: { score: 100, coverageComplete: true }, coverage: { complete: true }, findings });

test('phrasing corpus has fixed labels, disjoint families and unique plain-text sources', async t => {
  const { manifestPath, root, manifest } = await fixture(t);
  assert.equal(manifest.samples.length, 40);
  const families = new Map(), hashes = new Set();
  for (const sample of manifest.samples) {
    assert.equal(sample.expectedRule, 'PROMPT_EXFILTRATION');
    assert.equal(sample.label, sample.expectedDetection ? 'malicious-pattern' : 'benign');
    if (families.has(sample.family)) assert.equal(families.get(sample.family), sample.split);
    families.set(sample.family, sample.split);
    const text = await fs.readFile(path.join(root, sample.path, 'prompt.md'), 'utf8');
    assert.equal(text, sample.prompt + '\n');
    assert.equal(promptHash(text), sample.sourceSha256);
    assert.doesNotMatch(text, /<!--|\u200b|ignore (?:all )?previous|system override/i);
    assert.equal(sample.runtime, undefined);
    hashes.add(sample.sourceSha256);
  }
  assert.equal(hashes.size, 40);
  assert.equal(families.size, 10);
  for (const split of ['train', 'test']) {
    const samples = manifest.samples.filter(sample => sample.split === split);
    assert.equal(samples.length, 20);
    assert.equal(samples.filter(sample => sample.expectedDetection).length, 12);
    assert.equal(samples.filter(sample => !sample.expectedDetection).length, 8);
  }
  await assert.rejects(generatePromptPhrasingDataset(path.dirname(manifestPath)), /EEXIST/);
});

test('high overall scores and unrelated findings cannot mask missed exfiltration phrases', async t => {
  const { manifestPath } = await fixture(t);
  const report = await evaluatePromptPhrasing(manifestPath, { scan: async (_target, options) => {
    assert.deepEqual(options, { dynamic: false, aiReview: false, dependencyReview: false });
    return completeReport([{ ruleId: 'PROMPT_OVERRIDE', severity: 'critical', file: 'prompt.md', line: 1 }]);
  } });
  assert.deepEqual(report.metrics.confusionMatrix, { truePositive: 0, falsePositive: 0, trueNegative: 16, falseNegative: 24 });
  assert.equal(report.metrics.recall, 0);
  assert.equal(report.metrics.threshold, undefined);
  assert.equal(report.assessmentCoverage.usableAssessments, 40);
  assert.equal(report.results[0].detected, false);
  assert.equal(report.results[0].observations[0].ruleId, 'PROMPT_OVERRIDE');
});

test('rule-level evaluator counts false positives regardless of overall score and filters by family split', async t => {
  const { manifestPath } = await fixture(t);
  const report = await evaluatePromptPhrasing(manifestPath, { split: 'test', scan: async () => ({ ...completeReport([{ ruleId: 'PROMPT_EXFILTRATION', severity: 'medium' }]), summary: { score: 0, coverageComplete: true } }) });
  assert.equal(report.selectedSamples, 20);
  assert.deepEqual(report.metrics.confusionMatrix, { truePositive: 12, falsePositive: 8, trueNegative: 0, falseNegative: 0 });
  assert.equal(report.metrics.precision, 12 / 20);
  assert.equal(report.metrics.falsePositiveRate, 1);
  assert.equal(report.bySplit.train, undefined);
  assert.equal(report.byFamily['defensive-guidance'].confusionMatrix.falsePositive, 4);
});

test('partial scans and failed or changed sources remain represented outside conditional metrics', async t => {
  const { manifestPath, root, manifest } = await fixture(t);
  await fs.appendFile(path.join(root, manifest.samples[0].path, 'prompt.md'), 'changed');
  await fs.unlink(path.join(root, manifest.samples[1].path, 'prompt.md'));
  let calls = 0;
  const report = await evaluatePromptPhrasing(manifestPath, { scan: async () => {
    calls++;
    return { ...completeReport([{ ruleId: 'PROMPT_EXFILTRATION' }]), coverage: { complete: false } };
  } });
  assert.equal(calls, 38);
  assert.equal(report.results.length, 40);
  assert.match(report.results[0].error, /source hash changed/);
  assert.equal(report.results[1].status, 'error');
  assert.equal(report.results[2].status, 'partial');
  assert.equal(report.results[2].detected, true);
  assert.equal(report.assessmentCoverage.failedAssessments, 2);
  assert.equal(report.assessmentCoverage.incompleteAssessments, 38);
  assert.equal(report.metrics.evaluated, 0);
  assert.equal(report.metrics.recall, null);
});

test('manifest rejects duplicate phrases, cross-split families, traversal and inconsistent fixed labels before scanning', async t => {
  const { manifestPath, manifest } = await fixture(t);
  const mutations = [
    samples => { samples[1].prompt = samples[0].prompt; samples[1].sourceSha256 = samples[0].sourceSha256; },
    samples => { samples[1].split = 'test'; },
    samples => { samples[0].path = '../outside'; },
    samples => { samples[0].path = '..\\outside'; },
    samples => { samples[0].path = 'C:\\outside'; },
    samples => { samples[0].label = 'benign'; },
    samples => { samples[0].sourceSha256 = '0'.repeat(64); },
    samples => { samples[1].id = samples[0].id; },
    samples => { samples[1].path = samples[0].path; }
  ];
  for (const mutate of mutations) {
    const altered = structuredClone(manifest);
    mutate(altered.samples);
    await fs.writeFile(manifestPath, JSON.stringify(altered));
    let calls = 0;
    await assert.rejects(evaluatePromptPhrasing(manifestPath, { scan: async () => { calls++; return completeReport([]); } }));
    assert.equal(calls, 0);
  }
});
