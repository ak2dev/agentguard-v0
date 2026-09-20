import test from 'node:test';
import assert from 'node:assert/strict';
import { createCoverage, markIncomplete, recordCoverageSkip, resolveCoverageSkip, assessmentCoverage, reportCoverageComplete } from '../src/coverage.js';

test('reopening an executable exclusion cannot erase unrelated parser or output failures', () => {
  const coverage = createCoverage();
  recordCoverageSkip(coverage, { file: 'dist/', reason: 'Generated output omitted.', directory: true });
  markIncomplete(coverage, { code: 'finding-limit', reason: 'Findings capped.' });
  markIncomplete(coverage, { code: 'syntax', file: 'other.ts', reason: 'Parser failed.' });
  resolveCoverageSkip(coverage, 'dist/');
  assert.equal(coverage.excludedDirectories, 0);
  assert.equal(coverage.complete, false);
  assert.deepEqual(coverage.issues.map(issue => issue.code), ['finding-limit', 'syntax']);
});

test('only inspected exclusions resolve, including after worker serialization', () => {
  let coverage = createCoverage();
  recordCoverageSkip(coverage, { file: 'entry.bin', reason: 'Excluded binary file type.' });
  recordCoverageSkip(coverage, { file: 'entry.bin', reason: 'Read limit exceeded.' });
  coverage = structuredClone(coverage);
  resolveCoverageSkip(coverage, 'entry.bin', 'Excluded binary file type.');
  assert.equal(coverage.complete, false);
  assert.equal(coverage.filesSkipped, 1);
  assert.equal(coverage.issues[0].reason, 'Read limit exceeded.');
  resolveCoverageSkip(coverage, 'entry.bin', 'Read limit exceeded.');
  assert.equal(coverage.complete, true);
  assert.equal(coverage.filesSkipped, 0);
});

test('bounded report details never make omitted source work disappear', () => {
  const coverage = createCoverage();
  for (let n = 0; n < 1002; n++) recordCoverageSkip(coverage, { file: `file-${n}`, reason: 'Unsupported format.' });
  assert.equal(coverage.skipped.length, 1000);
  assert.equal(coverage.issues.length, 1000);
  assert.ok(coverage.omittedIssueDetails > 0);
  const clone = structuredClone(coverage);
  for (let n = 0; n < 1000; n++) resolveCoverageSkip(clone, `file-${n}`);
  assert.equal(clone.complete, false);
});

test('all required phase failures have central explanations; optional phases remain unassessed', () => {
  const analysis = { coverage: createCoverage(), composition: { coverage: { complete: false }, limitations: ['Unresolved handler.'] } };
  const deps = { coverage: { inventoryComplete: false, complete: false }, limitations: ['Unresolved dependency.'] };
  const result = assessmentCoverage(analysis, deps, { status: 'not_run' }, { status: 'not_requested' });
  assert.equal(result.complete, false);
  assert.deepEqual(result.issues.map(issue => issue.phase), ['composition', 'dependencyInventory']);
  assert.equal(result.gates.runtimeWorkload, null);
  assert.equal(result.gates.advisoryLookup, null);
  const requested = assessmentCoverage(analysis, deps, { status: 'failed' }, { status: 'error' }, { dynamic: true, dependencyReview: true, aiReview: true });
  assert.equal(requested.issues.length, 5);
});

test('evaluation cannot accept optimistic legacy flags over an explicit failed assessment gate', () => {
  const report = { coverage: { complete: true }, summary: { coverageComplete: true }, assessmentCoverage: { complete: true, gates: { composition: false } } };
  assert.equal(reportCoverageComplete(report), false);
  report.assessmentCoverage.gates.composition = true;
  assert.equal(reportCoverageComplete(report), true);
  assert.equal(reportCoverageComplete(report, { requireRuntime: true }), false);
});
