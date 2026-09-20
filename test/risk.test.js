import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreFindings } from '../src/risk.js';
const f = (ruleId, severity, source = 'static') => ({ ruleId, severity, title: ruleId, source });
test('repetition and static/dynamic overlap do not multiply identical rules', () => {
  const result = scoreFindings([f('A','medium'), f('A','medium','dynamic'), f('B','low')]);
  assert.equal(result.score, 16);
  assert.equal(result.contributions[0].occurrences, 2);
});
test('high/critical severity set explicit risk floors', () => {
  assert.equal(scoreFindings([f('A','high')]).score, 60);
  assert.equal(scoreFindings([f('A','critical')]).score, 80);
  assert.equal(scoreFindings(Array.from({length: 20}, (_, i) => f(String(i),'critical'))).score, 100);
});
test('no findings or incomplete analysis never certifies safety', () => {
  const r = scoreFindings([], { complete: false });
  assert.equal(r.score, 0);
  assert.equal(r.recommendation, 'Review Before Installation');
  assert.match(r.recommendationReason, /incomplete/);
  assert.equal(r.risk, 'Unassessed');
  assert.equal(r.assessmentStatus, 'incomplete');
});

const staticCommand = (overrides = {}) => ({ ...f('SHELL_DYNAMIC_INPUT', 'medium'), category: 'execution', file: 'server.py', line: 10, ...overrides });
const aiCommand = (overrides = {}) => ({ ...f('AI_COMMAND_INJECTION', 'medium', 'ai'), category: 'command-injection', file: 'server.py', line: 10, ...overrides });

test('AI corroboration of the same static issue uses one maximum contribution and retains provenance', () => {
  const input = [staticCommand(), aiCommand()], before = structuredClone(input);
  const result = scoreFindings(input);
  assert.equal(result.rawScore, 12);
  assert.equal(result.totalFindings, 2);
  assert.equal(result.counts.medium, 2);
  assert.equal(result.contributions.length, 1);
  assert.deepEqual(result.contributions[0].ruleIds, ['AI_COMMAND_INJECTION', 'SHELL_DYNAMIC_INPUT']);
  assert.deepEqual(result.contributions[0].sources, ['ai', 'static']);
  assert.equal(result.contributions[0].occurrences, 2);
  assert.equal(result.contributions[0].correlatedAiFindings, 1);
  assert.deepEqual(input, before);
  assert.equal(result.scoringVersion, '1.3');
  assert.match(result.formula, /scanner-owned/);
  assert.deepEqual(scoreFindings([...input].reverse()), result);
});

test('compatible overlapping line ranges correlate, while different locations and unrelated issues stay separate', () => {
  assert.equal(scoreFindings([staticCommand({ endLine: 12 }), aiCommand({ line: 12, endLine: 14 })]).rawScore, 12);
  for (const other of [
    aiCommand({ line: 11 }),
    aiCommand({ file: 'other.py' }),
    aiCommand({ category: 'credential-access', ruleId: 'AI_CREDENTIAL_ACCESS' }),
    aiCommand({ category: 'other-vulnerability', ruleId: 'AI_OTHER_VULNERABILITY' }),
    aiCommand({ line: 0 }),
    aiCommand({ line: 10, endLine: 200 }),
    aiCommand({ line: 10, endLine: 9 }),
  ]) assert.equal(scoreFindings([staticCommand(), other]).rawScore, 24);
  // Shared broad execution category alone does not imply the same mechanism.
  assert.equal(scoreFindings([staticCommand({ ruleId: 'REMOTE_CODE_EXECUTION' }), aiCommand()]).rawScore, 24);
});

test('higher AI severity raises the correlated contribution and lower AI severity cannot lower static risk', () => {
  const higher = scoreFindings([staticCommand(), aiCommand({ severity: 'high' })]);
  assert.equal(higher.rawScore, 28);
  assert.equal(higher.score, 60);
  const lower = scoreFindings([staticCommand({ severity: 'critical' }), aiCommand({ severity: 'low' })]);
  assert.equal(lower.rawScore, 45);
  assert.equal(lower.score, 80);
  assert.equal(lower.counts.critical, 1);
});

test('multiple compatible static rules in one range remain separate instead of guessing a correlation', () => {
  const result = scoreFindings([
    { ...f('CREDENTIAL_PATH', 'high'), category: 'credentials', file: 'server.py', line: 10 },
    { ...f('ENV_BULK_ACCESS', 'high'), category: 'credentials', file: 'server.py', line: 11 },
    { ...f('AI_CREDENTIAL_ACCESS', 'high', 'ai'), category: 'credential-access', file: 'server.py', line: 10, endLine: 11 },
  ]);
  assert.equal(result.rawScore, 84);
  assert.equal(result.contributions.length, 3);
  assert.ok(result.contributions.every(row => row.correlatedAiFindings === 0));
});

test('model-supplied scoring keys or borrowed rule IDs cannot choose a static contribution', () => {
  const result = scoreFindings([staticCommand(), aiCommand({ line: 30, ruleId: 'SHELL_DYNAMIC_INPUT', scoringKey: 'SHELL_DYNAMIC_INPUT', correlatedRuleId: 'SHELL_DYNAMIC_INPUT' })]);
  assert.equal(result.rawScore, 24);
  assert.equal(result.contributions.length, 2);
  assert.ok(result.contributions.every(row => row.correlatedAiFindings === 0));
});

test('unmatched repeated AI rules retain the existing per-rule cap while a separate static location adds its own weight', () => {
  const result = scoreFindings([staticCommand(), aiCommand({ line: 30 }), aiCommand({ line: 40 })]);
  assert.equal(result.rawScore, 24);
  assert.equal(result.contributions.length, 2);
  assert.equal(result.totalFindings, 3);
});
