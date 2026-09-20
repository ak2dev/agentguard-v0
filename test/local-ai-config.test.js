import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { loadLocalAiConfig, saveLocalAiConfig } from '../src/local-ai-config.js';

const key = 'sk-test-local-only-config-1234567890';
async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-key-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return { root, filename: path.join(root, '.agentguard-ai.json') };
}
test('local AI configuration round trips privately and never overrides an environment key', async t => {
  const { filename } = await fixture(t), env = {};
  assert.equal(await loadLocalAiConfig({ filename, env }), false);
  await saveLocalAiConfig(key, { filename });
  assert.equal(await loadLocalAiConfig({ filename, env }), true);
  assert.equal(env.OPENAI_API_KEY, key);
  const explicit = { OPENAI_API_KEY: 'existing-explicit-key' };
  assert.equal(await loadLocalAiConfig({ filename, env: explicit }), false);
  assert.equal(explicit.OPENAI_API_KEY, 'existing-explicit-key');
  if (process.platform !== 'win32') assert.equal((await fs.stat(filename)).mode & 0o777, 0o600);
});
test('local AI settings reject malformed files and keys without leaking their contents', async t => {
  const { filename } = await fixture(t);
  for (const invalid of ['bad', key + '\nEVIL=true', 'sk-' + 'x'.repeat(600)]) await assert.rejects(saveLocalAiConfig(invalid, { filename }), error => !error.message.includes(invalid));
  for (const value of [key, JSON.stringify({ version: 1, apiKey: key, extra: 'untrusted-option' }), 'x'.repeat(4097)]) {
    await fs.writeFile(filename, value);
    const env = {};
    await assert.rejects(loadLocalAiConfig({ filename, env }), error => !error.message.includes(key));
    assert.equal(env.OPENAI_API_KEY, undefined);
  }
});
test('hard-linked local settings are not read and writes do not modify their other name', async t => {
  const { root, filename } = await fixture(t);
  const other = path.join(root, 'existing.json');
  const original = JSON.stringify({ version: 1, apiKey: key });
  await fs.writeFile(other, original);
  await fs.link(other, filename);
  await assert.rejects(loadLocalAiConfig({ filename, env: {} }), /could not read/);
  await saveLocalAiConfig('sk-test-replacement-config-1234567890', { filename });
  assert.equal(await fs.readFile(other, 'utf8'), original);
});
