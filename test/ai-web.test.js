import test from 'node:test';
import assert from 'node:assert/strict';
import { startWebServer } from '../src/web-server.js';

async function fixture(t, key) {
  const originalKey = process.env.OPENAI_API_KEY;
  const originalModel = process.env.AGENTGUARD_OPENAI_MODEL;
  if (key) process.env.OPENAI_API_KEY = key; else delete process.env.OPENAI_API_KEY;
  delete process.env.AGENTGUARD_OPENAI_MODEL;
  const submitted = [];
  const app = await startWebServer({ port: 0, jobs: {
    submit(_owner, input) { submitted.push(input); return { id: 'test-job', status: 'queued', aiReview: input.aiReview === true }; },
    list() { return []; }, async close() {}, async remove() { return true; }
  } });
  t.after(async () => {
    await app.close();
    if (originalKey === undefined) delete process.env.OPENAI_API_KEY; else process.env.OPENAI_API_KEY = originalKey;
    if (originalModel === undefined) delete process.env.AGENTGUARD_OPENAI_MODEL; else process.env.AGENTGUARD_OPENAI_MODEL = originalModel;
  });
  const sessionResponse = await fetch(app.url + '/api/session');
  const session = await sessionResponse.json();
  const headers = { Cookie: sessionResponse.headers.get('set-cookie').split(';')[0], 'Content-Type': 'application/json', 'X-AgentGuard-CSRF': session.csrfToken };
  const send = input => fetch(app.url + '/api/scans', { method: 'POST', headers, body: JSON.stringify(input) });
  return { app, session, submitted, send };
}

test('unconfigured AI API requests are rejected while static scan submissions still work', async t => {
  const { session, submitted, send } = await fixture(t);
  assert.equal(session.ai.configured, false);
  assert.equal(session.ai.ready, false);
  assert.equal(session.limits.aiScanTimeoutSeconds, 600);
  const input = { kind: 'text', filename: 'SKILL.md', content: 'Summarize user-provided text.' };
  const rejected = await send({ ...input, aiReview: true });
  assert.equal(rejected.status, 409);
  assert.match((await rejected.json()).error, /Configure AI.cmd/);
  assert.equal(submitted.length, 0);
  const accepted = await send(input);
  assert.equal(accepted.status, 202);
  assert.equal(submitted.length, 1);
  assert.equal(submitted[0].aiReview, undefined);
});

test('configured API exposes no credentials and forwards only explicit per-scan consent', async t => {
  const key = 'sk-test-only-http-api-key-1234567890';
  const { app, session, submitted, send } = await fixture(t, key);
  assert.equal(session.ai.ready, true);
  assert.equal(session.ai.provider, 'OpenAI');
  assert.ok(!JSON.stringify(session).includes(key));
  const input = { kind: 'text', content: 'Summarize user-provided text.' };
  assert.equal((await send({ ...input, aiReview: true })).status, 202);
  assert.equal(submitted[0].aiReview, true);
  assert.equal((await send(input)).status, 202);
  assert.equal(submitted[1].aiReview, undefined);
  assert.equal((await send({ ...input, aiReview: true, apiKey: key })).status, 400);
  process.env.AGENTGUARD_OPENAI_MODEL = key;
  const malformedConfig = await (await fetch(app.url + '/api/session')).json();
  assert.equal(malformedConfig.ai.ready, false);
  assert.ok(!JSON.stringify(malformedConfig).includes(key));
});
