import test from 'node:test';
import assert from 'node:assert/strict';
import { getAiConfig, reviewWithAi } from '../src/ai-review.js';

// Inert fixtures only. Every review supplies a fake transport and explicit config;
// these tests never read a local API key or make an external request.
const KEY = 'sk-test-agentguard-diagnostics-inert-fixture';
const PRIVATE_DETAIL = 'provider-private-diagnostic-819375';
const REQUEST_ID = 'req-private-identifier-591732';
const config = getAiConfig({ OPENAI_API_KEY: KEY });
const input = {
  sources: [{ file: 'helper.js', content: 'export const add = (a, b) => a + b;\n', isCode: true }],
  findings: [], metadata: { name: 'Arithmetic helper', purpose: 'Add two supplied numbers.' },
  coverage: { complete: true, filesScanned: 1 },
};

function assertPrivate(result) {
  const serialized = JSON.stringify(result);
  for (const value of [KEY, PRIVATE_DETAIL, REQUEST_ID]) assert.ok(!serialized.includes(value), 'Provider details must not appear in the result');
  assert.equal(typeof result.error, 'string');
  assert.ok(result.error.length > 10);
  assert.equal(result.coverage.complete, false);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.staticReviews, []);
}

function providerResponse(status, detail = {}) {
  return new Response(JSON.stringify({
    error: { message: `${PRIVATE_DETAIL}; API key ${KEY}; request ${REQUEST_ID}`, param: PRIVATE_DETAIL, ...detail },
    request_id: REQUEST_ID,
  }), { status, headers: { 'Content-Type': 'application/json', 'x-request-id': REQUEST_ID } });
}

test('missing configuration and transport failures receive fixed machine-readable diagnostics', async () => {
  let calls = 0;
  const unavailable = await reviewWithAi(input, { config: getAiConfig({}), fetchImpl: async () => { calls++; throw new Error('Must not send'); } });
  assert.equal(calls, 0);
  assert.equal(unavailable.status, 'unavailable');
  assert.equal(unavailable.errorCode, 'unavailable');
  assertPrivate(unavailable);

  const network = await reviewWithAi(input, { config, fetchImpl: async () => { throw Object.assign(new Error(`${PRIVATE_DETAIL} ${KEY} ${REQUEST_ID}`), { code: PRIVATE_DETAIL }); } });
  assert.equal(network.status, 'failed');
  assert.equal(network.errorCode, 'network');
  assert.equal(network.requests, 1);
  assertPrivate(network);
});

test('provider status, code, and type distinguish credentials, model access, billing, rate limits, and request failures', async t => {
  const cases = [
    { name: '401 status', status: 401, detail: { code: 'unrecognized_private_error_code' }, expected: 'credentials' },
    { name: 'invalid API key code', status: 400, detail: { code: 'invalid_api_key' }, expected: 'credentials' },
    { name: '403 missing model', status: 403, detail: { code: 'model_not_found' }, expected: 'model_access' },
    { name: '404 missing model', status: 404, detail: { code: 'model_not_found' }, expected: 'model_access' },
    { name: '402 payment required', status: 402, detail: { code: 'unrecognized_private_error_code' }, expected: 'billing' },
    ...['insufficient_quota', 'billing_hard_limit_reached', 'billing_not_active'].flatMap(value => ['code', 'type'].map(field => ({ name: `${value} in ${field}`, status: 429, detail: { [field]: value }, expected: 'billing' }))),
    { name: 'ordinary rate limit', status: 429, detail: { code: 'rate_limit_exceeded' }, expected: 'rate_limit' },
    { name: 'unknown 429 code', status: 429, detail: { code: 'unrecognized_private_error_code' }, expected: 'rate_limit' },
    { name: 'invalid request', status: 400, detail: { type: 'invalid_request_error' }, expected: 'invalid_request' },
    { name: 'provider outage', status: 500, detail: { code: 'unrecognized_private_error_code' }, expected: 'provider' },
  ];
  const messages = new Map();
  for (const item of cases) await t.test(item.name, async () => {
    let calls = 0;
    const result = await reviewWithAi(input, { config, fetchImpl: async () => { calls++; return providerResponse(item.status, item.detail); } });
    assert.equal(calls, 1);
    assert.equal(result.status, 'failed');
    assert.equal(result.errorCode, item.expected);
    assertPrivate(result);
    const serialized = JSON.stringify(result);
    for (const value of Object.values(item.detail)) assert.ok(!serialized.includes(value), 'Raw provider classifications must be mapped, not returned');
    if (messages.has(item.expected)) assert.equal(result.error, messages.get(item.expected), 'The diagnostic message must be fixed for a scanner-owned code');
    else messages.set(item.expected, result.error);
  });
});

test('HTML and malformed provider error bodies use status fallback without exposing their contents', async () => {
  for (const status of [400, 429, 500]) {
    const result = await reviewWithAi(input, { config, fetchImpl: async () => new Response(`<html>${PRIVATE_DETAIL} ${KEY} ${REQUEST_ID}</html>`, { status, headers: { 'Content-Type': 'text/html' } }) });
    assert.equal(result.errorCode, ({ 400: 'invalid_request', 429: 'rate_limit', 500: 'provider' })[status]);
    assertPrivate(result);
  }
});

test('non-OK streamed bodies stop at a bounded byte limit even when Content-Length lies', async () => {
  let chunks = 0, cancelled = false;
  const chunk = new Uint8Array(64 * 1024).fill(120);
  const body = new ReadableStream({
    pull(controller) {
      if (++chunks > 48) controller.close();
      else controller.enqueue(chunk);
    },
    cancel() { cancelled = true; },
  });
  const result = await reviewWithAi(input, { config, fetchImpl: async () => new Response(body, { status: 429, headers: { 'Content-Length': '1' } }) });
  assert.equal(result.status, 'failed');
  assert.ok(['response_limit', 'rate_limit'].includes(result.errorCode));
  assert.equal(cancelled, true);
  assert.ok(chunks <= 19, 'Error parsing must stop by 1 MiB plus bounded stream prefetch');
  assertPrivate(result);
});

test('aborting a stalled provider error body produces timeout and cancels its reader', { timeout: 1500 }, async () => {
  const controller = new AbortController();
  let cancelled = false;
  const body = new ReadableStream({ pull() { return new Promise(() => {}); }, cancel() { cancelled = true; } });
  const result = await reviewWithAi(input, { config, signal: controller.signal, fetchImpl: async () => {
    setImmediate(() => controller.abort());
    return new Response(body, { status: 429 });
  } });
  assert.equal(result.status, 'failed');
  assert.equal(result.errorCode, 'timeout');
  assert.equal(cancelled, true);
  assertPrivate(result);
});

test('successful-status oversized output retains its response_limit diagnostic', async () => {
  let cancelled = false;
  const body = new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(1024 * 1024 + 1)); }, cancel() { cancelled = true; } });
  const result = await reviewWithAi(input, { config, fetchImpl: async () => new Response(body) });
  assert.equal(result.errorCode, 'response_limit');
  assert.equal(cancelled, true);
  assertPrivate(result);
});

test('refusals, incomplete generations, and invalid structured outputs have explicit diagnostics', async () => {
  const cases = [
    { expected: 'refusal', response: { status: 'completed', output: [{ type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'refusal', refusal: PRIVATE_DETAIL }] }] } },
    { expected: 'incomplete', response: { status: 'incomplete', incomplete_details: { reason: PRIVATE_DETAIL }, output: [] } },
    { expected: 'invalid', response: { status: 'completed', output: [{ type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: JSON.stringify({ unexpected: PRIVATE_DETAIL }) }] }] } },
  ];
  for (const item of cases) {
    const result = await reviewWithAi(input, { config, fetchImpl: async () => new Response(JSON.stringify(item.response)) });
    assert.equal(result.errorCode, item.expected);
    assert.equal(result.status, 'failed');
    assertPrivate(result);
  }
});

test('a billing failure in the verification pass preserves partial status and reports its diagnostic', async () => {
  let calls = 0;
  const result = await reviewWithAi(input, { config, fetchImpl: async () => {
    calls++;
    if (calls === 2) return providerResponse(429, { code: 'insufficient_quota' });
    assert.equal(calls, 1);
    return new Response(JSON.stringify({ status: 'completed', output: [{ type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: JSON.stringify({ findings: [], staticReviews: [], limitations: [] }) }] }] }));
  } });
  assert.equal(result.status, 'partial');
  assert.equal(result.errorCode, 'billing');
  assert.equal(result.requests, 2);
  assert.equal(result.coverage.filesReviewed, 1);
  assertPrivate(result);
});
