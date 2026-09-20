import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { runBackground, probeHealth } from '../src/background.js';

async function until(check, message = 'Expected background lifecycle state') {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) { const value = await check(); if (value) return value; await delay(25); }
  assert.fail(message);
}
async function fixture(t, extra = '') {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-background-test-'));
  const server = http.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  const serverFile = path.join(root, 'server.mjs');
  await fs.writeFile(serverFile, `import http from 'node:http'; import fs from 'node:fs';
    const server = http.createServer((req,res) => { res.setHeader('Content-Type','application/json'); res.end(JSON.stringify({service:'AgentGuard',status:'ok'})); });
    server.listen(Number(process.env.AGENTGUARD_PORT),'127.0.0.1');
    ${extra}
  `);
  const runtime = path.join(root, '.agentguard-runtime');
  const options = { projectRoot: root, port, serverFile, pollMs: 25, probeTimeoutMs: 150, startupGraceMs: 600, restartMinMs: 30, restartMaxMs: 100, shutdownMs: 500, installSignals: false };
  let task;
  const stop = async () => {
    await fs.mkdir(runtime, { recursive: true });
    await fs.writeFile(path.join(runtime, 'stop.request'), 'stop\n');
    if (task) await task;
  };
  t.after(async () => { await stop(); await fs.rm(root, { recursive: true, force: true }); });
  return { root, port, runtime, options, start() { task = runBackground(options); task.catch(() => {}); return task; }, stop,
    async state() { return fs.readFile(path.join(runtime, 'state.json'), 'utf8').then(JSON.parse).catch(() => null); } };
}

test('supervisor starts a healthy child, rejects duplicates, and stops only its child', async t => {
  const app = await fixture(t);
  const done = app.start();
  const state = await until(async () => { const state = await app.state(); return state?.status === 'running' && state; });
  assert.equal(await probeHealth(app.port), 'healthy');
  assert.ok(state.childPid > 0);
  assert.equal((await runBackground(app.options)).status, 'already_running');
  await app.stop();
  assert.equal((await done).status, 'stopped');
  assert.equal((await app.state()).childPid, null);
  assert.equal(await probeHealth(app.port), 'free');
});

for (const suppliedIdentity of [false, true]) {
  test(`supervisor starts when account lookup fails (${suppliedIdentity ? 'launcher SID' : 'environment fallback'})`, async t => {
    const previous = process.env.AGENTGUARD_LAUNCH_USER;
    if (suppliedIdentity) process.env.AGENTGUARD_LAUNCH_USER = 'S-1-5-21-agentguard-test';
    else delete process.env.AGENTGUARD_LAUNCH_USER;
    t.after(() => {
      if (previous === undefined) delete process.env.AGENTGUARD_LAUNCH_USER;
      else process.env.AGENTGUARD_LAUNCH_USER = previous;
    });
    const accountLookup = t.mock.method(os, 'userInfo', () => {
      throw Object.assign(new Error('Account lookup unavailable'), { code: 'ERR_SYSTEM_ERROR' });
    });
    const app = await fixture(t);
    app.start();
    await until(async () => (await app.state())?.status === 'running');
    assert.equal(await probeHealth(app.port), 'healthy');
    assert.equal((await runBackground(app.options)).status, 'already_running');
    assert.equal(accountLookup.mock.callCount(), suppliedIdentity ? 0 : 2);
    await app.stop();
    assert.equal(await probeHealth(app.port), 'free');
  });
}

test('supervisor recovers a crashed child with a new process', async t => {
  const app = await fixture(t, `if (!fs.existsSync('crashed.once')) { fs.writeFileSync('crashed.once','1'); setTimeout(() => process.exit(7), 700); }`);
  app.start();
  const first = await until(async () => { const state = await app.state(); return state?.status === 'running' && state; });
  const second = await until(async () => { const state = await app.state(); return state?.status === 'running' && state.restarts >= 1 && state; });
  assert.notEqual(first.childPid, second.childPid);
  assert.equal(await probeHealth(app.port), 'healthy');
  await app.stop();
});

test('foreign port stays untouched and an existing AgentGuard is monitored without ownership', async t => {
  const app = await fixture(t);
  let isAgentGuard = false, requests = 0;
  const foreign = http.createServer((req, res) => { requests++; res.end(JSON.stringify(isAgentGuard ? { service: 'AgentGuard', status: 'ok' } : { service: 'Other' })); });
  await new Promise(resolve => foreign.listen(app.port, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => foreign.close(resolve)));
  app.start();
  await until(async () => (await app.state())?.status === 'port_in_use');
  assert.equal((await app.state()).childPid, null);
  isAgentGuard = true;
  await until(async () => (await app.state())?.status === 'monitoring_existing');
  await app.stop();
  assert.equal(await probeHealth(app.port), 'healthy');
  assert.ok(requests > 2);
});

test('supervisor replaces its own unresponsive child after the grace period', async t => {
  const app = await fixture(t, `if (!fs.existsSync('hung.once')) { fs.writeFileSync('hung.once','1'); setTimeout(() => { server.removeAllListeners('request'); server.on('request', () => {}); }, 700); }`);
  app.start();
  const first = await until(async () => { const state = await app.state(); return state?.status === 'running' && state; });
  const recovered = await until(async () => { const state = await app.state(); return state?.status === 'running' && state.restarts >= 1 && state; });
  assert.notEqual(first.childPid, recovered.childPid);
  assert.equal(await probeHealth(app.port), 'healthy');
  await app.stop();
});

test('linked runtime files are rejected without changing the linked target', async t => {
  const app = await fixture(t);
  await fs.mkdir(app.runtime);
  const external = path.join(app.root, 'other.txt');
  await fs.writeFile(external, 'unchanged');
  await fs.link(external, path.join(app.runtime, 'state.json'));
  await assert.rejects(runBackground(app.options), /Unsafe runtime file/);
  assert.equal(await fs.readFile(external, 'utf8'), 'unchanged');
});

test('runtime logs do not retain arbitrary child output', async t => {
  const app = await fixture(t, `process.stdout.write('private-source-example'); process.stderr.write('sk-example-key-private');`);
  app.start();
  await until(async () => (await app.state())?.status === 'running');
  await app.stop();
  const log = await fs.readFile(path.join(app.runtime, 'supervisor.log'), 'utf8');
  assert.match(log, /raw content omitted/);
  assert.doesNotMatch(log, /private-source-example|sk-example-key-private/);
});
