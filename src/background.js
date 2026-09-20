import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { ensureOutputDirectory, writeArtifact } from './output.js';

const PROJECT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LOG_LIMIT = 64 * 1024;

async function regularFile(filename) {
  const info = await fs.lstat(filename).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
  if (info && (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1)) throw new Error('Unsafe runtime file.');
  return info;
}

/** Bounded local probe. A listening server is never treated as a free port. */
export function probeHealth(port, timeoutMs = 1500) {
  return new Promise(resolve => {
    let connected = false, settled = false;
    const finish = status => { if (!settled) { settled = true; clearTimeout(timer); resolve(status); } };
    const request = http.get({ host: '127.0.0.1', port, path: '/health', agent: false }, response => {
      connected = true;
      let bytes = 0, chunks = [];
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 2048) { finish('occupied'); request.destroy(); }
        else chunks.push(chunk);
      });
      response.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          finish(response.statusCode === 200 && body.service === 'AgentGuard' && body.status === 'ok' ? 'healthy' : 'occupied');
        } catch { finish('occupied'); }
      });
      response.on('error', () => finish('occupied'));
    });
    const timer = setTimeout(() => { finish(connected ? 'occupied' : 'unreachable'); request.destroy(); }, timeoutMs);
    request.on('socket', socket => socket.once('connect', () => { connected = true; }));
    request.on('error', error => finish(!connected && error.code === 'ECONNREFUSED' ? 'free' : 'occupied'));
  });
}

function lockName(projectRoot, port) {
  const bounded = value => typeof value === 'string' ? value.slice(0, 256).trim() : '';
  // The Windows launcher can resolve its SID even when Node's account lookup is
  // unavailable in a restricted session. Keep identity stable across launches.
  let userIdentity = bounded(process.env.AGENTGUARD_LAUNCH_USER);
  if (!userIdentity) {
    try {
      const user = os.userInfo();
      userIdentity = `${bounded(user.username)}:${user.uid}`;
    } catch {
      const username = bounded(process.env.USERNAME) || bounded(process.env.USER) || 'unknown-user';
      userIdentity = `environment:${bounded(process.env.USERDOMAIN)}:${username}`;
    }
  }
  const identity = `${userIdentity}:${path.resolve(projectRoot).toLowerCase()}:${port}`;
  const hash = createHash('sha256').update(identity).digest('hex').slice(0, 24);
  return process.platform === 'win32' ? `\\\\.\\pipe\\AgentGuard-${hash}` : path.join(os.tmpdir(), `agentguard-${hash}.sock`);
}

async function acquireLock(address) {
  const lock = net.createServer(socket => socket.destroy());
  try {
    await new Promise((resolve, reject) => { lock.once('error', reject); lock.listen(address, resolve); });
    return lock;
  } catch (error) {
    lock.close();
    if (error.code !== 'EADDRINUSE') throw error;
    // Unix socket names can outlive a crashed process. Never remove a live lock.
    if (process.platform !== 'win32') {
      const live = await new Promise(resolve => {
        const socket = net.connect(address);
        socket.once('connect', () => { socket.destroy(); resolve(true); });
        socket.once('error', () => resolve(false));
      });
      if (!live) {
        const info = await fs.lstat(address).catch(() => null);
        if (info?.isSocket()) { await fs.unlink(address); return acquireLock(address); }
      }
    }
    return null;
  }
}

/** Supervise only the child created here. Overrides are for isolated lifecycle tests. */
export async function runBackground({
  projectRoot = PROJECT, port = 43188, serverFile = path.join(projectRoot, 'src', 'web-server.js'),
  pollMs = 2000, probeTimeoutMs = 1500, startupGraceMs = 15000,
  restartMinMs = 1000, restartMaxMs = 30000, shutdownMs = 5000,
  installSignals = true,
} = {}) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid local port.');
  const root = path.resolve(projectRoot), runtime = path.join(root, '.agentguard-runtime');
  const stateFile = path.join(runtime, 'state.json'), stopFile = path.join(runtime, 'stop.request'), logFile = path.join(runtime, 'supervisor.log');
  const checkRuntime = async () => {
    await ensureOutputDirectory(runtime);
    await Promise.all([stateFile, stopFile, logFile].map(regularFile));
  };
  await checkRuntime();
  const lock = await acquireLock(lockName(root, port));
  if (!lock) return { status: 'already_running' };
  let child = null, childStarted = 0, misses = 0, restarts = 0, launches = 0, failureStreak = 0;
  let nextLaunch = 0, stopping = false, wake, currentStatus = '', log = '', logDirty = false;
  let childExited = false, childOutput = new Set();
  const stop = () => { stopping = true; wake?.(); };
  const signalHandlers = installSignals ? ['SIGINT', 'SIGTERM'] : [];
  for (const signal of signalHandlers) process.on(signal, stop);
  const record = message => { log = `${log}${new Date().toISOString()} ${message}\n`.slice(-LOG_LIMIT); logDirty = true; };
  const save = async (filename, content) => {
    // Windows readers briefly deny replacement; retry without weakening link checks.
    for (let attempt = 0; ; attempt++) {
      await checkRuntime();
      try { await writeArtifact(filename, content); return; }
      catch (error) {
        if (attempt >= 5 || !['EPERM', 'EACCES', 'EBUSY'].includes(error.code)) throw error;
        await delay(25 * (attempt + 1));
      }
    }
  };
  const state = async status => {
    await checkRuntime();
    if (status !== currentStatus) { record(`Status: ${status}.`); currentStatus = status; }
    await save(stateFile, JSON.stringify({ supervisorPid: process.pid, childPid: child?.pid || null, status, restarts, updatedAt: new Date().toISOString() }) + '\n');
    if (logDirty) { const snapshot = log; await save(logFile, snapshot); logDirty = log !== snapshot; }
  };
  const sleep = () => new Promise(resolve => {
    const timer = setTimeout(() => { wake = null; resolve(); }, pollMs);
    wake = () => { clearTimeout(timer); wake = null; resolve(); };
  });
  const terminateChild = async () => {
    const owned = child;
    if (!owned) return;
    if (owned.exitCode === null && owned.signalCode === null && owned.pid) {
      const exited = new Promise(resolve => owned.once('exit', resolve));
      owned.kill('SIGTERM');
      let timer;
      const ended = await Promise.race([exited.then(() => true), new Promise(resolve => { timer = setTimeout(() => resolve(false), shutdownMs); })]);
      clearTimeout(timer);
      if (!ended && owned.exitCode === null && owned.signalCode === null) {
        owned.kill('SIGKILL');
        await Promise.race([exited, new Promise(resolve => { timer = setTimeout(resolve, shutdownMs); })]);
        clearTimeout(timer);
      }
    }
    if (child === owned) child = null;
  };
  const delayRestart = () => {
    failureStreak++;
    nextLaunch = Date.now() + Math.min(restartMaxMs, restartMinMs * 2 ** Math.min(failureStreak - 1, 10));
    misses = 0;
  };
  try {
    const oldLog = await regularFile(logFile);
    if (oldLog && oldLog.size <= LOG_LIMIT) log = await fs.readFile(logFile, 'utf8');
    record('Background supervisor started.');
    while (!stopping) {
      await checkRuntime();
      if (await regularFile(stopFile)) { stopping = true; break; }
      if (childExited && child) {
        child = null; childExited = false;
        record('Owned server exited; restart scheduled.');
        delayRestart();
      }
      const health = await probeHealth(port, probeTimeoutMs);
      if (stopping) break;
      if (child) {
        if (health === 'healthy') {
          misses = 0;
          // Reset backoff only after a sustained healthy period, not one response.
          if (Date.now() - childStarted > Math.max(startupGraceMs, 30000)) failureStreak = 0;
          await state('running');
        } else if (Date.now() - childStarted < startupGraceMs) await state('starting');
        else if (++misses >= 3) {
          record('Owned server stopped responding; restarting.');
          await terminateChild(); childExited = false; delayRestart();
          await state('restarting');
        } else await state('checking');
      } else if (health === 'healthy') await state('monitoring_existing');
      else if (health !== 'free') await state('port_in_use');
      else if (Date.now() < nextLaunch) await state('restarting');
      else {
        if (launches++) restarts++;
        childOutput = new Set(); childExited = false;
        child = spawn(process.execPath, [path.resolve(serverFile)], {
          cwd: root, env: { ...process.env, AGENTGUARD_PORT: String(port) },
          windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        });
        childStarted = Date.now(); misses = 0;
        // Never persist arbitrary output containing credentials or scanned source.
        for (const stream of ['stdout', 'stderr']) child[stream].on('data', () => {
          if (!childOutput.has(stream)) { childOutput.add(stream); record(`Server produced ${stream} output; raw content omitted.`); }
        });
        child.once('error', () => { childExited = true; record('Server process could not start.'); wake?.(); });
        child.once('exit', () => { childExited = true; wake?.(); });
        await state('starting');
      }
      await sleep();
    }
    await terminateChild();
    await state('stopped');
    return { status: 'stopped', restarts };
  } finally {
    stopping = true; wake?.();
    for (const signal of signalHandlers) process.off(signal, stop);
    await terminateChild();
    await new Promise(resolve => lock.close(resolve));
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runBackground().catch(() => {
    process.stderr.write('AgentGuard background startup failed. Check the project runtime directory and launcher diagnostics.\n');
    process.exitCode = 1;
  });
}
