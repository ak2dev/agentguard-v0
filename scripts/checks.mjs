import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const projectRoot = fileURLToPath(new URL('../', import.meta.url));

// These commands run scanner-owned tests and Docker only. Never invoke a shell
// or execute a project's package scripts as part of scanning untrusted input.
export function runCommand(command, args, { timeoutMs = 180000, echo = true } = {}) {
  return new Promise(resolve => {
    const chunks = [];
    let bytes = 0, error = null, timedOut = false, overflow = false;
    const child = spawn(command, args, { cwd: projectRoot, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, timeoutMs);
    const collect = stream => chunk => {
      bytes += chunk.length;
      if (bytes > 32 * 1024 * 1024) { overflow = true; child.kill(); return; }
      chunks.push(chunk);
      if (echo) stream.write(chunk);
    };
    child.stdout.on('data', collect(process.stdout));
    child.stderr.on('data', collect(process.stderr));
    child.once('error', cause => { error = cause.code || cause.message; });
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, error, timedOut, overflow, output: Buffer.concat(chunks).toString('utf8') });
    });
  });
}

export const succeeded = result => result.code === 0 && !result.error && !result.timedOut && !result.overflow;

export async function findPython() {
  const override = process.env.AGENTGUARD_PYTHON;
  const candidates = override ? [[override, []]] : [['python3', []], ['python', []], ...(process.platform === 'win32' ? [['py', ['-3']]] : [])];
  for (const [command, prefix] of candidates) {
    const result = await runCommand(command, [...prefix, '-c', 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'], { timeoutMs: 10000, echo: false });
    if (succeeded(result)) return { command, prefix };
  }
  throw new Error('Python 3.10+ is required for observer unit tests. Install it or set AGENTGUARD_PYTHON to its executable path. The Python suite was not skipped.');
}

export async function javascriptTests() {
  const tests = (await fs.readdir(path.join(projectRoot, 'test'))).filter(name => name.endsWith('.test.js')).sort();
  if (!tests.length) throw new Error('No JavaScript tests found.');
  return runCommand(process.execPath, ['--test', ...tests.map(name => `test/${name}`)]);
}

export async function pythonTests() {
  const { command, prefix } = await findPython();
  return runCommand(command, [...prefix, '-B', '-m', 'unittest', 'discover', '-s', 'sandbox', '-p', 'test_*.py'], { timeoutMs: 60000 });
}
