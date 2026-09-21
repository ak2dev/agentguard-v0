// Diagnose only the trusted observer startup; never load an analyzed project.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { buildDockerCommand, checkSandbox, executeDocker } from '../src/dynamic.js';
import { parseSmokeOptions } from './smoke-options.mjs';

const options = parseSmokeOptions(process.argv.slice(2));
const sandbox = await checkSandbox(options);
if (!sandbox.available) throw new Error(sandbox.message);
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-diagnostic-'));
const name = `agentguard-${randomUUID()}`;
try {
  const sourceDir = path.join(root, 'source'), controlDir = path.join(root, 'control');
  await fs.mkdir(sourceDir);
  await fs.mkdir(controlDir);
  await fs.writeFile(path.join(controlDir, 'stdin'), '');
  const args = buildDockerCommand({ name, sourceDir, controlDir, imageId: sandbox.imageId,
    entry: 'unused.py', runtime: 'python', token: randomUUID(), sandboxIsolation: sandbox.sandboxIsolation });
  const diagnostic = String.raw`import ctypes, json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, '/opt/agentguard')
import monitor
print('Trusted observer startup diagnostic', flush=True)
print('\n'.join(line for line in Path('/proc/self/status').read_text().splitlines() if line.startswith(('Uid:', 'Gid:', 'Cap', 'NoNewPrivs:', 'Seccomp'))), flush=True)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def clone3_errno():
    ctypes.set_errno(0)
    libc.syscall(ctypes.c_long(435), ctypes.c_void_p(), ctypes.c_size_t(0))
    return ctypes.get_errno()
print(json.dumps({'clone3ErrnoBefore':clone3_errno()}), flush=True)
monitor.install_clone3_fallback()
print(json.dumps({'clone3ErrnoAfter':clone3_errno()}), flush=True)
proof = monitor.BoundedPipe(monitor.PROOF_LIMIT)
command = monitor.traced_command('probe', '/bin/true', proof.writer, probe=True)
command[command.index('trace=execve')] = 'trace=all'
try:
    result = subprocess.run(command, pass_fds=(proof.writer,), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
        env={'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'PYTHONDONTWRITEBYTECODE':'1'})
    print(json.dumps({'exitCode':result.returncode, 'stdout':result.stdout.decode('utf8', 'replace'), 'stderr':result.stderr.decode('utf8', 'replace')}), flush=True)
finally:
    data, truncated = proof.finish()
    print(json.dumps({'proofVerified':monitor.isolation_proof(data, truncated)}), flush=True)
    if Path(monitor.PROBE_PATH).exists():
        print(Path(monitor.PROBE_PATH).read_text()[-24000:], flush=True)
`;
  args.splice(args.indexOf(sandbox.imageId) + 1, args.length, '-I', '-S', '-c', diagnostic);
  const created = await executeDocker(args);
  if (created.code !== 0 || created.timedOut || created.overflow) throw new Error(JSON.stringify(created));
  const result = await executeDocker(['start', '--attach', name], { timeoutMs: 15000, maxOutputBytes: 131072 });
  console.log(result.stdout);
  console.error(result.stderr);
  if (result.code !== 0 || result.timedOut || result.overflow) process.exitCode = 1;
} finally {
  const removed = await executeDocker(['rm', '--force', name]);
  if (removed.code !== 0 || removed.timedOut || removed.overflow) throw new Error('Diagnostic container removal failed.');
  await fs.rm(root, { recursive: true, force: true });
}
