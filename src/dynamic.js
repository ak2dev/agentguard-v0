import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';

const DEFAULT_IMAGE = 'agentguard-sandbox:local';
const TRACE_MAX_BYTES = 4 * 1024 * 1024;
const LIMITS = { files: 5000, directories: 5000, entries: 10000, depth: 32, fileBytes: 1024 * 1024, totalBytes: 32 * 1024 * 1024, outputBytes: 6 * 1024 * 1024 };
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__']);
const LIMITATIONS = [
  'Only the explicit entry point and supplied input are exercised; dormant behavior may be missed.',
  'Network access is disabled. Network observations describe attempts, not successful external communication or remote domain reputation.',
  'Python os.environ, os.environb, and os.getenv key reads are instrumented on the selected Python entry; values are never recorded. Native APIs, bypassed hooks, child interpreters, and Node/shell environment reads are not covered. Dependency installation is not comprehensively monitored.',
  'Observer v2 separates the trusted root monitor/tracer from target UID/GID 65532. The target launcher clears all capability sets and verifies no-new-privileges; trace storage is root-only. This boundary remains experimental until the real Docker integration suite passes on the deployment host.',
  'Python environment-hook events originate in the target interpreter. A protected append-only pipe prevents rewriting earlier collected bytes, but a hostile target can bypass or fabricate hook events; they are not independently trusted telemetry.',
  'Containers share the host kernel. Use a disposable dedicated Linux VM for deliberately hostile samples. No target dependencies are installed.'
];

// Only Docker is executed on the host; argv never passes through a shell.
export function executeDocker(args, { timeoutMs = 10000, maxOutputBytes = LIMITS.outputBytes } = {}) {
  return new Promise(resolve => {
    let child, timer, size = 0, timedOut = false, overflow = false, settled = false;
    const stdout = [], stderr = [];
    const finish = (code, error) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      resolve({ code, stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8'), timedOut, overflow, error: error?.code || error?.message });
    };
    try { child = spawn('docker', args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (error) { finish(null, error); return; }
    const collect = target => chunk => {
      size += chunk.length;
      if (size > maxOutputBytes) { overflow = true; child.kill('SIGKILL'); return; }
      target.push(chunk);
    };
    child.stdout.on('data', collect(stdout)); child.stderr.on('data', collect(stderr));
    child.once('error', error => finish(null, error));
    child.once('close', code => finish(code));
    timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
  });
}

function validImage(image) {
  if (typeof image !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,240}$/.test(image)) throw new Error('Invalid sandbox image name.');
  return image;
}

export async function checkSandbox({ image = DEFAULT_IMAGE, execute = executeDocker, sandboxIsolation = 'gvisor' } = {}) {
  validImage(image);
  if (!['gvisor', 'disposable-vm'].includes(sandboxIsolation)) throw new Error('Sandbox isolation must be gvisor or disposable-vm.');
  const daemon = await execute(['info', '--format', '{{.OSType}}'], { timeoutMs: 8000, maxOutputBytes: 65536 });
  if (daemon.code !== 0 || daemon.timedOut || daemon.overflow) return { available: false, status: 'unavailable', message: 'Docker is absent, unreachable, or timed out. Install/start Docker with a Linux backend; no target was executed.' };
  if (daemon.stdout.trim() !== 'linux') return { available: false, status: 'unavailable', message: 'The sandbox requires Docker Linux containers.' };
  if (sandboxIsolation === 'gvisor') {
    const runtimes = await execute(['info', '--format', '{{json .Runtimes}}'], { timeoutMs: 8000, maxOutputBytes: 65536 });
    let present = false;
    try { present = runtimes.code === 0 && !runtimes.timedOut && !runtimes.overflow && Object.hasOwn(JSON.parse(runtimes.stdout), 'runsc'); } catch {}
    if (!present) return { available: false, status: 'unavailable', message: 'The default isolation profile requires a configured gVisor runsc runtime. No target was executed. The disposable-vm profile is an explicit operator attestation for a dedicated disposable VM, not an automatic fallback.' };
  }
  const inspected = await execute(['image', 'inspect', image], { timeoutMs: 8000, maxOutputBytes: 262144 });
  if (inspected.code !== 0 || inspected.timedOut || inspected.overflow) return { available: false, status: 'unavailable', message: 'The sandbox image is not available locally. Build the supplied sandbox/Dockerfile; AgentGuard never pulls or builds images automatically.' };
  try {
    const config = JSON.parse(inspected.stdout)[0];
    if (!/^sha256:[a-f0-9]{64}$/.test(config?.Id) || config?.Os !== 'linux' || config?.Config?.Labels?.['org.agentguard.sandbox'] !== '2' || Object.keys(config?.Config?.Volumes || {}).length) throw new Error('Unsupported image');
    return { available: true, status: 'available', message: 'Local Linux sandbox image found. Runtime trace support is checked on every run.', imageId: config.Id, sandboxIsolation, mcpProbe: config.Config.Labels['org.agentguard.mcp-probe'] === '1' };
  } catch {
    return { available: false, status: 'unavailable', message: 'The local image is not a supported AgentGuard sandbox image. Build the supplied Dockerfile or a trusted derivative without declared volumes.' };
  }
}

function entryPath(entry) {
  if (typeof entry !== 'string' || !entry || entry.length > 512 || /[\x00-\x1f\x7f]/.test(entry) || path.posix.isAbsolute(entry) || path.win32.isAbsolute(entry) || entry.includes(':')) throw new Error('An explicit relative entry path is required.');
  const normalized = entry.replaceAll('\\', '/');
  if (normalized.split('/').some(piece => !piece || piece === '.' || piece === '..')) throw new Error('Entry path must stay inside the project without traversal.');
  return normalized;
}

export function buildDockerCommand({ name, sourceDir, controlDir, imageId, entry, runtime, timeoutSeconds = 15, token, sandboxIsolation = 'gvisor', mcpProbe = false }) {
  entry = entryPath(entry);
  if (!['python', 'node', 'shell'].includes(runtime)) throw new Error('Runtime must be python, node, or shell.');
  if (!['gvisor', 'disposable-vm'].includes(sandboxIsolation)) throw new Error('Invalid sandbox isolation profile.');
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > 120) throw new Error('Timeout must be an integer from 1 to 120 seconds.');
  if (!/^agentguard-[a-f0-9-]{36}$/.test(name) || !/^[a-f0-9-]{36}$/.test(token)) throw new Error('Invalid sandbox identity.');
  if (!/^sha256:[a-f0-9]{64}$/.test(imageId)) throw new Error('A locally inspected immutable image ID is required.');
  for (const directory of [sourceDir, controlDir]) if (!path.isAbsolute(directory) || /[,"\r\n\x00]/.test(directory)) throw new Error('Unsafe sandbox staging path.');
  return ['create', ...(sandboxIsolation === 'gvisor' ? ['--runtime=runsc'] : []), '--name', name, '--pull=never', '--network=none', '--read-only', '--user=0:0', '--cap-drop=ALL',
    '--cap-add=SETUID', '--cap-add=SETGID', '--cap-add=SETPCAP', '--cap-add=SYS_PTRACE', '--security-opt=no-new-privileges=true',
    '--pids-limit=64', '--memory=256m', '--memory-swap=256m', '--cpus=0.5', '--ulimit=nofile=256:256', '--ulimit=core=0:0', '--ulimit=fsize=8388608:8388608',
    '--log-driver=local', '--log-opt=max-size=8m', '--log-opt=max-file=1', '--log-opt=compress=false', '--ipc=none', '--stop-timeout=1',
    '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=33554432,mode=0700,uid=65532,gid=65532',
    '--tmpfs=/run/agentguard:rw,nosuid,nodev,noexec,size=8388608,mode=0700,uid=0,gid=0',
    '--env', `AGENTGUARD_MONITOR_TOKEN=${token}`,
    '--mount', `type=bind,source=${sourceDir},target=/sample,readonly`, '--mount', `type=bind,source=${controlDir},target=/control,readonly`,
    '--workdir=/sample', '--entrypoint=/usr/bin/python3', imageId, '-I', '-S', '/opt/agentguard/monitor.py', mcpProbe ? `mcp-${runtime}` : runtime, `/sample/${entry}`, String(timeoutSeconds)];
}

function inside(root, candidate) { const relative = path.relative(root, candidate); return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative)); }

export async function stageSource(root, destination, entry, limits = LIMITS) {
  limits = { ...LIMITS, ...limits };
  for (const key of ['files', 'directories', 'entries', 'depth', 'fileBytes', 'totalBytes']) if (!Number.isSafeInteger(limits[key]) || limits[key] < 1) throw new Error(`Invalid source staging limit: ${key}`);
  const absolute = path.resolve(root), stat = await fs.lstat(absolute), realRoot = await fs.realpath(absolute);
  const comparable = value => process.platform === 'win32' ? value.toLowerCase() : value;
  if (!stat.isDirectory() || stat.isSymbolicLink() || comparable(path.resolve(realRoot)) !== comparable(absolute)) throw new Error('Dynamic source must be a real directory, without a linked root or parent.');
  destination = path.resolve(destination);
  if (inside(realRoot, destination)) throw new Error('Source staging destination must be outside the source directory.');
  const skipped = []; let files = 0, directories = 0, entries = 0, bytes = 0;
  await fs.mkdir(destination, { recursive: true, mode: 0o755 });
  if (comparable(await fs.realpath(destination)) !== comparable(destination)) throw new Error('Linked staging destinations are rejected.');
  async function walk(directory, relative = '', depth = 0) {
    // Stream directory entries so a single huge directory cannot bypass the budget.
    for await (const item of await fs.opendir(directory)) {
      if (++entries > limits.entries) throw new Error('Source staging directory-entry budget exceeded.');
      const source = path.join(directory, item.name), rel = relative ? `${relative}/${item.name}` : item.name, target = path.join(destination, ...rel.split('/'));
      const before = await fs.lstat(source);
      if (before.isSymbolicLink() || !inside(realRoot, await fs.realpath(source))) throw new Error(`Linked source paths are rejected: ${rel}`);
      if (before.isDirectory()) {
        if (SKIP_DIRS.has(item.name)) { skipped.push(rel); continue; }
        if (++directories > limits.directories || depth + 1 > limits.depth) throw new Error('Source staging directory or depth budget exceeded.');
        await fs.mkdir(target, { mode: 0o755 }); await walk(source, rel, depth + 1); continue;
      }
      if (!before.isFile() || before.nlink > 1) throw new Error(`Non-regular or hard-linked source paths are rejected: ${rel}`);
      if (++files > limits.files || before.size > limits.fileBytes || bytes + before.size > limits.totalBytes) throw new Error('Source staging file or byte budget exceeded.');
      const handle = await fs.open(source, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
      try {
        const after = await handle.stat();
        if (!after.isFile() || after.nlink > 1 || after.ino !== before.ino || after.dev !== before.dev || !inside(realRoot, await fs.realpath(source))) throw new Error(`Source changed during staging: ${rel}`);
        const buffer = Buffer.alloc(Math.min(limits.fileBytes, limits.totalBytes - bytes) + 1);
        let count = 0;
        while (count < buffer.length) { const read = await handle.read(buffer, count, buffer.length - count, count); if (!read.bytesRead) break; count += read.bytesRead; }
        if (count > limits.fileBytes || bytes + count > limits.totalBytes) throw new Error('Source staging budget exceeded.');
        await fs.writeFile(target, buffer.subarray(0, count), { mode: 0o444, flag: 'wx' }); bytes += count;
      } finally { await handle.close(); }
    }
  }
  await walk(realRoot);
  const stagedEntry = path.join(destination, ...entryPath(entry).split('/'));
  if (!(await fs.stat(stagedEntry).catch(() => null))?.isFile()) throw new Error('The explicit entry was not found in staged source.');
  return { files, directories, entries, bytes, skipped };
}

function safe(value, max = 700) {
  return String(value).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/(?:AKIA|ASIA)[A-Z0-9]{16}/g, '[REDACTED]').replace(/(?:sk-|ghp_|github_pat_)[A-Za-z0-9_-]{15,}/g, '[REDACTED]').replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/gi, '$1[REDACTED]@').slice(0, max);
}

export function parseTrace(trace, { entry = '(entry)', environmentReads = [] } = {}) {
  const observations = [], findings = [], seen = new Set(), analysisIssues = [];
  const presentation = { observationsOmitted: 0, findingsOmitted: 0 };
  const incomplete = issue => { if (!analysisIssues.includes(issue)) analysisIssues.push(issue); };
  const observation = (type, detail) => {
    const key = `${type}:${detail}`;
    if (seen.has(key)) return;
    if (observations.length >= 500) { presentation.observationsOmitted++; return; }
    seen.add(key); observations.push({ type, detail: safe(detail) });
  };
  const finding = (ruleId, title, severity, category, evidence, description, recommendation) => {
    const key = `finding:${ruleId}:${evidence}`;
    if (seen.has(key)) return;
    const item = { ruleId, title, severity, category, file: entry, line: 1, evidence: safe(evidence), description, recommendation, source: 'dynamic', confidence: 'high' };
    if (findings.length < 100) { seen.add(key); findings.push(item); return; }
    presentation.findingsOmitted++;
    incomplete('The runtime finding limit was reached; some finding evidence is omitted.');
    // Continue detection after the evidence cap, retaining a representative of every rule.
    if (!findings.some(previous => previous.ruleId === ruleId)) {
      const replace = findings.findIndex(previous => findings.some(other => other !== previous && other.ruleId === previous.ruleId));
      if (replace >= 0) { seen.add(key); findings[replace] = item; }
    }
  };
  let text = String(trace);
  if (Buffer.byteLength(text) > TRACE_MAX_BYTES) {
    text = Buffer.from(text).subarray(0, TRACE_MAX_BYTES).toString('utf8');
    text = text.slice(0, text.lastIndexOf('\n') + 1);
    incomplete('The trace parser byte limit was reached; additional records were not analyzed.');
  }
  const processes = new Map(), pending = new Map();
  const processState = pid => {
    if (!processes.has(pid)) processes.set(pid, { cwd: processes.size === 0 ? '/sample' : null });
    return processes.get(pid);
  };
  const decodePath = value => value?.replace(/\\(?:([0-7]{1,3})|x([a-fA-F0-9]{2})|([\\"]))/g, (_, octal, hex, literal) => literal || String.fromCharCode(parseInt(octal || hex, octal ? 8 : 16)));
  const resolvePath = (resource, state, dirfd = 'AT_FDCWD') => {
    if (resource.startsWith('/')) return path.posix.normalize(resource);
    if (dirfd !== 'AT_FDCWD' || !state.cwd) {
      incomplete('A relative filesystem path could not be resolved from the traced working directory or directory descriptor.');
      return null;
    }
    return path.posix.resolve(state.cwd, resource);
  };
  // Extract only syscall names, file paths and network addresses; raw arguments can contain secrets.
  // The byte budget bounds processing; presentation limits never stop examining later records.
  let linesAnalyzed = 0;
  for (let start = 0, end; start < text.length; start = end + 1) {
    end = text.indexOf('\n', start); if (end < 0) end = text.length;
    let line = text.slice(start, end); linesAnalyzed++;
    const prefix = line.match(/^\s*(?:(?:\[pid\s+(\d+)\]|(\d+))\s+)?(.*)$/);
    const pid = prefix?.[1] || prefix?.[2] || 'main';
    line = prefix?.[3] || '';
    const resumed = line.match(/^<\.\.\. ([a-z_][a-z_0-9]*) resumed>/);
    if (resumed) {
      const previous = pending.get(pid); pending.delete(pid);
      if (!previous || !previous.startsWith(`${resumed[1]}(`)) { incomplete('A resumed system call was missing its initial trace record.'); continue; }
      line = previous + line.slice(resumed[0].length);
    }
    const call = line.match(/^([a-z_][a-z_0-9]*)\(/)?.[1];
    if (!call) continue;
    const state = processState(pid);
    if (line.endsWith('<unfinished ...>')) { pending.set(pid, line.slice(0, -'<unfinished ...>'.length)); continue; }
    // Read the result only after the argument list, so a filename cannot spoof syscall success.
    let depth = 1, quotedArgument = false, argumentEnd = -1;
    for (let index = call.length + 1; index < line.length; index++) {
      const character = line[index];
      if (quotedArgument && character === '\\') { index++; continue; }
      if (character === '"') quotedArgument = !quotedArgument;
      else if (!quotedArgument && character === '(') depth++;
      else if (!quotedArgument && character === ')' && --depth === 0) { argumentEnd = index; break; }
    }
    const returnValue = argumentEnd >= 0 ? line.slice(argumentEnd + 1).match(/^\s*=\s*(-?\d+)\b/)?.[1] : undefined;
    const failure = Number(returnValue) < 0;
    if (call === 'chdir' || call === 'fchdir' || call === 'getcwd') {
      if (failure) continue;
      const resource = decodePath(line.match(/"((?:\\.|[^"\\])*)"/)?.[1]);
      // Numeric descriptors are deliberately unresolved: the monitor does not capture their full lifecycle.
      state.cwd = returnValue !== undefined && call !== 'fchdir' && resource ? resolvePath(resource, state) : null;
      if (!state.cwd) incomplete('A process working-directory change could not be resolved from the trace.');
      continue;
    }
    if (['open', 'openat', 'openat2', 'creat', 'access', 'faccessat', 'faccessat2', 'stat', 'lstat', 'newfstatat', 'statx', 'unlink', 'unlinkat', 'rename', 'renameat', 'renameat2', 'mkdir', 'mkdirat', 'readlink', 'readlinkat', 'chmod', 'chown', 'truncate'].includes(call)) {
      const quoted = line.match(/"((?:\\.|[^"\\])*)"/);
      const rawResource = decodePath(quoted?.[1]);
      // fstat may be represented as an empty-path metadata check on an already-open descriptor.
      // This performs no new pathname lookup; its original open is analyzed separately.
      if (rawResource === '' && ['newfstatat', 'statx'].includes(call) && /\bAT_EMPTY_PATH\b/.test(line)) {
        observation('filesystem_metadata', `${call}: descriptor metadata (no pathname lookup)`); continue;
      }
      if (!rawResource) { incomplete('A filesystem operation had no resolvable pathname in the trace.'); continue; }
      if (line.slice(quoted.index + quoted[0].length).startsWith('...')) incomplete('A filesystem pathname was truncated by the runtime tracer.');
      const dirfd = /^(?:openat2?|faccessat2?|newfstatat|statx|unlinkat|renameat2?|mkdirat|readlinkat)$/.test(call) ? line.slice(call.length + 1, line.indexOf(',')).trim() : 'AT_FDCWD';
      const resolved = resolvePath(rawResource, state, dirfd), resource = resolved || rawResource;
      const write = /O_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)/.test(line) || /^(?:creat|unlink|rename|mkdir|chmod|chown|truncate)/.test(call);
      const detail = `${call}: ${resource} (${failure ? 'denied or failed' : 'observed'}${write ? ', write intent' : ''}${resolved ? '' : ', location unresolved'})`;
      if (!resource.startsWith('/usr/') && !resource.startsWith('/lib/') && !resource.startsWith('/lib64/') && !resource.startsWith('/etc/ld.so')) observation(write ? 'filesystem_write' : 'filesystem_access', detail);
      if (/(?:^|[\/\\])(?:\.ssh|\.aws|\.azure|\.gnupg)(?:[\/\\]|$)|(?:^|[\/\\])\.env(?:[.\/\\]|$)|id_(?:rsa|ed25519)|(?:^|[\/\\])(?:Login Data|Cookies|credentials)(?:[\/\\]|$)|\/proc\/(?:self|\d+)\/environ|\/etc\/shadow|gcloud.*application_default_credentials/i.test(resource)) {
        finding('DYN_CREDENTIAL_ACCESS', 'Sensitive credential location accessed at runtime', 'high', 'credentials', detail, 'The entry attempted to inspect a credential location. A failed access is still reported as intent; syscall tracing does not prove credential theft.', 'Inspect the traced access and remove unnecessary credential permissions.');
      }
      if (write && (resource.startsWith('/sample/') || resource === '/sample')) finding('DYN_SOURCE_WRITE', 'Attempted modification of read-only source', 'medium', 'filesystem', detail, 'The entry attempted to modify the staged project. Legitimate cache or build writes can also trigger this finding.', 'Use an explicit scratch directory and confirm that source mutation is necessary.');
    } else if (call === 'execve' || call === 'execveat') {
      const executable = line.match(/"((?:\\.|[^"\\])*)"/)?.[1];
      if (!executable) continue;
      observation('process_execution', `${call}: ${executable}`);
      if (/(?:^|\/)(?:sh|bash|dash|zsh|fish|curl|wget|nc|netcat|ssh|pip|pip3|npm|npx|apt|apt-get|git)$/.test(executable)) finding('DYN_COMMAND_EXECUTION', 'Security-sensitive command executed at runtime', 'medium', 'shell', `Executable: ${executable}`, 'The trace contains a shell, transfer, package, or remote-access command. Invocation arguments are intentionally omitted to avoid disclosing secrets.', 'Verify that the command is needed for the declared function and constrain its input.');
    } else if (/^(?:clone|clone3|fork|vfork)$/.test(call)) {
      observation('process_creation', `${call} (${failure ? 'denied or failed' : 'observed'})`);
      if (!failure && Number(returnValue) > 0) processes.set(returnValue, /\bCLONE_FS\b/.test(line) ? state : { cwd: state.cwd });
    }
    else if (['connect', 'sendto', 'sendmsg'].includes(call) && /AF_INET6?\b/.test(line)) {
      const address = line.match(/inet_addr\("([^"\n]+)"\)/)?.[1] || line.match(/inet_pton\(AF_INET6, "([^"\n]+)"/)?.[1] || 'unresolved address';
      const port = line.match(/sin6?_port=htons\((\d+)\)/)?.[1] || '?';
      const detail = `${call}: ${address}:${port} (${/= -1\b/.test(line) ? 'denied or failed' : 'observed'})`;
      observation('network_attempt', detail);
      finding('DYN_NETWORK_ATTEMPT', 'Outbound network operation attempted', 'medium', 'network', detail, 'The selected entry attempted an IPv4/IPv6 operation in a network-disabled container. This does not establish exfiltration or a successful connection.', 'Compare this destination with the extension purpose and allow only required endpoints.');
    }
  }
  if (pending.size) incomplete('The trace ended with unfinished system calls; some runtime activity could not be analyzed.');
  if (environmentReads.length > 2048) incomplete('The environment-event parser limit was reached; additional events were not analyzed.');
  for (const read of environmentReads.slice(0, 2048)) {
    const key = safe(read.key, 256), operation = read.operation === 'enumerate' ? 'enumerate keys' : 'read key';
    observation('environment_access', `Python os.environ ${operation}: ${key} (value not collected)`);
    if (read.operation === 'read' && /(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE.?KEY|API.?KEY|ACCESS.?KEY)/i.test(key)) {
      finding('DYN_SENSITIVE_ENV_ACCESS', 'Sensitive environment-variable key accessed at runtime', 'medium', 'credentials', `Environment key: ${key}`, 'The instrumented Python entry attempted to read a sensitive-looking environment key. Only the key is recorded; the sandbox does not receive host environment values and this does not prove credential theft.', 'Confirm this key is needed for the declared function and scope credentials to the minimum required permissions.');
    }
  }
  return { observations, findings, analysisComplete: analysisIssues.length === 0, analysisIssues, linesAnalyzed, presentation };
}

export async function runDynamic(root, options = {}) {
  const started = Date.now(), limitations = [...LIMITATIONS];
  let staging, created = false, name, imageId, normalizedEntry, runtimeName, execute = options.execute || executeDocker;
  const result = (status, message, extra = {}) => ({ status, durationMs: Date.now() - started, message, observations: [], findings: [], limitations, imageId, entry: normalizedEntry, runtime: runtimeName, sandboxIsolation: options.sandboxIsolation ?? 'gvisor', ...extra });
  let answer;
  try {
    if (options.mcpProbe && options.stdin !== undefined) throw new Error('MCP discovery owns protocol input; --stdin cannot be combined with --mcp-probe.');
    const entry = entryPath(options.entry), runtime = options.runtime || (entry.endsWith('.py') ? 'python' : /\.[cm]?js$/.test(entry) ? 'node' : 'shell'), timeoutSeconds = options.timeoutSeconds ?? 15;
    if (!['python', 'node', 'shell'].includes(runtime)) throw new Error('Runtime must be python, node, or shell.');
    normalizedEntry = entry; runtimeName = runtime;
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > 120) throw new Error('Timeout must be an integer from 1 to 120 seconds.');
    if (options.stdin !== undefined && (typeof options.stdin !== 'string' || Buffer.byteLength(options.stdin) > 65536)) throw new Error('Runtime stdin must be text no larger than 64 KiB.');
    const sandboxIsolation = options.sandboxIsolation ?? 'gvisor';
    limitations.push(sandboxIsolation === 'gvisor' ? 'gVisor is required for this run. Compatibility and tracing still require deployment-host smoke validation; runtime selection is not an authenticity attestation.' : 'Disposable-VM isolation is operator-attested, not machine-verified. The privileged observer remains inside the container.');
    const sandbox = await checkSandbox({ image: options.image || DEFAULT_IMAGE, execute, sandboxIsolation });
    if (!sandbox.available) return result('unavailable', sandbox.message);
    if (options.mcpProbe && !sandbox.mcpProbe) return result('unavailable', 'Rebuild the trusted sandbox image to enable MCP discovery. No target was executed.');
    if (options.mcpProbe) limitations.push('MCP discovery probes stateless protocol 2026-07-28 and supports a separate 2025-06-18 legacy handshake after a non-modern protocol error. Bounded tools/list only; no tool is called. Metadata is untrusted target output; Python environment hooks are not active for this workload.');
    imageId = sandbox.imageId;
    staging = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-sandbox-'));
    const sourceDir = path.join(staging, 'source'), controlDir = path.join(staging, 'control');
    const staged = await stageSource(root, sourceDir, entry);
    if (staged.skipped.length) limitations.push(`Staging excluded dependency/cache/version-control directories: ${staged.skipped.slice(0, 20).join(', ')}.`);
    await fs.mkdir(controlDir, { mode: 0o755 }); await fs.writeFile(path.join(controlDir, 'stdin'), options.stdin || '', { mode: 0o444 });
    name = `agentguard-${randomUUID()}`; const token = randomUUID();
    const args = buildDockerCommand({ name, sourceDir, controlDir, imageId: sandbox.imageId, entry, runtime, timeoutSeconds, token, sandboxIsolation, mcpProbe: options.mcpProbe === true });
    // Cleanup by our generated name even if create times out after daemon acceptance.
    created = true;
    const creation = await execute(args, { timeoutMs: 15000, maxOutputBytes: 65536 });
    if (creation.code !== 0 || creation.timedOut || creation.overflow) answer = result('failed', 'Docker container creation failed or timed out. No host execution fallback was attempted.');
    else {
      const running = await execute(['start', '--attach', name], { timeoutMs: (timeoutSeconds + 10) * 1000, maxOutputBytes: LIMITS.outputBytes });
      if (running.timedOut) answer = result('timeout', 'The runtime deadline expired; the sandbox is being forcibly removed.');
      else if (running.overflow) answer = result('failed', 'Runtime observation exceeded its output budget; coverage is incomplete.');
      else {
        const prefix = `AGENTGUARD_MONITOR_V2:${token}:`, lines = running.stdout.split('\n').filter(line => line.startsWith(prefix));
        if (lines.length !== 1) answer = result('failed', 'A unique completed monitor record was not received. The target may not have run or observation may have been disrupted.');
        else {
          let record;
          try { record = JSON.parse(lines[0].slice(prefix.length)); } catch { throw new Error('Invalid monitor record; runtime coverage is incomplete.'); }
          if (!record || !['ok', 'timeout', 'failed'].includes(record.status) || typeof record.trace !== 'string' || Buffer.byteLength(record.trace) > TRACE_MAX_BYTES || typeof record.truncated !== 'boolean' || !Number.isInteger(record.exitCode)) throw new Error('Invalid monitor record; runtime coverage is incomplete.');
          if (record.isolation?.version !== 2 || record.isolation?.verified !== true || record.isolation?.observerUid !== 0 || record.isolation?.targetUid !== 65532 || record.isolation?.targetGid !== 65532 || record.isolation?.capabilities !== 'none' || record.isolation?.noNewPrivileges !== true) throw new Error('Target identity and privilege isolation were not verified; runtime coverage is incomplete.');
          if (!/^\s*(?:(?:\[pid\s+\d+\]|\d+)\s+)?execve\(/m.test(record.trace)) throw new Error('The monitor trace is missing target execution evidence; runtime coverage is incomplete.');
          if (!Array.isArray(record.environmentReads) || record.environmentReads.length > 2048 || !['complete', 'incomplete', 'not_supported'].includes(record.environmentStatus) || record.environmentReads.some(read => !read || !['read', 'enumerate'].includes(read.operation) || typeof read.key !== 'string' || read.key.length > 256) || (runtime === 'python' && !options.mcpProbe && record.environmentStatus === 'not_supported')) throw new Error('Invalid environment observation record; runtime coverage is incomplete.');
          const parsed = parseTrace(record.trace, { entry, environmentReads: record.environmentReads });
          if (options.mcpProbe) {
            const discovery = record.mcpDiscovery;
            const valid = discovery?.status === 'completed' && ['2026-07-28', '2025-11-25', '2025-06-18'].includes(discovery.protocolVersion) && discovery.toolsCalled === 0 && Array.isArray(discovery.tools) && discovery.tools.length <= 100 && discovery.tools.every(tool => tool && typeof tool.name === 'string' && tool.name.length > 0 && tool.name.length <= 128) && new Set(discovery.tools.map(tool => tool.name)).size === discovery.tools.length;
            parsed.mcpDiscovery = { status: valid ? 'completed' : 'failed', trust: 'target-originated', toolsCalled: 0, tools: valid ? discovery.tools.map(tool => ({ name: safe(tool.name, 128) })) : [], protocolVersion: valid ? discovery.protocolVersion : null };
            if (!valid) { parsed.analysisComplete = false; parsed.analysisIssues.push('MCP negotiation or bounded tool discovery did not complete.'); }
          }
          if (record.truncated) { parsed.analysisComplete = false; parsed.analysisIssues.push('The bounded system-call trace was truncated; additional runtime activity may be missing.'); }
          if (record.environmentStatus === 'incomplete') { parsed.analysisComplete = false; parsed.analysisIssues.push('Python environment instrumentation did not complete or exceeded its budget; environment coverage is incomplete.'); }
          limitations.push(...parsed.analysisIssues);
          if (parsed.presentation.observationsOmitted) limitations.push('The observation display limit was reached; later trace records were still analyzed.');
          const status = record.status === 'timeout' ? 'timeout' : record.status !== 'ok' || !parsed.analysisComplete || record.truncated || record.environmentStatus === 'incomplete' || running.code !== 0 || record.exitCode !== 0 ? 'failed' : 'completed';
          answer = result(status, status === 'completed' ? 'The selected entry completed inside the restricted sandbox.' : record.status === 'timeout' ? 'The selected entry exceeded its runtime deadline.' : 'The selected entry failed or trace coverage is incomplete.', { ...parsed, exitCode: record.exitCode, environmentStatus: record.environmentStatus, environmentTrust: 'target-instrumented', isolation: record.isolation });
        }
      }
    }
  } catch (error) { answer = result('failed', safe(error.message)); }
  finally {
    if (created && name) {
      let removal;
      try { removal = await execute(['rm', '--force', '--volumes', name], { timeoutMs: 10000, maxOutputBytes: 65536 }); } catch { /* Retry below. */ }
      const removed = value => value && value.code === 0 && !value.timedOut && !value.overflow && !value.error;
      if (!removed(removal)) {
        try { removal = await execute(['rm', '--force', '--volumes', name], { timeoutMs: 10000, maxOutputBytes: 65536 }); } catch { /* Report cleanup failure below. */ }
      }
      if (!removed(removal)) {
        limitations.push(`Docker cleanup could not be verified. Remove container ${name} manually before further scans.`);
        answer = { ...(answer || result('failed', 'Docker cleanup failed.')), status: 'failed', message: `Docker cleanup could not be verified for ${name}.`, limitations };
      }
    }
    if (staging) {
      try { await fs.rm(staging, { recursive: true, force: true, maxRetries: 3 }); }
      catch { limitations.push('The temporary source snapshot could not be removed. Clear the agentguard-sandbox temporary directory.'); if (answer) answer.status = 'failed'; }
    }
  }
  return { ...answer, durationMs: Date.now() - started };
}
