import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { buildDockerCommand, checkSandbox, parseTrace, runDynamic, stageSource } from '../src/dynamic.js';

const imageId = `sha256:${'a'.repeat(64)}`;
const image = [{ Id: imageId, Os: 'linux', Config: { Labels: { 'org.agentguard.sandbox': '2' } } }];
const isolation = { version: 2, verified: true, observerUid: 0, targetUid: 65532, targetGid: 65532, capabilities: 'none', noNewPrivileges: true };
const trace = '42 execve("/usr/bin/python3", ["python3", "main.py"], 0x0000 /* 5 vars */) = 0\n';
const output = (stdout = '', extra = {}) => ({ code: 0, stdout, stderr: '', timedOut: false, overflow: false, ...extra });

async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-unit-'));
  const source = path.join(root, 'source');
  await fs.mkdir(source);
  await fs.writeFile(path.join(source, 'main.py'), 'print("fixture is only staged, never run on the host")\n');
  t.after(() => fs.rm(root, { recursive: true, force: true, maxRetries: 3 }));
  return { root, source, destination: path.join(root, 'staged') };
}

function dockerMock({ record = {}, start, create, remove, mcpProbe = false } = {}) {
  const state = { calls: [], token: '', sourceDir: '', removed: 0 };
  const execute = async (args, options) => {
    state.calls.push({ args, options });
    if (args[0] === 'info') return output(args.includes('{{json .Runtimes}}') ? '{"runsc":{}}' : 'linux\n');
    if (args[0] === 'image') return output(JSON.stringify(mcpProbe ? [{ ...image[0], Config: { Labels: { 'org.agentguard.sandbox': '2', 'org.agentguard.mcp-probe': '1' } } }] : image));
    if (args[0] === 'create') {
      state.token = args.find(arg => arg.startsWith('AGENTGUARD_MONITOR_TOKEN=')).split('=')[1];
      state.sourceDir = args.find(item => item.startsWith('type=bind,source=') && item.endsWith('target=/sample,readonly')).slice('type=bind,source='.length).split(',target=')[0];
      return create ? create(state) : output('container-id\n');
    }
    if (args[0] === 'start') {
      const completed = { status: 'ok', exitCode: 0, trace, truncated: false, environmentReads: [], environmentStatus: 'complete', isolation, ...record };
      const line = `AGENTGUARD_MONITOR_V2:${state.token}:${JSON.stringify(completed)}\n`;
      return start ? start(state, line) : output(line);
    }
    if (args[0] === 'rm') { state.removed++; return remove ? remove(state) : output(); }
    throw new Error(`Unexpected Docker operation: ${args[0]}`);
  };
  return { state, execute };
}

function commandOptions() {
  return { name: `agentguard-${randomUUID()}`, token: randomUUID(), sourceDir: path.join(os.tmpdir(), 'source'), controlDir: path.join(os.tmpdir(), 'control'), imageId, entry: 'folder/main.py', runtime: 'python' };
}

test('MCP discovery requires a capable isolated image and preserves cleanup on bad metadata', async t => {
  const { source } = await fixture(t);
  const missing = dockerMock();
  assert.equal((await runDynamic(source, { entry: 'main.py', mcpProbe: true, execute: missing.execute })).status, 'unavailable');
  assert.equal(missing.state.calls.some(call => call.args[0] === 'create'), false);
  for (const [metadata, expected] of [
    [{ status: 'completed', protocolVersion: '2025-06-18', toolsCalled: 0, tools: [{ name: 'read_document' }] }, 'completed'],
    [{ status: 'completed', protocolVersion: '2025-06-18', toolsCalled: 0, tools: [{ name: 'duplicate' }, { name: 'duplicate' }] }, 'failed'],
    [{ status: 'completed', tools: [] }, 'failed'], [null, 'failed']
  ]) {
    const mock = dockerMock({ mcpProbe: true, record: { environmentStatus: 'not_supported', mcpDiscovery: metadata } });
    const result = await runDynamic(source, { entry: 'main.py', mcpProbe: true, execute: mock.execute });
    assert.equal(result.status, expected); assert.equal(mock.state.removed, 1);
    const args = mock.state.calls.find(call => call.args[0] === 'create').args;
    assert.ok(args.includes('--runtime=runsc')); assert.ok(args.includes('--network=none')); assert.ok(args.includes('mcp-python'));
    assert.equal(result.mcpDiscovery.trust, 'target-originated');
  }
});

test('Docker command enforces immutable local image and restrictive isolated execution', () => {
  const args = buildDockerCommand(commandOptions());
  for (const value of ['--pull=never', '--network=none', '--read-only', '--user=0:0', '--cap-drop=ALL', '--security-opt=no-new-privileges=true', '--memory=256m', '--memory-swap=256m', '--pids-limit=64', '--ipc=none']) assert.ok(args.includes(value), value);
  assert.deepEqual(args.filter(value => value.startsWith('--cap-add=')), ['--cap-add=SETUID', '--cap-add=SETGID', '--cap-add=SETPCAP', '--cap-add=SYS_PTRACE']);
  assert.ok(args.includes('--tmpfs=/run/agentguard:rw,nosuid,nodev,noexec,size=8388608,mode=0700,uid=0,gid=0'));
  // Docker rejects compression with a single retained local log file.
  assert.ok(args.includes('--log-opt=max-file=1'));
  assert.ok(args.includes('--log-opt=compress=false'));
  assert.equal(args.filter(value => value === '--mount').length, 2);
  assert.equal(args.filter(value => value.startsWith('type=bind')).every(value => value.endsWith(',readonly')), true);
  assert.ok(args.includes(imageId));
  assert.ok(args.includes('/sample/folder/main.py'));
  assert.equal(args.some(value => /privileged|seccomp=unconfined|docker.sock/.test(value)), false);
  assert.equal(args.slice(args.indexOf(imageId) + 1).some(value => value.includes('AGENTGUARD_MONITOR_TOKEN') || /^[a-f0-9-]{36}$/.test(value)), false);
});

test('Docker command rejects traversal, invalid runtimes, unsafe paths and mutable images', () => {
  for (const entry of ['../main.py', 'a/../main.py', '/etc/passwd', 'C:\\file.py', 'a//b.py', './main.py', 'a\u0000.py', 'a:foo']) assert.throws(() => buildDockerCommand({ ...commandOptions(), entry }));
  for (const timeoutSeconds of [0, 121, 1.5, NaN]) assert.throws(() => buildDockerCommand({ ...commandOptions(), timeoutSeconds }));
  for (const patch of [{ runtime: 'powershell' }, { imageId: 'ubuntu:latest' }, { name: 'arbitrary-container' }, { token: 'bad' }, { sourceDir: 'relative' }, { controlDir: path.join(os.tmpdir(), 'a,b') }]) assert.throws(() => buildDockerCommand({ ...commandOptions(), ...patch }));
  const literal = buildDockerCommand({ ...commandOptions(), entry: 'main;echo stolen.py' });
  assert.ok(literal.includes('/sample/main;echo stolen.py'));
});

test('Docker preflight reports missing daemon and avoids image access', async () => {
  const calls = [];
  const sandbox = await checkSandbox({ execute: async args => { calls.push(args); return output('', { code: null, error: 'ENOENT' }); } });
  assert.equal(sandbox.status, 'unavailable');
  assert.match(sandbox.message, /no target was executed/);
  assert.equal(calls.length, 1);
});

test('Docker preflight rejects Windows backend, missing image, incompatible labels and declared volumes', async () => {
  const windows = await checkSandbox({ execute: async () => output('windows\n') });
  assert.equal(windows.available, false);
  for (const imageOutput of [output('', { code: 1 }), output('invalid JSON'), output(JSON.stringify([{ ...image[0], Config: {} }])), output(JSON.stringify([{ ...image[0], Config: { Labels: { 'org.agentguard.sandbox': '1' } } }])), output(JSON.stringify([{ ...image[0], Config: { ...image[0].Config, Volumes: { '/data': {} } } }]))]) {
    const sandbox = await checkSandbox({ execute: async args => args[0] === 'info' ? output('linux\n') : imageOutput });
    assert.equal(sandbox.status, 'unavailable');
  }
});

test('Source staging copies a bounded snapshot and omits dependency directories', async t => {
  const { source, destination } = await fixture(t);
  await fs.mkdir(path.join(source, 'node_modules'));
  await fs.writeFile(path.join(source, 'node_modules', 'omitted.js'), 'not staged');
  const staged = await stageSource(source, destination, 'main.py');
  assert.equal(staged.files, 1);
  assert.deepEqual(staged.skipped, ['node_modules']);
  assert.equal(await fs.readFile(path.join(destination, 'main.py'), 'utf8'), await fs.readFile(path.join(source, 'main.py'), 'utf8'));
  await assert.rejects(fs.stat(path.join(destination, 'node_modules')), { code: 'ENOENT' });
});

test('Source staging rejects file count, byte, directory, entry and depth overflows', async t => {
  const { source, root } = await fixture(t);
  await fs.writeFile(path.join(source, 'extra.py'), 'extra');
  await fs.mkdir(path.join(source, 'one', 'two'), { recursive: true });
  for (const [index, limits] of [{ files: 1 }, { fileBytes: 1 }, { totalBytes: 1 }, { directories: 1 }, { entries: 1 }, { depth: 1 }].entries()) {
    await assert.rejects(stageSource(source, path.join(root, `staged-${index}`), 'main.py', limits), /budget exceeded/);
  }
});

test('Source staging rejects missing entries, nested destinations, invalid limits and hard links', async t => {
  const { source, root } = await fixture(t);
  await assert.rejects(stageSource(source, path.join(root, 'missing'), 'absent.py'), /entry was not found/);
  await assert.rejects(stageSource(source, path.join(source, 'nested'), 'main.py'), /outside the source/);
  await assert.rejects(stageSource(source, path.join(root, 'bad-limit'), 'main.py', { entries: 0 }), /Invalid source staging limit/);
  await fs.link(path.join(source, 'main.py'), path.join(source, 'hardlink.py'));
  await assert.rejects(stageSource(source, path.join(root, 'hardlinks'), 'main.py'), /hard-linked/);
});

test('Source staging rejects linked source roots and directory escapes', async t => {
  const { source, root } = await fixture(t);
  const linkedRoot = path.join(root, 'linked-root');
  await fs.symlink(source, linkedRoot, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(stageSource(linkedRoot, path.join(root, 'linked-stage'), 'main.py'), /linked root or parent/);
  const outside = path.join(root, 'outside');
  await fs.mkdir(outside);
  await fs.symlink(outside, path.join(source, 'escape'), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(stageSource(source, path.join(root, 'escape-stage'), 'main.py'), /Linked source paths/);
});

test('Trace parsing captures denied credential, process, source write and network attempts', () => {
  const parsed = parseTrace(`${trace}42 openat(AT_FDCWD, "/tmp/home/.ssh/id_rsa", O_RDONLY) = -1 ENOENT\n42 openat(AT_FDCWD, "/sample/main.py", O_WRONLY|O_TRUNC) = -1 EROFS\n42 clone(child_stack=NULL, flags=SIGCHLD) = 43\n43 execve("/bin/sh", ["sh", "sk-neverreportthisargument123456789"], 0x0) = 0\n43 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH\n`);
  const ids = parsed.findings.map(item => item.ruleId);
  for (const id of ['DYN_CREDENTIAL_ACCESS', 'DYN_SOURCE_WRITE', 'DYN_COMMAND_EXECUTION', 'DYN_NETWORK_ATTEMPT']) assert.ok(ids.includes(id), id);
  assert.ok(parsed.observations.some(item => item.type === 'process_creation'));
  assert.match(parsed.findings.find(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS').evidence, /denied or failed/);
  assert.equal(JSON.stringify(parsed).includes('neverreportthisargument'), false);
});

test('Trace parsing handles IPv6, octal escaped filenames and environment keys without values', () => {
  const parsed = parseTrace('12 openat(AT_FDCWD, "/tmp/home/\\056ssh/id_rsa", O_RDONLY) = -1 ENOENT\n12 connect(3, {sa_family=AF_INET6, sin6_port=htons(80), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = -1 ENETUNREACH\n', { environmentReads: [{ operation: 'read', key: 'API_TOKEN', value: 'never-copy-this' }, { operation: 'enumerate', key: '*' }] });
  assert.ok(parsed.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'));
  assert.ok(parsed.findings.some(item => item.ruleId === 'DYN_SENSITIVE_ENV_ACCESS'));
  assert.ok(parsed.observations.some(item => item.detail.includes('2001:db8::1:80')));
  assert.equal(JSON.stringify(parsed).includes('never-copy-this'), false);
});

test('Trace parsing caps and deduplicates findings and ignores arbitrary text', () => {
  const duplicate = '42 openat(AT_FDCWD, "/tmp/.env", O_RDONLY) = -1 ENOENT\n';
  const parsed = parseTrace(duplicate.repeat(1000) + 'target text openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = 0\n');
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.observations.length, 1);
  const many = parseTrace(Array.from({ length: 1000 }, (_, i) => `1 openat(AT_FDCWD, "/tmp/${i}/.env", O_RDONLY) = -1 ENOENT`).join('\n'));
  assert.equal(many.findings.length, 100);
  assert.equal(many.observations.length, 500);
  assert.equal(many.analysisComplete, false);
  assert.equal(many.presentation.findingsOmitted, 900);
  assert.equal(many.presentation.observationsOmitted, 500);
});

test('Trace parsing examines the final event below, at and above the former 30,000-line limit', () => {
  const ordinary = '42 access("/tmp/cache", F_OK) = 0\n';
  const sensitive = '42 openat(AT_FDCWD, "/tmp/home/.ssh/id_rsa", O_RDONLY) = -1 ENOENT\n';
  for (const lineCount of [29999, 30000, 30001, 30002]) {
    const input = trace + ordinary.repeat(lineCount - 2) + sensitive;
    assert.ok(Buffer.byteLength(input) < 2 * 1024 * 1024);
    const parsed = parseTrace(input);
    assert.equal(parsed.analysisComplete, true);
    assert.equal(parsed.linesAnalyzed, lineCount);
    assert.ok(parsed.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'), `line ${lineCount}`);
  }
});

test('Observation presentation limits do not stop analysis or make findings disappear', () => {
  for (const count of [499, 500, 501]) {
    const input = Array.from({ length: count }, (_, i) => `42 access("/tmp/cache-${i}", F_OK) = 0\n`).join('');
    const parsed = parseTrace(input);
    assert.equal(parsed.observations.length, Math.min(count, 500));
    assert.equal(parsed.presentation.observationsOmitted, Math.max(count - 500, 0));
    assert.equal(parsed.analysisComplete, true);
    const significantLast = parseTrace(input + '42 open("/etc/shadow", O_RDONLY) = -1 EACCES\n');
    assert.ok(significantLast.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'));
    assert.equal(significantLast.analysisComplete, true);
  }
});

test('Finding limits are explicit and retain a late finding from a different rule', () => {
  for (const count of [99, 100, 101]) {
    const input = Array.from({ length: count }, (_, i) => `42 connect(3, {sa_family=AF_INET, sin_port=htons(${1000 + i}), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH\n`).join('');
    const parsed = parseTrace(input);
    assert.equal(parsed.findings.length, Math.min(count, 100));
    assert.equal(parsed.presentation.findingsOmitted, Math.max(count - 100, 0));
    assert.equal(parsed.analysisComplete, count <= 100);
    const significantLast = parseTrace(input + '42 open("/etc/shadow", O_RDONLY) = -1 EACCES\n');
    assert.ok(significantLast.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'));
    assert.equal(significantLast.analysisComplete, count < 100);
    assert.equal(significantLast.presentation.findingsOmitted, Math.max(count + 1 - 100, 0));
  }
});

test('Parser byte and environment budgets explicitly report omitted analysis', () => {
  const parsed = parseTrace('\n'.repeat(4 * 1024 * 1024) + '42 open("/etc/shadow", O_RDONLY) = -1 EACCES\n');
  assert.equal(parsed.analysisComplete, false);
  assert.ok(parsed.analysisIssues.some(issue => /byte limit/.test(issue)));
  const environment = parseTrace(trace, { environmentReads: Array.from({ length: 2049 }, () => ({ operation: 'read', key: 'LANG' })) });
  assert.equal(environment.analysisComplete, false);
  assert.ok(environment.analysisIssues.some(issue => /environment-event parser limit/.test(issue)));
});

test('Relative source writes resolve the initial cwd, successful chdir and fork inheritance', () => {
  const cases = [
    '42 open("main.py", O_WRONLY) = -1 EROFS\n',
    '42 chdir("/sample") = 0\n42 openat(AT_FDCWD, "main.py", O_WRONLY) = -1 EROFS\n',
    '42 chdir("/tmp") = 0\n42 chdir("../sample") = 0\n42 open("main.py", O_WRONLY) = -1 EROFS\n',
    '42 chdir("/tmp") = -1 EACCES\n42 open("main.py", O_WRONLY) = -1 EROFS\n',
    '42 chdir("/tmp/) = -1") = 0\n42 open("../../sample/main.py", O_WRONLY) = -1 EROFS\n',
    '42 chdir("/sample/subdir") = 0\n42 clone(child_stack=NULL, flags=SIGCHLD) = 43\n43 open("../main.py", O_WRONLY) = -1 EROFS\n',
    '42 clone(child_stack=NULL, flags=CLONE_FS|SIGCHLD) = 43\n43 chdir("/tmp") = 0\n42 open("../sample/main.py", O_WRONLY) = -1 EROFS\n'
  ];
  for (const input of cases) {
    const parsed = parseTrace(trace + input);
    assert.equal(parsed.analysisComplete, true, input);
    assert.ok(parsed.findings.some(item => item.ruleId === 'DYN_SOURCE_WRITE' && item.evidence.includes('/sample/main.py')), input);
  }
  const outside = parseTrace(trace + '42 chdir("/tmp") = 0\n42 open("main.py", O_WRONLY) = 3\n');
  assert.equal(outside.findings.some(item => item.ruleId === 'DYN_SOURCE_WRITE'), false);
});

test('Unknown directory descriptors and working directories cannot produce complete analysis', () => {
  for (const input of [
    '42 openat(5, "main.py", O_WRONLY) = -1 EROFS\n',
    '42 fchdir(5) = 0\n42 open("main.py", O_WRONLY) = -1 EROFS\n',
    '43 open("main.py", O_WRONLY) = -1 EROFS\n'
  ]) {
    const parsed = parseTrace(trace + input);
    assert.equal(parsed.analysisComplete, false, input);
    assert.ok(parsed.analysisIssues.some(issue => /could not be resolved/.test(issue)));
    assert.ok(parsed.observations.some(item => /location unresolved/.test(item.detail)));
  }
  const absolute = parseTrace(trace + '42 openat(5, "/sample/main.py", O_WRONLY) = -1 EROFS\n');
  assert.equal(absolute.analysisComplete, true);
  assert.ok(absolute.findings.some(item => item.ruleId === 'DYN_SOURCE_WRITE'));
  const metadata = parseTrace(trace + '42 newfstatat(3, "", {st_mode=S_IFREG|0444, st_size=15}, AT_EMPTY_PATH) = 0\n');
  assert.equal(metadata.analysisComplete, true);
  assert.ok(metadata.observations.some(item => item.type === 'filesystem_metadata'));
});

test('Unfinished syscalls are reassembled and missing continuations report incomplete analysis', () => {
  const parsed = parseTrace(trace + '42 openat(AT_FDCWD, "/sample/main.py", O_WRONLY <unfinished ...>\n42 <... openat resumed>) = -1 EROFS\n');
  assert.equal(parsed.analysisComplete, true);
  assert.ok(parsed.findings.some(item => item.ruleId === 'DYN_SOURCE_WRITE'));
  for (const input of ['42 open("/etc/shadow", O_RDONLY <unfinished ...>\n', '42 <... open resumed>) = -1 EACCES\n']) {
    const missing = parseTrace(trace + input);
    assert.equal(missing.analysisComplete, false);
    assert.ok(missing.analysisIssues.some(issue => /unfinished|resumed/.test(issue)));
  }
});

test('Mocked runtime propagates late findings, presentation limits and incomplete parser status', async t => {
  const { source } = await fixture(t);
  const longTrace = trace + '42 access("/tmp/cache", F_OK) = 0\n'.repeat(30000) + '42 open("/etc/shadow", O_RDONLY) = -1 EACCES\n';
  const long = await runDynamic(source, { entry: 'main.py', execute: dockerMock({ record: { trace: longTrace } }).execute });
  assert.equal(long.status, 'completed');
  assert.equal(long.analysisComplete, true);
  assert.ok(long.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'));

  const observations = trace + Array.from({ length: 501 }, (_, i) => `42 access("/tmp/cache-${i}", F_OK) = 0\n`).join('');
  const displayLimited = await runDynamic(source, { entry: 'main.py', execute: dockerMock({ record: { trace: observations } }).execute });
  assert.equal(displayLimited.status, 'completed');
  assert.equal(displayLimited.analysisComplete, true);
  assert.ok(displayLimited.limitations.some(issue => /display limit/.test(issue)));

  const findings = trace + Array.from({ length: 101 }, (_, i) => `42 open("/tmp/${i}/.env", O_RDONLY) = -1 EACCES\n`).join('');
  for (const input of [findings, trace + '42 openat(5, "main.py", O_WRONLY) = -1 EROFS\n']) {
    const incomplete = await runDynamic(source, { entry: 'main.py', execute: dockerMock({ record: { trace: input } }).execute });
    assert.equal(incomplete.status, 'failed');
    assert.equal(incomplete.analysisComplete, false);
    assert.ok(incomplete.analysisIssues.length > 0);
    assert.ok(incomplete.analysisIssues.every(issue => incomplete.limitations.includes(issue)));
  }
});

test('Successful mocked lifecycle uses staged mounts and removes container and snapshot', async t => {
  const { source } = await fixture(t);
  const mock = dockerMock({ record: { environmentReads: [{ operation: 'read', key: 'AWS_SECRET_ACCESS_KEY' }] } });
  const result = await runDynamic(source, { entry: 'main.py', stdin: '{"jsonrpc":"2.0"}\n', execute: mock.execute });
  assert.equal(result.status, 'completed');
  assert.equal(result.environmentStatus, 'complete');
  assert.equal(result.imageId, imageId);
  assert.equal(result.runtime, 'python');
  assert.equal(result.entry, 'main.py');
  assert.deepEqual(result.isolation, isolation);
  assert.equal(result.environmentTrust, 'target-instrumented');
  assert.ok(result.findings.some(item => item.ruleId === 'DYN_SENSITIVE_ENV_ACCESS'));
  assert.deepEqual(mock.state.calls.map(call => call.args[0]), ['info', 'info', 'image', 'create', 'start', 'rm']);
  assert.equal(mock.state.removed, 1);
  await assert.rejects(fs.stat(mock.state.sourceDir), { code: 'ENOENT' });
});

test('Unavailable Docker and invalid options never create or execute target container', async t => {
  const { source } = await fixture(t);
  let calls = 0;
  const execute = async () => { calls++; return output('', { code: null, error: 'ENOENT' }); };
  assert.equal((await runDynamic(source, { entry: 'main.py', execute })).status, 'unavailable');
  assert.equal(calls, 1);
  for (const options of [{ entry: '../main.py' }, { entry: 'main.py', runtime: 'unknown' }, { entry: 'main.py', timeoutSeconds: 0 }, { entry: 'main.py', stdin: 'a'.repeat(65537) }]) assert.equal((await runDynamic(source, { ...options, execute })).status, 'failed');
  assert.equal(calls, 1);
});

test('Mocked creation failure still removes the generated container name', async t => {
  const { source } = await fixture(t);
  for (const failure of [output('', { code: 1 }), output('', { code: null, timedOut: true })]) {
    const mock = dockerMock({ create: () => failure });
    assert.equal((await runDynamic(source, { entry: 'main.py', execute: mock.execute })).status, 'failed');
    assert.equal(mock.state.removed, 1);
    assert.equal(mock.state.calls.some(call => call.args[0] === 'start'), false);
  }
});

test('Mocked runtime timeout and output overflow preserve incomplete status and cleanup', async t => {
  const { source } = await fixture(t);
  for (const [failure, expected] of [[{ timedOut: true }, 'timeout'], [{ overflow: true }, 'failed']]) {
    const mock = dockerMock({ start: () => output('', { code: null, ...failure }) });
    assert.equal((await runDynamic(source, { entry: 'main.py', execute: mock.execute })).status, expected);
    assert.equal(mock.state.removed, 1);
  }
  const mock = dockerMock({ record: { status: 'timeout', exitCode: 124, environmentStatus: 'incomplete' } });
  assert.equal((await runDynamic(source, { entry: 'main.py', execute: mock.execute })).status, 'timeout');
});

test('Missing, duplicate, malformed and incomplete monitor records cannot become completed scans', async t => {
  const { source } = await fixture(t);
  const cases = [
    { start: () => output('ordinary target output\n') },
    { start: (_, line) => output(line + line) },
    { start: state => output(`AGENTGUARD_MONITOR_V2:${state.token}:{malformed}\n`) },
    { start: (_, line) => output(line.replace('AGENTGUARD_MONITOR_V2:', 'AGENTGUARD_MONITOR_V2:wrong:')) },
    { record: { trace: '' } }, { record: { truncated: true } }, { record: { exitCode: 7 } },
    { record: { environmentStatus: 'incomplete' } }, { record: { environmentStatus: 'not_supported' } },
    { record: { environmentReads: [{ operation: 'read', key: 123 }] } },
    { record: { isolation: undefined } }, { record: { isolation: { ...isolation, targetUid: 0 } } },
    { record: { isolation: { ...isolation, capabilities: 'SYS_PTRACE' } } }, { record: { isolation: { ...isolation, noNewPrivileges: false } } }
  ];
  for (const scenario of cases) {
    const mock = dockerMock(scenario);
    const result = await runDynamic(source, { entry: 'main.py', execute: mock.execute });
    assert.equal(result.status, 'failed', JSON.stringify(scenario));
    assert.equal(mock.state.removed, 1);
  }
});

test('Cleanup retries once and makes an otherwise successful scan fail if removal is unverified', async t => {
  const { source } = await fixture(t);
  const retry = dockerMock({ remove: state => state.removed === 1 ? output('', { code: 1 }) : output() });
  assert.equal((await runDynamic(source, { entry: 'main.py', execute: retry.execute })).status, 'completed');
  assert.equal(retry.state.removed, 2);
  for (const remove of [() => output('', { code: 1 }), () => output('', { timedOut: true }), () => { throw new Error('daemon unavailable'); }]) {
    const mock = dockerMock({ remove });
    const result = await runDynamic(source, { entry: 'main.py', execute: mock.execute });
    assert.equal(result.status, 'failed');
    assert.match(result.message, /cleanup could not be verified/);
    assert.equal(mock.state.removed, 2);
  }
});
