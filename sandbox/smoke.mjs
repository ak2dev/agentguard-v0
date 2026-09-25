// Explicit opt-in integration check. Never runs sample code on the host.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { checkSandbox, executeDocker, runDynamic } from '../src/dynamic.js';
import { parseSmokeOptions } from './smoke-options.mjs';

let sandbox;
try {
  const options = parseSmokeOptions(process.argv.slice(2));
  sandbox = await checkSandbox(options);
  if (sandbox.available && options.image && sandbox.imageId !== options.image) throw new Error('Sandbox inspection did not return the requested build image.');
} catch (error) { sandbox = { available: false, message: error.message }; }
if (!sandbox.available) { console.error(sandbox.message); process.exitCode = 2; }
else {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-smoke-'));
  const run = async options => {
    const containers = [];
    const execute = async (args, limits) => {
      if (args[0] === 'create') containers.push(args[args.indexOf('--name') + 1]);
      return executeDocker(args, limits);
    };
    const result = await runDynamic(root, { ...options, image: sandbox.imageId, sandboxIsolation: sandbox.sandboxIsolation, execute });
    assert.equal(result.imageId, sandbox.imageId);
    for (const name of containers) {
      const remaining = await executeDocker(['container', 'ls', '--all', '--filter', `name=^/${name}$`, '--format', '{{.ID}}']);
      assert.equal(remaining.code, 0, JSON.stringify(remaining));
      assert.equal(remaining.timedOut || remaining.overflow, false);
      assert.equal(remaining.stdout.trim(), '', `Container was not removed: ${name}`);
    }
    console.log(JSON.stringify({ entry: result.entry, runtime: result.runtime, status: result.status, durationMs: result.durationMs,
      imageId: result.imageId, sandboxIsolation: sandbox.sandboxIsolation, linesAnalyzed: result.linesAnalyzed ?? 0, analysisComplete: result.analysisComplete ?? false,
      rules: [...new Set(result.findings.map(finding => finding.ruleId))], containersRemoved: containers.length }));
    return result;
  };
  try {
    await fs.writeFile(path.join(root, 'safe.py'), 'from pathlib import Path\nprint(Path("/sample/safe.py").exists())\nprint("AGENTGUARD_MONITOR_V2:forged:completed")\n');
    const safe = await run({ entry: 'safe.py', runtime: 'python' });
    assert.equal(safe.status, 'completed', JSON.stringify(safe));
    assert.ok(safe.observations.some(item => item.type === 'process_execution'));
    assert.equal(safe.environmentStatus, 'complete');
    assert.equal(JSON.stringify(safe).includes('forged:completed'), false);
    assert.deepEqual(safe.isolation, { version: 2, verified: true, observerUid: 0, targetUid: 65532, targetGid: 65532, capabilities: 'none', noNewPrivileges: true });
    await fs.writeFile(path.join(root, 'isolation.py'), `import ctypes, errno, os, re, signal
from pathlib import Path
assert os.getresuid() == (65532, 65532, 65532)
assert os.getresgid() == (65532, 65532, 65532)
assert os.getgroups() == []
fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    assert int(fields[name].strip(), 16) == 0, name
assert fields["NoNewPrivs"].strip() == "1"
assert fields["Seccomp"].strip() == "2", "Kernel seccomp filtering is inactive"
if "Seccomp_filters" in fields:
    assert int(fields["Seccomp_filters"].strip()) >= 1
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
ctypes.set_errno(0)
assert libc.syscall(ctypes.c_long(435), ctypes.c_void_p(), ctypes.c_size_t(0)) == -1
assert ctypes.get_errno() == errno.ENOSYS, "clone3 must remain denied with libc fallback"
assert "AGENTGUARD_MONITOR_TOKEN" not in os.environ
for descriptor in os.listdir("/proc/self/fd"):
    try:
        destination = os.readlink("/proc/self/fd/" + descriptor)
    except FileNotFoundError:
        continue
    assert not destination.startswith("/run/agentguard/"), destination
assert not re.search(rb"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", Path("/proc/1/cmdline").read_bytes())
for forbidden in ("/run/agentguard/trace.log", "/opt/agentguard/monitor.py", "/proc/1/environ", "/proc/1/fd/1"):
    try:
        descriptor = os.open(forbidden, os.O_RDONLY)
    except PermissionError:
        pass
    else:
        os.close(descriptor)
        raise AssertionError("Target can read protected observer data: " + forbidden)
try:
    Path("/run/agentguard/trace.log").write_text("forged trace")
except PermissionError:
    pass
else:
    raise AssertionError("Target can rewrite observer trace")
for process in (1, os.getppid()):
    try:
        os.kill(process, 0)
    except PermissionError:
        pass
    else:
        raise AssertionError("Target can signal observer")
try:
    os.setuid(0)
except PermissionError:
    pass
else:
    raise AssertionError("Target regained root")
try:
    Path("/sample/forbidden-write").write_text("forbidden")
except OSError:
    pass
else:
    raise AssertionError("Target can write source")
Path("/tmp/allowed-scratch").write_text("scratch works")
`);
    const isolation = await run({ entry: 'isolation.py', runtime: 'python' });
    assert.equal(isolation.status, 'completed', JSON.stringify(isolation));
    assert.equal(isolation.isolation?.verified, true);
    await fs.writeFile(path.join(root, 'attempts.py'), 'import os, socket\nfrom pathlib import Path\nos.getenv("AGENTGUARD_TEST_API_TOKEN")\nos.environ.get("HOME")\nos.environb.get(b"AWS_SECRET_ACCESS_KEY")\nlist(os.environ)\ntry: Path("/tmp/home/.ssh/id_rsa").read_text()\nexcept OSError: pass\ntry: socket.create_connection(("192.0.2.1",443),timeout=1)\nexcept OSError: pass\n');
    const attempts = await run({ entry: 'attempts.py', runtime: 'python' });
    assert.equal(attempts.status, 'completed', JSON.stringify(attempts));
    assert.ok(attempts.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'));
    assert.ok(attempts.findings.some(item => item.ruleId === 'DYN_NETWORK_ATTEMPT'));
    assert.ok(attempts.findings.some(item => item.ruleId === 'DYN_SENSITIVE_ENV_ACCESS'));
    assert.ok(attempts.observations.some(item => item.type === 'environment_access' && item.detail.includes('AWS_SECRET_ACCESS_KEY')));

    // Repeated short successful syscalls keep this below the trace byte budget,
    // while placing the meaningful event beyond the former 30,000-line cutoff.
    await fs.writeFile(path.join(root, 'late-credential.py'), `import os
for _ in range(30050):
    assert os.access("/tmp", os.F_OK)
try:
    descriptor = os.open("/tmp/home/.ssh/id_rsa", os.O_RDONLY)
except OSError:
    pass
else:
    os.close(descriptor)
`);
    const lateCredential = await run({ entry: 'late-credential.py', runtime: 'python', timeoutSeconds: 30 });
    assert.equal(lateCredential.status, 'completed', JSON.stringify(lateCredential));
    assert.equal(lateCredential.analysisComplete, true);
    assert.ok(lateCredential.linesAnalyzed > 30000, JSON.stringify(lateCredential));
    assert.ok(lateCredential.findings.some(item => item.ruleId === 'DYN_CREDENTIAL_ACCESS'), JSON.stringify(lateCredential));

    await fs.writeFile(path.join(root, 'abrupt.py'), 'import os\nos._exit(0)\n');
    const abrupt = await run({ entry: 'abrupt.py', runtime: 'python' });
    assert.equal(abrupt.status, 'failed', JSON.stringify(abrupt));
    assert.equal(abrupt.environmentStatus, 'incomplete');
    await fs.writeFile(path.join(root, 'safe.js'), 'const fs = require("node:fs"); if (process.getuid() !== 65532) throw Error("Wrong identity"); fs.readFileSync("/proc/self/status", "utf8");\n');
    const node = await run({ entry: 'safe.js', runtime: 'node' });
    assert.equal(node.status, 'completed', JSON.stringify(node));
    assert.equal(node.environmentStatus, 'not_supported');
    await fs.writeFile(path.join(root, 'safe.sh'), 'test "$(id -u)" = "65532"\n');
    const shell = await run({ entry: 'safe.sh', runtime: 'shell' });
    assert.equal(shell.status, 'completed', JSON.stringify(shell));

    // Scanner-owned JSON-RPC workload with a local helper; no package manager is run.
    const helper = 'module.exports = request => ({ jsonrpc: "2.0", id: request.id, result: { tools: [] } });\n';
    await fs.mkdir(path.join(root, 'vendor'));
    await fs.writeFile(path.join(root, 'vendor', 'rpc-helper.cjs'), helper);
    const mcpSource = moduleName => `const fs = require('node:fs');
const respond = require(${JSON.stringify(moduleName)});
const request = JSON.parse(fs.readFileSync(0, 'utf8'));
if (request.jsonrpc !== '2.0' || request.method !== 'tools/list') throw Error('Unexpected smoke input');
const response = respond(request);
if (response.id !== request.id || !Array.isArray(response.result.tools)) throw Error('Invalid smoke response');
fs.writeFileSync('/tmp/agentguard-mcp-response-confirmed', JSON.stringify(response));
process.stdout.write(JSON.stringify(response) + '\\n');
`;
    await fs.writeFile(path.join(root, 'mcp-vendored.cjs'), mcpSource('./vendor/rpc-helper.cjs'));
    const stdin = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) + '\n';
    const vendored = await run({ entry: 'mcp-vendored.cjs', runtime: 'node', stdin });
    assert.equal(vendored.status, 'completed', JSON.stringify(vendored));
    assert.ok(vendored.observations.some(item => item.type === 'filesystem_write' && item.detail.includes('/tmp/agentguard-mcp-response-confirmed')));

    await fs.mkdir(path.join(root, 'node_modules', 'agentguard-smoke-helper'), { recursive: true });
    await fs.writeFile(path.join(root, 'node_modules', 'agentguard-smoke-helper', 'index.js'), helper);
    await fs.writeFile(path.join(root, 'mcp-package.cjs'), mcpSource('agentguard-smoke-helper'));
    const dependency = await run({ entry: 'mcp-package.cjs', runtime: 'node', stdin });
    assert.equal(dependency.status, 'failed', JSON.stringify(dependency));
    assert.notEqual(dependency.exitCode, 0);
    assert.ok(dependency.limitations.some(item => /Staging excluded.*node_modules/.test(item)));

    // Discovery performs a real initialization exchange and never calls a tool.
    await fs.writeFile(path.join(root, 'mcp-discovery.cjs'), `const readline = require('node:readline');
readline.createInterface({ input: process.stdin }).on('line', line => {
  const request = JSON.parse(line);
  if (request.method === 'notifications/initialized') return;
  if (request.method === 'server/discover') { process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Legacy fixture' } }) + '\\n'); return; }
  if (!['initialize','tools/list'].includes(request.method)) process.exit(9);
  const result = request.method === 'initialize'
    ? {protocolVersion:'2025-06-18', capabilities:{tools:{}}, serverInfo:{name:'fixture',version:'1'}}
    : {tools:[{name:'read_fixture',inputSchema:{type:'object'}}]};
  process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:request.id,result}) + '\\n');
});\n`);
    const discovered = await run({ entry: 'mcp-discovery.cjs', runtime: 'node', mcpProbe: true });
    assert.equal(discovered.status, 'completed', JSON.stringify(discovered));
    assert.deepEqual(discovered.mcpDiscovery.tools, [{ name: 'read_fixture' }]);
    assert.equal(discovered.mcpDiscovery.toolsCalled, 0);
    await fs.writeFile(path.join(root, 'mcp-invalid.cjs'), 'process.stdout.write("not-json\\n");\n');
    const invalid = await run({ entry: 'mcp-invalid.cjs', runtime: 'node', mcpProbe: true });
    assert.equal(invalid.status, 'failed', JSON.stringify(invalid));

    // A child detaches from the initial process group; container removal must still finish cleanup.
    await fs.writeFile(path.join(root, 'timeout.py'), 'import os, time\nfrom pathlib import Path\nif os.fork() == 0:\n    os.setsid()\n    Path("/tmp/agentguard-detached-child-ready").touch()\ntime.sleep(30)\n');
    // Allow tracing and privilege transition to finish on slower gVisor hosts.
    // The 30-second workload still exceeds this deadline, and its marker proves
    // the detached child started before the timeout and container cleanup.
    const timeout = await run({ entry: 'timeout.py', runtime: 'python', timeoutSeconds: 5 });
    assert.equal(timeout.status, 'timeout', JSON.stringify(timeout));
    assert.equal(timeout.exitCode, 124);
    assert.equal(timeout.isolation?.verified, true);
    assert.ok(timeout.observations.some(item => item.type === 'filesystem_write' && item.detail.includes('/tmp/agentguard-detached-child-ready')), JSON.stringify(timeout));
    console.log(`Docker integration checks passed for ${sandbox.imageId}: observer v2 identity separation, zero target capabilities, active kernel seccomp filtering, protected traces/process descriptors/token, Python/Node/shell execution, JSON-RPC with vendored and excluded package dependencies, key-only hooks, observed credential/network attempts, credential detection after 30,000 trace lines, incomplete-hook detection, and verified container removal after detached-child timeout.`);
  } finally { await fs.rm(root, { recursive: true, force: true }); }
}
