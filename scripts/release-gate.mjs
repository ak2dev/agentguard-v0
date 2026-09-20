import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { projectRoot, runCommand, succeeded } from './checks.mjs';

const args = process.argv.slice(2);
const gateOptions = new Map();
let valid = args[0] === '--run-docker' && args.length % 2 === 1;
for (let i = 1; i < args.length; i += 2) {
  if (!['--out', '--sandbox-isolation'].includes(args[i]) || gateOptions.has(args[i]) || !args[i + 1] || args[i + 1].startsWith('--')) valid = false;
  gateOptions.set(args[i], args[i + 1]);
}
const sandboxIsolation = gateOptions.get('--sandbox-isolation') || 'gvisor';
if (!valid || !['gvisor', 'disposable-vm'].includes(sandboxIsolation)) {
  console.error('Usage: node scripts/release-gate.mjs --run-docker [--out reports/release-gate] [--sandbox-isolation gvisor|disposable-vm]. Builds only the trusted sandbox and runs scanner-owned Docker fixtures. VM selection attests a dedicated disposable VM.');
  process.exitCode = 2;
} else {
  const outputDir = path.resolve(projectRoot, gateOptions.get('--out') || 'reports/release-gate');
  const startedAt = new Date().toISOString();
  const evidenceDir = path.join(outputDir, startedAt.replaceAll(':', '-').replaceAll('.', '-'));
  await fs.mkdir(evidenceDir, { recursive: true });
  const summary = { status: 'running', startedAt, sandboxIsolation, host: { node: process.version, platform: process.platform, architecture: process.arch, kernel: os.release() }, steps: [], sourceFiles: [] };
  const save = () => fs.writeFile(path.join(evidenceDir, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
  async function step(name, command, argv, timeoutMs) {
    console.log(`Release gate: ${name}`);
    const stepStarted = Date.now();
    const result = await runCommand(command, argv, { timeoutMs });
    await fs.writeFile(path.join(evidenceDir, `${name}.txt`), result.output + (result.error ? `\nProcess error: ${result.error}\n` : ''));
    summary.steps.push({ name, command: path.basename(command), args: argv, passed: succeeded(result), code: result.code, error: result.error, signal: result.signal, timedOut: result.timedOut, overflow: result.overflow, durationMs: Date.now() - stepStarted });
    await save();
    if (!succeeded(result)) throw new Error(`${name} failed. The release gate did not pass; see ${path.join(evidenceDir, `${name}.txt`)}.`);
    return result.output;
  }
  async function sourceHashes() {
    const files = ['package.json', 'package-lock.json', '.github/workflows/runtime-validation.yml'];
    async function visit(directory) {
      for (const entry of await fs.readdir(path.join(projectRoot, directory), { withFileTypes: true })) {
        if (['node_modules', '__pycache__', '.git'].includes(entry.name)) continue;
        const relative = `${directory}/${entry.name}`;
        if (entry.isDirectory()) await visit(relative);
        else if (entry.isFile()) files.push(relative);
        else if (entry.isSymbolicLink()) throw new Error(`Release validation source must not be a symbolic link: ${relative}`);
      }
    }
    // Include nested modules, report assets and scanner-owned example fixtures.
    // Generated outputs and Python bytecode are intentionally outside the input set.
    for (const directory of ['src', 'test', 'sandbox', 'scripts', 'examples', 'schemas']) await visit(directory);
    return Promise.all(files.sort().map(async file => ({ file, sha256: createHash('sha256').update(await fs.readFile(path.join(projectRoot, file))).digest('hex') })));
  }
  try {
    summary.sourceFiles = await sourceHashes();
    const commit = await runCommand('git', ['rev-parse', 'HEAD'], { echo: false, timeoutMs: 10000 });
    summary.commit = succeeded(commit) ? commit.output.trim() : null;
    await save();
    await step('javascript-tests', process.execPath, ['scripts/test.mjs', '--javascript'], 240000);
    await step('python-tests', process.execPath, ['scripts/test.mjs', '--python'], 90000);
    await step('docker-version', 'docker', ['version', '--format', '{{json .}}'], 15000);
    await step('docker-platform', 'docker', ['info', '--format', '{"OSType":{{json .OSType}},"Architecture":{{json .Architecture}},"KernelVersion":{{json .KernelVersion}},"ServerVersion":{{json .ServerVersion}},"SecurityOptions":{{json .SecurityOptions}},"CgroupVersion":{{json .CgroupVersion}}}'], 15000);
    const imageIdFile = path.join(evidenceDir, 'build-image-id.txt');
    await step('docker-build', 'docker', ['build', '--pull', '--iidfile', imageIdFile, '-t', 'agentguard-sandbox:local', './sandbox'], 600000);
    summary.imageId = (await fs.readFile(imageIdFile, 'utf8')).trim();
    if (!/^sha256:[a-f0-9]{64}$/.test(summary.imageId)) throw new Error('Docker build did not record a valid immutable image ID.');
    const inspected = await step('image-inspect', 'docker', ['image', 'inspect', summary.imageId], 15000);
    if (JSON.parse(inspected)[0]?.Id !== summary.imageId) throw new Error('Inspected image differs from the Docker build image.');
    await step('smoke', process.execPath, ['sandbox/smoke.mjs', '--run-docker', '--image-id', summary.imageId, '--sandbox-isolation', sandboxIsolation], 240000);
    if (JSON.stringify(summary.sourceFiles) !== JSON.stringify(await sourceHashes())) throw new Error('Scanner sources changed while validation was running. Rerun the release gate on the final sources.');
    summary.status = 'passed';
  } catch (error) {
    summary.status = 'failed';
    summary.error = error.message;
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    summary.finishedAt = new Date().toISOString();
    await save();
    console.log(`Release gate ${summary.status}. Evidence: ${evidenceDir}`);
  }
}
