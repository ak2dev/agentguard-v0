import fs from 'node:fs/promises';
import { executeDocker, runDynamic } from '../../src/dynamic.js';
const root = new URL('./probe-source/', import.meta.url);
await fs.mkdir(root, { recursive: true });
await fs.writeFile(new URL('safe.py', root), 'print("scanner-owned fixture")\n');
const { fileURLToPath } = await import('node:url');
const result = await runDynamic(fileURLToPath(root), { entry: 'safe.py', runtime: 'python', execute: async (args, limits) => {
  const output = await executeDocker(args, limits);
  if (['start', 'create'].includes(args[0])) console.log(JSON.stringify({ operation: args[0], code: output.code, stderr: output.stderr, stdout: output.stdout.replace(/AGENTGUARD_MONITOR_V2:[a-f0-9-]+:/g, 'AGENTGUARD_MONITOR_V2:[FRAME]:') }));
  return output;
} });
console.log(JSON.stringify(result));
process.exitCode = result.status === 'completed' ? 0 : 2;
