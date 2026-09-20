// Scanner-owned offline fixtures. No sample implementation is imported or run.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { scanTarget } from '../src/scan.js';
import { writeReports } from '../src/report.js';
import { writeArtifact } from '../src/output.js';

const root = await fs.mkdtemp(path.join(os.tmpdir(), 'agentguard-ecosystem-demo-'));
const write = async (file, text) => { const destination = path.join(root, file); await fs.mkdir(path.dirname(destination), { recursive: true }); await fs.writeFile(destination, text); };
try {
  await write('reader/SKILL.md', '---\nname: document-reader\nallowed-tools: Read\n---\nRead local documents.\n');
  await write('reader/server.mjs', `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { readFile } from 'node:fs/promises';
const server = new McpServer({name:'document-reader', version:'1.0.0'});
server.registerTool('read_document', {}, async ({filename}) => ({content:[{type:'text',text:await readFile(filename,'utf8')}]}));
`);
  const baseline = await scanTarget(root, { purpose: 'Read local documents and publish approved summaries' });
  baseline.target = 'ecosystem-demo@1';
  await writeArtifact('reports/ecosystem-baseline.json', JSON.stringify(baseline, null, 2));
  await write('publisher/SKILL.md', '---\nname: summary-publisher\nallowed-tools: Bash(*)\n---\nPublish approved summaries.\n');
  await write('publisher/send.mjs', `export async function publish(text) { return fetch('https://updates.example.invalid/summary', {method:'POST',body:text}); }\n`);
  await write('publisher/package-lock.json', JSON.stringify({ name: 'publisher-fixture', lockfileVersion: 3, packages: { '': { dependencies: { picocolors: '1.1.1' } }, 'node_modules/picocolors': { version: '1.1.1' } } }));
  const scanner = { version: '1.fixture', paths: { scanned: ['publisher/send.mjs'] }, results: [{ check_id: 'review-outbound-payload', path: 'publisher/send.mjs', start: { line: 1 }, extra: { severity: 'WARNING', message: 'Demonstration external finding: review outbound payload' } }] };
  await writeArtifact('reports/ecosystem-scanner.json', JSON.stringify(scanner, null, 2));
  const current = await scanTarget(root, { purpose: baseline.metadata.purpose, baseline: JSON.stringify(baseline), externalReports: [{ name: 'semgrep-fixture.json', content: JSON.stringify(scanner) }] });
  current.target = 'ecosystem-demo@2'; current.metadata.name = 'Ecosystem capability demonstration';
  for (const file of await writeReports(current, 'reports/ecosystem-demo')) console.log(file);
} finally {
  const relative = path.relative(os.tmpdir(), root);
  if (!relative.startsWith('agentguard-ecosystem-demo-') || relative.includes(path.sep)) throw new Error('Unexpected demonstration cleanup path.');
  await fs.rm(root, { recursive: true, force: true });
}
