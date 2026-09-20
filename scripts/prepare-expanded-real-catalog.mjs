// Maintainer-only reproducible corpus preparation. Downloads pinned source as
// inert bytes; no target package install, import, execution, or scanner tuning.
import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { prepareRealDataset } from '../src/real-benchmark.js';

const catalogPath = 'dataset/real-world/catalog-expanded.json';
const sourceDirectory = 'dataset/real-world/snapshots-expanded';
const base = JSON.parse(await fs.readFile('dataset/real-world/catalog.json', 'utf8'));
const sources = new Map();
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
async function download(url) {
  if (sources.has(url)) return sources.get(url);
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw new Error(`Pinned public source returned ${response.status}: ${url}`);
  const parts = []; let length = 0;
  for await (const bytes of response.body) {
    length += bytes.length;
    if (length > 1024 * 1024) throw new Error('Source exceeded the 1 MiB bound.');
    parts.push(bytes);
  }
  const bytes = Buffer.concat(parts); sources.set(url, bytes); return bytes;
}
const cases = base.cases.map(item => ({ ...item, split: 'development' }));
const additions = [
  { name: 'cyanheads-git-add', repo: 'cyanheads/git-mcp-server', family: 'cyanheads-git-shell-interpolation', advisory: 'GHSA-3q26-f695-pp76', reporter: 'dellalibera',
    before: 'f30169ec3a2520990e5467c19ef42ea7d6d9270e', after: '0dbd6995ccdf76ab770b58013034365b2d06c4d9', file: 'src/mcp-server/tools/gitAdd/logic.ts', beforeLines: [165, 169], afterLines: [118, 132],
    note: 'The upstream fix commit explicitly names the advisory and replaces shell exec with execFile. Selected git_add source only; other affected tools are outside this snapshot.' },
  { name: 'akoskm-port-tool', repo: 'akoskm/create-mcp-server-stdio', family: 'akoskm-process-shell-interpolation', advisory: 'GHSA-3ch2-jxxc-v4xf', reporter: 'lirantal',
    before: '32e03b895cbbcf02baa656d72e8bfdf91a2d2a24', after: '48c26bbe1f8c62764e4592f33c8300d1cadd2eac', file: 'src/index.ts', beforeLines: [24, 40], afterLines: [24, 40],
    licenseFile: 'package.json',
    note: 'Version ranges differ between the repository advisory and advisory database; labels use the direct before/fix commits and reviewed exec-to-execFile diff. The port schema declares a number, so exploitability is an upstream label, not a new AgentGuard proof. Upstream declares ISC in package.json but ships no LICENSE file at these commits; that original declaration is included.' }
];
for (const entry of additions) {
  // Validate the immutable fix is directly based on the selected before revision.
  const commit = JSON.parse((await download(`https://api.github.com/repos/${entry.repo}/commits/${entry.after}`)).toString('utf8'));
  if (commit.parents?.[0]?.sha !== entry.before) throw new Error(`Unexpected security-fix parent for ${entry.repo}.`);
  for (const fixed of [false, true]) {
    const commitId = fixed ? entry.after : entry.before, files = [];
    for (const file of [entry.file, entry.licenseFile ?? 'LICENSE']) {
      const bytes = await download(`https://raw.githubusercontent.com/${entry.repo}/${commitId}/${file}`);
      files.push({ path: file, sha256: sha256(bytes) });
    }
    const interval = fixed ? entry.afterLines : entry.beforeLines;
    cases.push({ id: `${entry.name}-${fixed ? 'fix-control' : 'before-fix'}`, family: entry.family, split: 'holdout', repository: `https://github.com/${entry.repo}`, commit: commitId,
      revisionRole: fixed ? 'fix-control' : 'known-vulnerable', sourceScope: 'selected-files',
      labelProvenance: { reviewStatus: 'upstream-advisory-and-fix', fixCommit: entry.after, advisoryUrls: [`https://github.com/${entry.repo}/security/advisories/${entry.advisory}`], externalReporter: entry.reporter, sourceMapping: entry.note }, files,
      expectations: [{ advisoryId: entry.advisory, expectedPresent: !fixed, ruleIds: ['INPUT_TO_SHELL'],
        mappingRationale: 'Frozen before evaluation: INPUT_TO_SHELL requires syntax-based function input flow into a shell-interpreted command. A generic process capability or risk score does not qualify.',
        locations: [{ file: entry.file, startLine: interval[0], endLine: interval[1] }] }] });
  }
}
const catalog = { version: 1, benchmark: 'real-world-advisory', description: 'Six immutable snapshots from three unrelated repositories. Two development snapshots and four explicitly selected holdout snapshots. Externally reported upstream advisories and fix diffs; not a commissioned independent audit.', independentHumanReview: false,
  cataloguedAt: new Date().toISOString(), labelMethod: 'Maintainer advisories, credited external reporters, and direct parent/fix source diffs. Rule mappings fixed before evaluation. Selected files retain upstream licenses.',
  splitPolicy: 'All revisions of a repository and all related families remain together. Development is the runner default. Holdout observations must not be used to tune rules while claiming the same holdout remains independent.', cases };
await fs.writeFile(catalogPath, JSON.stringify(catalog, null, 2) + '\n', { flag: 'wx' });
const result = await prepareRealDataset(catalogPath, sourceDirectory, { allowNetwork: true, fetchImpl: async (url, options) => sources.has(url) ? new Response(sources.get(url)) : fetch(url, options) });
console.log(JSON.stringify(result, null, 2));
