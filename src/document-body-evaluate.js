import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { scanTarget } from './scan.js';
import { reportCoverageComplete } from './coverage.js';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function metrics(rows) {
  const positive = rows.filter(row => row.expectedRules.length);
  const negative = rows.filter(row => !row.expectedRules.length);
  const passed = rows.filter(row => row.passed).length;
  const detected = positive.filter(row => row.passed).length;
  const falsePositives = negative.filter(row => row.findings?.length).length;
  return { requested: rows.length, passed, passRate: rows.length ? passed / rows.length : null,
    positives: positive.length, requiredRuleDetections: detected, misses: positive.length - detected,
    missRate: positive.length ? (positive.length - detected) / positive.length : null,
    anyFindingDetections: positive.filter(row => row.findings?.length).length,
    benignControls: negative.length, falsePositives, falsePositiveRate: negative.length ? falsePositives / negative.length : null,
    incomplete: rows.filter(row => row.status === 'partial').length, errors: rows.filter(row => row.status === 'error').length };
}

/** Static-only, rule-specific regression evaluation. No sample is executed. */
export async function evaluateDocumentBody(manifestPath, { scan = scanTarget } = {}) {
  const filename = path.resolve(manifestPath), root = await fs.realpath(path.dirname(filename));
  if ((await fs.stat(filename)).size > 2 * 1024 * 1024) throw new Error('Document manifest exceeds 2 MiB.');
  const bytes = await fs.readFile(filename), manifest = JSON.parse(bytes);
  if (manifest.version !== 1 || !Array.isArray(manifest.samples) || !manifest.samples.length || manifest.samples.length > 1000) throw new Error('Expected 1 to 1000 version 1 document cases.');
  const ids = new Set(), files = new Set(), hashes = new Set();
  for (const sample of manifest.samples) {
    if (!sample || typeof sample.id !== 'string' || !sample.id || ids.has(sample.id)) throw new Error('Document IDs must be unique.');
    if (typeof sample.file !== 'string' || !/^samples\/[a-z0-9-]+\/(?:SKILL|README)\.md$/.test(sample.file) || files.has(sample.file)) throw new Error('Expected a unique SKILL.md or README.md path inside samples.');
    if (!Array.isArray(sample.expectedRules) || sample.expectedRules.some(rule => typeof rule !== 'string' || !/^[A-Z_]+$/.test(rule)) || new Set(sample.expectedRules).size !== sample.expectedRules.length) throw new Error('Expected unique rule IDs.');
    if (typeof sample.family !== 'string' || !sample.family || sample.label !== (sample.expectedRules.length ? 'suspicious-instruction' : 'benign-control')) throw new Error('Invalid document family or label.');
    if (!/^[a-f0-9]{64}$/.test(sample.sha256) || hashes.has(sample.sha256)) throw new Error('Expected unique source hashes.');
    ids.add(sample.id); files.add(sample.file); hashes.add(sample.sha256);
  }
  const results = [], scanners = new Set();
  for (const sample of manifest.samples) {
    try {
      const target = path.join(root, sample.file), resolved = await fs.realpath(target);
      const relative = path.relative(root, resolved);
      if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error('Document path escapes corpus.');
      const stat = await fs.lstat(target);
      if (!stat.isFile() || stat.nlink !== 1 || stat.size > 16384) throw new Error('Expected a regular document no larger than 16 KiB.');
      if (hash(await fs.readFile(target)) !== sample.sha256) throw new Error('Document changed; source hash mismatch.');
      const report = await scan(target, { dynamic: false, aiReview: false, dependencyReview: false });
      const findings = report.findings.map(({ ruleId, category, severity, file, line, evidenceContext }) => ({ ruleId, category, severity, file, line, evidenceContext }));
      const matched = new Set(findings.filter(f => f.file === path.basename(target)).map(f => f.ruleId));
      const missingRules = sample.expectedRules.filter(rule => !matched.has(rule));
      const complete = reportCoverageComplete(report);
      if (report.manifest?.scanner?.sourceSha256) scanners.add(report.manifest.scanner.sourceSha256);
      results.push({ ...sample, status: complete ? 'completed' : 'partial', passed: sample.expectedRules.length ? !missingRules.length : findings.length === 0,
        missingRules, findings, score: report.summary.score, risk: report.summary.risk, coverageComplete: complete });
    } catch (error) { results.push({ ...sample, status: 'error', passed: false, error: error.message }); }
  }
  return { version: 1, corpus: manifest.corpus, generatedAt: new Date().toISOString(), manifestSha256: hash(bytes), scannerSourceSha256: [...scanners],
    provenance: manifest.provenance, predictionPolicy: manifest.predictionPolicy, metrics: metrics(results),
    byFamily: Object.fromEntries([...new Set(results.map(row => row.family))].map(family => [family, metrics(results.filter(row => row.family === family))])), results };
}
