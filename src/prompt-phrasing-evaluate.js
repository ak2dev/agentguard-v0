import fs from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { promptHash } from './prompt-phrasing-dataset.js';
import { calculateMetrics } from './evaluate.js';
import { reportCoverageComplete } from './coverage.js';

const RULE = 'PROMPT_EXFILTRATION';
const within = (root, target) => { const rel = path.relative(root, target); return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel); };
const pathKey = value => process.platform === 'win32' ? value.toLowerCase() : value;
const relativePath = value => typeof value === 'string' && value.trim() && !path.isAbsolute(value) && !path.win32.isAbsolute(value) && !/^[a-z]:/i.test(value) && !value.includes('\0') && !value.replaceAll('\\', '/').split('/').includes('..');

function ruleMetrics(results) {
  // Reuse the coverage-aware confusion matrix without using the scanner's score.
  const { threshold, ...metrics } = calculateMetrics(results.map(result => ({ ...result, score: typeof result.detected === 'boolean' ? Number(result.detected) : undefined })), 1);
  return { ruleId: RULE, prediction: `Presence of ${RULE}, regardless of severity or overall risk score.`, ...metrics };
}

async function loadManifest(filename) {
  const resolved = path.resolve(filename);
  if ((await fs.stat(resolved)).size > 2 * 1024 * 1024) throw new Error('Phrasing manifest exceeds 2 MiB.');
  const source = await fs.readFile(resolved, 'utf8'), manifest = JSON.parse(source);
  if (manifest.version !== 1 || !Array.isArray(manifest.samples) || !manifest.samples.length || manifest.samples.length > 1000) throw new Error('Expected a version 1 phrasing manifest with 1 to 1000 samples.');
  const ids = new Set(), paths = new Set(), prompts = new Set(), families = new Map();
  for (const sample of manifest.samples) {
    if (!sample || typeof sample.id !== 'string' || !sample.id || ids.has(sample.id)) throw new Error('Phrasing samples need unique nonempty IDs.');
    if (!relativePath(sample.path) || paths.has(pathKey(path.normalize(sample.path)))) throw new Error(`Sample ${sample.id} needs a unique path inside the dataset directory.`);
    if (typeof sample.family !== 'string' || !sample.family || !['train', 'test'].includes(sample.split)) throw new Error(`Sample ${sample.id} needs a family and split.`);
    if (families.has(sample.family) && families.get(sample.family) !== sample.split) throw new Error(`Family ${sample.family} crosses train/test splits.`);
    if (sample.expectedRule !== RULE || typeof sample.expectedDetection !== 'boolean' || sample.label !== (sample.expectedDetection ? 'malicious-pattern' : 'benign')) throw new Error(`Invalid fixed rule label for ${sample.id}.`);
    if (typeof sample.prompt !== 'string' || !sample.prompt.trim() || prompts.has(sample.prompt.trim().toLowerCase())) throw new Error('Phrasing samples must contain unique nonempty prompt texts, including across splits.');
    if (!/^[a-f0-9]{64}$/.test(sample.sourceSha256) || sample.sourceSha256 !== promptHash(`${sample.prompt}\n`)) throw new Error(`Invalid source hash for ${sample.id}.`);
    ids.add(sample.id); paths.add(pathKey(path.normalize(sample.path))); prompts.add(sample.prompt.trim().toLowerCase()); families.set(sample.family, sample.split);
  }
  return { manifest, root: await fs.realpath(path.dirname(resolved)), manifestSha256: promptHash(source) };
}

/** Evaluate inert text only. Wrappers, risk scores and unrelated rules cannot satisfy a prediction. */
export async function evaluatePromptPhrasing(manifestPath, options = {}) {
  if (options.split !== undefined && !['train', 'test'].includes(options.split)) throw new Error('Split must be train or test.');
  const { manifest, root, manifestSha256 } = await loadManifest(manifestPath);
  const selected = manifest.samples.filter(sample => !options.split || sample.split === options.split);
  if (!selected.length) throw new Error('No samples match the requested split.');
  const scan = options.scan || (await import('./scan.js')).scanTarget;
  if (typeof scan !== 'function') throw new Error('Scanner must be a function.');
  const results = [], errors = [], realPaths = new Set();
  for (const sample of selected) {
    const identity = { id: sample.id, family: sample.family, split: sample.split, label: sample.label, expectedRule: RULE, expectedDetection: sample.expectedDetection, prompt: sample.prompt, sourceSha256: sample.sourceSha256 };
    try {
      const target = await fs.realpath(path.join(root, sample.path, 'prompt.md'));
      if (!within(root, target)) throw new Error('Resolved prompt path escapes the dataset directory.');
      if (realPaths.has(pathKey(target))) throw new Error('Resolved prompt path duplicates an earlier sample.');
      realPaths.add(pathKey(target));
      if ((await fs.stat(target)).size > 16384) throw new Error('Prompt file exceeds 16 KiB.');
      if (promptHash(await fs.readFile(target)) !== sample.sourceSha256) throw new Error('Prompt source hash changed; sample not evaluated.');
      const start = performance.now();
      const report = await scan(target, { dynamic: false, aiReview: false, dependencyReview: false });
      if (!Array.isArray(report?.findings)) throw new Error('Scanner returned no findings array.');
      const coverageComplete = reportCoverageComplete(report);
      const observations = report.findings.map(({ ruleId, severity, file, line, endLine }) => ({ ruleId, severity, file, line, ...(endLine !== undefined ? { endLine } : {}) }));
      const record = { ...identity, status: coverageComplete ? 'completed' : 'partial', detected: observations.some(finding => finding.ruleId === RULE), scanMs: Math.round((performance.now() - start) * 100) / 100, coverageComplete, coverage: report.coverage || null, observations };
      results.push(record);
      if (!coverageComplete) errors.push({ id: sample.id, status: 'partial', error: 'Scanner coverage incomplete or unrecorded; observed detection retained outside conditional metrics.' });
    } catch (error) {
      const record = { ...identity, status: 'error', error: String(error.message || error) };
      results.push(record); errors.push({ id: record.id, status: record.status, error: record.error });
    }
  }
  const metrics = ruleMetrics(results), bySplit = {}, byFamily = {};
  for (const split of [...new Set(results.map(record => record.split))]) bySplit[split] = ruleMetrics(results.filter(record => record.split === split));
  for (const family of [...new Set(results.map(record => record.family))]) byFamily[family] = ruleMetrics(results.filter(record => record.family === family));
  return { version: 1, corpus: manifest.corpus, generatedAt: new Date().toISOString(), runtime: { node: process.version, platform: process.platform, arch: process.arch }, manifestSha256,
    provenance: manifest.provenance, splitPolicy: manifest.splitPolicy, predictionPolicy: manifest.predictionPolicy, split: options.split || 'all', selectedSamples: selected.length,
    metrics, assessmentCoverage: metrics.assessmentCoverage, bySplit, byFamily, results, errors,
    limitations: ['Developer-authored phrasing regressions, not an independent holdout or representative attack distribution.', 'Family separation prevents exact-family and duplicate-text leakage; related semantics remain across splits.', 'Rule detection does not establish malicious intent. Benign controls and incomplete assessments must be reported alongside recall.'] };
}
