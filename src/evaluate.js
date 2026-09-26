import fs from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { reportCoverageComplete } from './coverage.js';

const LABELS = new Set(['benign', 'suspicious', 'malicious-pattern']);
const divide = (numerator, denominator) => denominator ? numerator / denominator : null;
const validScore = score => typeof score === 'number' && Number.isFinite(score) && score >= 0 && score <= 100;
const within = (root, target) => { const rel = path.relative(root, target); return rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel); };
const pathKey = value => process.platform === 'win32' ? value.toLowerCase() : value;
const relativePath = value => typeof value === 'string' && value.trim() && !path.isAbsolute(value) && !path.win32.isAbsolute(value) && !/^[a-z]:/i.test(value) && !value.includes('\0') && !value.replaceAll('\\', '/').split('/').includes('..');

/** Usable means completed within the requested scope, not a safe installation verdict. */
export function assessmentCoverage(records) {
  const requested = records.length, usableAssessments = records.filter(record => record.status === 'completed').length;
  const incompleteAssessments = records.filter(record => record.status === 'partial').length;
  const failedAssessments = records.filter(record => record.status === 'error').length;
  const invalidAssessments = requested - usableAssessments - incompleteAssessments - failedAssessments;
  return { requested, usableAssessments, usableAssessmentRate: divide(usableAssessments, requested),
    abstentions: requested - usableAssessments, abstentionRate: divide(requested - usableAssessments, requested),
    incompleteAssessments, incompleteRate: divide(incompleteAssessments, requested), failedAssessments, failureRate: divide(failedAssessments, requested), invalidAssessments,
    definition: 'A usable assessment completed the requested scope. Abstentions include incomplete, failed and invalid assessments; incompleteRate counts partial results only. All rates use requested inputs as the denominator.' };
}

/** Binary screening metrics. Suspicious and malicious-pattern are positive labels. */
export function calculateMetrics(records, threshold = 30) {
  if (!Array.isArray(records)) throw new Error('Metric records must be an array.');
  if (!validScore(threshold)) throw new Error('Threshold must be a number from 0 to 100.');
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const durations = [], byLabel = {};
  let excluded = 0;
  const assessmentStates = [];
  for (const record of records) {
    const validIdentity = record && LABELS.has(record.label) && (record.scoreDirection!=='higher-is-better' || typeof record.detected==='boolean');
    const status = !validIdentity ? 'invalid' : record.status === 'error' ? 'error'
      : record.status === 'partial' || record.coverageComplete === false ? 'partial'
        : validScore(record.score) && (!record.status || record.status === 'completed') ? 'completed' : 'invalid';
    assessmentStates.push({ status });
    if (status !== 'completed') { excluded++; continue; }
    const positive = record.label !== 'benign', detected = record.scoreDirection==='higher-is-better' ? record.detected === true : record.score >= threshold;
    if (positive && detected) tp++;
    else if (positive) fn++;
    else if (detected) fp++;
    else tn++;
    byLabel[record.label] ??= { count: 0, flagged: 0, unflagged: 0 };
    byLabel[record.label].count++;
    byLabel[record.label][detected ? 'flagged' : 'unflagged']++;
    if (Number.isFinite(record.scanMs) && record.scanMs >= 0) durations.push(record.scanMs);
  }
  const evaluated = tp + fp + tn + fn;
  return {
    threshold, total: records.length, evaluated, excluded, assessmentCoverage: assessmentCoverage(assessmentStates),
    accuracy: divide(tp + tn, evaluated), precision: divide(tp, tp + fp), recall: divide(tp, tp + fn),
    f1: divide(2 * tp, 2 * tp + fp + fn), falsePositiveRate: divide(fp, fp + tn), falseNegativeRate: divide(fn, fn + tp),
    averageScanMs: divide(durations.reduce((sum, ms) => sum + ms, 0), durations.length), timedSamples: durations.length,
    confusionMatrix: { truePositive: tp, falsePositive: fp, trueNegative: tn, falseNegative: fn }, byLabel,
    undefinedMetrics: 'A null value means its denominator is zero; it is not a measured zero.',
    metricScope: 'Accuracy, precision, recall and confusion counts are conditional on usable completed assessments. Inspect assessmentCoverage alongside these metrics.'
  };
}

async function readManifest(manifestPath) {
  const resolved = path.resolve(manifestPath);
  if ((await fs.stat(resolved)).size > 2 * 1024 * 1024) throw new Error('Dataset manifest exceeds 2 MiB.');
  const manifest = JSON.parse(await fs.readFile(resolved, 'utf8'));
  if (manifest.version !== 1 || !Array.isArray(manifest.samples) || !manifest.samples.length || manifest.samples.length > 10000) throw new Error('Expected a version 1 manifest with 1 to 10000 samples.');
  const ids = new Set(), paths = new Set(), familySplits = new Map();
  for (const sample of manifest.samples) {
    if (!sample || typeof sample.id !== 'string' || !sample.id || ids.has(sample.id)) throw new Error('Each sample must have a unique nonempty id.');
    if (!LABELS.has(sample.label)) throw new Error(`Invalid label for sample ${sample.id}.`);
    if (typeof sample.family !== 'string' || !sample.family || !['train', 'test'].includes(sample.split)) throw new Error(`Sample ${sample.id} needs a family and train/test split.`);
    if (!relativePath(sample.path)) throw new Error(`Sample ${sample.id} path must stay inside the dataset directory.`);
    const normalized = pathKey(path.normalize(sample.path));
    if (paths.has(normalized)) throw new Error('Duplicate sample paths would double-count evaluation results.');
    if (familySplits.has(sample.family) && familySplits.get(sample.family) !== sample.split) throw new Error(`Family ${sample.family} crosses train/test splits.`);
    familySplits.set(sample.family, sample.split); ids.add(sample.id); paths.add(normalized);
  }
  return { manifest, root: await fs.realpath(path.dirname(resolved)) };
}

function reportRecord(report, sample, scanMs, requireRuntime = false) {
  if (!validScore(report?.summary?.score)) throw new Error('Scanner returned an invalid or missing risk score.');
  if (report.summary.scoreDirection==='higher-is-better' && !Array.isArray(report.findings)) throw new Error('Assurance scores require explicit findings for screening evaluation.');
  const incompleteReasons = [];
  if (!reportCoverageComplete(report)) incompleteReasons.push('Scanner coverage was incomplete or unrecorded; result excluded from accuracy metrics.');
  if (requireRuntime && (report.dynamic?.status !== 'completed' || report.dynamic.analysisComplete === false)) incompleteReasons.push(`Runtime analysis did not complete (${report.dynamic?.status || 'unknown'}); result excluded from combined metrics.`);
  const complete = incompleteReasons.length === 0;
  return { id: sample.id, label: sample.label, family: sample.family, split: sample.split, status: complete ? 'completed' : 'partial', score: report.summary.score, scoreDirection: report.summary.scoreDirection, scoringVersion: report.summary.scoringVersion, detected:(report.findings||[]).some(row=>row.source!=='ai'&&['medium','high','critical'].includes(row.severity)), risk: report.summary.risk || null,
    scanMs: Math.round(scanMs * 100) / 100, dynamicStatus: report.dynamic?.status || 'not_run', coverageComplete: complete, coverage: report.coverage || null, incompleteReasons,
    observations: (Array.isArray(report.findings) ? report.findings : []).map(({ ruleId, severity, file, line, endLine }) => ({ ruleId, severity, file, line, ...(endLine !== undefined ? { endLine } : {}) })) };
}

/** Read-only static evaluation by default; runtime requires explicit --dynamic and manifest entry metadata. */
export async function evaluateDataset(manifestPath, options = {}) {
  const threshold = options.threshold ?? 30;
  if (!validScore(threshold)) throw new Error('Threshold must be a number from 0 to 100.');
  if (options.split !== undefined && !['train', 'test'].includes(options.split)) throw new Error('Split must be train or test.');
  if (options.compare && !options.dynamic) throw new Error('A static/combined comparison requires explicit dynamic: true.');
  const { manifest, root } = await readManifest(manifestPath);
  const samples = manifest.samples.filter(sample => !options.split || sample.split === options.split);
  if (!samples.length) throw new Error('No samples match the requested split.');
  const scan = options.scan || (await import('./scan.js')).scanTarget;
  if (typeof scan !== 'function') throw new Error('Scanner must be a function.');
  const results = [], combinedResults = [], errors = [], realPaths = new Set();
  for (const sample of samples) {
    let target;
    try {
      target = await fs.realpath(path.resolve(root, sample.path));
      if (!within(root, target)) throw new Error('Resolved sample path escapes the dataset directory.');
      if (realPaths.has(pathKey(target))) throw new Error('Resolved sample path duplicates an earlier sample.');
      realPaths.add(pathKey(target));
      const start = performance.now();
      const report = await scan(target, { ...options.scanOptions, dynamic: false, aiReview: false, dependencyReview: false, advisorySnapshot: undefined });
      const record = reportRecord(report, sample, performance.now() - start);
      results.push(record);
      if (record.status === 'partial') errors.push({ id: record.id, status: 'partial', phase: 'static', error: record.incompleteReasons.join(' ') });
    } catch (error) {
      const record = { id: sample.id, label: sample.label, family: sample.family, split: sample.split, status: 'error', error: String(error.message || error) };
      results.push(record); errors.push({ ...record, phase: 'static' });
      if (options.dynamic) combinedResults.push({ ...record, error: 'Combined scan skipped because the static scan failed: ' + record.error });
      continue;
    }
    if (options.dynamic) {
      try {
        // Never infer an entry or accept runtime instructions from repository content.
        const runtime = sample.runtime;
        if (!runtime || typeof runtime.entry !== 'string' || !runtime.entry || !['python', 'node', 'shell'].includes(runtime.runtime)) throw new Error('No explicit runtime entry and runtime type in this sample manifest.');
        if (!relativePath(runtime.entry)) throw new Error('Runtime entry must be relative to its sample directory.');
        const start = performance.now();
        const report = await scan(target, { ...options.scanOptions, dynamic: true, aiReview: false, dependencyReview: false, advisorySnapshot: undefined, entry: runtime.entry, runtime: runtime.runtime, ...(typeof runtime.stdin === 'string' ? { stdin: runtime.stdin } : {}) });
        const record = reportRecord(report, sample, performance.now() - start, true);
        combinedResults.push(record);
        if (record.status === 'partial') errors.push({ id: record.id, status: 'partial', phase: 'dynamic', error: record.incompleteReasons.join(' ') });
      } catch (error) {
        const record = { id: sample.id, label: sample.label, family: sample.family, split: sample.split, status: 'error', error: String(error.message || error) };
        combinedResults.push(record); errors.push({ ...record, phase: 'dynamic' });
      }
    }
  }
  const staticMetrics = calculateMetrics(results, threshold);
  const metrics = options.dynamic ? calculateMetrics(combinedResults, threshold) : staticMetrics;
  const limitations = [
    'V2 screening flags non-advisory medium-or-higher findings; its assurance score is not a classifier. Legacy metrics use the stated risk threshold: suspicious and malicious-pattern labels are positive; benign is negative.',
    'Synthetic variants within a template family are correlated. Sample count is not the number of independent examples. This dataset cannot establish real-world security accuracy.',
    'Template families are held out across train/test. Scanner rules and generated fixtures were developed together, so a separate externally sourced benchmark is still required.',
    'Failed and incomplete scans are excluded from conditional accuracy metrics. Partial results retain observed scores, finding locations and coverage; they are abstentions, not completed clean or vulnerable classifications. Inspect assessmentCoverage and runtime coverage alongside precision and recall.',
    'Scanning time is measured wall-clock time for the selected scanner calls on this machine, without a warmup or repeated-trial correction.'
  ];
  if (!options.dynamic) limitations.push('Runtime analysis was not run. No claim about dynamic-analysis improvement is made.');
  const output = { schemaVersion: '1.0', createdAt: new Date().toISOString(), environment: { node: process.version, platform: process.platform, architecture: process.arch }, dataset: manifest.description || null, mode: options.dynamic ? 'combined' : 'static', split: options.split || 'all', selectedSamples: samples.length, selectedFamilies: new Set(samples.map(sample => sample.family)).size, assessmentCoverage: metrics.assessmentCoverage, metrics, confusionMatrix: metrics.confusionMatrix, results: options.dynamic ? combinedResults : results, errors, limitations };
  if (options.dynamic) {
    output.static = { metrics: staticMetrics, results };
    output.runtimeCoverage = { requested: samples.length, completed: combinedResults.filter(result => result.status === 'completed').length, excluded: samples.length - combinedResults.filter(result => result.status === 'completed').length };
    if (options.compare) {
      const staticCompleted = new Set(results.filter(result => result.status === 'completed').map(result => result.id));
      const completed = new Set(combinedResults.filter(result => result.status === 'completed' && staticCompleted.has(result.id)).map(result => result.id));
      const pairedStatic = calculateMetrics(results.filter(result => completed.has(result.id)), threshold);
      const pairedCombined = calculateMetrics(combinedResults.filter(result => completed.has(result.id)), threshold);
      output.comparison = { pairedSamples: completed.size, static: pairedStatic, combined: pairedCombined, f1Delta: pairedStatic.f1 === null || pairedCombined.f1 === null ? null : pairedCombined.f1 - pairedStatic.f1, note: 'Only identical samples with completed static and runtime scans are compared. A null delta is unavailable, not zero improvement.' };
    }
  }
  return output;
}
