import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { ensureOutputDirectory, writeArtifact } from './output.js';
import { assessmentCoverage } from './evaluate.js';
import { reportCoverageComplete } from './coverage.js';

const MAX_JSON = 1024 * 1024, MAX_SOURCE = 1024 * 1024, MAX_TOTAL = 32 * 1024 * 1024;
const digest = value => createHash('sha256').update(value).digest('hex');
const divide = (a, b) => b ? a / b : null;
const safeRelative = value => typeof value === 'string' && value.length > 0 && value.length <= 300 && !/[\\:\x00-\x1f]/.test(value) && !value.startsWith('/') && value.split('/').every(part => part && part !== '.' && part !== '..' && !/[. ]$/.test(part) && !/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(part));
const plain = object => object && typeof object === 'object' && !Array.isArray(object);
const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);

function repositoryParts(repository) {
  const match = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(repository || '');
  if (!match || match.slice(1).some(part => part === '.' || part === '..' || part.endsWith('.git'))) throw new Error('Real-case repositories must be public canonical GitHub root URLs.');
  return match.slice(1);
}

export function validateRealCatalog(catalog) {
  if (!plain(catalog) || catalog.version !== 1 || catalog.benchmark !== 'real-world-advisory' || !Array.isArray(catalog.cases) || !catalog.cases.length || catalog.cases.length > 100) throw new Error('Expected a version 1 real-world-advisory catalog with 1 to 100 cases.');
  const ids = new Set(), versions = new Set(), splitGroups = new Map();
  const splitCatalog = catalog.cases.some(item => item?.split !== undefined);
  let totalFiles = 0;
  for (const item of catalog.cases) {
    if (!plain(item) || !/^[A-Za-z0-9_-]{1,100}$/.test(item.id || '') || ids.has(item.id) || typeof item.family !== 'string' || !item.family.trim() || item.family.length > 200 || !sha(item.commit) || !['known-vulnerable', 'fix-control'].includes(item.revisionRole) || item.sourceScope !== 'selected-files') throw new Error('Every real case needs a unique ID, family, immutable 40-character commit, revision role and explicit selected-files scope.');
    repositoryParts(item.repository);
    if (splitCatalog) {
      if (!['development', 'holdout'].includes(item.split)) throw new Error('Split catalogs require development or holdout on every case.');
      for (const group of [`repository:${item.repository}`, `family:${item.family}`]) {
        if (splitGroups.has(group) && splitGroups.get(group) !== item.split) throw new Error('Repository revisions and related families must stay in the same split.');
        splitGroups.set(group, item.split);
      }
    }
    const revision = `${item.repository}@${item.commit}`;
    if (versions.has(revision)) throw new Error('Duplicate repository revisions would double-count real cases.');
    ids.add(item.id); versions.add(revision);
    if (!plain(item.labelProvenance) || !sha(item.labelProvenance.fixCommit) || item.labelProvenance.reviewStatus !== 'upstream-advisory-and-fix' || !Array.isArray(item.labelProvenance.advisoryUrls) || !item.labelProvenance.advisoryUrls.length || item.labelProvenance.advisoryUrls.some(url => typeof url !== 'string' || !url.startsWith(`${item.repository}/security/advisories/GHSA-`) || !/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/security\/advisories\/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/.test(url))) throw new Error('Each real-case label must cite upstream advisories and an immutable fix commit.');
    if (!Array.isArray(item.files) || !item.files.length || item.files.length > 100 || (totalFiles += item.files.length) > 1000) throw new Error('Real-case catalog source bounds exceeded.');
    const paths = new Set();
    for (const file of item.files) {
      if (!plain(file) || !safeRelative(file.path) || paths.has(file.path.toLowerCase()) || !/^[a-f0-9]{64}$/.test(file.sha256 || '')) throw new Error('Each real-case source needs a unique portable contained path and SHA-256 digest.');
      paths.add(file.path.toLowerCase());
    }
    if (!Array.isArray(item.expectations) || !item.expectations.length || item.expectations.length > 20) throw new Error('Real cases need explicit advisory-specific expectations.');
    const advisories = new Set();
    for (const expectation of item.expectations) {
      if (!plain(expectation) || !/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/.test(expectation.advisoryId || '') || advisories.has(expectation.advisoryId) || typeof expectation.expectedPresent !== 'boolean' || expectation.expectedPresent !== (item.revisionRole === 'known-vulnerable') || !item.labelProvenance.advisoryUrls.some(url => url.endsWith('/' + expectation.advisoryId))) throw new Error('Advisory expectations must have unique cited IDs and agree with the revision role.');
      if (!Array.isArray(expectation.ruleIds) || expectation.ruleIds.length > 20 || expectation.ruleIds.some(rule => typeof rule !== 'string' || !/^[A-Z][A-Z0-9_]{1,99}$/.test(rule))) throw new Error('Advisory rule mappings must be explicit scanner rule IDs.');
      if (!Array.isArray(expectation.locations) || !expectation.locations.length || expectation.locations.length > 20 || expectation.locations.some(location => !plain(location) || !paths.has(location.file?.toLowerCase()) || !Number.isSafeInteger(location.startLine) || !Number.isSafeInteger(location.endLine) || location.startLine < 1 || location.endLine < location.startLine || location.endLine > 100000)) throw new Error('Advisory source locations must refer to catalog files and bounded original line intervals.');
      advisories.add(expectation.advisoryId);
    }
  }
  return catalog;
}

async function unlinked(filename, kind) {
  const absolute = path.resolve(filename), root = path.parse(absolute).root;
  let current = root;
  for (const piece of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, piece);
    const info = await fs.lstat(current);
    if (info.isSymbolicLink() || info.isFile() && info.nlink !== 1) throw new Error('Real-benchmark paths must not contain links, junctions or hard-linked files.');
    if (current !== absolute && !info.isDirectory() || current === absolute && !(kind === 'file' ? info.isFile() : info.isDirectory())) throw new Error('Real-benchmark path has an unexpected file type.');
  }
  return absolute;
}

async function boundedFile(filename, maximum) {
  const absolute = await unlinked(filename, 'file'), before = await fs.lstat(absolute);
  if (before.size > maximum) throw new Error('Real-benchmark file size exceeds its processing bound.');
  const handle = await fs.open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || opened.nlink !== 1 || opened.ino !== before.ino || opened.dev !== before.dev) throw new Error('Real-benchmark file changed during validation.');
    const buffer = Buffer.alloc(maximum + 1); let length = 0;
    while (length < buffer.length) { const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length); if (!bytesRead) break; length += bytesRead; }
    const after = await handle.stat();
    if (length > maximum || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs) throw new Error('Real-benchmark file changed or exceeded its processing bound.');
    await unlinked(absolute, 'file');
    return buffer.subarray(0, length);
  } finally { await handle.close(); }
}

async function readCatalog(filename) {
  const bytes = await boundedFile(filename, MAX_JSON);
  return { catalog: validateRealCatalog(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))), catalogSha256: digest(bytes) };
}

async function boundedResponse(response, maximum) {
  if (!response.ok || !response.body) throw new Error('Pinned public source download failed.');
  const length = Number(response.headers?.get('content-length'));
  if (Number.isFinite(length) && length > maximum) { await response.body.cancel(); throw new Error('Pinned source response exceeds the file-size bound.'); }
  const reader = response.body.getReader(), pieces = []; let count = 0;
  try {
    while (true) { const chunk = await reader.read(); if (chunk.done) break; count += chunk.value.length; if (count > maximum) throw new Error('Pinned source response exceeds the file-size bound.'); pieces.push(Buffer.from(chunk.value)); }
  } catch (error) { await reader.cancel().catch(() => {}); throw error; }
  finally { reader.releaseLock(); }
  return Buffer.concat(pieces, count);
}

/** Explicit opt-in public downloads; target code and dependencies never execute. */
export async function prepareRealDataset(catalogPath, destination, { allowNetwork = false, fetchImpl = fetch } = {}) {
  if (allowNetwork !== true) throw new Error('Preparing real sources requires explicit allowNetwork: true for pinned public GitHub downloads.');
  const { catalog, catalogSha256 } = await readCatalog(catalogPath), root = path.resolve(destination);
  await ensureOutputDirectory(path.dirname(root));
  await fs.mkdir(root, { recursive: false, mode: 0o700 });
  let totalBytes = 0;
  for (const item of catalog.cases) {
    const [owner, repository] = repositoryParts(item.repository);
    for (const file of item.files) {
      const url = `https://raw.githubusercontent.com/${owner}/${repository}/${item.commit}/${file.path.split('/').map(encodeURIComponent).join('/')}`;
      const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15000);
      let data;
      try { data = await boundedResponse(await fetchImpl(url, { redirect: 'error', signal: controller.signal, headers: { 'User-Agent': 'AgentGuard-real-benchmark/1.0' } }), MAX_SOURCE); }
      finally { clearTimeout(timer); }
      if ((totalBytes += data.length) > MAX_TOTAL) throw new Error('Real source acquisition exceeded the total-byte bound.');
      if (digest(data) !== file.sha256) throw new Error(`Pinned source digest mismatch for ${item.id}/${file.path}.`);
      await writeArtifact(path.join(root, item.id, ...file.path.split('/')), data);
    }
  }
  const provenance = { version: 1, benchmark: 'real-world-advisory', catalogSha256, preparedAt: new Date().toISOString(), totalBytes, cases: catalog.cases.map(item => ({ id: item.id, repository: item.repository, commit: item.commit, files: item.files })) };
  await writeArtifact(path.join(root, 'provenance.json'), JSON.stringify(provenance, null, 2) + '\n');
  return { directory: root, cases: catalog.cases.length, sourceFiles: catalog.cases.reduce((sum, item) => sum + item.files.length, 0), totalBytes, catalogSha256 };
}

async function verifySnapshot(root, item) {
  const sourceRoot = await unlinked(path.join(root, item.id), 'directory');
  const expected = new Set(item.files.map(file => file.path)), actual = new Set(), pending = [sourceRoot];
  let entries = 0, totalBytes = 0;
  while (pending.length) {
    const directory = pending.pop();
    for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
      if (++entries > 1000) throw new Error('Snapshot entry bound exceeded.');
      const filename = path.join(directory, entry.name), info = await fs.lstat(filename);
      if (info.isSymbolicLink() || info.isFile() && info.nlink !== 1) throw new Error('Snapshot contains an untrusted link.');
      if (info.isDirectory()) pending.push(filename);
      else if (info.isFile()) { const relative = path.relative(sourceRoot, filename).replaceAll('\\', '/'); if (!expected.has(relative)) throw new Error('Snapshot has unexpected files absent from pinned provenance.'); actual.add(relative); }
      else throw new Error('Snapshot contains a special file.');
      if (pending.length + actual.size > 1000) throw new Error('Snapshot entry bound exceeded.');
    }
  }
  if (actual.size !== expected.size) throw new Error('Snapshot is missing pinned files.');
  for (const file of item.files) {
    const data = await boundedFile(path.join(sourceRoot, ...file.path.split('/')), MAX_SOURCE);
    if ((totalBytes += data.length) > MAX_TOTAL) throw new Error('Snapshot source-byte bound exceeded.');
    if (digest(data) !== file.sha256) throw new Error('Snapshot digest does not match pinned provenance.');
    const lineCount = new TextDecoder('utf-8', { fatal: true }).decode(data).split('\n').length;
    if (item.expectations.some(expectation => expectation.locations.some(location => location.file === file.path && location.endLine > lineCount))) throw new Error('Advisory source location exceeds the pinned file line count.');
  }
  return sourceRoot;
}

function overlaps(finding, locations) {
  const start = finding.line, end = finding.endLine ?? start;
  return typeof finding.file === 'string' && Number.isSafeInteger(start) && Number.isSafeInteger(end) && end >= start && locations.some(location => finding.file.replaceAll('\\', '/') === location.file && start <= location.endLine && end >= location.startLine);
}

function advisorySummary(results, cases) {
  let tp = 0, tn = 0, fp = 0, fn = 0;
  const observed = results.flatMap(result => (result.observations || []).map(observation => ({ ...observation, caseId: result.id, status: result.status })));
  for (const observation of observed.filter(item => item.status === 'completed')) {
    if (observation.expectedPresent) observation.predictedPresent ? tp++ : fn++;
    else observation.predictedPresent ? fp++ : tn++;
  }
  const total = tp + tn + fp + fn, requested = cases.reduce((sum, item) => sum + item.expectations.length, 0);
  const observedCases = new Set(results.filter(result => Array.isArray(result.observations)).map(result => result.id));
  const requestedKnownIssues = cases.reduce((sum, item) => sum + item.expectations.filter(expectation => expectation.expectedPresent).length, 0);
  const detectedKnownIssues = observed.filter(item => item.expectedPresent && item.predictedPresent).length;
  return {
    metrics: { evaluatedAdvisoryExpectations: total, accuracy: divide(tp + tn, total), precision: divide(tp, tp + fp), recall: divide(tp, tp + fn), f1: divide(2 * tp, 2 * tp + fp + fn),
      falsePositiveRate: divide(fp, fp + tn), falseNegativeRate: divide(fn, fn + tp), confusionMatrix: { truePositive: tp, falsePositive: fp, trueNegative: tn, falseNegative: fn },
      metricScope: 'Conditional on completed selected-source assessments and mapped advisory expectations. Null means no evaluated denominator.' },
    advisoryObservations: { requestedExpectations: requested, totalIncludingPartial: observed.length, observationRate: divide(observed.length, requested), unobservedExpectations: requested - observed.length,
      requestedKnownIssues, detectedKnownIssuesIncludingPartial: detectedKnownIssues,
      requestedKnownIssueDetectionRate: divide(detectedKnownIssues, requestedKnownIssues),
      detectionRateScope: 'Observed localized known-issue detections divided by all requested known issues, including incomplete and failed scans in the denominator. This is detection yield, not completed-scan recall.',
      unmappedExpectations: cases.reduce((sum, item) => sum + item.expectations.filter(expectation => expectation.ruleIds.length === 0).length, 0),
      matchingDetectionsIncludingPartial: observed.filter(item => item.predictedPresent).length,
      knownVulnerableWithoutMatchIncludingPartial: observed.filter(item => item.expectedPresent && !item.predictedPresent).length,
      falsePositivesIncludingPartial: observed.filter(item => !item.expectedPresent && item.predictedPresent).length },
    falsePositives: fp,
    falsePositivesIncludingPartial: observed.filter(item => !item.expectedPresent && item.predictedPresent).length,
    unmatchedKnownIssuesIncludingPartial: observed.filter(item => item.expectedPresent && !item.predictedPresent).map(({ caseId, status, advisoryId, locations }) => ({ caseId, status, advisoryId, locations })),
    unobservedAdvisoryExpectations: cases.filter(item => !observedCases.has(item.id)).flatMap(item => item.expectations.map(({ advisoryId, expectedPresent }) => ({ caseId: item.id, advisoryId, expectedPresent })))
  };
}

/** Local-only measured advisory endpoint; a fix control is not a benign label. */
export async function evaluateRealDataset(catalogPath, sourceDirectory, options = {}) {
  const { catalog, catalogSha256 } = await readCatalog(catalogPath), root = await unlinked(sourceDirectory, 'directory');
  const splitCatalog = catalog.cases.some(item => item.split !== undefined);
  const split = options.split ?? (splitCatalog ? 'development' : 'all');
  if (!['development', 'holdout', 'all'].includes(split)) throw new Error('Real evaluation split must be development, holdout or all.');
  if (!splitCatalog && split !== 'all') throw new Error('This legacy catalog has no development/holdout split.');
  const selected = catalog.cases.filter(item => split === 'all' || item.split === split);
  if (!selected.length) throw new Error('No cases in the selected real evaluation split.');
  const provenance = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await boundedFile(path.join(root, 'provenance.json'), MAX_JSON)));
  if (provenance.version !== 1 || provenance.benchmark !== 'real-world-advisory' || provenance.catalogSha256 !== catalogSha256 || JSON.stringify(provenance.cases) !== JSON.stringify(catalog.cases.map(item => ({ id: item.id, repository: item.repository, commit: item.commit, files: item.files })))) throw new Error('Snapshot provenance does not match the immutable catalog.');
  const scanner = options.scan || (await import('./scan.js')).scanTarget, results = [];
  for (const item of selected) {
    const base = { id: item.id, family: item.family, repository: item.repository, commit: item.commit, revisionRole: item.revisionRole, sourceScope: item.sourceScope, split: item.split ?? 'unsplit' };
    try {
      const target = await verifySnapshot(root, item), start = performance.now();
      const report = await scanner(target, { dynamic: false, aiReview: false, dependencyReview: false, maxAnalysisMs: options.maxAnalysisMs });
      const scanMs = Math.round((performance.now() - start) * 100) / 100;
      await verifySnapshot(root, item);
      if (!Array.isArray(report?.findings) || !Number.isFinite(report?.summary?.score) || report.summary.score < 0 || report.summary.score > 100 || typeof report?.coverage?.complete !== 'boolean') throw new Error('Scanner returned no explicit static coverage or valid findings.');
      const complete = reportCoverageComplete(report);
      const observations = item.expectations.map(expectation => {
        const candidates = report.findings.filter(finding => overlaps(finding, expectation.locations));
        const matches = candidates.filter(finding => expectation.ruleIds.includes(finding.ruleId) || finding.advisoryId === expectation.advisoryId || Array.isArray(finding.advisoryIds) && finding.advisoryIds.includes(expectation.advisoryId));
        return { advisoryId: expectation.advisoryId, expectedPresent: expectation.expectedPresent, predictedPresent: matches.length > 0, matchingRuleIds: [...new Set(matches.map(finding => finding.ruleId))], candidateFindingCount: candidates.length, candidateRuleIds: [...new Set(candidates.map(finding => finding.ruleId))], locations: expectation.locations };
      });
      results.push({ ...base, status: complete ? 'completed' : 'partial', scanMs, score: report.summary.score, genericReviewSuggested: report.summary.scoreDirection==='higher-is-better' ? report.findings.some(row=>row.source!=='ai'&&['medium','high','critical'].includes(row.severity)) : report.summary.score >= 30, sourceIntegrityVerified: true, scannerSourceSha256: report.manifest?.scanner?.sourceSha256 ?? null, coverageComplete: complete, coverage: report.coverage, assessmentCoverage: report.assessmentCoverage ?? null, observations });
    } catch (error) { results.push({ ...base, status: 'error', error: String(error.message || error).slice(0, 500) }); }
  }
  const projects = [...new Set(selected.map(item => item.repository))].map(repository => {
    const projectCases = selected.filter(item => item.repository === repository), projectResults = results.filter(item => item.repository === repository);
    return { repository, assessmentCoverage: assessmentCoverage(projectResults), ...advisorySummary(projectResults, projectCases) };
  });
  return { schemaVersion: '1.1', benchmark: 'real-world-advisory', createdAt: new Date().toISOString(), catalogSha256, split, catalogCases: catalog.cases.length, splitPolicy: splitCatalog ? 'Repository and family disjoint. Development is the default; holdout evaluation requires explicit selection. Once results inform changes, use a new holdout for an independent estimate.' : 'Legacy unsplit case study.', environment: { node: process.version, platform: process.platform, architecture: process.arch }, selectedCases: selected.length, independentProjects: projects.length, families: new Set(selected.map(item => item.family)).size, completedCases: results.filter(item => item.status === 'completed').length, excludedCases: results.filter(item => item.status !== 'completed').length,
    assessmentCoverage: assessmentCoverage(results), ...advisorySummary(results, selected), projects, results, limitations: [
    'Advisory labels are grounded in upstream-maintainer advisories and fix commits; AgentGuard has not independently commissioned human review of these samples.',
    'Only pinned selected source files are inspected. Source hashes and catalog provenance are verified before and after scanning. No target code, SDK, dependency install, AI Review or runtime sandbox executes.',
    'A detection requires an explicitly mapped scanner rule or advisory ID at an advisory source location. A high risk score or an unrelated finding near that location is not a true positive.',
    'Fix controls assert only that the cited issue was addressed by the cited change; they do not label the whole repository benign or safe.',
    'Multiple advisories, versions and cases from one project are correlated. This small catalog is a case study, not a representative independent holdout or evidence of general accuracy.',
    'Partial scans retain observations but are excluded from conditional accuracy denominators; failed scans have unobserved expectations, not measured misses. Inspect requested-input assessment and observation rates alongside precision and recall; null rates have no evaluated denominator.',
    'Per-project false positives count mapped advisory detections on fix controls, not every generic warning in a repository. Counts including partial cases and observed unmatched known issues are separate from completed-case confusion counts. An unmatched issue on a partial scan is not a completed false-negative assessment.',
  ] };
}
