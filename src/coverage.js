/** One ledger for omitted source work and one contract for requested scan phases.
 * Resolving one discovered entry must never clear an unrelated cutoff or failure.
 * Public records are plain data so workers and exported reports retain the contract.
 */
const MAX_DETAILS = 1000;
const ledgers = new WeakMap();

export function createCoverage() {
  const coverage = { filesScanned: 0, filesSkipped: 0, bytesScanned: 0, complete: true, excludedDirectories: 0, skipped: [], issues: [], omittedIssueDetails: 0 };
  ledgers.set(coverage, new Map());
  return coverage;
}

function ledger(coverage) {
  if (!ledgers.has(coverage)) {
    const entries = new Map((coverage.issues || []).map(issue => [JSON.stringify([issue.code, issue.file, issue.reason]), issue]));
    // Preserve failures from legacy producers and serialized detail truncation.
    if (coverage.complete !== true && (!entries.size || coverage.omittedIssueDetails)) entries.set('prior-incomplete', { code: 'prior-incomplete', file: '(analysis)', reason: 'Earlier analysis was incomplete; omitted work has not been resolved.' });
    ledgers.set(coverage, entries);
  }
  return ledgers.get(coverage);
}

function refresh(coverage) {
  const entries = ledger(coverage);
  coverage.complete = entries.size === 0;
  coverage.issues = [];
  for (const issue of entries.values()) {
    if (coverage.issues.length === MAX_DETAILS) break;
    coverage.issues.push(issue);
  }
  coverage.omittedIssueDetails = Math.max(0, entries.size - MAX_DETAILS);
}

export function markIncomplete(coverage, { code = 'analysis-incomplete', file = '(analysis)', reason }) {
  const issue = { code, file, reason: String(reason || 'Requested analysis did not complete.') };
  ledger(coverage).set(JSON.stringify([issue.code, issue.file, issue.reason]), issue);
  refresh(coverage);
}

export function recordCoverageSkip(coverage, { file, reason, incomplete = true, directory = false }) {
  ledger(coverage);
  coverage.skipped ||= [];
  if (directory) coverage.excludedDirectories = (coverage.excludedDirectories || 0) + 1;
  else coverage.filesSkipped = (coverage.filesSkipped || 0) + 1;
  if (coverage.skipped.length < MAX_DETAILS) coverage.skipped.push({ file, reason, incomplete, ...(directory ? { directory: true } : {}) });
  else markIncomplete(coverage, { code: 'coverage-details-limit', reason: 'Skipped-entry details were limited to 1,000 entries.' });
  if (incomplete) markIncomplete(coverage, { code: 'source-exclusion', file, reason });
}

/** Resolve only the specific exclusion that has now been inspected. */
export function resolveCoverageSkip(coverage, file, reason) {
  const entries = ledger(coverage);
  const selected = (coverage.skipped || []).filter(item => item.file === file && (reason === undefined || item.reason === reason));
  for (const item of selected) {
    entries.delete(JSON.stringify(['source-exclusion', item.file, item.reason]));
    const counter = item.directory ? 'excludedDirectories' : 'filesSkipped';
    coverage[counter] = Math.max(0, (coverage[counter] || 0) - 1);
  }
  coverage.skipped = (coverage.skipped || []).filter(item => !selected.includes(item));
  refresh(coverage);
}

/** Optional phases are null when unrequested, never silently passed. */
export function assessmentCoverage(analysis, dependencyReview, dynamic, ai, options = {}) {
  const advisoryRequested = options.dependencyReview === true || options.advisorySnapshot !== undefined;
  const gates = {
    sourceAnalysis: analysis.coverage?.complete === true,
    composition: analysis.composition?.coverage?.complete === true,
    dependencyInventory: dependencyReview.coverage?.inventoryComplete === true,
    advisoryLookup: advisoryRequested ? dependencyReview.coverage?.complete === true : null,
    runtimeWorkload: options.dynamic ? dynamic.status === 'completed' && dynamic.analysisComplete !== false : null,
    aiExcerpts: options.aiReview === true ? ai.status === 'completed' && ai.coverage?.complete === true : null
  };
  const detail = {
    sourceAnalysis: analysis.coverage?.issues?.map(issue => issue.reason) || analysis.coverage?.skipped?.filter(item => item.incomplete).map(item => item.reason),
    composition: analysis.composition?.limitations,
    dependencyInventory: dependencyReview.limitations,
    advisoryLookup: dependencyReview.limitations,
    runtimeWorkload: [...(dynamic.analysisIssues || []), ...(dynamic.limitations || [])],
    aiExcerpts: ai.limitations
  };
  const issues = Object.entries(gates).filter(([, complete]) => complete === false).map(([phase]) => ({ phase, reasons: [...new Set(detail[phase]?.length ? detail[phase] : ['Requested phase did not complete.'])] }));
  return { complete: issues.length === 0, gates, issues };
}

/** Shared by evaluators: no optimistic legacy flag may override a failed gate. */
export function reportCoverageComplete(report, { requireRuntime = false } = {}) {
  return report?.coverage?.complete === true && report?.summary?.coverageComplete === true
    && report?.coverage?.sourceAnalysisComplete !== false
    && report?.assessmentCoverage?.complete !== false
    && !Object.values(report?.assessmentCoverage?.gates || {}).includes(false)
    && (!requireRuntime || report?.dynamic?.status === 'completed' && report.dynamic.analysisComplete !== false);
}
