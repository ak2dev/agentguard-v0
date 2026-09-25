import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { acquireTarget } from './acquire.js';
import { analyzeProject, redact } from './static.js';
import { runDynamic } from './dynamic.js';
import { scoreFindings } from './risk.js';
import { getAiConfig, reviewWithAi } from './ai-review.js';
import { analyzeWithDeadline } from './analysis-isolation.js';
import { reviewDependencies } from './dependency-review.js';
import { assessmentScope, assessmentCoverage, scanManifest } from './assessment.js';
import { markIncomplete, recordCoverageSkip } from './coverage.js';
import { buildCapabilityGraph } from './ecosystem.js';
import { importScannerReports, validateAttachments } from './scanner-import.js';
import { compareReports, parseBaseline } from './risk-diff.js';

export async function scanTarget(target, options = {}) {
  if (options.mcpProbe !== undefined && typeof options.mcpProbe !== 'boolean') throw new TypeError('mcpProbe must be a boolean.');
  if (options.mcpProbe && !options.dynamic) throw new TypeError('MCP discovery requires explicit dynamic analysis.');
  validateAttachments(options.externalReports, options.baseline);
  const baseline = options.baseline === undefined ? null : parseBaseline(options.baseline);
  const unified = importScannerReports(options.externalReports);
  if (options.aiReview !== undefined && typeof options.aiReview !== 'boolean') throw new TypeError('aiReview must be a boolean.');
  if (options.dependencyReview !== undefined && typeof options.dependencyReview !== 'boolean') throw new TypeError('dependencyReview must be a boolean.');
  const started = performance.now();
  options.onProgress?.('acquiring');
  const acquired = await acquireTarget(target, options);
  try {
    options.onProgress?.('analyzing');
    const aiRequested = options.aiReview === true;
    const aiConfig = aiRequested ? (options.aiConfig ?? getAiConfig()) : undefined;
    let sources = [], dependencyRecords = [];
    const analyze = options.isolatedStatic ? analyzeWithDeadline : analyzeProject;
    const analysis = await analyze(acquired.root, {
      ...options, onSourceRecords: aiRequested && aiConfig?.ready ? records => { sources = records; } : undefined,
      onDependencyRecords: records => { dependencyRecords = records; }
    });
    const dependencyReview = await reviewDependencies(dependencyRecords, {
      dependencyReview: options.dependencyReview === true, fetchImpl: options.dependencyFetchImpl,
      signal: options.signal, snapshot: options.advisorySnapshot
    });
    dependencyRecords = [];
    for (const skipped of acquired.skipped) recordCoverageSkip(analysis.coverage, { ...skipped, incomplete: true });
    if (analysis.coverage.filesScanned === 0) markIncomplete(analysis.coverage, { code: 'no-source', reason: 'No text files were scanned.' });
    const dynamic = options.dynamic
      ? await runDynamic(acquired.root, options)
      : { status: 'not_run', observations: [], findings: [], durationMs: 0, limitations: ['Runtime behavior was not observed. Use --dynamic with an explicit entry point after building the sandbox image.'] };
    let ai = { status: 'not_requested', findings: [], staticReviews: [], limitations: ['Optional AI Review was not requested. No source was sent to a AI provider.'] };
    if (aiRequested) {
      options.onProgress?.('reviewing');
      ai = await reviewWithAi({ sources, findings: analysis.findings, metadata: analysis.metadata, coverage: analysis.coverage }, {
        config: aiConfig, fetchImpl: options.aiFetchImpl, signal: options.signal
      });
    }
    sources = [];
    options.onProgress?.('reporting');
    const staticFindings = [...analysis.findings, ...(dependencyReview.findings || []), ...unified.findings];
    const findings = [...staticFindings, ...(dynamic.findings || []), ...(ai.findings || [])];
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
    const overallCoverage = assessmentCoverage(analysis, dependencyReview, dynamic, ai, options);
    overallCoverage.gates.scannerImports = unified.status === 'not_requested' ? null : unified.coverage.complete;
    if (!unified.coverage.complete) { overallCoverage.complete = false; overallCoverage.issues.push({ phase: 'scannerImports', reasons: unified.coverage.issues }); }
    const staticComplete = ['sourceAnalysis', 'composition', 'dependencyInventory', 'advisoryLookup', 'scannerImports'].every(phase => overallCoverage.gates[phase] !== false);
    const staticSummary = scoreFindings(staticFindings, { complete: staticComplete });
    const summary = scoreFindings(findings, {
      complete: overallCoverage.complete,
      dynamicStatus: dynamic.status
    });
    summary.aiStatus = ai.status;
    summary.dependencyStatus = dependencyReview.status;
    const scope = assessmentScope(analysis, dependencyReview, dynamic, ai);
    const manifest = await scanManifest(analysis, acquired, options, dynamic);
    const report = {
      schemaVersion: '1.1', tool: { name: 'AgentGuard', version: '0.1.0' }, id: randomUUID(),
      createdAt: new Date().toISOString(), target: acquired.label, acquisition: { kind: acquired.kind, ref: acquired.ref || null, resolvedCommit: acquired.resolvedCommit || null },
      durationMs: Math.round((performance.now() - started) * 100) / 100,
      metadata: analysis.metadata, summary, staticSummary, findings,
      capabilities: analysis.capabilities, permissions: analysis.permissions,
      endpoints: analysis.endpoints, dependencies: analysis.dependencies,
      coverage: { ...analysis.coverage, sourceAnalysisComplete: analysis.coverage.complete, scope: 'source-analysis' },
      assessmentCoverage: overallCoverage, scope, manifest, composition: analysis.composition, ecosystem: analysis.ecosystem, unified, dependencyReview, dynamic, ai,
      limitations: [...new Set([
        'This prototype uses heuristic rules, not a proof of safety or a probability of compromise.',
        'Only observed files and executed paths are covered. Supported lockfiles inventory exact direct and transitive versions; dependency source is not installed or fully inspected.',
        scope.implementation.detail,
        ...(scope.documentation.filesInspected ? [scope.documentation.detail] : []),
        ...(analysis.coverage.issues || []).map(issue => `${issue.file}: ${issue.reason}`),
        ...(overallCoverage.issues || []).flatMap(issue => issue.reasons.map(reason => `${issue.phase}: ${reason}`)),
        ...(analysis.limitations || []), ...(analysis.ecosystem?.limitations || []), ...unified.limitations, ...(dependencyReview.limitations || []), ...(dynamic.limitations || []), ...(ai.limitations || [])
      ])]
    };
    report.capabilityGraph = buildCapabilityGraph(report);
    report.assessmentCoverage.gates.capabilityGraph = report.capabilityGraph.coverage.complete;
    if (!report.capabilityGraph.coverage.complete) {
      report.assessmentCoverage.complete = false;
      report.assessmentCoverage.issues.push({ phase: 'capabilityGraph', reasons: ['Capability graph output was capped.'] });
      report.summary = { ...scoreFindings(findings, { complete: false, dynamicStatus: dynamic.status }), aiStatus: ai.status, dependencyStatus: dependencyReview.status };
      report.staticSummary = scoreFindings(staticFindings, { complete: false });
    }
    report.riskDiff = baseline ? compareReports(baseline, report) : { status: 'not_requested' };
    // Final output boundary: neutralize control characters and apply a second redaction pass.
    function clean(value) {
      if (typeof value === 'string') return redact(value).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
      if (Array.isArray(value)) return value.map(clean);
      if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, clean(v)]));
      return value;
    }
    return clean(report);
  } finally { await acquired.cleanup(); }
}
