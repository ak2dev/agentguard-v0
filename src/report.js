import { scoringText } from './scoring-view.js';
import { renderReportHtml } from './report-view.js';
import path from 'node:path';
import { writeArtifact } from './output.js';
import { aiDiagnostic, AI_DIAGNOSTIC_FALLBACK } from './ai-diagnostics.js';
import { highestFindingSeverity } from './risk.js';
import { COMPOSITION_NO_SERVER_DETAIL, RISK_BAND_EXPLANATION } from './report-copy.js';

export const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const e = escapeHtml;
const location = row => `${row.file || '(repository)'}${row.line ? ':' + row.line : ''}`;
const aiMetadata = report => report.ai || { status: 'not_requested', findings: [], staticReviews: [], coverage: { filesReviewed: 0, totalFiles: report.coverage.filesScanned, bytesReviewed: 0, complete: false }, limitations: [] };
const aiNumber = value => typeof value === 'number' && Number.isFinite(value) ? value : 'unrecorded';
function compositionText(report) {
  const composition = report.composition;
  if (!composition) return ['Cross-tool composition: not recorded; run a new scan.'];
  return [
    `Cross-tool composition: ${composition.status} | ${composition.servers.length} servers | ${composition.findings.length} findings`,
    ...(composition.status === 'not_applicable' ? [COMPOSITION_NO_SERVER_DETAIL] : composition.scope?.detail ? [`Composition scope: ${composition.scope.detail}`] : []),
    'Composition paths show potential capabilities, not proven data flow or exfiltration.',
    ...composition.servers.flatMap(server => [
      `  Server: ${server.name} | ${location(server)} | Purpose: ${server.purpose || 'unavailable'}`,
      ...(server.combinations || []).map(row => {
        const name = id => server.tools.find(tool => tool.id === id)?.name || id;
        return `    ${name(row.sourceTool)} [${row.sourceCategory}] -> ${name(row.targetTool)} [${row.targetCategory}] | severity: ${row.severity || 'not recorded'} | binding: ${row.bindingStrength || 'capability_pairing'} | declaration: ${row.declarationStatus} | ${row.status} | analyst policy: ${row.policyStatus || 'not recorded'}${row.acceptanceReason ? ` (${row.acceptanceReason})` : ''}${row.declarationNote ? `\n      Declaration note: ${row.declarationNote}` : ''}${row.sharedBindings?.length ? `\n      Shared payload: ${row.sharedBindings.map(value => `${value.name} (${value.file}:${value.assignmentLine} -> ${value.targetLine})`).join(', ')}` : ''}\n${(row.evidence || []).map(ev => `      ${location(ev)}: ${ev.detail}${ev.callPath?.length ? `\n      Helper calls: ${ev.callPath.map(call => `${location(call)} -> ${call.callee}`).join(' -> ')}` : ''}`).join('\n')}`;
      })
    ]),
    `Composition coverage: ${composition.coverage?.complete === true ? 'recognized mappings processed' : 'incomplete'}`,
    ...(composition.coverage?.unmapped || []).map(item => `Composition unresolved mapping: ${location(item)}${item.code ? ` [${item.code}]` : ''} | ${item.reason}`),
    `Analyst policy: ${composition.policy?.supplied ? `${composition.policy.acceptedPaths} exact paths accepted; ${composition.policy.unmatchedEntries} unmatched entries` : 'not supplied; declarations cannot suppress structural findings'}`,
    ...(composition.limitations || []).map(item => `Composition limitation: ${item}`)
  ];
}
function aiText(report) {
  const ai = aiMetadata(report), c = ai.coverage || {};
  const verdicts = { supported: 'supported', likely_false_positive: 'likely false positive', uncertain: 'uncertain' };
  return [
    `AI Review: ${ai.status || 'not_requested'}${ai.provider ? ` | Provider: ${ai.provider}` : ''}${ai.model ? ` | Model: ${ai.model}` : ''}`,
    ...(ai.status && ai.status !== 'not_requested' ? [
      `AI coverage: ${aiNumber(c.filesReviewed)}/${aiNumber(c.totalFiles)} files | ${aiNumber(c.bytesReviewed)} bytes | ${c.complete === true ? 'complete' : 'incomplete'}`,
      `AI usage: ${aiNumber(ai.requests)} requests | ${aiNumber(ai.usage?.inputTokens)} input tokens | ${aiNumber(ai.usage?.outputTokens)} output tokens | ${aiNumber(ai.durationMs)} ms`,
      ...(aiDiagnostic(ai.errorCode) ? [`AI Review diagnostic: ${aiDiagnostic(ai.errorCode)}`] : ['failed', 'unavailable'].includes(ai.status) ? [`AI Review diagnostic: ${AI_DIAGNOSTIC_FALLBACK}`] : [])
    ] : []),
    'AI verdicts are advisory and do not change deterministic assurance scores or remove findings.',
    ...(Array.isArray(ai.staticReviews) ? ai.staticReviews : []).map(r => `  ${r.ruleId} | ${location(r)} | ${Object.hasOwn(verdicts, r.verdict) ? verdicts[r.verdict] : 'uncertain'}\n    ${r.reason}`),
    ...(Array.isArray(ai.limitations) ? ai.limitations : []).map(item => `AI limitation: ${item}`)
  ];
}

export function renderText(report) {
  const { summary: s, coverage: c } = report;
  return [
    `AgentGuard | ${report.metadata.name || 'Security assessment'}`,
    `Target: ${report.target}`,
    `Finding risk: ${s.risk} | ${s.recommendation}`,
    ...scoringText(s),
    `Highest finding severity: ${s.highestFindingSeverity || highestFindingSeverity(report.findings)} | Assessment coverage: ${s.coverageComplete ? 'complete within stated scope' : 'incomplete'}`,
    `Scoring: ${s.scoreDirection==='higher-is-better'?RISK_BAND_EXPLANATION:s.formula}`,
    `Source analysis coverage: ${(c.sourceAnalysisComplete ?? c.complete) === true ? 'complete' : 'incomplete'} (collection and supported lexical checks; excludes composition and other phases)`,
    ...(report.scope ? [
      `Implementation: ${report.scope.implementation.status} | ${report.scope.implementation.filesInspected} source files`,
      report.scope.implementation.detail,
      ...(report.scope.documentation?.filesInspected ? [
        `Documentation: ${report.scope.documentation.status} | ${report.scope.documentation.filesInspected} files`,
        report.scope.documentation.detail,
        `Document checks: ${report.scope.documentation.supportedChecks.join(', ')}`,
        ...report.scope.documentation.files.map(file => `  ${file.file}: ${file.patternChecksComplete ? 'supported pattern checks processed' : 'incomplete pattern checks'}; matched rules: ${file.matchedRules.join(', ') || 'none'}; semantics and embedded-code data flow not assessed`)
      ] : []),
      `Configuration: ${report.scope.configuration.status} | Dependency inventory: ${report.scope.dependencyInventory.status} | Advisory lookup: ${report.scope.advisoryLookup.status} | AI excerpts: ${report.scope.aiExcerpts.status} | Runtime workload: ${report.scope.runtimeWorkload.status}`
    ] : []),
    ...(report.manifest ? [`Inspected content SHA-256: ${report.manifest.inspectedContentSha256}`, `Repository commit: ${report.manifest.repository.resolvedCommit || 'unavailable'} | Scanner source SHA-256: ${report.manifest.scanner.sourceSha256}`] : []),
    s.recommendationReason,
    `Scanned: ${c.filesScanned} files | ${c.filesSkipped} excluded/skipped | ${report.durationMs} ms | Runtime: ${report.dynamic.status}`,
    `Capabilities: ${report.capabilities.map(c=>c.name).join(', ') || 'None detected'}`,
    ...compositionText(report),
    `Unified scanner imports: ${report.unified?.status || 'not recorded'} | ${report.unified?.runs?.length || 0} reports | ${report.unified?.findings?.length || 0} findings`,
    `Capability graph: ${report.capabilityGraph?.nodes?.length || 0} nodes | ${report.capabilityGraph?.edges?.length || 0} evidence links`,
    `Skills: ${report.ecosystem?.skills?.length || 0} | Potential cross-skill paths: ${report.ecosystem?.interactions?.length || 0}`,
    ...(report.ecosystem?.leastPrivilege?.reviews || []).map(row => `Permission review: ${location(row)} | ${row.status} | ${row.recommendation}`),
    ...(report.riskDiff?.status === 'compared' ? [
      `Version risk change: ${report.riskDiff.score.before} -> ${report.riskDiff.score.after} | ${report.riskDiff.findings.added.length} new | ${report.riskDiff.findings.removed.length} no longer reported | ${report.riskDiff.findings.changed.length} changed`,
      report.riskDiff.findings.removedMeaning, ...report.riskDiff.reasons
    ] : []),
    ...(report.dynamic.mcpDiscovery ? [`MCP discovery: ${report.dynamic.mcpDiscovery.status} | ${report.dynamic.mcpDiscovery.tools.length} advertised tools | target-originated metadata; no tool calls`] : []),
    `Dependency advisory review: ${report.dependencyReview?.status || 'not recorded'} | ${report.dependencyReview?.coverage?.packagesChecked ?? 0} exact versions checked`,
    ...aiText(report),
    '',
    ...report.findings.map(f=>`[${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}\n  ${location(f)} (${f.source}; confidence ${f.confidence})\n  ${f.description}\n  Action: ${f.recommendation}`),
    report.findings.length ? '' : 'No matching security patterns detected. This does not establish safety.',
    'Limitations:', ...report.limitations.map(l=>`- ${l}`), ''
  ].join('\n');
}

export function renderSarif(report) {
  const rules = [...new Map(report.findings.map(f=>[f.ruleId, { id: f.ruleId, shortDescription: { text: f.title }, fullDescription: { text: f.description }, help: { text: f.recommendation }, properties: { category: f.category, securitySeverity: f.severity } }])).values()];
  const related = finding => {
    if (finding.category !== 'cross-tool-composition' || !Array.isArray(finding.toolIds)) return [];
    const server = report.composition?.servers?.find(row => row.id === finding.serverId);
    const seen = new Set(), locations = [];
    for (const tool of server?.tools || []) {
      if (!finding.toolIds.includes(tool.id)) continue;
      for (const capability of tool.capabilities || []) for (const ev of capability.evidence || []) {
        for (const item of [ev, ...(ev.callPath || []).map(call => ({ ...call, detail: `Helper call to ${call.callee}` }))]) {
          const key = `${item.file}:${item.line}`;
          if (!item.file || !Number.isSafeInteger(item.line) || item.line < 1 || seen.has(key) || locations.length >= 32) continue;
          seen.add(key);
          locations.push({ id: locations.length + 1, message: { text: `${tool.name}: ${item.detail}` }, physicalLocation: { artifactLocation: { uri: item.file.replace(/\\/g, '/').split('/').map(encodeURIComponent).join('/') }, region: { startLine: item.line } } });
        }
      }
    }
    return locations;
  };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'AgentGuard', version: report.tool.version, rules } },
      invocations: [{ executionSuccessful: report.assessmentCoverage?.complete ?? report.summary.coverageComplete, endTimeUtc: report.createdAt }],
      properties: { summary: report.summary, coverage: report.coverage, ...(report.assessmentCoverage ? { assessmentCoverage: report.assessmentCoverage } : {}), limitations: report.limitations, ai: aiMetadata(report), ...(report.scope ? { scope: report.scope } : {}), ...(report.manifest ? { manifest: report.manifest } : {}), ...(report.dynamic ? { dynamic: report.dynamic } : {}), ...(report.composition ? { composition: report.composition } : {}), ...(report.dependencyReview ? { dependencyReview: report.dependencyReview } : {}), ...Object.fromEntries(['ecosystem', 'capabilityGraph', 'unified', 'riskDiff'].filter(key => report[key]).map(key => [key, report[key]])) },
      results: report.findings.map(f=>({
        ruleId: f.ruleId, level: ['critical','high'].includes(f.severity) ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
        message: { text: `${f.title}: ${f.description}\nAction: ${f.recommendation}` },
        ...(f.file && !f.file.startsWith('(') ? { locations: [{ physicalLocation: { artifactLocation: { uri: f.file.replace(/\\/g,'/').split('/').map(encodeURIComponent).join('/') }, region: { startLine: Math.max(1, f.line || 1) } } }] } : {}),
        ...(f.category === 'cross-tool-composition' ? { relatedLocations: related(f) } : {}),
        properties: { severity: f.severity, confidence: f.confidence, source: f.source, evidence: f.evidence, ...(f.evidenceContext ? { evidenceContext: f.evidenceContext } : {}), ...(f.provenance ? { provenance: f.provenance } : {}), ...(f.serverId ? { serverId: f.serverId, toolIds: f.toolIds, policyStatus: f.policyStatus, acceptanceReason: f.acceptanceReason, bindingStrength: f.bindingStrength, sharedBindings: f.sharedBindings, declarationStatus: f.declarationStatus, declarationNote: f.declarationNote } : {}), ...(f.advisoryId ? { advisoryId: f.advisoryId, advisoryUrl: f.advisoryUrl, advisorySeverity: f.advisorySeverity, package: f.package } : {}) }
      }))
    }]
  };
}

export function renderHtml(report, options) { return renderReportHtml(report, options); }

export async function writeReports(report, prefix, formats = ['json','html','sarif']) {
  const outputs = [];
  for (const format of formats) {
    const filename = `${prefix}.${format === 'text' ? 'txt' : format}`;
    const content = format === 'html' ? renderHtml(report) : format === 'text' ? renderText(report) : JSON.stringify(format === 'sarif' ? renderSarif(report) : report, null, 2) + '\n';
    await writeArtifact(filename, content); outputs.push(path.resolve(filename));
  }
  return outputs;
}
