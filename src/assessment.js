import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
export { assessmentCoverage } from './coverage.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const canonical = value => JSON.stringify(value, (_, item) => item && typeof item === 'object' && !Array.isArray(item)
  ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);

/** Coverage describes the material inspected; completed phases do not certify safety. */
export function assessmentScope(analysis, dependencyReview, dynamic, ai) {
  const files = analysis.inspectedFiles || [];
  const count = kind => files.filter(file => file.kind === kind).length;
  const references = analysis.implementationReferences || [];
  const implementationFiles = count('implementation');
  const documents = files.filter(file => file.kind === 'documentation').map(({ file }) => ({
    file, patternChecksComplete: !analysis.coverage.omittedIssueDetails && !(analysis.coverage.issues || []).some(issue => issue.file === file || issue.file === '(analysis)'),
    matchedRules: [...new Set(analysis.findings.filter(finding => finding.file === file).map(finding => finding.ruleId))]
  }));
  const scope = {
    configuration: { status: count('configuration') ? 'inspected' : 'not_present', filesInspected: count('configuration') },
    documentation: {
      status: !documents.length ? 'not_present' : documents.every(file => file.patternChecksComplete) ? 'pattern_checks_only' : 'incomplete',
      filesInspected: documents.length, files: documents,
      supportedChecks: ['sensitive-path instructions', 'credential environment references', 'bulk environment access', 'remote/encoded/dynamic execution indicators', 'prompt-injection wording', 'literal secrets and Unicode controls'],
      semanticAnalysis: 'not_supported', embeddedCodeDataFlow: 'not_supported',
      detail: 'Document bodies (including SKILL.md and README.md) receive bounded pattern checks. Semantic instruction interpretation and embedded-code data flow are not assessed. Paraphrases and indirect references can evade these checks; no matches is not a clean bill of health. Capability evidence from documentation describes instructions or references, not observed execution.'
    },
    implementation: {
      status: references.length ? 'incomplete' : implementationFiles ? (analysis.coverage.complete ? 'inspected' : 'incomplete') : 'not_inspected',
      filesInspected: implementationFiles, unresolvedReferences: references,
      detail: references.length ? 'Referenced implementation was not inspected. A version pin does not inspect package behavior.'
        : implementationFiles ? 'Syntax parsing and focused value-flow checks for supported JavaScript/TypeScript and Python, with heuristic checks for other source. Reachability and complete data flow are not established.'
          : 'No implementation source was inspected. This result covers supplied configuration or documentation only.'
    },
    dependencyInventory: { status: dependencyReview.status === 'not_applicable' ? 'not_applicable' : dependencyReview.coverage.inventoryComplete ? 'complete' : 'incomplete', packages: dependencyReview.coverage.packagesIdentified },
    advisoryLookup: { status: dependencyReview.status, packagesChecked: dependencyReview.coverage.packagesChecked },
    aiExcerpts: { status: ai.status, complete: ai.coverage?.complete === true, filesReviewed: ai.coverage?.filesReviewed ?? 0 },
    runtimeWorkload: { status: dynamic.status, analysisComplete: dynamic.status === 'completed' && dynamic.analysisComplete !== false, detail: 'Only the explicit entry and supplied workload are observed; dormant paths and other workloads remain unassessed.' }
  };
  return scope;
}

export async function scanManifest(analysis, acquired, options, dynamic) {
  const files = [...(analysis.inspectedFiles || [])].sort((a, b) => a.file < b.file ? -1 : a.file > b.file ? 1 : 0);
  const sourceFiles = (await readdir(new URL('.', import.meta.url))).filter(file => file.endsWith('.js')).sort();
  const scannerFiles = await Promise.all(sourceFiles.map(async file => ({ file, sha256: digest(await readFile(new URL(file, import.meta.url))) })));
  const dependencyLockSha256 = digest(await readFile(new URL('../package-lock.json', import.meta.url)));
  const packageSha256 = digest(await readFile(new URL('../package.json', import.meta.url)));
  return {
    version: '1.0', algorithm: 'sha256', files, inspectedContentSha256: digest(canonical(files)),
    scanner: { version: '0.1.0', sourceSha256: digest(canonical({ files: scannerFiles, dependencyLockSha256, packageSha256 })), dependencyLockSha256, packageSha256, files: scannerFiles },
    repository: { requestedRef: acquired.ref || null, resolvedCommit: acquired.resolvedCommit || null, commitSource: acquired.commitSource || 'unavailable', detail: 'A commit is provenance only; per-file hashes identify bytes actually read, including local modifications. Excluded files are not hashed.' },
    phases: { static: true, dependencyAdvisories: options.dependencyReview === true || options.advisorySnapshot !== undefined, aiReview: options.aiReview === true, runtime: !!options.dynamic, mcpDiscovery: options.mcpProbe === true },
    policySha256: options.compositionPolicy ? digest(canonical(options.compositionPolicy)) : null,
    advisorySnapshotSha256: options.advisorySnapshot ? digest(canonical(options.advisorySnapshot)) : null,
    limits: { maxFiles: options.maxFiles ?? 5000, maxFileBytes: options.maxFileBytes ?? 1048576, maxTotalBytes: options.maxTotalBytes ?? 33554432, maxAnalysisMs: options.maxAnalysisMs ?? (options.isolatedStatic ? 30000 : 60000) },
    runtime: { imageId: dynamic.imageId ?? null, sandboxIsolation: options.dynamic ? (dynamic.sandboxIsolation ?? options.sandboxIsolation ?? 'gvisor') : null, entry: options.dynamic ? (dynamic.entry ?? options.entry ?? null) : null, runtime: options.dynamic ? (dynamic.runtime ?? options.runtime ?? null) : null, timeoutSeconds: options.dynamic ? (options.timeoutSeconds ?? 15) : null, stdinSha256: options.dynamic ? digest(options.stdin ?? '') : null },
    complete: analysis.coverage.complete && files.length > 0 && files.every(file => /^[a-f0-9]{64}$/.test(file.sha256 || '')), detail: 'Hashes cover successfully read files, even when analysis is partial. A digest matching a discovered secret is withheld. This manifest is not an atomic filesystem snapshot or a signature.'
  };
}
