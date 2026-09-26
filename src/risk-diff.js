import { stableId } from './ecosystem.js';

const canonical = value => JSON.stringify(value, (_, item) => item && typeof item === 'object' && !Array.isArray(item)
  ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
const findingKey = f => stableId(f.source, f.provenance?.scanner || '', f.provenance?.originalRuleId || f.ruleId, f.provenance?.locationKey || f.file, f.package?.name || '', f.package?.version || '', f.evidence || f.title);
const compact = f => ({ ruleId: f.ruleId, title: f.title, severity: f.severity, source: f.source, file: f.file, line: f.line });
export function parseBaseline(content) {
  let report;
  try { report = JSON.parse(content); } catch { throw new Error('Baseline must contain valid AgentGuard JSON.'); }
  if (!report || report.tool?.name !== 'AgentGuard' || !['1.0', '1.1'].includes(report.schemaVersion) || !Array.isArray(report.findings) || report.findings.length > 10000 ||
    !Number.isFinite(report.summary?.score) || report.summary.score < 0 || report.summary.score > 100 ||
    report.findings.some(f => !f || typeof f.ruleId !== 'string' || typeof f.file !== 'string' || typeof f.title !== 'string' || !['info', 'low', 'medium', 'high', 'critical'].includes(f.severity))) throw new Error('Baseline is not a supported AgentGuard report.');
  return report;
}
export function compareReports(previous, current) {
  const reasons = [];
  const sameModel = canonical(previous.summary.methodology)===canonical(current.summary.methodology) && previous.summary.scoringVersion===current.summary.scoringVersion && previous.summary.scoreDirection===current.summary.scoreDirection;
  if(!sameModel)reasons.push('Scoring methodology or direction changed; numerical deltas are not comparable.');
  if (previous.assessmentCoverage?.complete !== true || current.assessmentCoverage?.complete !== true) reasons.push('One or both assessments are incomplete.');
  if (!previous.manifest?.scanner?.sourceSha256 || previous.manifest.scanner.sourceSha256 !== current.manifest?.scanner?.sourceSha256) reasons.push('Scanner implementation changed or its hash is unavailable.');
  for (const key of ['phases', 'limits', 'policySha256', 'advisorySnapshotSha256', 'runtime']) if (canonical(previous.manifest?.[key]) !== canonical(current.manifest?.[key])) reasons.push(`Assessment setting changed: ${key}.`);
  if (previous.metadata?.purpose !== current.metadata?.purpose) reasons.push('Declared purpose changed.');
  const scanners = report => (report.unified?.runs || []).map(run => [run.scanner, run.scannerVersion, run.status]).sort((a, b) => canonical(a).localeCompare(canonical(b)));
  if (canonical(scanners(previous)) !== canonical(scanners(current))) reasons.push('Imported scanner set, version or import status changed.');
  if (scanners(previous).length || scanners(current).length) reasons.push('Imported report targets and scan scope are not independently verified.');
  // A multiset preserves duplicate occurrences while ignoring pure line-number movement.
  const before = new Map();
  for (const finding of previous.findings) { const key = findingKey(finding); if (!before.has(key)) before.set(key, []); before.get(key).push(finding); }
  const added = [], changed = []; let unchanged = 0;
  for (const finding of current.findings) {
    const matches = before.get(findingKey(finding));
    const prior = matches?.splice(Math.max(0, matches.findIndex(item => item.severity === finding.severity)), 1)[0];
    if (!prior) added.push(compact(finding));
    else if (prior.severity !== finding.severity) changed.push({ before: compact(prior), after: compact(finding) });
    else unchanged++;
  }
  const removed = [...before.values()].flat().map(compact);
  const delta = (beforeRows, afterRows, key) => {
    const old = new Map(beforeRows.map(row => [key(row), row])), next = new Map(afterRows.map(row => [key(row), row]));
    return { added: [...next].filter(([id]) => !old.has(id)).map(([, row]) => row), removed: [...old].filter(([id]) => !next.has(id)).map(([, row]) => row) };
  };
  return { version: '1.0', status: 'compared', baseline: { id: previous.id, createdAt: previous.createdAt, target: previous.target }, comparable: reasons.length === 0, reasons,
    score: { before: previous.summary.score, after: current.summary.score, change: sameModel ? current.summary.score - previous.summary.score : null },
    findings: { added, removed, changed, unchanged, removedMeaning: reasons.length ? 'No longer reported; resolution cannot be inferred from non-comparable scans.' : 'No longer reported within comparable supported checks; this is not proof of remediation.' },
    capabilities: delta(previous.capabilities || [], current.capabilities || [], row => row.name),
    permissions: delta(previous.permissions || [], current.permissions || [], row => stableId(row.file, row.name, row.detail)),
    dependencies: delta(previous.dependencyReview?.packages || [], current.dependencyReview?.packages || [], row => stableId(row.file, row.ecosystem, row.name, row.version)),
    limitations: ['The caller selects the baseline. Verify both reports describe versions of the intended project. Line movement is ignored; renamed files and changed evidence may appear as added/removed findings.', 'Only scores from identical methodologies are numerically comparable. An unchanged assurance score can conceal new findings; inspect evidence changes.'] };
}
