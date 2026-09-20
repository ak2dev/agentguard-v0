export const WEIGHTS = Object.freeze({ info: 0, low: 4, medium: 12, high: 28, critical: 45 });
export const highestFindingSeverity = findings => ['critical', 'high', 'medium', 'low', 'info'].find(severity => findings?.some(finding => finding.severity === severity)) || 'none';

// These are scanner-owned semantic pairs, not model-supplied grouping instructions.
// Broader correlations (for example, credential access versus exfiltration) need
// data-flow proof and deliberately remain separate contributions.
const AI_STATIC_RULES = new Map([
  ['credential-access', { category: 'credentials', rules: new Set(['CREDENTIAL_PATH', 'CREDENTIAL_ENV', 'ENV_BULK_ACCESS']) }],
  ['prompt-injection', { category: 'prompt-injection', rules: new Set(['PROMPT_OVERRIDE', 'PROMPT_CONCEALMENT', 'PROMPT_EXFILTRATION', 'PROMPT_ROLE_SPOOF']) }],
  ['command-injection', { category: 'execution', rules: new Set(['SHELL_DYNAMIC_INPUT']) }],
  ['insecure-network', { category: 'network', rules: new Set(['NETWORK_PLAINTEXT']) }],
  ['excessive-permission', { category: 'permissions', rules: new Set(['PERMISSION_BROAD', 'MCP_EXCESSIVE_PERMISSIONS', 'MCP_HOST_MOUNT', 'CONTAINER_HOST_PRIVILEGES']) }],
  ['dependency-risk', { category: 'dependencies', rules: new Set(['MCP_UNPINNED_LAUNCHER', 'DEPENDENCY_INSTALL_HOOK', 'DEPENDENCY_REMOTE_SOURCE', 'DEPENDENCY_EXTRA_INDEX', 'CONTAINER_REMOTE_ADD']) }],
  ['obfuscation', { category: 'obfuscation', rules: new Set(['OBFUSCATED_EXECUTION']) }],
]);

function sourceRange(finding) {
  const end = finding.endLine ?? finding.line;
  if (typeof finding.file !== 'string' || !finding.file || !Number.isSafeInteger(finding.line) || finding.line < 1 || !Number.isSafeInteger(end) || end < finding.line || end - finding.line > 100) return null;
  return [finding.line, end];
}

/** Findings sharing a rule contribute once; corroborated AI evidence can share an existing static rule. */
export function scoreFindings(findings, { complete = true, dynamicStatus = 'not_run' } = {}) {
  const grouped = new Map();
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const staticByFile = new Map();
  for (const finding of findings) if (finding.source === 'static' && sourceRange(finding)) {
    if (!staticByFile.has(finding.file)) staticByFile.set(finding.file, []);
    staticByFile.get(finding.file).push(finding);
  }
  const corroboratedStatic = finding => {
    if (finding.source !== 'ai') return null;
    const mapping = AI_STATIC_RULES.get(finding.category), range = sourceRange(finding);
    if (!mapping || !range) return null;
    const candidates = new Map();
    for (const candidate of staticByFile.get(finding.file) || []) {
      if (candidate.category !== mapping.category || !mapping.rules.has(candidate.ruleId)) continue;
      const other = sourceRange(candidate);
      if (range[0] <= other[1] && other[0] <= range[1]) candidates.set(candidate.ruleId, candidate);
    }
    // A range touching multiple distinct rules is ambiguous. Do not guess which
    // issue the model meant, or combine those independent static contributions.
    return candidates.size === 1 ? candidates.values().next().value : null;
  };
  for (const finding of findings) {
    if (!Object.hasOwn(WEIGHTS, finding.severity)) throw new Error(`Unknown severity: ${finding.severity}`);
    counts[finding.severity]++;
    const correlated = corroboratedStatic(finding), representative = correlated || finding;
    const key = `${finding.source === 'ai' && !correlated ? 'ai' : 'rule'}:${representative.ruleId}`;
    if (!grouped.has(key)) grouped.set(key, { ruleId: representative.ruleId, ruleIds: [], title: representative.title, points: 0, occurrences: 0, sources: [], correlatedAiFindings: 0 });
    const row = grouped.get(key);
    const compositionWeight = finding.source === 'static' && ['CROSS_TOOL_DATA_EGRESS', 'SAME_TOOL_DATA_EGRESS', 'PROJECT_DATA_NETWORK'].includes(finding.ruleId) && finding.severity === 'medium' ? 30 : 0;
    row.points = Math.max(row.points, WEIGHTS[finding.severity], compositionWeight);
    row.occurrences++;
    if (!row.ruleIds.includes(finding.ruleId)) row.ruleIds.push(finding.ruleId);
    if (!row.sources.includes(finding.source)) row.sources.push(finding.source);
    if (correlated) row.correlatedAiFindings++;
  }
  const credentialLocations = new Set(findings.filter(f => f.source === 'static' && f.ruleId === 'CREDENTIAL_PATH' && sourceRange(f)).map(f => `${f.file}:${f.line}`));
  const credentialRow = grouped.get('rule:CREDENTIAL_PATH');
  if (credentialRow && credentialLocations.size > 1) {
    credentialRow.breadthPoints = Math.min(12, 4 * (credentialLocations.size - 1));
    credentialRow.points += credentialRow.breadthPoints;
  }
  const contributions = [...grouped.values()].map(row => ({ ...row, ruleIds: row.ruleIds.sort(), sources: row.sources.sort() })).sort((a, b) => b.points - a.points || a.ruleId.localeCompare(b.ruleId));
  const rawScore = contributions.reduce((sum, row) => sum + row.points, 0);
  const isolatedRules = new Set(['PERMISSION_BROAD', 'CREDENTIAL_PATH']);
  const severityFloor = counts.critical ? 80 : findings.some(finding => finding.severity === 'high' && !isolatedRules.has(finding.ruleId)) ? 60 : counts.high ? 30 : 0;
  const score = Math.min(100, Math.max(rawScore, severityFloor));
  const risk = !complete && score < 30 ? 'Unassessed' : score === 0 ? 'No known patterns matched' : score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';
  // Absence of a detected pattern is not a proof of trustworthiness.
  const recommendation = score >= 60 ? 'Do Not Install' : 'Review Before Installation';
  const recommendationReason = score >= 60
    ? 'Resolve the high-risk findings and verify the implementation before installation.'
    : !complete
      ? 'Analysis coverage is incomplete. Review excluded files and unresolved scan errors.'
      : score >= 30
        ? 'Review the findings and reduce access to the permissions needed for the declared purpose.'
        : 'No high-priority pattern was established by the supported checks. Unrecognized behavior, dynamic construction and prompt paraphrases may remain; this is not a safety assessment.';
  return {
    score, risk, recommendation, recommendationReason, counts,
    highestFindingSeverity: Object.keys(counts).find(severity => counts[severity] > 0) || 'none',
    totalFindings: findings.length, rawScore, severityFloor, contributions,
    coverageComplete: complete, assessmentStatus: complete ? 'complete' : 'incomplete', dynamicStatus,
    scoringVersion: '1.3',
    formula: 'Sum maximum severity weight per rule (info 0, low 4, medium 12, high 28, critical 45); Medium data/network composition rules contribute 30. Credential references add 4 per additional source location, capped at 12 breadth points. An AI finding shares a static contribution only for a scanner-owned category/rule pairing with unambiguous overlapping source ranges. Other AI findings remain grouped by their AI rule. Critical findings set an 80 floor. High findings set a 60 floor except isolated credential-path and broad-permission declarations, which set 30. Cap at 100. Zero with complete supported checks means No known patterns matched; incomplete checks below 30 are Unassessed. These are uncalibrated review priorities, not probabilities or proof of data flow.'
  };
}
