import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { redact } from './static.js';
import { stableId } from './ecosystem.js';

export const IMPORT_LIMITS = Object.freeze({ files: 8, bytes: 4 * 1024 * 1024, findings: 2000 });
const text = (value, maximum = 1000) => redact(typeof value === 'string' ? value : '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, maximum);
const severity = value => ({ error: 'high', warning: 'medium', note: 'info', informational: 'info', unknown: 'medium' }[String(value).toLowerCase()] || (['critical', 'high', 'medium', 'low', 'info'].includes(String(value).toLowerCase()) ? String(value).toLowerCase() : 'medium'));
export function relativeReportPath(value) {
  let file = text(value, 512).replaceAll('\\', '/').replace(/^\.\//, '');
  try { file = decodeURIComponent(file).replaceAll('\\', '/'); } catch { return '(external)'; }
  if (!file || file.startsWith('/') || file.includes(':') || file.split('/').some(piece => piece === '..' || piece === '') || /[\x00-\x1f\x7f]/.test(file)) return '(external)';
  return file;
}
export async function readJsonArtifact(filename) {
  const handle = await fs.open(filename, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > IMPORT_LIMITS.bytes) throw new Error('Report input must be a regular JSON file no larger than 4 MiB.');
    const buffer = Buffer.alloc(IMPORT_LIMITS.bytes + 1); let size = 0;
    while (size < buffer.length) { const read = await handle.read(buffer, size, buffer.length - size, size); if (!read.bytesRead) break; size += read.bytesRead; }
    if (size > IMPORT_LIMITS.bytes) throw new Error('Report input exceeds 4 MiB.');
    return buffer.subarray(0, size).toString('utf8');
  } finally { await handle.close(); }
}

export function validateAttachments(reports = [], baseline) {
  if (!Array.isArray(reports) || reports.length > IMPORT_LIMITS.files) throw new Error('Attach at most eight scanner reports.');
  let bytes = 0;
  for (const report of reports) {
    if (!report || typeof report.content !== 'string' || typeof report.name !== 'string' || report.name.length > 120) throw new Error('Scanner reports require a name and JSON text content.');
    bytes += Buffer.byteLength(report.content);
  }
  if (baseline !== undefined) { if (typeof baseline !== 'string') throw new Error('Baseline must be AgentGuard JSON text.'); bytes += Buffer.byteLength(baseline); }
  if (bytes > IMPORT_LIMITS.bytes) throw new Error('Scanner reports and baseline together must not exceed 4 MiB.');
}

/** Imports data only. Tool names and scan-success claims are unverified provenance. */
export function importScannerReports(inputs = []) {
  validateAttachments(inputs);
  const findings = [], runs = [], issues = [], seen = new Map(); let duplicates = 0, omitted = 0;
  const add = (run, raw) => {
    if (!raw || typeof raw.rule !== 'string' || !raw.rule) { issues.push('An imported result has no rule identifier.'); return; }
    if (findings.length >= IMPORT_LIMITS.findings) { omitted++; return; }
    const rule = text(raw.rule, 180), file = relativeReportPath(raw.file), line = Number.isSafeInteger(raw.line) && raw.line > 0 ? raw.line : 1;
    const locationKey = stableId(raw.file || '', raw.component || '');
    const fingerprint = stableId(run.scanner, rule, locationKey, line, text(raw.title), text(raw.description), raw.package?.name || '', raw.package?.version || '');
    if (seen.has(fingerprint)) {
      duplicates++; const previous = seen.get(fingerprint), levels = ['info', 'low', 'medium', 'high', 'critical'];
      if (levels.indexOf(severity(raw.severity)) > levels.indexOf(previous.severity)) previous.severity = severity(raw.severity);
      return;
    }
    const finding = { ruleId: `EXTERNAL_${stableId(run.scanner, rule)}`, title: text(raw.title) || `${run.scanner}: ${rule}`, severity: severity(raw.severity),
      category: raw.package ? 'dependencies' : 'external-scanner', source: 'external', confidence: ['high','medium','low'].includes(String(raw.confidence).toLowerCase())?String(raw.confidence).toLowerCase():'medium', file, line,
      evidence: `Imported ${run.scanner} result ${rule}; raw source and secret matches are withheld.`,
      description: text(raw.description) || 'An external scanner reported this issue. Verify its applicability and the scan target.',
      recommendation: text(raw.recommendation) || 'Review the original scanner result and validate its remediation against the current source.',
      provenance: { scanner: run.scanner, scannerVersion: run.scannerVersion, originalRuleId: rule, reportSha256: run.sha256, fingerprint, locationKey, verified: false },
      ...(raw.package ? { package: { name: text(raw.package.name, 200), version: text(raw.package.version, 100), ...(raw.package.ecosystem?{ecosystem:text(raw.package.ecosystem,40)}:{}) } } : {}) };
    seen.set(fingerprint, finding); findings.push(finding);
    run.findings++;
  };
  for (const input of inputs) {
    const run = { name: text(input.name, 120), sha256: createHash('sha256').update(input.content).digest('hex'), scanner: 'unknown', scannerVersion: null, format: 'unknown', status: 'imported', findings: 0, verified: false };
    runs.push(run);
    try {
      let data = JSON.parse(input.content);
      // Known native secret fields must never leak through a message/title either.
      const secrets = [];
      const stack = [data]; let visited = 0;
      while (stack.length) {
        const item = stack.pop(); if (++visited > 100000) throw new Error('structure limit');
        if (item && typeof item === 'object') for (const [key, value] of Object.entries(item)) {
          if (/^(?:Secret|Match|secret|matched_secret)$/i.test(key) && typeof value === 'string' && value.length >= 4) secrets.push(value);
          if (value && typeof value === 'object') stack.push(value);
        }
      }
      if (secrets.length > 2000) throw new Error('secret limit');
      if (secrets.length) data = JSON.parse(JSON.stringify(data, (_, value) => typeof value === 'string' ? redact(value, secrets) : value));
      if (data?.version === '2.1.0' && Array.isArray(data.runs)) {
        run.format = 'sarif';
        if (!data.runs.length || data.runs.length > 32) throw new Error('SARIF runs');
        const names = [];
        for (const sarif of data.runs) {
          if (!sarif?.tool?.driver?.name || sarif.results !== undefined && !Array.isArray(sarif.results)) throw new Error('SARIF results');
          run.scanner = text(sarif.tool.driver.name, 100); names.push(run.scanner); run.scannerVersion = text(sarif.tool.driver.version, 80) || null;
          if (sarif.invocations?.some(item => item.executionSuccessful === false)) { run.status = 'partial'; issues.push('An imported SARIF invocation failed.'); }
          const rules = sarif.tool.driver.rules || [];
          for (const result of sarif.results || []) {
            const location = result.locations?.[0]?.physicalLocation;
            const descriptor = Number.isSafeInteger(result.ruleIndex) ? rules[result.ruleIndex] : rules.find(rule => rule.id === result.ruleId);
            const security = Number(descriptor?.properties?.['security-severity']);
            add(run, { rule: result.ruleId || descriptor?.id, title: descriptor?.shortDescription?.text || result.message?.text,
              severity: result.properties?.severity || (security >= 9 ? 'critical' : security >= 7 ? 'high' : security >= 4 ? 'medium' : result.level || descriptor?.defaultConfiguration?.level),
              file: location?.artifactLocation?.uri || sarif.artifacts?.[location?.artifactLocation?.index]?.location?.uri, line: location?.region?.startLine, description: result.message?.text, recommendation: descriptor?.help?.text });
          }
        }
        run.scanner = [...new Set(names)].join(', ');
      } else if (Array.isArray(data?.scan_path_responses)) {
        run.scanner = 'Snyk Agent Scan'; run.format = 'snyk-agent-scan-v0.6';
        for (const scanned of data.scan_path_responses) {
          if (scanned.error) { run.status = 'partial'; issues.push('Snyk Agent Scan reported a path error or exclusion.'); }
          if (!Array.isArray(scanned.server_risks) || !Array.isArray(scanned.skill_risks)) throw new Error('Snyk results');
          for (const component of [...scanned.server_risks, ...scanned.skill_risks]) {
            if (component.error) { run.status = 'partial'; issues.push('Snyk Agent Scan reported an unassessed component.'); }
            if (!component.risk_indexes || typeof component.risk_indexes !== 'object' || Array.isArray(component.risk_indexes)) throw new Error('Snyk risks');
            for (const [rule, risk] of Object.entries(component.risk_indexes)) {
              if (!Number.isInteger(risk?.score) || risk.score < 0 || risk.score > 1000) throw new Error('Snyk score');
              add(run, { rule, component: component.name, file: scanned.path, line: risk.locations?.[0]?.start?.line,
                severity: 'medium', title: `${component.name}: ${rule}`, description: `Snyk risk indicator ${risk.score}/1000. AgentGuard assigns medium review priority; this is not a CVSS mapping.` });
            }
          }
        }
      } else if (data && !Array.isArray(data) && Object.keys(data).length && Object.values(data).every(row => row && typeof row.path === 'string' && Array.isArray(row.issues))) {
        run.scanner = 'Snyk Agent Scan'; run.format = 'snyk-agent-scan-v0.5';
        for (const scanned of Object.values(data)) {
          if (scanned.error || !Array.isArray(scanned.servers) || scanned.servers.some(server => server.error || !server.signature)) { run.status = 'partial'; issues.push('Snyk Agent Scan reported incomplete discovery or inspection.'); }
          for (const issue of scanned.issues) {
            if (/^X/.test(issue.code)) { run.status = 'partial'; issues.push('Snyk Agent Scan reported an operational failure.'); continue; }
            if (!/^[EW]\d+$/.test(issue.code)) throw new Error('Snyk issue');
            add(run, { rule: issue.code, component: JSON.stringify(issue.reference), file: scanned.path, title: issue.message, severity: issue.code.startsWith('E') ? 'high' : 'medium' });
          }
        }
      } else if (Array.isArray(data?.results) && (data.results.some(item => item.check_id) || Array.isArray(data.paths?.scanned))) {
        run.scanner = 'Semgrep'; run.format = 'semgrep-json'; run.scannerVersion = text(data.version, 80) || null;
        if (data.errors?.length || data.paths?.skipped?.length) { run.status = 'partial'; issues.push('Semgrep reported errors or skipped paths.'); }
        for (const item of data.results) add(run, { rule: item.check_id, file: item.path, line: item.start?.line, severity: item.extra?.severity, title: item.extra?.message });
      } else if (Array.isArray(data?.results) && (data.metrics || data.results.some(item => item.test_id))) {
        run.scanner = 'Bandit'; run.format = 'bandit-json';
        if (data.errors?.length) { run.status = 'partial'; issues.push('Bandit reported errors.'); }
        for (const item of data.results) add(run, { rule: item.test_id, file: item.filename, line: item.line_number, severity: item.issue_severity, confidence:item.issue_confidence, title: item.issue_text });
      } else if (Array.isArray(data?.Results) && data.SchemaVersion) {
        run.scanner = 'Trivy'; run.format = 'trivy-json';
        for (const result of data.Results) {
          for (const item of result.Vulnerabilities || []) add(run, { rule: item.VulnerabilityID, file: result.Target, severity: item.Severity, title: item.Title || item.VulnerabilityID,
            confidence:'high', package: { name: item.PkgName, version: item.InstalledVersion, ecosystem:({npm:'npm',pip:'PyPI',python:'PyPI'})[result.Type] }, recommendation: item.FixedVersion ? `Review upgrade to ${item.FixedVersion}.` : undefined });
          for (const item of [...(result.Misconfigurations || []), ...(result.Secrets || [])]) add(run, { rule: item.ID || item.RuleID, file: result.Target, line: item.StartLine || item.CauseMetadata?.StartLine, severity: item.Severity, title: item.Title });
        }
      } else if (Array.isArray(data) && data.every(item => item && typeof item.RuleID === 'string')) {
        run.scanner = 'Gitleaks'; run.format = 'gitleaks-json';
        for (const item of data) add(run, { rule: item.RuleID, file: item.File, line: item.StartLine, severity: 'high', title: item.Description || 'Potential exposed secret' });
      } else throw new Error('unsupported format');
    } catch { run.status = 'failed'; issues.push(`Report ${runs.length} is malformed, unsupported, or exceeds its structural limit. Use SARIF 2.1.0 or supported native JSON.`); }
  }
  if (omitted) issues.push('External finding output limit reached (2,000).');
  return { version: '1.0', status: !inputs.length ? 'not_requested' : issues.length ? 'partial' : 'imported', runs, findings, duplicates,
    coverage: { complete: !issues.length, omitted, issues: [...new Set(issues)].slice(0, 100) }, limitations: [
      'Imported reports are untrusted, analyst-supplied results. Their target, tool identity, completeness and freshness are not independently verified. Import success is not scanner execution success.',
      'SARIF 2.1.0 accepts tool-labelled reports including Cisco Skill Scanner and NVIDIA SkillSpector. Native JSON adapters cover Semgrep, Bandit, Trivy, Gitleaks and Snyk Agent Scan v0.5/v0.6; other native schemas are rejected.',
      'The assurance engine correlates exact component/version/advisory aliases or precise scanner-owned location mechanisms. Unverified imports cannot establish completed coverage or demonstrated exploitation.',
      'Raw source snippets and secret-match fields are omitted. Absolute locations are labelled external; use repository-relative paths for graph links.' ] };
}
