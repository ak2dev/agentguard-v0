import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { analyzeEcosystem, buildCapabilityGraph } from '../src/ecosystem.js';
import { scanTarget } from '../src/scan.js';
import { renderHtml, renderSarif } from '../src/report.js';
import { importScannerReports, relativeReportPath, validateAttachments } from '../src/scanner-import.js';
import { compareReports, parseBaseline } from '../src/risk-diff.js';
import { validateScanInput } from '../src/web-input.js';

const attachment = data => ({ name: 'scanner.json', content: JSON.stringify(data) });
const semgrep = { version: '1', paths: { scanned: ['main.py'] }, results: [{ check_id: 'unsafe', path: 'main.py', start: { line: 4 }, extra: { severity: 'ERROR', message: 'Unsafe operation', lines: 'secret code must not be imported' } }] };
const record = (file, caps = []) => ({ file, base: path.posix.basename(file), isCode: !file.endsWith('.md'), caps: new Set(caps) });

test('nested skills own only their source and cross-skill paths retain uncertainty', () => {
  const analysis = analyzeEcosystem([record('SKILL.md'), record('main.py', ['filesystem']), record('nested/SKILL.md'), record('nested/send.py', ['network'])], [{ file: 'SKILL.md', line: 2, detail: 'allowed-tools: Bash(*)', name: 'declared-permissions' }]);
  assert.deepEqual(analysis.skills[0].files, ['SKILL.md', 'main.py']);
  assert.equal(analysis.interactions.length, 1);
  assert.equal(analysis.interactions[0].binding, 'capability_pairing');
  assert.equal(analysis.findings[0].severity, 'medium');
  assert.equal(analysis.leastPrivilege.reviews[0].status, 'broad_grant');
  assert.deepEqual(analysis.leastPrivilege.reviews[0].unobserved, ['shell']);
  assert.equal(analysis.leastPrivilege.enforced, false);
});

test('documentation alone does not prove source capabilities; excessive skills mark coverage incomplete', () => {
  const docs = analyzeEcosystem([record('a/SKILL.md', ['filesystem']), record('b/SKILL.md', ['network'])], []);
  assert.equal(docs.interactions.length, 0);
  const limited = analyzeEcosystem(Array.from({ length: 201 }, (_, i) => record(`${i}/SKILL.md`)), []);
  assert.equal(limited.coverage.complete, false);
  assert.equal(limited.coverage.omitted, 1);
});

test('native adapters normalize severity, provenance and redact secret fields', () => {
  const imported = importScannerReports([
    attachment(semgrep), attachment({ metrics: {}, errors: [], results: [{ test_id: 'B602', filename: 'main.py', line_number: 7, issue_severity: 'HIGH', issue_text: 'Shell' }] }),
    attachment({ SchemaVersion: 2, Results: [{ Target: 'package-lock.json', Vulnerabilities: [{ VulnerabilityID: 'CVE-fixture', PkgName: 'fixture', InstalledVersion: '1.0.0', Severity: 'CRITICAL' }] }] }),
    attachment([{ RuleID: 'token', File: 'main.py', StartLine: 1, Secret: 'arbitrary-sensitive-value', Match: 'token=arbitrary-sensitive-value', Description: 'token arbitrary-sensitive-value' }])
  ]);
  assert.equal(imported.findings.length, 4);
  assert.equal(imported.findings[2].severity, 'critical');
  assert.equal(imported.findings[2].package.name, 'fixture');
  assert.equal(imported.findings[0].provenance.scanner, 'Semgrep');
  assert.equal(imported.coverage.complete, true);
  assert.doesNotMatch(JSON.stringify(imported), /arbitrary-sensitive-value|secret code must not be imported/);
});

test('SARIF accepts Cisco and NVIDIA exports and retains failure state', () => {
  for (const scanner of ['Cisco Skill Scanner', 'NVIDIA SkillSpector']) {
    const imported = importScannerReports([attachment({ version: '2.1.0', runs: [{ tool: { driver: { name: scanner, rules: [{ id: 'rule', properties: { 'security-severity': '9.8' } }] } }, invocations: [{ executionSuccessful: false }], results: [{ ruleIndex: 0, level: 'error', message: { text: '<script>hostile</script>' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'SKILL.md' }, region: { startLine: 2 } } }] }] }] })]);
    assert.equal(imported.findings[0].provenance.scanner, scanner);
    assert.equal(imported.findings[0].severity, 'critical');
    assert.equal(imported.coverage.complete, false);
  }
});

test('Snyk v0.5 and v0.6 imports retain risks and operational failures', () => {
  const older = importScannerReports([attachment({ 'mcp.json': { path: 'mcp.json', servers: [{ signature: {} }], issues: [{ code: 'E001', message: 'Injection', reference: [0, 0] }, { code: 'X007' }] } })]);
  assert.equal(older.findings.length, 1); assert.equal(older.findings[0].severity, 'high'); assert.equal(older.coverage.complete, false);
  const current = importScannerReports([attachment({ scan_path_responses: [{ path: 'mcp.json', server_risks: [{ name: 'server', risk_indexes: { injection: { score: 0 }, shadowing: { score: 1000 } } }], skill_risks: [] }] })]);
  assert.equal(current.findings.length, 2); assert.equal(current.coverage.complete, true);
  assert.match(current.findings[0].description, /not a CVSS/);
});

test('deduplication preserves strongest severity, distinct absolute files and distinct scanners', () => {
  const high = structuredClone(semgrep); high.results[0].extra.severity = 'CRITICAL';
  const imported = importScannerReports([attachment(semgrep), attachment(high)]);
  assert.equal(imported.findings.length, 1); assert.equal(imported.duplicates, 1); assert.equal(imported.findings[0].severity, 'critical');
  const data = structuredClone(semgrep); data.results = ['/a.py', '/b.py'].map(file => ({ ...data.results[0], path: file }));
  assert.equal(importScannerReports([attachment(data)]).findings.length, 2);
  assert.equal(relativeReportPath('file:///etc/passwd'), '(external)');
  assert.equal(relativeReportPath('%2e%2e/secret'), '(external)');
  assert.equal(relativeReportPath('src%5c..%5csecret'), '(external)');
  assert.equal(relativeReportPath('src/a.py'), 'src/a.py');
});

test('unsupported, malformed and truncated imports cannot masquerade as a completed clean scan', () => {
  for (const content of ['{bad', '{}', '{"results": [{}]}']) assert.equal(importScannerReports([{ name: 'bad.json', content }]).coverage.complete, false);
  const data = structuredClone(semgrep); data.errors = [{}];
  assert.equal(importScannerReports([attachment(data)]).status, 'partial');
  assert.throws(() => validateAttachments(Array(9).fill(attachment(semgrep))), /eight/);
  assert.throws(() => validateAttachments([{ name: 'large', content: 'x'.repeat(4194305) }]), /4 MiB/);
});

test('web attachments are explicit, bounded, validated and cannot enable runtime', () => {
  const input = { kind: 'text', content: '# Skill', externalReports: [attachment(semgrep)] };
  assert.equal(validateScanInput(input).externalReports.length, 1);
  assert.throws(() => validateScanInput({ ...input, mcpProbe: true }), /unsupported/);
  assert.throws(() => validateScanInput({ ...input, baseline: '{}' }), /Baseline/);
  assert.throws(() => parseBaseline('{"tool":{"name":"AgentGuard"}}'), /Baseline/);
});

test('scan integrates imports, graph, baseline and isolated-worker ecosystem with escaped exports', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-ecosystem-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, 'SKILL.md'), '---\nname: demo\nallowed-tools: Bash(*)\n---\n# Read documents\n');
  await fs.writeFile(path.join(root, 'main.py'), 'print("hello")\n');
  const baseline = await scanTarget(root, { isolatedStatic: true });
  const hostile = structuredClone(semgrep); hostile.results[0].extra.message = '</script><script>alert(1)</script>';
  const current = await scanTarget(root, { isolatedStatic: true, externalReports: [attachment(hostile)], baseline: JSON.stringify(baseline) });
  assert.equal(current.ecosystem.skills.length, 1);
  assert.ok(current.capabilityGraph.nodes.some(node => node.kind === 'skill'));
  assert.ok(current.capabilityGraph.edges.some(edge => edge.relation === 'reported-at'));
  assert.equal(current.riskDiff.findings.added.length, 1);
  assert.equal(current.riskDiff.comparable, false);
  const html = renderHtml(current);
  assert.match(html, /graph-diagram/); assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  const sarif = renderSarif(current);
  assert.equal(sarif.runs[0].results.find(row => row.properties.source === 'external').properties.provenance.scanner, 'Semgrep');
  assert.deepEqual(sarif.runs[0].properties.capabilityGraph, current.capabilityGraph);
  assert.equal(current.capabilityGraph.nodes.find(node => node.label === 'main.py').kind, 'source');
  const discovered = structuredClone(current);
  discovered.dynamic.mcpDiscovery = { status: 'completed', protocolVersion: '2025-06-18', tools: [{ name: '<unsafe-tool>' }] };
  assert.match(renderHtml(discovered), /MCP tool discovery: completed/);
  assert.doesNotMatch(renderHtml(discovered), /<unsafe-tool>/);
  const failed = await scanTarget(root, { externalReports: [{ name: 'bad', content: '{}' }] });
  assert.equal(failed.assessmentCoverage.gates.scannerImports, false); assert.equal(failed.summary.coverageComplete, false);
});

test('diff ignores line movement, preserves multiplicity and reports severity and inventory changes', () => {
  const f = { ruleId: 'R', file: 'main.py', title: 'Finding', evidence: 'evidence', severity: 'low', source: 'static', line: 1 };
  const before = { tool: { name: 'AgentGuard' }, schemaVersion: '1.1', metadata: {}, findings: [f, f], summary: { score: 4 }, assessmentCoverage: { complete: true }, manifest: { scanner: { sourceSha256: 'same' } }, capabilities: [{ name: 'filesystem' }] };
  const after = structuredClone(before); after.findings = [{ ...f, severity: 'high', line: 100 }]; after.summary.score = 60; after.capabilities.push({ name: 'network' });
  const diff = compareReports(before, after);
  assert.equal(diff.comparable, true); assert.equal(diff.findings.changed.length, 1); assert.equal(diff.findings.removed.length, 1); assert.equal(diff.findings.added.length, 0); assert.equal(diff.capabilities.added[0].name, 'network');
  after.assessmentCoverage.complete = false;
  assert.equal(compareReports(before, after).comparable, false);
});

test('graph bounds preserve valid references and report omitted work', () => {
  const graph = buildCapabilityGraph({ manifest: { files: Array.from({ length: 12001 }, (_, i) => ({ file: `${i}.py` })) } });
  assert.equal(graph.nodes.length, 12000); assert.equal(graph.coverage.complete, false);
  const ids = new Set(graph.nodes.map(node => node.id)); assert.ok(graph.edges.every(edge => ids.has(edge.from) && ids.has(edge.to)));
});
