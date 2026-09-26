import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { scanTarget } from '../src/scan.js';
import { securityProbes, securityControls } from '../test/fixtures/security-probes.js';
const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-probe-evaluation-'));
const cases = [];
try {
  for (const probe of [...securityProbes, ...securityControls]) {
    const directory = path.join(root, probe.id); await fs.mkdir(directory);
    for (const [file, text] of Object.entries(probe.files)) { await fs.mkdir(path.dirname(path.join(directory, file)), { recursive: true }); await fs.writeFile(path.join(directory, file), text); }
    const report = await scanTarget(directory);
    const rules = [...new Set(report.findings.map(f => f.ruleId))];
    const detected = probe.rule ? rules.includes(probe.rule) : null;
    const coverageHonest = !probe.partial || report.summary.coverageComplete === false;
    const scoreCorrect = !probe.minimumScore || ['medium','high','critical'].indexOf(report.summary.highestFindingSeverity) >= (probe.minimumScore>=60?1:0);
    const benign = securityControls.includes(probe);
    cases.push({ id: probe.id, family: probe.family || 'benign-control', sourceSha256: createHash('sha256').update(JSON.stringify(probe.files)).digest('hex'), scannerSha256: report.manifest.scanner.sourceSha256, expectedRule: probe.rule ?? null, detected, expectedPartial: !!probe.partial, coverageComplete: report.summary.coverageComplete, score: report.summary.score, risk: report.summary.risk, highestFindingSeverity:report.summary.highestFindingSeverity, scoringVersion:report.summary.scoringVersion, rules, passed: benign ? report.summary.highestFindingSeverity === 'none' && report.summary.coverageComplete : detected !== false && coverageHonest && scoreCorrect && report.summary.risk !== 'Low' });
  }
} finally { await fs.rm(root, { recursive: true, force: true }); }
const result = { generatedAt: new Date().toISOString(), description: 'Developer-authored reconstructions of 16 composition and nine static review probes, plus six benign controls. Developed with the fixes; not a blinded holdout or real-world accuracy estimate. Honest abstention is reported separately from detection.', totals: { cases: cases.length, passed: cases.filter(c => c.passed).length, expectedDetections: cases.filter(c => c.expectedRule).length, detections: cases.filter(c => c.detected).length, partial: cases.filter(c => !c.coverageComplete).length, benignFalsePositives: cases.filter(c => c.family === 'benign-control' && c.highestFindingSeverity !== 'none').length }, cases };
const output = path.resolve(process.argv[2] || 'reports/security-probes.json');
await fs.mkdir(path.dirname(output), { recursive: true }); await fs.writeFile(output, JSON.stringify(result, null, 2) + '\n');
console.log(JSON.stringify(result.totals));
if (result.totals.passed !== cases.length) process.exitCode = 1;
