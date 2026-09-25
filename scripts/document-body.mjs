import { evaluateDocumentBody } from '../src/document-body-evaluate.js';
import { writeArtifact } from '../src/output.js';
import { fileURLToPath } from 'node:url';

try {
  const args = process.argv.slice(2);
  if (args.length && (args.length !== 2 || args[0] !== '--out' || !args[1])) throw new Error('Usage: node scripts/document-body.mjs [--out REPORT.json]');
  const report = await evaluateDocumentBody(fileURLToPath(new URL('../dataset/document-body-v1/manifest.json', import.meta.url)));
  if (args.length) await writeArtifact(args[1], JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify({ metrics: report.metrics, byFamily: report.byFamily, failures: report.results.filter(row => !row.passed).map(row => ({ id: row.id, missingRules: row.missingRules, error: row.error })) }, null, 2));
  process.exitCode = report.metrics.errors ? 2 : report.metrics.passed === report.metrics.requested ? 0 : 1;
} catch (error) { console.error(error.message); process.exitCode = 2; }
