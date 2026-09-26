// Trusted adapter process. JSON on stdin is data; never load target configuration as code.
import fs from 'node:fs';
import { scanTarget } from '../src/scan.js';
import { importScannerReports } from '../src/scanner-import.js';
import { runDynamic } from '../src/dynamic.js';
import { getAiConfig } from '../src/ai-review.js';
import { scoreCoreReport } from '../src/scoring-adapters.js';

const chunks = []; let bytes = 0;
for await (const chunk of process.stdin) {
  bytes += chunk.length;
  if (bytes > 5 * 1024 * 1024) throw new Error('Bridge request limit');
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
let result;
  if (input.mode === 'score') result = scoreCoreReport(input.report, input.assurance);
else if (input.mode === 'import') result = importScannerReports([{ name: 'adapter.json', content: input.content }]);
else if (input.mode === 'static') result = await scanTarget(input.root, { isolatedStatic: true, maxAnalysisMs: 60000 });
else if (input.mode === 'inventory') {
  const report = await scanTarget(input.root, { isolatedStatic: true, maxAnalysisMs: 60000 });
  result = report.dependencyReview;
  const scanner = report.manifest.scanner;
  result.scanner_identity = {version:scanner.version, sourceSha256:scanner.sourceSha256, dependencyLockSha256:scanner.dependencyLockSha256};
  if (!report.coverage.complete) {
    // Omitted/binary/unparsed files cannot silently yield a complete dependency inventory.
    result.coverage.inventoryComplete = false;
    result.coverage.issues.push(...report.coverage.issues.slice(0, 50));
  }
}
else if (input.mode === 'advisory') {
  const report = await scanTarget(input.root, { isolatedStatic: true, maxAnalysisMs: 60000,
    aiReview: true, aiConfig: getAiConfig(input.providerEnvironment || {}) });
  result = { ai: report.ai, manifest: report.manifest };
}
else if (input.mode === 'dynamic') result = await runDynamic(input.root, {
  entry: input.entry, mcpProbe: input.mcpProbe === true, sandboxIsolation: 'gvisor', timeoutSeconds: 15
});
else throw new Error('Unsupported bridge mode');
fs.writeSync(1, JSON.stringify(result));
