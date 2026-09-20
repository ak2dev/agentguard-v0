import { Worker } from 'node:worker_threads';
import path from 'node:path';

function incomplete(root, reason) {
  return { metadata: { name: path.basename(root), purpose: '', purposeSource: '' }, findings: [], capabilities: [], permissions: [], endpoints: [], dependencies: [],
    coverage: { complete: false, filesScanned: 0, filesSkipped: 1, bytesScanned: 0, excludedDirectories: 0, skipped: [{ file: '(analysis)', reason }] },
    composition: { version: '1.0', status: 'not_analyzed', servers: [], findings: [], coverage: { complete: false }, limitations: [reason] }, limitations: [reason] };
}

/** Parent owns acquisition/cleanup; only static CPU work runs in this killable worker. */
export async function analyzeWithDeadline(root, options = {}) {
  const timeoutMs = options.maxAnalysisMs ?? 30000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600000) throw new TypeError('Analysis deadline must be 1–600000 milliseconds.');
  const allowed = ['purpose', 'maxFiles', 'maxFileBytes', 'maxTotalBytes', 'maxAnalysisMs', 'compositionPolicy'];
  const config = Object.fromEntries(allowed.filter(key => options[key] !== undefined).map(key => [key, options[key]]));
  let worker, timer, abort;
  try {
    const result = await new Promise(resolve => {
      let settled = false;
      const finish = value => { if (!settled) { settled = true; resolve(value); } };
      abort = () => finish({ reason: 'Static analysis was cancelled; no complete assessment is available.' });
      if (options.signal?.aborted) { abort(); return; }
      timer = setTimeout(() => finish({ reason: 'Static analysis reached its hard processing deadline; remaining content was not assessed.' }), timeoutMs);
      options.signal?.addEventListener('abort', abort, { once: true });
      worker = new Worker(new URL('./analysis-worker.js', import.meta.url), {
        workerData: { root, options: config, includeAiSources: typeof options.onSourceRecords === 'function' },
        resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32, stackSizeMb: 4 }, stdout: true, stderr: true
      });
      worker.stdout.resume(); worker.stderr.resume();
      worker.on('message', message => finish(message?.type === 'result' && message.analysis ? message : { reason: 'Static analysis failed inside its restricted worker; coverage is incomplete.' }));
      worker.once('error', () => finish({ reason: 'Static analysis exceeded a worker limit or failed; coverage is incomplete.' }));
      worker.once('exit', () => finish({ reason: 'Static analysis stopped before returning an assessment; coverage is incomplete.' }));
    });
    if (result.reason) return incomplete(root, result.reason);
    if (options.onSourceRecords) await options.onSourceRecords(result.sources);
    if (options.onDependencyRecords) await options.onDependencyRecords(result.dependencyRecords);
    return result.analysis;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', abort);
    if (worker) await worker.terminate();
  }
}
