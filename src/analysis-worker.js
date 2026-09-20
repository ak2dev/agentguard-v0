import { parentPort, workerData } from 'node:worker_threads';
import { analyzeProject } from './static.js';

try {
  const sources = [], dependencyRecords = [];
  const analysis = await analyzeProject(workerData.root, {
    ...workerData.options,
    onSourceRecords: workerData.includeAiSources ? records => { sources.push(...records); } : undefined,
    onDependencyRecords: records => { dependencyRecords.push(...records); }
  });
  parentPort.postMessage({ type: 'result', analysis, sources, dependencyRecords });
} catch {
  // Source, credentials and arbitrary parser exceptions never become diagnostics.
  parentPort.postMessage({ type: 'error' });
} finally { parentPort.close(); }
