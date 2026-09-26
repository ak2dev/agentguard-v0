import fs from 'node:fs/promises';
import path from 'node:path';
import { parentPort, workerData } from 'node:worker_threads';
import { scanTarget } from './scan.js';
import { redact } from './static.js';
import { acquisitionErrorCode } from './acquire-errors.js';
import { WEB_SCAN_LIMITS, WEB_UPLOAD_LIMITS } from './scan-limits.js';
import { validateFileBundle } from './web-input.js';

const { input, jobDir } = workerData;
let stage = 'acquiring';
function progress(value) {
  stage = value;
  parentPort.postMessage({ type: 'stage', stage });
}
try {
  if (input.aiReview !== undefined && typeof input.aiReview !== 'boolean') throw new TypeError('Invalid AI opt-in.');
  if (input.dependencyReview !== undefined && typeof input.dependencyReview !== 'boolean') throw new TypeError('Invalid dependency review opt-in.');
  progress('acquiring');
  let target;
  if (input.kind === 'github') target = input.url;
  else if (input.kind === 'files') {
    // Validate again at the writer boundary; only regular files in a fresh private root.
    const bundle = validateFileBundle(input);
    target = path.join(jobDir, 'source');
    await fs.mkdir(target, { mode: 0o700 });
    for (const file of bundle.files) {
      const destination = path.resolve(target, ...file.path.split('/'));
      const relative = path.relative(target, destination);
      if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error('Invalid upload path');
      await fs.mkdir(path.dirname(destination), { recursive: true, mode: 0o700 });
      await fs.writeFile(destination, Buffer.from(file.contentBase64, 'base64'), { flag: 'wx', mode: 0o600 });
    }
    input.files = undefined;
  }
  else {
    // The HTTP layer validates uploads; this boundary independently rejects filesystem paths.
    if (!['text', 'file'].includes(input.kind) || typeof input.filename !== 'string' || !input.filename || input.filename !== path.basename(input.filename) || /[\\/:\x00-\x1f]/.test(input.filename) || /^[. ]+$/.test(input.filename) || /[. ]$/.test(input.filename) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(input.filename)) throw new Error('Invalid filename');
    if (typeof input.content !== 'string' || Buffer.byteLength(input.content, 'utf8') > WEB_UPLOAD_LIMITS.maxFileBytes) throw new Error('Invalid content');
    target = path.join(jobDir, input.filename);
    await fs.writeFile(target, input.content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  }
  const report = await scanTarget(target, {
    ref: input.ref, purpose: input.purpose, acquireRoot: jobDir, onProgress: progress,
    externalReports: input.externalReports, baseline: input.baseline,
    dynamic: false, aiReview: input.aiReview === true, dependencyReview: input.dependencyReview === true, maxFiles: WEB_SCAN_LIMITS.maxFiles,
    maxFileBytes: WEB_SCAN_LIMITS.maxFileBytes, maxTotalBytes: WEB_SCAN_LIMITS.maxTotalBytes
  });
  progress('reporting');
  if (input.kind === 'github') {
    if (/^agentguard-acquire-/.test(report.metadata.name) || report.metadata.name === path.basename(jobDir)) {
      report.metadata.name = redact(new URL(input.url).pathname.split('/').filter(Boolean).at(-1).replace(/\.git$/, ''));
    }
  } else {
    report.target = redact(input.filename);
    report.acquisition = { kind: ['file', 'files'].includes(input.kind) ? 'upload' : 'text', ref: null };
    if (report.metadata.name === path.basename(jobDir) || input.kind === 'files' && report.metadata.name === 'source') report.metadata.name = redact(input.filename);
  }
  if (Buffer.byteLength(JSON.stringify(report), 'utf8') > 4 * 1024 * 1024) {
    parentPort.postMessage({ type: 'error', code: 'report_limit' });
  } else parentPort.postMessage({ type: 'result', report });
} catch (error) {
  parentPort.postMessage({ type: 'error', code: stage === 'acquiring' && input.kind === 'github' ? acquisitionErrorCode(error) : 'scan' });
} finally {
  parentPort.close();
}
