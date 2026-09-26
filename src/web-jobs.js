import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { redact } from './static.js';
import { ACQUISITION_ERRORS } from './acquire-errors.js';
import { WEB_SCAN_LIMITS } from './scan-limits.js';
import { aiDiagnostic } from './ai-diagnostics.js';
import { validateAttachments } from './scanner-import.js';

const STAGES = new Set(['acquiring', 'analyzing', 'reviewing', 'reporting']);
const ERRORS = Object.freeze({
  ...ACQUISITION_ERRORS,
  timeout: 'The scan exceeded its time limit. Try a smaller project.',
  scan: 'The scan could not be completed. Check the submitted file or try a smaller project.',
  worker: 'The scan stopped before it could finish. Try a smaller project.',
  report_limit: 'This project produced more report data than the web scanner allows. Scan a smaller project or use the local command-line scanner.'
});
function bounded(value, name, max) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new TypeError(`${name} must be a positive integer no larger than ${max}.`);
  return value;
}
function failure(message, statusCode) { return Object.assign(new Error(message), { statusCode }); }
function snapshot(job) {
  const result = { id: job.id, status: job.status, stage: job.stage, createdAt: job.createdAt, updatedAt: job.updatedAt, expiresAt: job.expiresAt, label: job.label, aiReview: job.aiReview, dependencyReview: job.dependencyReview };
  if (job.summary) result.summary = { ...job.summary };
  if (job.error) { result.error = job.error; result.errorCode = job.errorCode; }
  return result;
}

/** In-memory, session-owned static scan queue. Submitted source is never executed. */
export async function createJobManager({ concurrency = 2, maxQueued = 8, maxInputBytes = 512 * 1024 * 1024, timeoutMs = WEB_SCAN_LIMITS.timeoutMs, aiTimeoutMs = WEB_SCAN_LIMITS.aiTimeoutMs, retentionMs = 3600000, maxJobs = 100, tempParent = os.tmpdir(), workerUrl = new URL('./web-worker.js', import.meta.url) } = {}) {
  bounded(concurrency, 'concurrency', 16);
  bounded(maxQueued, 'maxQueued', 100);
  bounded(timeoutMs, 'timeoutMs', 600000);
  bounded(aiTimeoutMs, 'aiTimeoutMs', 600000);
  bounded(retentionMs, 'retentionMs', 86400000);
  bounded(maxJobs, 'maxJobs', 1000);
  bounded(maxInputBytes, 'maxInputBytes', 512 * 1024 * 1024);
  const root = await fs.mkdtemp(path.join(path.resolve(tempParent), 'agentguard-web-'));
  await fs.chmod(root, 0o700);
  const jobs = new Map();
  const waiting = [];
  const runningTasks = new Set();
  let active = 0, inputBytes = 0, closed = false, closePromise;
  function releaseInput(job) { inputBytes -= job.inputBytes; job.inputBytes = 0; }

  function owned(owner, id) {
    const job = jobs.get(id);
    if (!job || job.owner !== owner) return null;
    if (['completed', 'failed'].includes(job.status) && Date.parse(job.expiresAt) <= Date.now()) {
      jobs.delete(id);
      return null;
    }
    return job;
  }
  function prune() {
    for (const job of jobs.values()) owned(job.owner, job.id);
  }
  const sweep = setInterval(prune, Math.max(10, Math.min(retentionMs, 60000)));
  sweep.unref();

  async function cleanDirectory(directory) {
    // Both directories are generated here; never accept a caller-controlled cleanup path.
    if (path.dirname(directory) !== root) throw new Error('Invalid scan cleanup directory.');
    await fs.rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 30 });
  }
  function pump() {
    while (!closed && active < concurrency && waiting.length) {
      const job = waiting.shift();
      if (job.removed) continue;
      active++;
      job.status = 'running';
      job.stage = 'acquiring';
      job.updatedAt = new Date().toISOString();
      job.running = run(job);
      runningTasks.add(job.running);
      job.running.then(() => runningTasks.delete(job.running), () => runningTasks.delete(job.running));
    }
  }
  async function run(job) {
    let outcome, timer, worker;
    try {
      await fs.mkdir(job.directory, { mode: 0o700 });
      if (job.removed || closed) return;
      outcome = await new Promise(resolve => {
        let settled = false;
        const finish = result => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(result);
        };
        job.cancel = () => finish({ error: 'worker' });
        timer = setTimeout(() => finish({ error: 'timeout' }), job.aiReview ? aiTimeoutMs : timeoutMs);
        try {
          worker = new Worker(workerUrl, {
            workerData: { input: job.input, jobDir: job.directory },
            resourceLimits: { maxOldGenerationSizeMb: WEB_SCAN_LIMITS.workerHeapMb, maxYoungGenerationSizeMb: 32, stackSizeMb: 4 },
            // Target text must never be printed by the scanner into the hosting terminal.
            stdout: true, stderr: true
          });
          job.input = undefined;
          worker.stdout.resume();
          worker.stderr.resume();
          worker.on('message', message => {
            if (settled || !message || typeof message !== 'object') return;
            if (message.type === 'stage' && STAGES.has(message.stage)) {
              job.stage = message.stage;
              job.updatedAt = new Date().toISOString();
            } else if (message.type === 'result' && message.report?.summary) {
              finish({ report: message.report });
            } else if (message.type === 'error') {
              finish({ error: Object.hasOwn(ERRORS, message.code) ? message.code : 'scan' });
            }
          });
          worker.once('error', () => finish({ error: 'worker' }));
          worker.once('exit', () => finish({ error: 'worker' }));
        } catch { finish({ error: 'worker' }); }
      });
    } catch { outcome = { error: 'scan' }; }
    finally {
      clearTimeout(timer);
      job.cancel = undefined;
      job.input = undefined;
      if (worker) await worker.terminate().catch(() => {});
      releaseInput(job);
      try { await cleanDirectory(job.directory); }
      catch { outcome = { error: 'scan' }; }
      if (!job.removed && !closed) {
        const now = Date.now();
        job.updatedAt = new Date(now).toISOString();
        job.expiresAt = new Date(now + retentionMs).toISOString();
        if (outcome?.report) {
          const { score, risk, totalFindings, coverageComplete, aiStatus, band, scoreDirection, scoringVersion, highestFindingSeverity, scanCoverage } = outcome.report.summary;
          job.report = outcome.report;
          job.summary = { score, risk, band, scoreDirection, scoringVersion, highestFindingSeverity, scanCoverage, totalFindings, coverageComplete, aiStatus: aiStatus || 'not_requested', dependencyStatus: outcome.report.dependencyReview?.status || 'not_requested' };
          const diagnostic = aiDiagnostic(outcome.report.ai?.errorCode);
          if (diagnostic && ['failed', 'unavailable', 'partial'].includes(job.summary.aiStatus)) {
            job.summary.aiErrorCode = outcome.report.ai.errorCode;
            job.summary.aiDiagnostic = diagnostic;
          }
          job.status = job.stage = 'completed';
        } else {
          job.status = job.stage = 'failed';
          job.errorCode = Object.hasOwn(ERRORS, outcome?.error) ? outcome.error : 'scan';
          job.error = ERRORS[job.errorCode];
        }
      }
      active--;
      pump();
    }
  }

  return {
    submit(owner, input) {
      if (closed) throw failure('The scan service is shutting down.', 503);
      if (typeof owner !== 'string' || !owner) throw new TypeError('A private session is required.');
      prune();
      if (jobs.size >= maxJobs || (active >= concurrency && waiting.length >= maxQueued)) throw failure('The scan queue is full. Try again shortly or remove an old report.', 429);
      // Select fields explicitly so clients cannot enable runtime scans or change server limits.
      const copied = input.kind === 'github'
        ? { kind: 'github', url: input.url, ref: input.ref, purpose: input.purpose }
        : input.kind === 'files'
        ? { kind: 'files', filename: input.filename, files: input.files.map(file => ({ path: file.path, contentBase64: file.contentBase64 })), purpose: input.purpose }
        : { kind: input.kind, filename: input.filename, content: input.content, purpose: input.purpose };
      if (input.aiReview !== undefined && typeof input.aiReview !== 'boolean') throw new TypeError('AI Review requires an explicit boolean opt-in.');
      copied.aiReview = input.aiReview === true;
      if (input.dependencyReview !== undefined && typeof input.dependencyReview !== 'boolean') throw new TypeError('Dependency review requires an explicit boolean opt-in.');
      copied.dependencyReview = input.dependencyReview === true;
      validateAttachments(input.externalReports, input.baseline);
      if (input.externalReports !== undefined) copied.externalReports = input.externalReports.map(report => ({ name: report.name, content: report.content }));
      if (input.baseline !== undefined) copied.baseline = input.baseline;
      // Count encoded bytes without allocating another whole-request JSON string.
      const bytes = Buffer.byteLength(copied.content || '') + Buffer.byteLength(copied.baseline || '')
        + (copied.files || []).reduce((sum, file) => sum + Buffer.byteLength(file.path) + Buffer.byteLength(file.contentBase64), 0)
        + (copied.externalReports || []).reduce((sum, report) => sum + Buffer.byteLength(report.content), 0);
      if (inputBytes + bytes > maxInputBytes) throw failure('The scan queue has reached its upload memory budget. Retry after another scan finishes.', 429);
      inputBytes += bytes;
      const id = randomUUID(), now = Date.now();
      const job = {
        inputBytes: bytes,
        id, owner, input: copied, label: redact(input.kind === 'github' ? input.url : input.filename),
        status: 'queued', stage: 'queued', aiReview: copied.aiReview, dependencyReview: copied.dependencyReview, createdAt: new Date(now).toISOString(), updatedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + retentionMs + (copied.aiReview ? aiTimeoutMs : timeoutMs)).toISOString(), directory: path.join(root, id), removed: false
      };
      jobs.set(id, job);
      waiting.push(job);
      pump();
      return snapshot(job);
    },
    list(owner) {
      prune();
      return [...jobs.values()].filter(job => job.owner === owner).reverse().map(snapshot);
    },
    get(owner, id) { const job = owned(owner, id); return job ? snapshot(job) : null; },
    getReport(owner, id) {
      const job = owned(owner, id);
      // Copies keep callers from mutating a retained report or another response.
      return job?.status === 'completed' ? structuredClone(job.report) : null;
    },
    async remove(owner, id) {
      const job = owned(owner, id);
      if (!job) return false;
      jobs.delete(id);
      job.removed = true;
      job.input = job.report = undefined;
      const index = waiting.indexOf(job);
      if (index >= 0) { waiting.splice(index, 1); releaseInput(job); }
      job.cancel?.();
      await job.running;
      return true;
    },
    close() {
      if (closePromise) return closePromise;
      closed = true;
      clearInterval(sweep);
      closePromise = (async () => {
        for (const job of jobs.values()) {
          job.removed = true;
          job.input = job.report = undefined;
          job.cancel?.();
          if (!job.running) releaseInput(job);
        }
        jobs.clear();
        waiting.length = 0;
        await Promise.allSettled([...runningTasks]);
        // root is the unique directory created by this manager, never tempParent itself.
        await fs.rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 30 });
      })();
      return closePromise;
    }
  };
}
