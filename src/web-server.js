import http from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createJobManager } from './web-jobs.js';
import { validateScanInput, MAX_UPLOAD_BYTES, SUPPORTED_FILE_TYPES } from './web-input.js';
import { renderHtml, renderSarif, renderText } from './report.js';
import { renderWebHtml, webStyles } from './web-view.js';
import { REPOSITORY_LIMITS, WEB_SCAN_LIMITS, WEB_UPLOAD_LIMITS } from './scan-limits.js';
import { publicAiConfig } from './ai-review.js';
import { loadLocalAiConfig } from './local-ai-config.js';

// 32 MiB of base64 file bytes plus bounded paths and JSON escaping overhead.
const MAX_BODY = 64 * 1024 * 1024;
const SESSION_TTL = 8 * 60 * 60 * 1000;
const token = () => randomBytes(32).toString('hex');
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const fail = (statusCode, message) => Object.assign(new Error(message), { statusCode });
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; font-src data:; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

function send(res, code, body, type = 'application/json; charset=utf-8', headers = {}) {
  res.writeHead(code, { 'Content-Type': type, ...headers });
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}

function readJson(req) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] || '')) throw fail(415, 'Send the scan request as application/json.');
  if (Number(req.headers['content-length']) > MAX_BODY) throw fail(413, 'The request is too large. Uploads are limited to 32 MiB total and 1 MiB per file.');
  return new Promise((resolve, reject) => {
    let bytes = 0, chunks = [];
    const cleanup = () => { req.off('data', onData); req.off('end', onEnd); req.off('aborted', onAbort); req.off('error', onAbort); };
    const onAbort = () => { cleanup(); reject(fail(400, 'The upload was interrupted. Please try again.')); };
    const onData = chunk => {
      bytes += chunk.length;
      if (bytes > MAX_BODY) { chunks = []; cleanup(); req.pause(); reject(fail(413, 'The request is too large. Uploads are limited to 32 MiB total and 1 MiB per file.')); }
      else chunks.push(chunk);
    };
    const onEnd = () => {
      cleanup();
      try { resolve(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))); }
      catch { reject(fail(400, 'Send valid UTF-8 JSON.')); }
    };
    req.on('data', onData); req.on('end', onEnd); req.on('aborted', onAbort); req.on('error', onAbort);
  });
}

/** A loopback-only application. Browser sessions own all scans and reports. */
export async function startWebServer({ port = 43188, jobs: suppliedJobs, jobOptions = {}, sessionTtlMs = SESSION_TTL } = {}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new TypeError('Port must be between 0 and 65535.');
  const jobs = suppliedJobs || await createJobManager(jobOptions);
  const sessions = new Map();
  const retiring = new Set();
  const script = await readFile(new URL('./web-client.js', import.meta.url), 'utf8');
  const uploadScript = await readFile(new URL('./web-upload.js', import.meta.url), 'utf8');
  const limitsScript = await readFile(new URL('./scan-limits.js', import.meta.url), 'utf8');
  let baseUrl, activeBodies = 0;
  const retire = id => {
    sessions.delete(id);
    const removal = Promise.allSettled(jobs.list(id).map(job => jobs.remove(id, job.id)));
    retiring.add(removal); removal.finally(() => retiring.delete(removal));
  };
  const prune = () => { for (const [id, session] of sessions) if (session.expiresAt <= Date.now()) retire(id); };
  const cleanupTimer = setInterval(prune, 60000); cleanupTimer.unref();
  const server = http.createServer(async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', csp);
    try {
      const serverPort = server.address().port;
      const host = req.headers.host;
      if (![`127.0.0.1:${serverPort}`, `localhost:${serverPort}`].includes(host)) throw fail(403, 'Use the local AgentGuard address.');
      if (req.headers.origin && req.headers.origin !== `http://${host}`) throw fail(403, 'Cross-origin requests are not allowed.');
      if (req.headers['sec-fetch-site'] === 'cross-site') throw fail(403, 'Cross-site requests are not allowed.');
      if (!req.url.startsWith('/') || req.url.startsWith('//')) throw fail(400, 'Invalid request path.');
      const url = new URL(req.url, baseUrl);
      const route = url.pathname;
      if (req.method === 'GET' && route === '/') return send(res, 200, renderWebHtml(), 'text/html; charset=utf-8');
      if (req.method === 'GET' && route === '/app.css') return send(res, 200, webStyles, 'text/css; charset=utf-8');
      if (req.method === 'GET' && route === '/app.js') return send(res, 200, script, 'text/javascript; charset=utf-8');
      if (req.method === 'GET' && route === '/web-upload.js') return send(res, 200, uploadScript, 'text/javascript; charset=utf-8');
      if (req.method === 'GET' && route === '/scan-limits.js') return send(res, 200, limitsScript, 'text/javascript; charset=utf-8');
      if (req.method === 'GET' && route === '/health') return send(res, 200, { status: 'ok', service: 'AgentGuard', mode: 'static', version: '0.1.0' });
      if (req.method === 'GET' && route === '/favicon.ico') { res.writeHead(204); return res.end(); }

      const cookieValue = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('agentguard_session='))?.slice(19);
      prune();
      let session = cookieValue && sessions.get(cookieValue);
      if (req.method === 'GET' && route === '/api/session') {
        if (!session) {
          if (sessions.size >= 100) throw fail(503, 'Too many active sessions. Please try again later.');
          const id = token();
          session = { id, csrfToken: token(), expiresAt: Date.now() + sessionTtlMs, requests: [] };
          sessions.set(id, session);
          res.setHeader('Set-Cookie', `agentguard_session=${id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(sessionTtlMs / 1000)}`);
        }
        return send(res, 200, { csrfToken: session.csrfToken, expiresAt: new Date(session.expiresAt).toISOString(), ai: publicAiConfig(), limits: {
          maxFileBytes: MAX_UPLOAD_BYTES, fileTypes: SUPPORTED_FILE_TYPES,
          upload: WEB_UPLOAD_LIMITS,
          maxRepositoryDownloadBytes: REPOSITORY_LIMITS.maxDownloadBytes,
          maxRepositoryExpandedBytes: REPOSITORY_LIMITS.maxExpandedBytes,
          maxRepositoryEntries: REPOSITORY_LIMITS.maxArchiveEntries,
          maxScannedFiles: WEB_SCAN_LIMITS.maxFiles, maxScanInputBytes: WEB_SCAN_LIMITS.maxTotalBytes,
          scanTimeoutSeconds: (jobOptions.timeoutMs || WEB_SCAN_LIMITS.timeoutMs) / 1000,
          aiScanTimeoutSeconds: (jobOptions.aiTimeoutMs || WEB_SCAN_LIMITS.aiTimeoutMs) / 1000,
          reportRetentionMinutes: Math.round((jobOptions.retentionMs || 3600000) / 60000)
        } });
      }
      if (!session) throw fail(401, 'Your session expired. Reload the scan page to start a new session.');
      if (!['GET', 'HEAD'].includes(req.method)) {
        const supplied = req.headers['x-agentguard-csrf'];
        if (typeof supplied !== 'string' || !/^[a-f0-9]{64}$/.test(supplied) || !timingSafeEqual(Buffer.from(supplied), Buffer.from(session.csrfToken))) throw fail(403, 'This request needs the current session token. Reload the scan page.');
      }
      if (route === '/api/scans' && req.method === 'GET') return send(res, 200, { scans: jobs.list(session.id) });
      if (route === '/api/scans' && req.method === 'POST') {
        session.requests = session.requests.filter(time => time > Date.now() - 60000);
        if (session.requests.length >= 10) { res.setHeader('Retry-After', '60'); throw fail(429, 'Limit reached: 10 scan submissions per minute. Please wait before trying again.'); }
        if (activeBodies >= 4) throw fail(429, 'The scanner is receiving other uploads. Please try again shortly.');
        session.requests.push(Date.now()); activeBodies++;
        let input;
        try { input = validateScanInput(await readJson(req)); } finally { activeBodies--; }
        if (session.expiresAt <= Date.now() || !sessions.has(session.id)) throw fail(401, 'Your session expired during the upload. Reload the scan page to start a new session.');
        if (input.aiReview && !publicAiConfig().ready) throw fail(409, 'AI Review is not configured. Run Configure AI.cmd in the AgentGuard folder and restart the server, or leave AI Review off.');
        const job = jobs.submit(session.id, input);
        return send(res, 202, job, undefined, { Location: `/api/scans/${job.id}` });
      }
      const match = route.match(/^\/api\/scans\/([^/]+)(\/report)?$/);
      const reportMatch = route.match(/^\/reports\/([^/]+)$/);
      if (match || reportMatch) {
        const id = (match || reportMatch)[1];
        const job = uuid.test(id) && jobs.get(session.id, id);
        if (!job) throw fail(404, 'This scan was removed, expired, or belongs to another session.');
        if (match && !match[2] && req.method === 'GET') return send(res, 200, job);
        if (match && !match[2] && req.method === 'DELETE') {
          await jobs.remove(session.id, id);
          return send(res, 200, { removed: true });
        }
        if ((reportMatch || match?.[2]) && req.method === 'GET') {
          const report = jobs.getReport(session.id, id);
          if (!report) throw fail(409, 'A completed scan is required before opening its report.');
          const format = reportMatch ? 'html' : (url.searchParams.get('format') || 'json');
          const mime = { json: 'application/json; charset=utf-8', html: 'text/html; charset=utf-8', sarif: 'application/sarif+json; charset=utf-8', text: 'text/plain; charset=utf-8' };
          if (!Object.hasOwn(mime, format)) throw fail(400, 'Choose json, html, sarif, or text.');
          const attachment = url.searchParams.get('download') === '1';
          const body = format === 'html' ? renderHtml(report, { web: !attachment }) : format === 'sarif' ? JSON.stringify(renderSarif(report), null, 2) : format === 'text' ? renderText(report) : report;
          // The report supplies its own exact inline-script hash in a meta CSP.
          if (format === 'html') res.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
          const headers = attachment ? { 'Content-Disposition': `attachment; filename="agentguard-${id}.${format === 'text' ? 'txt' : format}"` } : {};
          return send(res, 200, body, mime[format], headers);
        }
      }
      throw fail(404, 'That AgentGuard page or endpoint does not exist.');
    } catch (error) {
      const status = Number.isInteger(error.statusCode) && error.statusCode >= 400 && error.statusCode < 600 ? error.statusCode : 500;
      if (!res.headersSent && !res.destroyed) send(res, status, { error: status === 500 ? 'AgentGuard could not complete this request. Please try again.' : error.message }, undefined, { Connection: 'close' });
      else res.destroy();
    }
  });
  server.requestTimeout = 15000; server.headersTimeout = 10000; server.keepAliveTimeout = 5000; server.maxConnections = 50;
  server.on('clientError', (_error, socket) => { socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); });
  try { await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); }); }
  catch (error) { clearInterval(cleanupTimer); await jobs.close(); throw error; }
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  let closing;
  const close = () => closing ||= (async () => {
    clearInterval(cleanupTimer); sessions.clear();
    const stopped = new Promise(resolve => server.close(resolve));
    server.closeAllConnections(); await stopped; await jobs.close(); await Promise.allSettled([...retiring]);
  })();
  return { server, url: baseUrl, close, jobs };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  loadLocalAiConfig().catch(() => {
    process.stderr.write('AI settings could not be loaded. Static scanning remains available. Run Configure AI.cmd to repair optional AI setup.\n');
  }).then(() => startWebServer({ port: process.env.AGENTGUARD_PORT ? Number(process.env.AGENTGUARD_PORT) : 43188 })).then(app => {
    process.stdout.write(`AgentGuard is ready at ${app.url}\nStatic scans · Private browser sessions · Ctrl+C to stop\n`);
    for (const event of ['SIGINT', 'SIGTERM']) process.once(event, () => { app.close().then(() => process.exit(0)); });
  }).catch(error => { process.stderr.write(`AgentGuard could not start: ${error.code === 'EADDRINUSE' ? 'Port is in use. Set AGENTGUARD_PORT to another port.' : 'Check the port and project files.'}\n`); process.exitCode = 1; });
}
