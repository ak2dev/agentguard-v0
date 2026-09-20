import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { constants, createReadStream, createWriteStream } from 'node:fs';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import { acquisitionErrorCode } from './acquire-errors.js';
import { MIB, REPOSITORY_LIMITS } from './scan-limits.js';

const acquisitionFailure = (code, message, cause) => Object.assign(new Error(message, cause ? { cause } : undefined), { code });

const COMPRESSED_LIMIT = REPOSITORY_LIMITS.maxDownloadBytes;
const EXPANDED_LIMIT = REPOSITORY_LIMITS.maxExpandedBytes;
const downloadLimitMessage = `Repository download exceeds ${COMPRESSED_LIMIT / MIB} MiB.`;
const expandedLimitMessage = `Repository archive exceeds the ${EXPANDED_LIMIT / MIB} MiB expanded limit.`;

// Read ordinary local Git metadata only; linked/worktree metadata stays unresolved.
// Content digests, rather than this advisory HEAD identity, identify inspected bytes.
async function localCommit(root) {
  const git = path.join(root, '.git');
  const read = async relative => {
    let cursor = git;
    for (const part of ['', ...relative.split('/')]) {
      if (part) cursor = path.join(cursor, part);
      const info = await fs.lstat(cursor);
      if (info.isSymbolicLink()) throw new Error('Linked metadata');
    }
    const info = await fs.lstat(cursor);
    if (!info.isFile() || info.nlink !== 1 || info.size > MIB) throw new Error('Unsupported metadata');
    const handle = await fs.open(cursor, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const opened = await handle.stat();
      if (opened.ino !== info.ino || opened.dev !== info.dev || opened.nlink !== 1) throw new Error('Changed metadata');
      const buffer = Buffer.alloc(MIB + 1);
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
      if (bytesRead > MIB) throw new Error('Oversized metadata');
      return buffer.subarray(0, bytesRead).toString('utf8').trim();
    } finally { await handle.close(); }
  };
  try {
    if (!(await fs.lstat(root)).isDirectory()) return null;
    const head = await read('HEAD');
    if (/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(head)) return head.toLowerCase();
    const ref = head.match(/^ref: (refs\/[A-Za-z0-9_./-]+)$/)?.[1];
    if (!ref || ref.split('/').some(part => !part || part === '.' || part === '..')) return null;
    let commit;
    try { commit = await read(ref); } catch { /* A packed ref may have no loose file. */ }
    if (!commit) commit = (await read('packed-refs')).split(/\r?\n/).find(line => line.endsWith(` ${ref}`))?.split(' ')[0];
    return /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(commit || '') ? commit.toLowerCase() : null;
  } catch { return null; }
}
export function githubArchiveUrl(input, ref = 'HEAD') {
  const url = new URL(input);
  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.port || url.username || url.password || url.search || url.hash) {
    throw new Error('Use a public HTTPS github.com/owner/repository URL without credentials or query parameters.');
  }
  const parts = url.pathname.replace(/\/$/, '').split('/').filter(Boolean);
  if (parts.length !== 2 || parts.some(p => !/^[A-Za-z0-9_.-]+$/.test(p) || p === '.' || p === '..')) {
    throw new Error('Use the repository root URL. Select a branch or commit with --ref.');
  }
  if (typeof ref !== 'string' || !ref || ref.length > 200 || /[\x00-\x20?\\#]/.test(ref) || ref.split('/').some(x => x === '..' || x === '.')) throw new Error('Invalid Git reference.');
  const [owner, repository] = parts;
  return `https://codeload.github.com/${owner}/${repository.replace(/\.git$/, '')}/tar.gz/${encodeURIComponent(ref)}`;
}

function tarString(buffer) { return buffer.toString('utf8').replace(/\0.*$/s, ''); }
function tarNumber(buffer) {
  const value = tarString(buffer).trim();
  if (!/^[0-7]*$/.test(value)) throw acquisitionFailure('acquire_corrupt_archive', 'Unsupported tar numeric field.');
  return parseInt(value || '0', 8);
}
function paxFields(buffer) {
  const fields = {};
  let offset = 0;
  while (offset < buffer.length) {
    const space = buffer.indexOf(32, offset);
    if (space < 0) throw acquisitionFailure('acquire_corrupt_archive', 'Malformed tar metadata.');
    const size = Number(buffer.subarray(offset, space).toString('ascii'));
    if (!Number.isSafeInteger(size) || size <= space - offset + 1 || offset + size > buffer.length) throw acquisitionFailure('acquire_corrupt_archive', 'Malformed tar metadata length.');
    const field = buffer.subarray(space + 1, offset + size - 1).toString('utf8');
    const eq = field.indexOf('=');
    if (eq > 0) fields[field.slice(0, eq)] = field.slice(eq + 1);
    offset += size;
  }
  return fields;
}

/** Buffer entry point retained for callers and small, deterministic archive tests. */
export async function extractTar(buffer, destination, options = {}) {
  return extractTarEntries(buffer.length, async (offset, size) => buffer.subarray(offset, offset + size),
    (target, offset, size) => fs.writeFile(target, buffer.subarray(offset, offset + size), { flag: 'wx', mode: 0o600 }), destination, options);
}

/** File ranges keep large repository archives out of the JavaScript heap. */
async function extractTarFile(archive, destination, options) {
  const handle = await fs.open(archive, 'r');
  try {
    const stat = await handle.stat();
    const read = async (offset, size) => {
      const bytes = Buffer.alloc(size);
      let received = 0;
      while (received < size) {
        const result = await handle.read(bytes, received, size - received, offset + received);
        if (!result.bytesRead) throw acquisitionFailure('acquire_corrupt_archive', 'Truncated repository archive.');
        received += result.bytesRead;
      }
      return bytes;
    };
    const write = async (target, offset, size) => {
      if (!size) return fs.writeFile(target, '', { flag: 'wx', mode: 0o600 });
      await pipeline(createReadStream(archive, { start: offset, end: offset + size - 1 }),
        createWriteStream(target, { flags: 'wx', mode: 0o600 }), { signal: options.signal });
    };
    return await extractTarEntries(stat.size, read, write, destination, options);
  } finally { await handle.close(); }
}

/** Only normal files and directories are extracted. No archives are executed. */
async function extractTarEntries(length, read, write, destination, { maxFiles = REPOSITORY_LIMITS.maxArchiveEntries, signal } = {}) {
  if (length > EXPANDED_LIMIT) throw acquisitionFailure('acquire_expanded_limit', expandedLimitMessage);
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > REPOSITORY_LIMITS.maxArchiveEntries) throw new TypeError('Invalid archive entry limit.');
  const skipped = [];
  let count = 0, prefix, nextFields = {}, nextName, resolvedCommit = null;
  const seen = new Set();
  for (let offset = 0; offset + 512 <= length;) {
    signal?.throwIfAborted();
    const header = await read(offset, 512);
    if (header.every(byte => byte === 0)) break;
    const expectedChecksum = tarNumber(header.subarray(148, 156));
    const checksum = header.reduce((sum, value, i) => sum + (i >= 148 && i < 156 ? 32 : value), 0);
    if (expectedChecksum !== checksum) throw acquisitionFailure('acquire_corrupt_archive', 'Repository archive checksum mismatch.');
    const size = tarNumber(header.subarray(124, 136));
    if (!Number.isSafeInteger(size) || size < 0 || offset + 512 + size > length) throw acquisitionFailure('acquire_corrupt_archive', 'Truncated repository archive.');
    const bodyOffset = offset + 512;
    const type = String.fromCharCode(header[156] || 48);
    const namePrefix = tarString(header.subarray(345, 500));
    let name = tarString(header.subarray(0, 100));
    if (namePrefix) name = `${namePrefix}/${name}`;
    offset += 512 + Math.ceil(size / 512) * 512;
    // Extended names and metadata are small; never allocate an unbounded metadata body.
    let body;
    if (['g', 'x', 'L'].includes(type)) {
      if (size > MIB) throw acquisitionFailure('acquire_corrupt_archive', 'Repository archive metadata is too large.');
      body = await read(bodyOffset, size);
    }
    if (type === 'g') {
      const fields = paxFields(body);
      if (/^[a-f0-9]{40}$/i.test(fields.comment || '')) resolvedCommit = fields.comment.toLowerCase();
      continue;
    }
    if (type === 'x') { nextFields = paxFields(body); continue; }
    if (type === 'L') { nextName = tarString(body); continue; }
    name = nextFields.path || nextName || name;
    if (nextFields.size && Number(nextFields.size) !== size) throw acquisitionFailure('acquire_corrupt_archive', 'Unsupported tar size override.');
    nextFields = {}; nextName = undefined;
    if (name.includes('\\') || name.startsWith('/') || /[\x00-\x1f:]/.test(name)) throw acquisitionFailure('acquire_unsafe_archive', 'Unsafe path in repository archive.');
    const parts = name.replace(/\/$/, '').split('/');
    if (parts.some(p => !p || p === '.' || p === '..' || /[. ]$/.test(p) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p))) throw acquisitionFailure('acquire_unsafe_archive', 'Unsafe or nonportable path in repository archive.');
    prefix ??= parts[0];
    if (parts[0] !== prefix) throw acquisitionFailure('acquire_unsafe_archive', 'Repository archive has multiple roots.');
    const relative = parts.slice(1).join('/');
    if (!relative) { if (type !== '5') throw acquisitionFailure('acquire_corrupt_archive', 'Invalid archive root.'); continue; }
    if (++count > maxFiles) throw acquisitionFailure('acquire_entry_limit', `Repository archive exceeds ${maxFiles} entries.`);
    if (parts.includes('.git') || !['0', '5'].includes(type)) {
      skipped.push({ file: relative, reason: 'Archive link, special file, or Git metadata excluded' }); continue;
    }
    const collisionKey = relative.toLowerCase();
    if (seen.has(collisionKey)) throw acquisitionFailure('acquire_unsafe_archive', 'Duplicate or case-colliding archive path.');
    seen.add(collisionKey);
    const target = path.resolve(destination, ...parts.slice(1));
    if (!target.startsWith(path.resolve(destination) + path.sep)) throw acquisitionFailure('acquire_unsafe_archive', 'Repository path escapes extraction directory.');
    if (type === '5') await fs.mkdir(target, { recursive: true });
    else { await fs.mkdir(path.dirname(target), { recursive: true }); await write(target, bodyOffset, size); }
  }
  if (!prefix || !count) throw acquisitionFailure('acquire_corrupt_archive', 'Repository archive contains no project files.');
  return { skipped, entries: count, resolvedCommit };
}

function byteLimit(maximum, code, message) {
  let bytes = 0;
  return new Transform({ transform(chunk, encoding, callback) {
    bytes += chunk.length;
    if (bytes > maximum) callback(acquisitionFailure(code, message));
    else callback(null, chunk);
  } });
}

export async function acquireTarget(input, { ref, fetchImpl = fetch, acquireRoot } = {}) {
  if (!/^https?:/i.test(input)) {
    if (/^[a-z]+:\/\//i.test(input)) throw new Error('Only local paths and public HTTPS GitHub repository URLs are supported.');
    const root = path.resolve(input), resolvedCommit = await localCommit(root);
    return { root, label: root, kind: 'local', resolvedCommit, commitSource: resolvedCommit ? 'local Git HEAD' : 'unavailable', skipped: [], cleanup: async () => {} };
  }
  const archiveUrl = githubArchiveUrl(input, ref);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REPOSITORY_LIMITS.downloadTimeoutMs);
  const acquisitionParent = path.resolve(acquireRoot || os.tmpdir());
  let workspace, response;
  const cleanup = async () => {
    if (!workspace) return;
    if (path.dirname(workspace) !== acquisitionParent || !path.basename(workspace).startsWith('agentguard-acquire-')) throw new Error('Invalid acquisition cleanup directory.');
    await fs.rm(workspace, { recursive: true, force: true, maxRetries: 4, retryDelay: 30 });
  };
  try {
    try {
      response = await fetchImpl(archiveUrl, { redirect: 'error', signal: controller.signal, headers: { 'User-Agent': 'AgentGuard/0.1', Accept: 'application/gzip' } });
    } catch (cause) {
      throw acquisitionFailure(controller.signal.aborted ? 'acquire_timeout' : acquisitionErrorCode(cause, { network: true }), 'Could not connect to GitHub to download the repository.', cause);
    }
    if (!response.ok) {
      const rateLimited = response.status === 429 || (response.status === 403 && (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')));
      const code = rateLimited ? 'acquire_rate_limit' : acquisitionErrorCode({ status: response.status });
      await response.body?.cancel().catch(() => {});
      throw acquisitionFailure(code, 'GitHub download failed (HTTP ' + response.status + ').');
    }
    if (Number(response.headers.get('content-length')) > COMPRESSED_LIMIT) {
      controller.abort(); await response.body?.cancel().catch(() => {});
      throw acquisitionFailure('acquire_download_limit', downloadLimitMessage);
    }
    if (!response.body) throw acquisitionFailure('acquire_corrupt_archive', 'GitHub returned an empty response.');
    async function* responseChunks() {
      try {
        for await (const chunk of response.body) yield chunk;
      } catch (cause) {
        throw acquisitionFailure(controller.signal.aborted ? 'acquire_timeout' : acquisitionErrorCode(cause, { network: true }), 'The GitHub repository download was interrupted.', cause);
      }
    }
    workspace = await fs.mkdtemp(path.join(acquisitionParent, 'agentguard-acquire-'));
    const root = path.join(workspace, 'agentguard-acquire-source');
    const archive = path.join(workspace, 'download.tar');
    await fs.mkdir(root, { mode: 0o700 });
    try {
      await pipeline(Readable.from(responseChunks(), { objectMode: false }),
        byteLimit(COMPRESSED_LIMIT, 'acquire_download_limit', downloadLimitMessage),
        createGunzip(), byteLimit(EXPANDED_LIMIT, 'acquire_expanded_limit', expandedLimitMessage),
        createWriteStream(archive, { flags: 'wx', mode: 0o600 }), { signal: controller.signal });
    }
    catch (cause) {
      if (['Z_DATA_ERROR', 'Z_BUF_ERROR', 'Z_NEED_DICT'].includes(cause?.code)) throw acquisitionFailure('acquire_corrupt_archive', 'GitHub returned an invalid or damaged repository archive.', cause);
      throw cause;
    }
    const extracted = await extractTarFile(archive, root, { signal: controller.signal });
    await fs.unlink(archive);
    return { root, label: input, ref: ref || 'HEAD', resolvedCommit: extracted.resolvedCommit, commitSource: extracted.resolvedCommit ? 'GitHub archive metadata' : 'unavailable', kind: 'github', skipped: extracted.skipped, cleanup };
  } catch (error) {
    const timedOut = controller.signal.aborted;
    controller.abort();
    await response?.body?.cancel().catch(() => {});
    await cleanup();
    if (timedOut && acquisitionErrorCode(error) === 'acquisition') throw acquisitionFailure('acquire_timeout', 'The GitHub download timed out.', error);
    throw error;
  } finally { clearTimeout(timer); }
}
