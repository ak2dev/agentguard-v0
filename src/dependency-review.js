import path from 'node:path';
import { createHash } from 'node:crypto';

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_DETAIL = 'https://api.osv.dev/v1/vulns/';
const NPM_NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const PYPI_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const NPM_VERSION = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PYPI_VERSION = /^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc|alpha|beta|pre|preview)\d*)?(?:[._-]?(?:post|rev|r)\d*)?(?:[._-]?dev\d*)?(?:\+[a-z0-9]+(?:[._-][a-z0-9]+)*)?$/i;
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/;
const LEVELS = ['critical', 'high', 'medium', 'low'];
const SUPPORTED_LOCK = /^(?:package-lock\.json|npm-shrinkwrap\.json|poetry\.lock|requirements(?:[.-][\w.-]+)?\.(?:txt|lock))$/i;
const OTHER_MANIFEST = /^(?:package\.json|pyproject\.toml|requirements(?:[.-][\w.-]+)?\.in|Pipfile(?:\.lock)?|uv\.lock|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Cargo\.lock|go\.(?:mod|sum)|Gemfile\.lock|composer\.lock)$/i;
const NPM_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const plain = value => !!value && typeof value === 'object' && !Array.isArray(value);
const keyOf = item => `${item.ecosystem}\0${item.name}\0${item.version}`;
const normalizeName = (name, ecosystem) => ecosystem === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name;
function limit(value, fallback, maximum) {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new TypeError(`Dependency review limits must be integers from 1 to ${maximum}.`);
  return value;
}
function exact(name, version, ecosystem) {
  return typeof name === 'string' && name.length <= 214 && typeof version === 'string' && version.length <= 128 &&
    (ecosystem === 'npm' ? NPM_NAME.test(name) && NPM_VERSION.test(version) : ecosystem === 'PyPI' && PYPI_NAME.test(name) && PYPI_VERSION.test(version));
}

// One pass over JSON string tokens, used only for source locations. JSON.parse
// supplies the structure; text searches are never used to infer dependencies.
function stringLines(text) {
  const locations = new Map();
  let line = 1;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\n') line++;
    if (text[i] !== '"') continue;
    const start = i, at = line;
    for (++i; i < text.length; i++) {
      if (text[i] === '\\') { i++; continue; }
      if (text[i] === '"') break;
    }
    if (i - start > 1024) continue;
    try { const value = JSON.parse(text.slice(start, i + 1)); if (!locations.has(value)) locations.set(value, at); } catch { /* JSON parser reports malformed input. */ }
  }
  return locations;
}

// Lock locations are package roots, not arbitrary filesystem paths. Keeping this
// grammar strict prevents an unrelated or malformed entry from satisfying an edge.
function npmLocation(location) {
  if (!location.startsWith('node_modules/') || location.length > 4096) return false;
  const names = location.slice('node_modules/'.length).split('/node_modules/');
  return names.length <= 64 && names.every(name => name.length <= 214 && NPM_NAME.test(name));
}
function npmParent(location) {
  const at = location.lastIndexOf('/node_modules/');
  return at < 0 ? '' : location.slice(0, at);
}
function npmResolution(packages, location, name, peer = false) {
  // Peers belong alongside (or above) their consumer, not inside its own
  // node_modules. Ordinary dependencies first search the consumer's children.
  let current = peer && location ? npmParent(location) : location;
  for (;;) {
    const candidate = `${current ? `${current}/` : ''}node_modules/${name}`;
    if (packages.has(candidate)) return packages.get(candidate);
    if (!current) return null;
    current = npmParent(current);
  }
}
function npmEdges(dependency, root, file, issue) {
  const edges = [];
  for (const field of NPM_FIELDS) {
    if (dependency[field] !== undefined && !plain(dependency[field])) { issue(file, `Malformed npm ${field} declaration.`); continue; }
    if (field === 'devDependencies' && !root) continue; // Published dependencies do not install their own development dependencies.
    for (const [name, spec] of Object.entries(dependency[field] || {})) {
      if (name.length > 214 || !NPM_NAME.test(name) || typeof spec !== 'string' || !spec.trim()) { issue(file, `Malformed npm ${field} dependency reference.`); continue; }
      const peer = field === 'peerDependencies';
      const optional = field === 'optionalDependencies' ||
        (field === 'dependencies' && Object.hasOwn(dependency.optionalDependencies || {}, name)) ||
        (peer && dependency.peerDependenciesMeta?.[name]?.optional === true);
      edges.push({ name, spec, peer, optional });
    }
  }
  return edges;
}
function npmManifestMatches(manifest, locked, file, issue) {
  for (const field of NPM_FIELDS) {
    const declared = plain(manifest[field]) ? manifest[field] : {}, saved = plain(locked[field]) ? locked[field] : {};
    for (const name of new Set([...Object.keys(declared), ...Object.keys(saved)])) {
      if (!NPM_NAME.test(name) || name.length > 214) continue; // The edge validator reports invalid names without reproducing them.
      if (declared[name] !== saved[name]) issue(file, `Manifest ${field} entry for ${name} differs from the lockfile root declaration.`);
      if (field === 'peerDependencies' && (manifest.peerDependenciesMeta?.[name]?.optional === true) !== (locked.peerDependenciesMeta?.[name]?.optional === true))
        issue(file, `Manifest optional-peer metadata for ${name} differs from the lockfile root declaration.`);
    }
  }
}

function inventory(records, caps, issue, deadline) {
  const packages = [], seen = new Set(), supportedDirectories = new Set(), npmPresent = new Map(), npmRoots = new Map();
  let omitted = 0, inputs = 0, bytes = 0, stopped = false;
  const add = (name, version, ecosystem, relationship, record, line = 1, extra = {}) => {
    if (!exact(name, version, ecosystem)) { issue(record.file, 'A dependency has no supported exact registry version; it was not sent to the advisory service.'); omitted++; return; }
    name = normalizeName(name, ecosystem);
    const identity = `${record.file}\0${name}\0${version}\0${relationship}`;
    if (seen.has(identity)) return;
    seen.add(identity);
    if (packages.length >= caps.maxPackages) { omitted++; issue(record.file, 'Exact-package inventory limit reached.'); return; }
    packages.push({ name, version, ecosystem, relationship, file: record.file, line, ...extra });
  };
  for (const record of records) {
    if (Date.now() >= deadline) { issue('', 'Dependency inventory deadline reached.'); stopped = true; break; }
    if (!record || typeof record.file !== 'string' || typeof record.text !== 'string') { issue('', 'An invalid source record could not be inventoried.'); continue; }
    const base = path.posix.basename(record.file.replace(/\\/g, '/'));
    if (!SUPPORTED_LOCK.test(base)) continue;
    inputs++;
    const size = Buffer.byteLength(record.text);
    bytes += size;
    if (size > caps.maxFileBytes || bytes > caps.maxTotalBytes) { issue(record.file, 'Dependency input byte limit reached; this file was not parsed.'); omitted++; continue; }
    supportedDirectories.add(`${path.posix.dirname(record.file.replace(/\\/g, '/'))}\0${/json$/i.test(base) ? 'npm' : 'PyPI'}`);
    if (/\.json$/i.test(base)) {
      let data;
      try { data = JSON.parse(record.text); } catch { issue(record.file, 'Malformed npm lockfile JSON.'); continue; }
      if (!plain(data) || ![1, 2, 3].includes(data.lockfileVersion)) { issue(record.file, 'Unsupported npm lockfile version.'); continue; }
      const loc = stringLines(record.text);
      const directory = path.posix.dirname(record.file.replace(/\\/g, '/'));
      if (!npmPresent.has(directory)) npmPresent.set(directory, new Set());
      if (data.lockfileVersion >= 2) {
        if (!plain(data.packages)) { issue(record.file, 'npm lockfile lacks its package inventory.'); continue; }
        const root = data.packages[''];
        if (!plain(root)) issue(record.file, 'npm lockfile lacks its root package declaration.');
        else {
          if (!npmRoots.has(directory)) npmRoots.set(directory, []);
          npmRoots.get(directory).push(root);
        }
        const direct = new Set(NPM_FIELDS.flatMap(field => plain(root?.[field]) ? Object.keys(root[field]) : []));
        const tree = new Map();
        for (const [location, dependency] of Object.entries(data.packages)) {
          if (!location) continue;
          if (Date.now() >= deadline) { issue(record.file, 'Dependency inventory deadline reached.'); stopped = true; break; }
          if (!plain(dependency)) { issue(record.file, 'Malformed npm package entry.'); continue; }
          if (dependency.link || !location.includes('node_modules/')) { issue(record.file, 'Local/workspace package resolution was not followed.'); omitted++; continue; }
          if (!npmLocation(location)) { issue(record.file, 'Unsupported or malformed npm package location.'); omitted++; continue; }
          // npm can retain metadata for an optional peer that is not installed.
          if (dependency.version === undefined && dependency.peer === true && dependency.optional === true && !dependency.resolved && !dependency.integrity) continue;
          tree.set(location, dependency);
          const installedName = location.slice(location.lastIndexOf('node_modules/') + 'node_modules/'.length);
          if (location === `node_modules/${installedName}`) npmPresent.get(directory).add(installedName);
          const name = dependency.name || installedName;
          const relationship = !plain(root) ? 'unknown' : location === `node_modules/${installedName}` && direct.has(installedName) ? 'direct' : 'transitive';
          add(name, dependency.version, 'npm', relationship, record, loc.get(location) || 1, { development: dependency.dev === true });
        }
        for (const [location, dependency] of [['', root], ...tree]) {
          if (!plain(dependency)) continue;
          for (const edge of npmEdges(dependency, !location, record.file, issue)) {
            if (Date.now() >= deadline) { issue(record.file, 'Dependency edge validation deadline reached.'); stopped = true; break; }
            if (edge.optional) continue;
            const resolved = npmResolution(tree, location, edge.name, edge.peer);
            if (!resolved) {
              issue(record.file, `Required ${edge.peer ? 'peer ' : ''}dependency ${edge.name} from ${location || 'the lockfile root'} is absent from the locked resolution tree.`);
              continue;
            }
            // Exact pins and alias identities can be checked without implementing
            // npm's range selection or interpreting repository-controlled code.
            const alias = /^npm:(.+)@([^@]+)$/.exec(edge.spec);
            const expected = alias ? alias[2] : edge.spec;
            if ((alias && (resolved.name || edge.name) !== alias[1]) ||
                (NPM_VERSION.test(expected) && String(resolved.version).replace(/^v/, '').split('+')[0] !== expected.replace(/^v/, '').split('+')[0]))
              issue(record.file, `Required dependency ${edge.name} from ${location || 'the lockfile root'} does not match its locked exact version or alias identity.`);
          }
          if (stopped) break;
        }
      } else {
        if (!plain(data.dependencies)) { issue(record.file, 'npm v1 lockfile lacks its dependency inventory.'); continue; }
        const queue = [{ dependencies: data.dependencies, depth: 0 }];
        let visited = 0;
        while (queue.length) {
          const current = queue.pop();
          if (current.depth > 64 || ++visited > 10000 || Date.now() >= deadline) { issue(record.file, 'npm dependency traversal limit or deadline reached.'); stopped = true; break; }
          for (const [name, dependency] of Object.entries(current.dependencies)) {
            if (!plain(dependency)) { issue(record.file, 'Malformed npm package entry.'); continue; }
            if (!current.depth) npmPresent.get(directory).add(name);
            add(name, dependency.version, 'npm', current.depth ? 'transitive' : 'unknown', record, loc.get(name) || 1, { development: dependency.dev === true });
            if (plain(dependency.dependencies)) queue.push({ dependencies: dependency.dependencies, depth: current.depth + 1 });
          }
        }
      }
    } else if (/^poetry\.lock$/i.test(base)) {
      let item = null, packageFields = false;
      const flush = () => {
        if (!item) return;
        if (item.customSource) { issue(record.file, 'Poetry non-registry source identity was not verified.'); omitted++; return; }
        add(item.name, item.version, 'PyPI', 'unknown', record, item.line);
      };
      const lines = record.text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (line === '[[package]]') { flush(); item = { line: i + 1 }; packageFields = true; continue; }
        if (!item) continue;
        if (line === '[package.source]') { item.customSource = true; packageFields = false; continue; }
        if (line.startsWith('[')) { packageFields = false; continue; }
        if (!packageFields) continue;
        const field = /^(name|version)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')\s*(?:#.*)?$/.exec(line);
        if (field) {
          try { item[field[1]] = field[2][0] === '"' ? JSON.parse(field[2]) : field[2].slice(1, -1); } catch { issue(record.file, 'Unsupported Poetry string encoding.'); }
        }
      }
      flush();
      if (!item) issue(record.file, 'No supported Poetry package records were found.');
    } else {
      let continuation = false;
      const lines = record.text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        let line = lines[i].trim();
        if (!line || line.startsWith('#')) continue;
        if (continuation && /^--hash=\S+(?:\s+\\)?$/.test(line)) { continuation = line.endsWith('\\'); continue; }
        continuation = false;
        const commentAt = line.indexOf('#');
        if (commentAt > 0 && /\s/.test(line[commentAt - 1])) line = line.slice(0, commentAt).trim();
        const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*([^\s;]+)(?:\s*;[^\\]*)?(?:\s+--hash=\S+)*(\s+\\)?$/.exec(line);
        if (!match) { issue(record.file, 'An unpinned requirement, include, installer option, or unsupported requirement was not resolved.'); omitted++; continue; }
        continuation = !!match[3];
        // A requirements file can contain transitive pins, so directness cannot
        // be established from the format alone.
        add(match[1], match[2], 'PyPI', 'unknown', record, i + 1);
      }
    }
  }
  for (const record of records) {
    if (!record || typeof record.file !== 'string') continue;
    const normalized = record.file.replace(/\\/g, '/'), base = path.posix.basename(normalized);
    if (!OTHER_MANIFEST.test(base)) continue;
    if (base === 'package.json') {
      try {
        const manifest = JSON.parse(record.text);
        if (!plain(manifest)) { issue(record.file, 'Malformed package manifest JSON.'); continue; }
        const edges = npmEdges(manifest, true, record.file, issue);
        const directory = path.posix.dirname(normalized), present = npmPresent.get(directory);
        if (present && edges.some(edge => !edge.optional && !present.has(edge.name))) issue(record.file, 'A required manifest dependency is absent from the supported lock inventory.');
        for (const root of npmRoots.get(directory) || []) npmManifestMatches(manifest, root, record.file, issue);
        if (!edges.length) continue;
      } catch { issue(record.file, 'Malformed package manifest JSON.'); }
    }
    if (/^(?:package\.json|pyproject\.toml)$/i.test(base) && supportedDirectories.has(`${path.posix.dirname(normalized)}\0${/json$/i.test(base) ? 'npm' : 'PyPI'}`)) continue;
    inputs++;
    issue(record.file, 'Dependency manifest has no supported lock inventory, or uses an unsupported lock format.');
  }
  return { packages, omitted, inputs, stopped };
}

function severityOf(advisory, item) {
  const affected = Array.isArray(advisory?.affected) ? advisory.affected.filter(entry => entry?.package?.ecosystem === item.ecosystem && normalizeName(entry?.package?.name || '', item.ecosystem) === item.name) : [];
  const labels = [advisory?.database_specific?.severity, ...affected.flatMap(entry => [entry.database_specific?.severity, entry.ecosystem_specific?.severity])];
  const normalized = labels.filter(value => typeof value === 'string').map(value => value.toLowerCase() === 'moderate' ? 'medium' : value.toLowerCase());
  const level = LEVELS.find(value => normalized.includes(value));
  return { severity: level || 'medium', advisorySeverity: level || 'unknown' };
}

/** Map exact lockfile versions locally; OSV calls require explicit per-scan opt-in. */
export async function reviewDependencies(records, options = {}) {
  if (!Array.isArray(records)) throw new TypeError('Dependency source records must be an array.');
  if (options.dependencyReview !== undefined && typeof options.dependencyReview !== 'boolean') throw new TypeError('dependencyReview must be a boolean.');
  // No configurable endpoints: repository content cannot redirect advisory traffic.
  if (options.endpoint !== undefined || options.baseUrl !== undefined || options.apiKey !== undefined) throw new TypeError('Dependency review uses only the fixed public OSV service and accepts no credentials.');
  const caps = {
    timeoutMs: limit(options.timeoutMs, 15000, 120000), maxPackages: limit(options.maxPackages, 2000, 10000),
    batchSize: limit(options.batchSize, 100, 100), maxResponseBytes: limit(options.maxResponseBytes, 1024 * 1024, 4 * 1024 * 1024),
    maxRequests: limit(options.maxRequests, 40, 100), maxFileBytes: limit(options.maxFileBytes, 1024 * 1024, 16 * 1024 * 1024),
    maxTotalBytes: limit(options.maxTotalBytes, 16 * 1024 * 1024, 64 * 1024 * 1024)
  };
  const started = Date.now(), deadline = started + caps.timeoutMs;
  const issues = [], issueKeys = new Set();
  const issue = (file, reason) => { const key = `${file}\0${reason}`; if (!issueKeys.has(key)) { issueKeys.add(key); if (issues.length < 200) issues.push({ file, reason }); } };
  if (records.length > 10000) issue('', 'Dependency source record limit reached (10,000).');
  const mapped = inventory(records.slice(0, 10000), caps, issue, deadline);
  const inventoryComplete = issues.length === 0;
  const unique = new Map();
  for (const item of mapped.packages) if (!unique.has(keyOf(item))) unique.set(keyOf(item), item);
  const checked = new Set(), matches = new Map(), details = new Map(), findings = [];
  const requested = options.dependencyReview === true || options.snapshot !== undefined;
  let source = { name: requested ? 'OSV' : 'local lockfile inventory', endpoint: requested && !options.snapshot ? OSV_BATCH : null };
  let checkedAt = null, requests = 0, bytesReceived = 0, failed = false;
  const limitations = [
    'Lockfile versions describe declared resolutions; packages are not installed, executed, authenticated, or checked for runtime reachability.',
    'npm lockfiles v1–v3, npm shrinkwrap, exact Python requirements and ordinary Poetry package records are supported. Other formats, local/workspace sources and unresolved versions produce incomplete inventory coverage.',
    'npm v1 and Python inventories do not establish whether an item is direct or transitive; those relationships are reported as unknown.',
    'npm v2/v3 inventories validate required dependency locations, exact pins, alias identities and supplied manifest declarations. They do not reproduce npm\'s complete version-range, override or platform selection solver. Absent optional dependencies and optional peers are not assumed installed.',
    'Advisory absence is not proof of safety. OSV coverage and publication delays can leave vulnerabilities unknown. Registry mirrors and private package identities cannot be verified by this review.',
    'Only explicit advisory severity labels are normalized. Missing labels or CVSS vectors without a supplied label use medium review priority and retain advisory severity unknown; no numeric CVSS score is invented.'
  ];
  const addMatches = (item, vulns) => {
    if (!Array.isArray(vulns) || vulns.length > 1000) throw new Error('invalid_response');
    const ids = new Set();
    for (const vuln of vulns) {
      if (!plain(vuln) || typeof vuln.id !== 'string' || !ADVISORY_ID.test(vuln.id)) throw new Error('invalid_response');
      ids.add(vuln.id);
    }
    matches.set(keyOf(item), ids);
  };
  if (!requested) limitations.push('Online dependency advisory review was not requested. No package information or source was transmitted, and no vulnerability database was consulted.');
  if (requested && options.snapshot !== undefined) {
    source = { name: 'Analyst-provided OSV query snapshot', endpoint: null };
    try {
      const snapshot = options.snapshot, serialized = JSON.stringify(snapshot);
      if (Buffer.byteLength(serialized) > 4 * 1024 * 1024 || !plain(snapshot) || snapshot.version !== 1 || !Array.isArray(snapshot.queries) || snapshot.queries.length > 10000 || typeof snapshot.generatedAt !== 'string' || !Number.isFinite(Date.parse(snapshot.generatedAt))) throw new Error('invalid_snapshot');
      source.sha256 = createHash('sha256').update(serialized).digest('hex');
      source.generatedAt = snapshot.generatedAt;
      const queries = new Map();
      for (const query of snapshot.queries) {
        const item = { name: query?.package?.name, ecosystem: query?.package?.ecosystem, version: query?.version };
        if (!exact(item.name, item.version, item.ecosystem) || !Array.isArray(query.vulns)) throw new Error('invalid_snapshot');
        item.name = normalizeName(item.name, item.ecosystem);
        if (queries.has(keyOf(item))) throw new Error('invalid_snapshot');
        queries.set(keyOf(item), query);
      }
      for (const item of unique.values()) {
        const query = queries.get(keyOf(item));
        if (!query) { issue(item.file, 'The analyst snapshot has no result for this exact package version.'); continue; }
        addMatches(item, query.vulns);
        for (const advisory of query.vulns) details.set(advisory.id, advisory);
        checked.add(keyOf(item));
      }
      checkedAt = new Date().toISOString();
      limitations.push('This offline snapshot was explicitly supplied by the caller; freshness and provenance require analyst verification. Missing package queries are not treated as clean results.');
    } catch { matches.clear(); details.clear(); checked.clear(); failed = true; issue('', 'The analyst advisory snapshot is invalid or exceeds its processing limit.'); }
  } else if (requested && unique.size) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    options.signal?.addEventListener('abort', abort, { once: true });
    if (options.signal?.aborted) controller.abort();
    const timeout = setTimeout(abort, Math.max(1, deadline - Date.now()));
    const request = async (url, body) => {
      if (requests >= caps.maxRequests) throw new Error('request_limit');
      if (controller.signal.aborted || Date.now() >= deadline) throw new Error('deadline');
      requests++;
      let rejectAbort;
      const interrupted = new Promise((_, reject) => { rejectAbort = () => reject(new Error('deadline')); controller.signal.addEventListener('abort', rejectAbort, { once: true }); });
      try {
        const work = async () => {
          const response = await (options.fetchImpl || globalThis.fetch)(url, {
            method: body ? 'POST' : 'GET', headers: body ? { 'content-type': 'application/json', accept: 'application/json' } : { accept: 'application/json' },
            body: body ? JSON.stringify(body) : undefined, redirect: 'error', credentials: 'omit', signal: controller.signal
          });
          if (!response || !response.ok || response.redirected || (response.url && response.url !== url)) throw new Error('http_error');
          const length = response.headers?.get?.('content-length');
          if (length && (!/^\d+$/.test(length) || Number(length) > caps.maxResponseBytes)) { void response.body?.cancel?.().catch(() => {}); throw new Error('response_limit'); }
          if (!response.body?.getReader) throw new Error('invalid_response');
          const reader = response.body.getReader(), chunks = [];
          let total = 0;
          const cancel = () => { void reader.cancel().catch(() => {}); };
          controller.signal.addEventListener('abort', cancel, { once: true });
          try {
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              total += value.byteLength;
              bytesReceived += value.byteLength;
              if (total > caps.maxResponseBytes || bytesReceived > caps.maxResponseBytes * 4) throw new Error('response_limit');
              chunks.push(Buffer.from(value));
            }
          } catch (error) { void reader.cancel().catch(() => {}); throw error; }
          finally { controller.signal.removeEventListener('abort', cancel); }
          return JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
        };
        return await Promise.race([work(), interrupted]);
      } finally { controller.signal.removeEventListener('abort', rejectAbort); }
    };
    try {
      const all = [...unique.values()];
      for (let offset = 0; offset < all.length; offset += caps.batchSize) {
        const batch = all.slice(offset, offset + caps.batchSize);
        const response = await request(OSV_BATCH, { queries: batch.map(item => ({ package: { name: item.name, ecosystem: item.ecosystem }, version: item.version })) });
        if (!plain(response) || !Array.isArray(response.results) || response.results.length !== batch.length) throw new Error('invalid_response');
        for (let i = 0; i < batch.length; i++) {
          const result = response.results[i];
          if (!plain(result) || result.error) throw new Error('invalid_response');
          addMatches(batch[i], result.vulns === undefined ? [] : result.vulns);
          if (result.next_page_token) issue(batch[i].file, 'OSV returned paginated results; additional advisories were not retrieved.');
          else checked.add(keyOf(batch[i]));
        }
      }
      checkedAt = new Date().toISOString();
      const ids = new Set([...matches.values()].flatMap(set => [...set]));
      for (const id of ids) {
        const advisory = await request(`${OSV_DETAIL}${encodeURIComponent(id)}`);
        if (!plain(advisory) || advisory.id !== id) throw new Error('invalid_response');
        details.set(id, advisory);
      }
    } catch (error) {
      failed = true;
      const reason = error?.message === 'request_limit' ? 'Dependency advisory request limit reached.' : error?.message === 'response_limit' ? 'Dependency advisory response byte limit reached.' : error?.message === 'deadline' || controller.signal.aborted ? 'Dependency advisory deadline reached or the scan was cancelled.' : 'The OSV advisory request failed or returned an invalid response.';
      issue('', reason);
    } finally { clearTimeout(timeout); controller.abort(); options.signal?.removeEventListener('abort', abort); }
  }
  findingsLoop: for (const item of mapped.packages) {
    for (const id of matches.get(keyOf(item)) || []) {
      if (findings.length >= 2000) { issue(item.file, 'Dependency advisory finding output limit reached (2,000).'); break findingsLoop; }
      const advisory = details.get(id);
      if (advisory?.withdrawn) { issue(item.file, 'OSV returned a withdrawn advisory; its applicability requires review.'); continue; }
      const severity = severityOf(advisory, item);
      findings.push({
        ruleId: 'DEPENDENCY_KNOWN_VULNERABILITY', title: `Known dependency advisory: ${id}`, category: 'dependencies',
        ...severity, file: item.file, line: item.line, evidence: `${item.name}@${item.version} (${item.ecosystem}; ${item.relationship}) — ${id}`,
        description: `The exact declared package version matched ${id} in ${source.name}. ${advisory ? 'Advisory details were retrieved.' : 'Advisory details could not be retrieved.'} This identifies a known package advisory, not a demonstrated exploitable path in this extension.${severity.advisorySeverity === 'unknown' ? ' Advisory severity is unknown; medium is a review priority, not a CVSS estimate.' : ''}`,
        recommendation: `Review ${id}, confirm applicability, and update the locked dependency to a maintained version outside its affected range.`,
        source: 'dependency', confidence: advisory ? 'high' : 'medium', advisoryId: id, advisoryUrl: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
        package: { name: item.name, version: item.version, ecosystem: item.ecosystem, relationship: item.relationship },
        risk_context: {aliases:[id,...(advisory?.aliases||[])], exposure:'unknown'}
      });
    }
  }
  const advisoryComplete = requested && checked.size === unique.size && !failed && issues.length === 0;
  const notApplicable = mapped.inputs === 0 && unique.size === 0 && issues.length === 0;
  const status = notApplicable ? 'not_applicable' : !requested ? 'not_requested' : advisoryComplete ? 'completed' : failed && checked.size === 0 ? 'failed' : 'partial';
  return {
    version: '1.0', status, packages: mapped.packages, findings,
    coverage: { complete: notApplicable || (inventoryComplete && advisoryComplete), inventoryComplete, advisoryComplete: notApplicable || advisoryComplete, inputs: mapped.inputs,
      packagesIdentified: mapped.packages.length, uniquePackageVersions: unique.size, packagesChecked: checked.size, omitted: mapped.omitted, requests, bytesReceived, issues },
    source, checkedAt, durationMs: Date.now() - started, limitations
  };
}
