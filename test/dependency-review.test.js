import test from 'node:test';
import assert from 'node:assert/strict';
import { reviewDependencies } from '../src/dependency-review.js';

const json = body => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
const record = (file, content) => ({ file, text: typeof content === 'string' ? content : JSON.stringify(content, null, 2) });
const lock = (entries = {}, version = 3) => record('package-lock.json', {
  lockfileVersion: version,
  packages: { '': { dependencies: { alpha: '^1.0.0' } }, 'node_modules/alpha': { version: '1.0.0' }, ...entries }
});
const advisory = (id = 'GHSA-aaaa-bbbb-cccc') => ({ id, database_specific: { severity: 'HIGH' } });
const snapshot = (queries = []) => ({ version: 1, generatedAt: '2026-09-01T00:00:00.000Z', queries });
const query = (name, version, vulns = [], ecosystem = 'npm') => ({ package: { name, ecosystem }, version, vulns });

test('npm lock v2/v3 maps exact direct and transitive versions locally without network', async () => {
  for (const version of [2, 3]) {
    const result = await reviewDependencies([lock({
      'node_modules/alpha/node_modules/beta': { version: '2.3.4', dev: true },
      'node_modules/@scope/other': { version: '3.0.0-rc.1' }
    }, version)], { fetchImpl() { throw new Error('must never call'); } });
    assert.equal(result.status, 'not_requested');
    assert.equal(result.packages.length, 3);
    assert.deepEqual(result.packages.map(item => item.relationship), ['direct', 'transitive', 'transitive']);
    assert.equal(result.packages[1].development, true);
    assert.equal(result.coverage.inventoryComplete, true);
    assert.equal(result.coverage.advisoryComplete, false);
    assert.equal(result.coverage.packagesChecked, 0);
    assert.ok(result.packages.every(item => item.line > 1));
  }
});

test('npm v1 preserves nested transitive pins and does not call hoisted top-level entries direct', async () => {
  const result = await reviewDependencies([record('npm-shrinkwrap.json', { lockfileVersion: 1, dependencies: {
    alpha: { version: '1.0.0', dependencies: { beta: { version: '2.0.1' } } },
    hoisted: { version: '4.0.0' }
  } })]);
  assert.equal(result.packages.find(item => item.name === 'beta').relationship, 'transitive');
  assert.equal(result.packages.find(item => item.name === 'hoisted').relationship, 'unknown');
  assert.equal(result.coverage.inventoryComplete, true);
});

test('npm aliases use registry package identity and preserve root directness', async () => {
  const result = await reviewDependencies([record('package-lock.json', { lockfileVersion: 3, packages: {
    '': { dependencies: { alias: 'npm:original@1.2.3' } },
    'node_modules/alias': { name: 'original', version: '1.2.3' }
  } })]);
  assert.equal(result.packages[0].name, 'original');
  assert.equal(result.packages[0].relationship, 'direct');
});

test('exact Python pins and Poetry package records are inventoried without resolving installer directives', async () => {
  const result = await reviewDependencies([
    record('requirements-dev.txt', '# pinned graph\nFlask_Session==1.2.3\nrequests[security]==2.20.0 ; python_version >= "3"\ncryptography==41.0.0 \\\n --hash=sha256:abc123\n'),
    record('poetry.lock', '[[package]]\nname = "child"\nversion = "3.1.2"\n[package.dependencies]\nversion = "ignore-this-key"\n[[package]]\nname = "next"\nversion = "2.0.0"\n[metadata]\nlock-version = "2.1"\n')
  ]);
  assert.equal(result.coverage.inventoryComplete, true);
  assert.deepEqual(result.packages.map(item => item.name), ['flask-session', 'requests', 'cryptography', 'child', 'next']);
  assert.ok(result.packages.every(item => item.relationship === 'unknown'));
  assert.equal(result.packages[3].version, '3.1.2');
});

test('Python requirements lock files supply exact pins to offline threat matching', async () => {
  const result = await reviewDependencies([record('requirements.lock', 'requests==2.20.0\n'), record('requirements-dev.lock', 'Flask_Session==1.2.3\n')]);
  assert.equal(result.coverage.inventoryComplete, true);
  assert.deepEqual(result.packages.map(item => [item.ecosystem, item.name, item.version]), [['PyPI', 'requests', '2.20.0'], ['PyPI', 'flask-session', '1.2.3']]);
});

test('malformed lockfiles, links, wildcard pins and unsupported manifests have incomplete inventory', async () => {
  for (const input of [
    record('package-lock.json', '{'),
    record('package-lock.json', { lockfileVersion: 8 }),
    record('package-lock.json', { lockfileVersion: 3, packages: {} }),
    record('package.json', null),
    record('package.json', { dependencies: [] }),
    lock({ 'node_modules/local': { link: true, resolved: '../workspace' } }),
    record('requirements.txt', 'name==1.*\n-r remote.txt\nother>=2\n'),
    record('pnpm-lock.yaml', 'lockfileVersion: 9'),
    record('poetry.lock', '[[package]]\nname="local"\nversion="1.0.0"\n[package.source]\ntype="git"\nurl="https://private.invalid/repo"')
  ]) {
    const result = await reviewDependencies([input]);
    assert.equal(result.coverage.inventoryComplete, false, input.file);
    assert.equal(result.coverage.complete, false);
    assert.ok(result.coverage.issues.length);
  }
});

test('manifests without a supported lock expose missing transitive coverage', async () => {
  const missing = await reviewDependencies([record('package.json', { dependencies: { alpha: '^1.0.0' } })]);
  assert.equal(missing.coverage.complete, false);
  assert.equal(missing.coverage.inventoryComplete, false);
  const empty = await reviewDependencies([record('package.json', { name: 'empty', private: true }), record('README.md', 'No dependencies')]);
  assert.equal(empty.status, 'not_applicable');
  assert.equal(empty.coverage.complete, true);
});

test('inconsistent lockfiles cannot silently omit manifest or root declared dependencies', async () => {
  const root = await reviewDependencies([record('package-lock.json', { lockfileVersion: 3, packages: { '': { dependencies: { missing: '^1' } } } })]);
  assert.equal(root.coverage.inventoryComplete, false);
  const manifest = await reviewDependencies([lock(), record('package.json', { dependencies: { missing: '^1' } })]);
  assert.equal(manifest.coverage.inventoryComplete, false);
  assert.match(manifest.coverage.issues[0].reason, /absent/);
});

test('missing required transitive resolutions prevent complete inventory and offline advisory review', async () => {
  for (const version of [2, 3]) {
    const input = record('package-lock.json', { lockfileVersion: version, packages: {
      '': { dependencies: { parent: '1.0.0' } },
      'node_modules/parent': { version: '1.0.0', dependencies: { 'missing-transitive': '1.0.0' } }
    } });
    const result = await reviewDependencies([input], { snapshot: snapshot([query('parent', '1.0.0')]) });
    assert.equal(result.packages.length, 1);
    assert.equal(result.coverage.packagesChecked, 1);
    assert.equal(result.status, 'partial');
    assert.equal(result.coverage.inventoryComplete, false);
    assert.equal(result.coverage.advisoryComplete, false);
    assert.equal(result.coverage.complete, false);
    assert.match(result.coverage.issues[0].reason, /missing-transitive.*node_modules\/parent.*absent/);
  }
});

test('required transitive edges resolve nested, hoisted and scoped locked packages', async () => {
  for (const location of ['node_modules/child', 'node_modules/alpha/node_modules/child', 'node_modules/alpha/node_modules/@scope/parent/node_modules/child']) {
    const result = await reviewDependencies([lock({
      'node_modules/alpha': { version: '1.0.0', dependencies: { '@scope/parent': '2.0.0' } },
      'node_modules/alpha/node_modules/@scope/parent': { version: '2.0.0', dependencies: { child: '3.0.0' } },
      [location]: { version: '3.0.0' }
    })]);
    assert.equal(result.coverage.inventoryComplete, true, `${location}: ${JSON.stringify(result.coverage.issues)}`);
  }
});

test('an unrelated sibling subtree cannot satisfy a missing dependency', async () => {
  const result = await reviewDependencies([lock({
    'node_modules/alpha': { version: '1.0.0', dependencies: { child: '^3' } },
    'node_modules/other': { version: '2.0.0' },
    'node_modules/other/node_modules/child': { version: '3.0.0' }
  })]);
  assert.equal(result.coverage.inventoryComplete, false);
  assert.match(result.coverage.issues[0].reason, /child.*node_modules\/alpha.*absent/);
});

test('resolution checks the nearest exact pin and does not fall through a conflicting nested package', async () => {
  const result = await reviewDependencies([lock({
    'node_modules/alpha': { version: '1.0.0', dependencies: { child: '3.0.0' } },
    'node_modules/alpha/node_modules/child': { version: '2.0.0' },
    'node_modules/child': { version: '3.0.0' }
  })]);
  assert.equal(result.coverage.inventoryComplete, false);
  assert.match(result.coverage.issues[0].reason, /child.*locked exact version/);
});

test('absent optional dependencies and optional peers do not make a valid inventory incomplete', async () => {
  const root = { dependencies: { alpha: '^1.0.0', absent: '1.0.0' }, optionalDependencies: { absent: '1.0.0' },
    peerDependencies: { 'optional-peer': '^2' }, peerDependenciesMeta: { 'optional-peer': { optional: true } } };
  const result = await reviewDependencies([lock({
    '': root,
    'node_modules/alpha': { version: '1.0.0', dependencies: { absent: '1.0.0' }, optionalDependencies: { absent: '1.0.0' },
      peerDependencies: { 'optional-peer': '^2' }, peerDependenciesMeta: { 'optional-peer': { optional: true } },
      devDependencies: { 'upstream-development-only': '^1' } },
    'node_modules/optional-peer': { peer: true, optional: true }
  }), record('package.json', root)], { snapshot: snapshot([query('alpha', '1.0.0')]) });
  assert.equal(result.coverage.inventoryComplete, true, JSON.stringify(result.coverage.issues));
  assert.equal(result.status, 'completed');
  assert.equal(result.packages.length, 1);
});

test('present optional packages still require their own declared runtime dependencies', async () => {
  const result = await reviewDependencies([lock({
    '': { optionalDependencies: { alpha: '1.0.0' } },
    'node_modules/alpha': { version: '1.0.0', optional: true, dependencies: { missing: '^1' } }
  })]);
  assert.equal(result.coverage.inventoryComplete, false);
  assert.match(result.coverage.issues[0].reason, /missing.*absent/);
});

test('required peers must resolve alongside or above the consumer', async () => {
  for (const location of [null, 'node_modules/alpha/node_modules/peer', 'node_modules/peer']) {
    const result = await reviewDependencies([lock({
      'node_modules/alpha': { version: '1.0.0', peerDependencies: { peer: '^2' } },
      ...(location ? { [location]: { version: '2.0.0' } } : {})
    })]);
    assert.equal(result.coverage.inventoryComplete, location === 'node_modules/peer', String(location));
    if (!result.coverage.inventoryComplete) assert.match(result.coverage.issues[0].reason, /Required peer dependency peer.*absent/);
  }
});

test('manifest declarations must agree with lock root specifications and optional-peer metadata', async () => {
  for (const manifest of [
    { dependencies: { alpha: '^2.0.0' } },
    { devDependencies: { alpha: '^1.0.0' } },
    { name: 'stale-empty-manifest' }
  ]) {
    const result = await reviewDependencies([lock(), record('package.json', manifest)]);
    assert.equal(result.coverage.inventoryComplete, false);
    assert.match(result.coverage.issues[0].reason, /differs from the lockfile root/);
  }
  const peer = await reviewDependencies([lock({ '': { peerDependencies: { alpha: '^1.0.0' } } }),
    record('package.json', { peerDependencies: { alpha: '^1.0.0' }, peerDependenciesMeta: { alpha: { optional: true } } })]);
  assert.equal(peer.coverage.inventoryComplete, false);
  assert.match(peer.coverage.issues[0].reason, /optional-peer metadata/);
});

test('root development dependencies are required while malformed dependency declarations are incomplete', async () => {
  for (const entries of [
    { '': { devDependencies: { missing: '^1' } } },
    { 'node_modules/alpha': { version: '1.0.0', dependencies: ['child'] } },
    { 'node_modules/alpha': { version: '1.0.0', dependencies: { child: null } } },
    { 'node_modules/alpha': { version: '1.0.0', dependencies: { '../child': '1.0.0' } } },
    { 'node_modules/alpha': { version: '1.0.0', dependencies: { child: '1.0.0' } }, 'node_modules/alpha/../node_modules/child': { version: '1.0.0' } }
  ]) {
    const result = await reviewDependencies([lock(entries)]);
    assert.equal(result.coverage.inventoryComplete, false, JSON.stringify(entries));
  }
});

test('transitive alias resolution uses the installed alias location and verifies package identity', async () => {
  for (const name of ['original', 'wrong-package']) {
    const result = await reviewDependencies([lock({
      'node_modules/alpha': { version: '1.0.0', dependencies: { alias: 'npm:original@2.0.0' } },
      'node_modules/alias': { name, version: '2.0.0' }
    })]);
    assert.equal(result.coverage.inventoryComplete, name === 'original');
  }
});

test('OSV opt-in sends only exact identity triples to fixed endpoints and finds transitive advisories', async () => {
  const calls = [];
  const result = await reviewDependencies([
    lock({ 'node_modules/alpha/node_modules/beta': { version: '2.3.4', resolved: 'https://user:credential@private.invalid/beta.tar.gz' } }),
    record('mcp.json', { apiKey: 'never-send-this-fake-secret', instructions: 'source content never leaves' })
  ], { dependencyReview: true, fetchImpl: async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/querybatch')) return json({ results: [{}, { vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] });
    return json(advisory());
  } });
  assert.equal(result.status, 'completed');
  assert.equal(result.coverage.packagesChecked, 2);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].package.relationship, 'transitive');
  assert.equal(result.findings[0].severity, 'high');
  assert.equal(result.findings[0].source, 'dependency');
  assert.equal(calls[0].url, 'https://api.osv.dev/v1/querybatch');
  assert.equal(calls[1].url, 'https://api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc');
  const outgoing = JSON.stringify(calls);
  for (const forbidden of ['never-send-this', 'private.invalid', 'credential@', 'apiKey', 'instructions', 'source content']) assert.ok(!outgoing.includes(forbidden), forbidden);
  for (const { init } of calls) { assert.equal(init.redirect, 'error'); assert.equal(init.credentials, 'omit'); assert.ok(!Object.keys(init.headers).some(name => /authorization/i.test(name))); }
  assert.deepEqual(JSON.parse(calls[0].init.body), { queries: [
    { package: { name: 'alpha', ecosystem: 'npm' }, version: '1.0.0' },
    { package: { name: 'beta', ecosystem: 'npm' }, version: '2.3.4' }
  ] });
});

test('duplicate exact identities are queried once but evidence preserves both source files', async () => {
  let count = 0;
  const another = { ...lock(), file: 'nested/package-lock.json' };
  const result = await reviewDependencies([lock(), another], { dependencyReview: true, fetchImpl: async (url, init) => {
    count++;
    if (url.endsWith('querybatch')) { assert.equal(JSON.parse(init.body).queries.length, 1); return json({ results: [{ vulns: [{ id: 'CVE-2026-1000' }] }] }); }
    return json({ id: 'CVE-2026-1000', affected: [{ package: { ecosystem: 'npm', name: 'alpha' }, ecosystem_specific: { severity: 'MODERATE' } }] });
  } });
  assert.equal(count, 2);
  assert.equal(result.coverage.uniquePackageVersions, 1);
  assert.equal(result.findings.length, 2);
  assert.equal(result.findings[0].severity, 'medium');
  assert.equal(result.findings[0].advisorySeverity, 'medium');
});

test('advisories lacking an explicit severity label remain unknown with review priority', async () => {
  const result = await reviewDependencies([lock()], { snapshot: snapshot([query('alpha', '1.0.0', [{ id: 'CVE-2026-1000', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }])]) });
  assert.equal(result.findings[0].severity, 'medium');
  assert.equal(result.findings[0].advisorySeverity, 'unknown');
  assert.match(result.findings[0].description, /not a CVSS estimate/);
});

test('HTTP errors, redirects, malformed batch results and invalid advisory IDs never become clean', async () => {
  for (const fetchImpl of [
    async () => new Response('{}', { status: 503 }),
    async () => ({ ok: true, redirected: true }),
    async () => ({ ok: true, redirected: false, url: 'https://attacker.invalid/' }),
    async () => json({ results: [] }),
    async () => json({ results: [{ error: 'bad package' }] }),
    async () => json({ results: [{ vulns: [{ id: '../../private' }] }] }),
    async () => { throw new Error('SECRET PROVIDER ERROR'); }
  ]) {
    const result = await reviewDependencies([lock()], { dependencyReview: true, fetchImpl });
    assert.equal(result.status, 'failed');
    assert.equal(result.coverage.complete, false);
    assert.equal(result.coverage.packagesChecked, 0);
    assert.ok(!JSON.stringify(result).includes('SECRET PROVIDER ERROR'));
  }
  await assert.rejects(reviewDependencies([lock()], { dependencyReview: true, endpoint: 'https://attacker.invalid' }), /fixed public OSV/);
});

test('partial pages and unavailable advisory details retain findings and incomplete coverage', async () => {
  const page = await reviewDependencies([lock()], { dependencyReview: true, fetchImpl: async url => url.endsWith('querybatch')
    ? json({ results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }], next_page_token: 'more' }] }) : json(advisory()) });
  assert.equal(page.status, 'partial');
  assert.equal(page.findings.length, 1);
  assert.equal(page.coverage.packagesChecked, 0);
  assert.match(page.coverage.issues[0].reason, /paginated/);
  const missingDetails = await reviewDependencies([lock()], { dependencyReview: true, fetchImpl: async url => url.endsWith('querybatch')
    ? json({ results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] }) : new Response('{}', { status: 503 }) });
  assert.equal(missingDetails.status, 'partial');
  assert.equal(missingDetails.findings[0].advisorySeverity, 'unknown');
  assert.equal(missingDetails.coverage.complete, false);
});

test('request count and response byte limits preserve explicit incomplete coverage', async () => {
  const capped = await reviewDependencies([lock()], { dependencyReview: true, maxRequests: 1, fetchImpl: async () => json({ results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] }) });
  assert.equal(capped.coverage.requests, 1);
  assert.equal(capped.findings.length, 1);
  assert.match(capped.coverage.issues[0].reason, /request limit/);
  for (const headers of [{}, { 'content-length': '9999' }]) {
    const large = await reviewDependencies([lock()], { dependencyReview: true, maxResponseBytes: 64, fetchImpl: async () => new Response('x'.repeat(512), { headers }) });
    assert.equal(large.status, 'failed');
    assert.match(large.coverage.issues[0].reason, /byte limit/);
  }
});

test('deadline and external cancellation bound stalled fetches and streamed bodies', async () => {
  const started = Date.now();
  const timeout = await reviewDependencies([lock()], { dependencyReview: true, timeoutMs: 25, fetchImpl: async () => new Promise(() => {}) });
  assert.equal(timeout.status, 'failed');
  assert.ok(Date.now() - started < 1500);
  assert.match(timeout.coverage.issues[0].reason, /deadline/);
  let cancelled = false;
  const controller = new AbortController();
  const promise = reviewDependencies([lock()], { dependencyReview: true, signal: controller.signal, fetchImpl: async () => new Response(new ReadableStream({ cancel() { cancelled = true; } })) });
  setTimeout(() => controller.abort(), 25);
  const result = await promise;
  assert.equal(result.status, 'failed');
  assert.equal(cancelled, true);
});

test('package and input limits are visible rather than omitted as clean coverage', async () => {
  const packages = await reviewDependencies([lock({ 'node_modules/beta': { version: '2.0.0' } })], { maxPackages: 1 });
  assert.equal(packages.packages.length, 1);
  assert.equal(packages.coverage.omitted, 1);
  assert.equal(packages.coverage.inventoryComplete, false);
  const bytes = await reviewDependencies([lock()], { maxFileBytes: 10 });
  assert.equal(bytes.packages.length, 0);
  assert.equal(bytes.coverage.complete, false);
  assert.match(bytes.coverage.issues[0].reason, /byte limit/);
});

test('long requirements whitespace is processed with a bounded linear comment scan', async () => {
  const started = performance.now();
  const result = await reviewDependencies([record('requirements.txt', `alpha==1.0.0${' '.repeat(200000)}unsupported`)]);
  assert.equal(result.coverage.complete, false);
  assert.ok(performance.now() - started < 1500);
});

test('analyst-owned exact-query snapshots are reproducible and incomplete when an identity is missing', async () => {
  const owned = snapshot([query('alpha', '1.0.0', [advisory()])]);
  const result = await reviewDependencies([lock()], { snapshot: owned, fetchImpl() { throw new Error('offline'); } });
  assert.equal(result.status, 'completed');
  assert.match(result.source.sha256, /^[a-f0-9]{64}$/);
  assert.equal(result.source.generatedAt, owned.generatedAt);
  const missing = await reviewDependencies([lock({ 'node_modules/beta': { version: '2.0.0' } })], { snapshot: owned });
  assert.equal(missing.status, 'partial');
  assert.equal(missing.coverage.packagesChecked, 1);
  assert.equal(missing.findings.length, 1);
  const hostile = await reviewDependencies([lock(), record('advisories.json', owned)]);
  assert.equal(hostile.status, 'not_requested');
  assert.equal(hostile.findings.length, 0);
});

test('invalid snapshots and withdrawn advisories do not certify a package as clean', async () => {
  const invalid = await reviewDependencies([lock()], { snapshot: snapshot([query('alpha', '1.0.0', [advisory()]), query('alpha', '1.0.0')]) });
  assert.equal(invalid.status, 'failed');
  assert.equal(invalid.coverage.packagesChecked, 0);
  assert.equal(invalid.findings.length, 0);
  const withdrawn = await reviewDependencies([lock()], { snapshot: snapshot([query('alpha', '1.0.0', [{ ...advisory(), withdrawn: '2026-09-03T00:00:00Z' }])]) });
  assert.equal(withdrawn.status, 'partial');
  assert.equal(withdrawn.findings.length, 0);
  assert.match(withdrawn.coverage.issues[0].reason, /withdrawn/);
});
