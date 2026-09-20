import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { githubArchiveUrl, extractTar, acquireTarget } from '../src/acquire.js';
import { REPOSITORY_LIMITS } from '../src/scan-limits.js';
function archive(name, content = 'hello', type = '0') {
  const b = Buffer.alloc(512); b.write(name); b.write('0000644\0',100); b.write(content.length.toString(8).padStart(11,'0')+'\0',124); b[156] = type.charCodeAt(0); b.fill(32,148,156);
  b.write(b.reduce((a,v)=>a+v,0).toString(8).padStart(6,'0')+'\0 ',148);
  return Buffer.concat([b, Buffer.from(content), Buffer.alloc((512-content.length%512)%512),Buffer.alloc(1024)]);
}
test('GitHub acquisition restricts destination and credential-bearing URLs', () => {
  assert.equal(githubArchiveUrl('https://github.com/org/repo.git','feature/test'), 'https://codeload.github.com/org/repo/tar.gz/feature%2Ftest');
  for (const u of ['https://user:pass@github.com/o/r','https://github.com.evil.invalid/o/r','http://github.com/o/r','https://github.com/o/r/tree/main','https://github.com/o/r?token=secret']) assert.throws(()=>githubArchiveUrl(u));
});
test('archive extractor rejects traversal and ignores links', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(),'ag-tar-')); t.after(()=>fs.rm(root,{recursive:true,force:true}));
  await assert.rejects(extractTar(archive('repo/../../escaped'), root), /Unsafe/);
  await assert.rejects(extractTar(archive('repo/C:evil'), root), /Unsafe/);
  const result = await extractTar(archive('repo/link','outside','2'),root);
  assert.equal(result.skipped.length,1);
  assert.deepEqual(await fs.readdir(root),[]);
  await extractTar(archive('repo/SKILL.md'),root);
  assert.equal(await fs.readFile(path.join(root,'SKILL.md'),'utf8'),'hello');
});
test('archive checksums protect against malformed headers', async () => {
  const tar = archive('repo/file'); tar[0] = 90;
  await assert.rejects(extractTar(tar,os.tmpdir()),/checksum/);
});
test('bounded GitHub acquisition extracts and removes temporary source without running code', async()=>{
  const source = archive('repo/main.py','raise RuntimeError("must never execute")');
  let called;
  const acquired = await acquireTarget('https://github.com/example/repo',{
    ref:'abc123', fetchImpl:async(url,options)=>{
      called = {url,options};
      return new Response(gzipSync(source),{status:200});
    }
  });
  assert.equal(called.url,'https://codeload.github.com/example/repo/tar.gz/abc123');
  assert.equal(called.options.redirect,'error');
  assert.match(await fs.readFile(path.join(acquired.root,'main.py'),'utf8'),/must never execute/);
  await acquired.cleanup();
  await assert.rejects(fs.stat(acquired.root),{code:'ENOENT'});
});

test('GitHub archive commit metadata is retained without trusting a mutable requested ref', async () => {
  const commit = 'f'.repeat(40), field = `comment=${commit}\n`;
  let length = field.length + 2;
  while (String(length).length + 1 + field.length !== length) length = String(length).length + 1 + field.length;
  const metadata = archive('pax_global_header', `${length} ${field}`, 'g');
  const source = Buffer.concat([metadata.subarray(0, metadata.length - 1024), archive('repo/main.py', 'print("ready")')]);
  const acquired = await acquireTarget('https://github.com/example/repo', { ref: 'main', fetchImpl: async () => new Response(gzipSync(source)) });
  try {
    assert.equal(acquired.ref, 'main');
    assert.equal(acquired.resolvedCommit, commit);
    assert.equal(acquired.commitSource, 'GitHub archive metadata');
  } finally { await acquired.cleanup(); }
});

test('local Git commit metadata supports packed refs and rejects invalid object IDs', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-local-head-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.mkdir(path.join(root, '.git'));
  await fs.writeFile(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  await fs.writeFile(path.join(root, '.git', 'packed-refs'), `${'b'.repeat(40)} refs/heads/main\n`);
  assert.equal((await acquireTarget(root)).resolvedCommit, 'b'.repeat(40));
  await fs.writeFile(path.join(root, '.git', 'HEAD'), 'a'.repeat(41));
  assert.equal((await acquireTarget(root)).resolvedCommit, null);
});
test('oversized and failed downloads fail before extracting',async()=>{
  await assert.rejects(acquireTarget('https://github.com/example/repo',{fetchImpl:async()=>new Response('',{status:200,headers:{'content-length':String(REPOSITORY_LIMITS.maxDownloadBytes + 1)}})}),/100 MiB/);
  await assert.rejects(acquireTarget('https://github.com/example/repo',{fetchImpl:async()=>new Response('',{status:404})}),/HTTP 404/);
});

test('blocked transport retains a structured network cause instead of blaming the repository URL', async()=>{
  const cause = Object.assign(new Error('private diagnostic, never shown to a client'), { code:'EACCES', syscall:'connect' });
  await assert.rejects(acquireTarget('https://github.com/cathrynlavery/diagram-design', {
    fetchImpl:async()=>{ throw new TypeError('fetch failed', {cause}); }
  }), error => error.code === 'acquire_network_denied' && error.cause.cause === cause);
});

test('GitHub HTTP failures have specific codes and cancel unused response bodies', async()=>{
  for (const [status, headers, code] of [
    [404, {}, 'acquire_not_found'], [403, {}, 'acquire_access_denied'],
    [403, {'x-ratelimit-remaining':'0'}, 'acquire_rate_limit'],
    [429, {}, 'acquire_rate_limit'], [503, {}, 'acquire_unavailable'],
    [504, {}, 'acquire_timeout']
  ]) {
    let cancelled = false;
    const body = new ReadableStream({ cancel() { cancelled = true; } });
    await assert.rejects(acquireTarget('https://github.com/example/repo', {
      fetchImpl:async()=>new Response(body,{status,headers})
    }), {code});
    assert.equal(cancelled,true);
  }
});

test('interrupted response bodies remain network errors', async()=>{
  await assert.rejects(acquireTarget('https://github.com/example/repo', {
    fetchImpl:async()=>new Response(new ReadableStream({start(controller){controller.error(Object.assign(new Error('connection ended'),{code:'ECONNRESET'}));}}))
  }), {code:'acquire_network'});
});

test('workspace setup failures cancel an unused download without becoming timeout errors', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-acquire-setup-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  let cancelled = false;
  const body = new ReadableStream({ cancel() { cancelled = true; } });
  await assert.rejects(acquireTarget('https://github.com/example/repo', {
    acquireRoot: path.join(root, 'missing-parent'),
    fetchImpl: async () => new Response(body)
  }), { code: 'ENOENT' });
  assert.equal(cancelled, true, 'A setup error must release the unused response body');
  assert.deepEqual(await fs.readdir(root), [], 'Setup failure must not leave acquired source');
});

test('archive limit, invalid gzip and unsafe paths remain distinguishable from transport failures', async t=>{
  await assert.rejects(acquireTarget('https://github.com/example/repo', {
    fetchImpl:async()=>new Response('', {headers:{'content-length':String(REPOSITORY_LIMITS.maxDownloadBytes + 1)}})
  }), {code:'acquire_download_limit'});
  await assert.rejects(acquireTarget('https://github.com/example/repo', {
    fetchImpl:async()=>new Response('not a gzip archive')
  }), {code:'acquire_corrupt_archive'});
  const root = await fs.mkdtemp(path.join(os.tmpdir(),'ag-acquire-failure-'));
  t.after(()=>fs.rm(root,{recursive:true,force:true}));
  await assert.rejects(acquireTarget('https://github.com/example/repo', {
    acquireRoot:root, fetchImpl:async()=>new Response(gzipSync(archive('repo/../../escaped')))
  }), {code:'acquire_unsafe_archive'});
  assert.deepEqual(await fs.readdir(root),[], 'Failed extraction must remove its temporary directory');
});
