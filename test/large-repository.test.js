import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomFillSync } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { acquireTarget } from '../src/acquire.js';
import { MIB, REPOSITORY_LIMITS } from '../src/scan-limits.js';

// Binary fixtures are inert. They exercise real decompression and extraction,
// without contacting a network or loading code from the acquired repository.
function compressedArchive(size, random) {
  const archive = Buffer.alloc(512 + size + (512 - size % 512) % 512 + 1024);
  const header = archive.subarray(0, 512);
  header.write('repository/assets/fixture.bin');
  header.write('0000644\0', 100);
  header.write(size.toString(8).padStart(11, '0') + '\0', 124);
  header[156] = '0'.charCodeAt(0);
  header.fill(32, 148, 156);
  header.write(header.reduce((sum, value) => sum + value, 0).toString(8).padStart(6, '0') + '\0 ', 148);
  const content = archive.subarray(512, 512 + size);
  if (random) randomFillSync(content);
  else content.fill(0x61);
  const digest = createHash('sha256').update(content).digest('hex');
  return { compressed: gzipSync(archive, { level: 1 }), digest };
}

async function digestFile(filename) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filename)) hash.update(chunk);
  return hash.digest('hex');
}

test('larger bounded repositories download and extract intact', { timeout: 120000 }, async t => {
  // Run large fixtures sequentially and hash extracted files as streams, so the
  // test does not retain a second full copy of each expanded file.
  for (const fixture of [
    { name: 'archive larger than the former 20 MiB download cap', size: 21 * MIB, random: true },
    { name: 'archive larger than the former 64 MiB expanded cap', size: 65 * MIB, random: false }
  ]) {
    await t.test(fixture.name, async t => {
      const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-large-repository-'));
      t.after(() => fs.rm(root, { recursive: true, force: true }));
      const { compressed, digest } = compressedArchive(fixture.size, fixture.random);
      if (fixture.random) assert.ok(compressed.length > 20 * MIB, 'Fixture must exceed the previous compressed limit');
      assert.ok(compressed.length < REPOSITORY_LIMITS.maxDownloadBytes);
      const acquired = await acquireTarget('https://github.com/example/large-repository', {
        acquireRoot: root,
        fetchImpl: async () => new Response(compressed, {
          status: 200,
          headers: { 'content-length': String(compressed.length) }
        })
      });
      const filename = path.join(acquired.root, 'assets', 'fixture.bin');
      assert.equal((await fs.stat(filename)).size, fixture.size);
      assert.equal(await digestFile(filename), digest);
      await acquired.cleanup();
      assert.deepEqual(await fs.readdir(root), [], 'Successful cleanup must remove all acquired source');
    });
  }
});

test('downloads without Content-Length still stop at the raised cap and cancel the stream', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-large-stream-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  // Each repeated chunk is a complete valid gzip member. This also exercises a
  // streaming decompressor without allocating a 100 MiB compressed payload.
  const chunk = gzipSync(randomFillSync(Buffer.alloc(MIB)), { level: 1 });
  const maxChunks = Math.ceil(REPOSITORY_LIMITS.maxDownloadBytes / chunk.length) + 4;
  let chunksSent = 0;
  let cancelled = false;
  const body = new ReadableStream({
    pull(controller) {
      if (chunksSent === maxChunks) { controller.close(); return; }
      chunksSent += 1;
      controller.enqueue(chunk);
    },
    cancel() { cancelled = true; }
  });
  await assert.rejects(acquireTarget('https://github.com/example/large-repository', {
    acquireRoot: root,
    fetchImpl: async () => new Response(body)
  }), error => error.code === 'acquire_download_limit' && /100 MiB/.test(error.message));
  assert.equal(cancelled, true);
  assert.ok(chunksSent * chunk.length > REPOSITORY_LIMITS.maxDownloadBytes, 'The streamed byte count must trigger the limit');
  // The Web stream queue and Node async-iterator adapter can each prefetch one
  // member before the byte-count transform rejects the overflowing member.
  assert.ok(chunksSent <= Math.ceil(REPOSITORY_LIMITS.maxDownloadBytes / chunk.length) + 2, `The response must stop reading promptly (read ${chunksSent} chunks)`);
  assert.deepEqual(await fs.readdir(root), [], 'Oversized downloads must not leave temporary source behind');
});

test('streamed decompression stops at 512 MiB and removes its partial archive', { timeout: 120000 }, async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-expanded-stream-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  // Reuse a small compressed member instead of constructing a 512 MiB Buffer.
  // Keep the fixture finite even if the expansion guard accidentally regresses.
  const member = gzipSync(Buffer.alloc(MIB, 0x61), { level: 1 });
  const maxMembers = REPOSITORY_LIMITS.maxExpandedBytes / MIB + 256;
  assert.ok(member.length * maxMembers < REPOSITORY_LIMITS.maxDownloadBytes,
    'The expanded cap must trigger independently of the compressed cap');
  let membersSent = 0;
  let cancelled = false;
  const body = new ReadableStream({
    pull(controller) {
      if (membersSent === maxMembers) { controller.close(); return; }
      membersSent += 1;
      controller.enqueue(member);
    },
    cancel() { cancelled = true; }
  });
  await assert.rejects(acquireTarget('https://github.com/example/large-repository', {
    acquireRoot: root,
    fetchImpl: async () => new Response(body)
  }), error => error.code === 'acquire_expanded_limit' && /512 MiB/.test(error.message));
  assert.equal(cancelled, true, 'The decompression guard must cancel its source stream');
  assert.ok(membersSent * MIB > REPOSITORY_LIMITS.maxExpandedBytes);
  assert.ok(membersSent < maxMembers, 'Backpressure must prevent reading the entire fixture');
  assert.deepEqual(await fs.readdir(root), [], 'The oversized expanded archive and source directory must be removed');
});
