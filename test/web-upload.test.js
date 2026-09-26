import test from 'node:test';
import assert from 'node:assert/strict';
import { WEB_UPLOAD_LIMITS } from '../src/scan-limits.js';
import { validateScanInput, WebInputError } from '../src/web-input.js';
import { validateUploadPaths, selectionFromFiles, selectionFromDrop, encodeUploadSelection } from '../src/web-upload.js';

function file(name, content = '# Local helper', relativePath = '') {
  const result = new File([content], name);
  Object.defineProperty(result, 'webkitRelativePath', { value: relativePath });
  return result;
}
const encoded = (path, content = 'hello') => ({ path, contentBase64: Buffer.from(content).toString('base64') });
const bundle = files => ({ kind: 'files', filename: 'My extracted project', files });

test('folder selection retains nested paths, dotfiles, Unicode, empty files and exact binary bytes', async () => {
  const selection = selectionFromFiles([
    file('package.json', '{"name":"folder-probe"}', 'My project/package.json'),
    file('server.js', 'throw new Error("Never execute");', 'My project/src/server.js'),
    file('.env', 'EXAMPLE=unused', 'My project/.env'),
    file('日本語.md', '# 日本語', 'My project/docs/日本語.md'),
    file('empty.txt', '', 'My project/empty.txt'),
    file('tool.wasm', new Uint8Array([0, 97, 115, 109, 255]), 'My project/bin/tool.wasm')
  ], true);
  assert.equal(selection.filename, 'My project');
  const progress = [];
  const payload = await encodeUploadSelection(selection, (done, total) => progress.push([done, total]));
  assert.deepEqual(validateScanInput(payload), payload);
  assert.deepEqual(payload.files.map(item => item.path), ['package.json', 'src/server.js', '.env', 'docs/日本語.md', 'empty.txt', 'bin/tool.wasm']);
  assert.deepEqual(Buffer.from(payload.files.at(-1).contentBase64, 'base64'), Buffer.from([0, 97, 115, 109, 255]));
  assert.deepEqual(progress.at(-1), [6, 6]);
});

test('individual files and multiple files form one scan without stripping actual subfolders', async () => {
  assert.equal(selectionFromFiles([file('server.js')]).filename, 'server.js');
  const selection = selectionFromFiles([file('SKILL.md'), file('server.py')]);
  assert.equal(selection.filename, 'Uploaded files');
  assert.equal(validateScanInput(await encodeUploadSelection(selection)).files.length, 2);
  assert.throws(() => selectionFromFiles([]), /containing files/);
  assert.throws(() => selectionFromFiles([file('archive.zip')]), /Extract the ZIP first/);
  assert.throws(() => selectionFromFiles([file('server.js')], true), /folder structure/);
});

test('upload paths reject traversal, absolute paths, Windows aliases and collisions', () => {
  for (const path of ['../outside.js', '/tmp/x', 'C:/x', 'C:\\x', 'dir\\x', 'a//b', 'a/./b', 'a/../b', 'a/CON.txt', 'a/com¹.js', 'a/nul', 'a/aux .js', 'a/x:stream', 'a/x.', 'a/x ', 'a/ x', 'a/\0x', 'a/\u202ex', 'a/'.repeat(33) + 'b', 'x'.repeat(121)]) {
    assert.throws(() => validateScanInput(bundle([encoded(path)])), WebInputError, path);
  }
  for (const paths of [['src/A.js', 'src/a.js'], ['a', 'a/b'], ['a/b', 'a'], ['café.md', 'cafe\u0301.md']]) {
    assert.throws(() => validateUploadPaths(paths), /duplicate|both/);
  }
  for (const filename of ['../project', 'C:/project', 'folder/name', 'NUL', '']) assert.throws(() => validateScanInput({ ...bundle([encoded('a')]), filename }), WebInputError);
});

test('uploads reject malformed content and unknown nested fields before staging', () => {
  for (const contentBase64 of ['a', '!!!!', 'YQ', 'YQ===', 'YR==', 'YQ==\n', null, 5]) {
    assert.throws(() => validateScanInput(bundle([{ path: 'a.js', contentBase64 }])), WebInputError);
  }
  for (const entry of [{ ...encoded('a'), symlink: '/outside' }, { ...encoded('a'), mode: 511 }, null, [], { path: 'a' }]) {
    assert.throws(() => validateScanInput(bundle([entry])), WebInputError);
  }
  const accessor = { path: 'a', get contentBase64() { throw new Error('Must not read accessor'); } };
  assert.throws(() => validateScanInput(bundle([accessor])), WebInputError);
  assert.throws(() => validateScanInput({ ...bundle([encoded('a')]), dynamic: true }), WebInputError);
});

test('client and server reject oversized selections whole, including too many empty files', () => {
  assert.throws(() => selectionFromFiles([file('a', new Uint8Array(WEB_UPLOAD_LIMITS.maxFileBytes + 1))]), /32 MiB/);
  assert.throws(() => validateScanInput(bundle([encoded('a', Buffer.alloc(WEB_UPLOAD_LIMITS.maxFileBytes + 1))])), error => error.statusCode === 413);
  const oneMiB = encoded('a', Buffer.alloc(WEB_UPLOAD_LIMITS.maxFileBytes));
  assert.throws(() => validateScanInput(bundle(Array.from({ length: WEB_UPLOAD_LIMITS.maxTotalBytes / WEB_UPLOAD_LIMITS.maxFileBytes + 1 }, (_, i) => ({ ...oneMiB, path: `${i}.txt` })))), error => error.statusCode === 413);
  assert.throws(() => validateScanInput(bundle(Array.from({ length: WEB_UPLOAD_LIMITS.maxFiles + 1 }, (_, i) => encoded(`${i}.txt`, '')))), error => error.statusCode === 413);
  assert.throws(() => validateUploadPaths(Array.from({ length: Math.floor(WEB_UPLOAD_LIMITS.maxEntries / 3) + 1 }, (_, i) => `${i}/nested/file.txt`)), /too many/);
});

test('larger selections reach the published file, folder and count boundaries', () => {
  const atFileLimit = encoded('SKILL.md', Buffer.alloc(WEB_UPLOAD_LIMITS.maxFileBytes, 32));
  assert.equal(validateScanInput(bundle([atFileLimit])).files.length, 1);
  // Metadata-only browser files prove aggregate preflight without allocating 256 MiB.
  const files = Array.from({ length: 8 }, (_, i) => ({ name: `${i}.bin`, size: WEB_UPLOAD_LIMITS.maxFileBytes }));
  assert.equal(selectionFromFiles(files).totalBytes, WEB_UPLOAD_LIMITS.maxTotalBytes);
  assert.throws(() => selectionFromFiles([...files, { name: 'extra', size: 1 }]), /256 MiB/);
  const emptyFiles = Array.from({ length: WEB_UPLOAD_LIMITS.maxFiles }, (_, i) => encoded(`${i}.txt`, ''));
  assert.equal(validateScanInput(bundle(emptyFiles)).files.length, WEB_UPLOAD_LIMITS.maxFiles);
});

function entry(name, value) {
  if (Array.isArray(value)) return { name, isDirectory: true, createReader() {
    let offset = 0;
    return { readEntries(resolve) { const batch = value.slice(offset, offset + 100); offset += 100; resolve(batch); } };
  } };
  return { name, isFile: true, file(resolve) { resolve(file(name, value)); } };
}
const transfer = roots => ({ items: roots.map(root => ({ kind: 'file', webkitGetAsEntry: () => root })) });

test('folder drops read every directory batch and nested folder beyond the first 100 entries', async () => {
  const roots = [entry('extracted', [
    ...Array.from({ length: 205 }, (_, i) => entry(`${i}.md`, '# Helper')),
    entry('src', [entry('main.py', 'print("not executed")')])
  ])];
  const selection = await selectionFromDrop(transfer(roots));
  assert.equal(selection.filename, 'extracted');
  assert.equal(selection.files.length, 206);
  assert.equal(selection.files.at(-1).path, 'src/main.py');
  const mixed = await selectionFromDrop(transfer([entry('one', [entry('x.py', '')]), entry('two', [entry('x.py', '')])]));
  assert.deepEqual(mixed.files.map(item => item.path), ['one/x.py', 'two/x.py']);
});

test('failed or unsupported folder reads never silently fall back to a subset', async () => {
  await assert.rejects(selectionFromDrop({ items: [{ kind: 'file' }], files: [file('one')] }), /Choose files or Choose folder/);
  const bad = { name: 'bad', isDirectory: true, createReader: () => ({ readEntries(resolve, reject) { reject(new Error('unreadable')); } }) };
  await assert.rejects(selectionFromDrop(transfer([entry('good.md', '# Helper'), bad])), /unreadable/);
  await assert.rejects(selectionFromDrop(transfer([entry('empty', [])])), /containing files/);
  const broken = { name: 'broken', size: 1, arrayBuffer() { throw new Error('read failed'); } };
  await assert.rejects(encodeUploadSelection({ filename: 'broken', files: [{ path: 'broken', file: broken }] }), /could not be read/);
});
