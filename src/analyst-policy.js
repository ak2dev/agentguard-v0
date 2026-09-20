import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';

/** Read only the analyst's explicit CLI argument; never discover policies in targets. */
export async function readAnalystPolicy(filename) {
  const absolute = path.resolve(filename);
  let cursor = absolute;
  while (true) {
    const info = await fs.lstat(cursor);
    if (info.isSymbolicLink()) throw new Error('Analyst policy paths must not contain links or junctions.');
    if (cursor === absolute && (!info.isFile() || info.nlink !== 1 || info.size > 1048576)) throw new Error('Analyst policy must be a regular file of at most 1 MiB without hard links.');
    const parent = path.dirname(cursor); if (parent === cursor) break; cursor = parent;
  }
  const before = await fs.lstat(absolute);
  const handle = await fs.open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || opened.nlink !== 1 || opened.ino !== before.ino || opened.dev !== before.dev) throw new Error('Analyst policy changed during validation.');
    const buffer = Buffer.alloc(1048577);
    let count = 0;
    while (count < buffer.length) { const { bytesRead } = await handle.read(buffer, count, buffer.length - count, count); if (!bytesRead) break; count += bytesRead; }
    const after = await handle.stat();
    if (count > 1048576 || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs) throw new Error('Analyst policy changed or exceeded its size limit.');
    let value;
    try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, count))); }
    catch { throw new Error('Analyst policy is not valid UTF-8 JSON.'); }
    const { validateCompositionPolicy } = await import('./composition.js');
    return validateCompositionPolicy(value);
  } finally { await handle.close(); }
}
