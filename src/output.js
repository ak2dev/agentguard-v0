import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

export async function ensureOutputDirectory(directory) {
  const absolute = path.resolve(directory), root = path.parse(absolute).root;
  let current = root;
  for (const piece of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, piece);
    let info = await fs.lstat(current).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
    if (!info) {
      try { await fs.mkdir(current, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      info = await fs.lstat(current);
    }
    if (info.isSymbolicLink() || !info.isDirectory()) throw new Error('Output directories must be real directories without symbolic links or junctions.');
  }
  return absolute;
}

/** Write a private artifact via an exclusive sibling file, then replace the destination atomically. */
export async function writeArtifact(filename, content) {
  const absolute = path.resolve(filename), directory = await ensureOutputDirectory(path.dirname(absolute));
  const checkTarget = async () => {
    const existing = await fs.lstat(absolute).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
    if (existing && (existing.isSymbolicLink() || !existing.isFile())) throw new Error('Refusing to replace a report path that is a link or non-regular file.');
  };
  await checkTarget();
  const temporary = path.join(directory, `.agentguard-${randomUUID()}.tmp`);
  try {
    await fs.writeFile(temporary, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await checkTarget();
    await fs.rename(temporary, absolute);
  } finally { await fs.unlink(temporary).catch(error => { if (error.code !== 'ENOENT') throw error; }); }
  return absolute;
}
