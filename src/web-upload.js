import { WEB_UPLOAD_LIMITS as limits } from './scan-limits.js';

// Portable relative names only, never host paths. Keep original spelling for evidence.
export function validateUploadPath(value) {
  if (typeof value !== 'string' || !value || !value.isWellFormed() || value.length > limits.maxPathLength
      || /[\\:<>"|?*\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u.test(value)) {
    throw new Error('A selected path is invalid. Use relative file names without special path characters.');
  }
  const parts = value.split('/');
  if (parts.length > limits.maxDepth || parts.some(part => !part || part.length > 120
      || part === '.' || part === '..' || part.startsWith(' ')
      || /[ .]$/.test(part) || /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:[ .]|$)/iu.test(part))) {
    throw new Error('A selected path is too deep or contains an unsupported file or folder name.');
  }
  return value;
}

export function validateUploadPaths(paths) {
  const files = new Set(), directories = new Set();
  for (const name of paths) {
    const key = validateUploadPath(name).normalize('NFC').toLowerCase();
    if (files.has(key)) throw new Error('The selection contains duplicate file paths. Choose one project folder at a time.');
    files.add(key);
    const parts = key.split('/');
    for (let i = 1; i < parts.length; i++) directories.add(parts.slice(0, i).join('/'));
    if (files.size + directories.size > limits.maxEntries) throw new Error('The selection contains too many files and folders. Choose a smaller project folder.');
  }
  for (const name of files) if (directories.has(name)) throw new Error('A selected name is used as both a file and a folder.');
}

function checkSize(size, total, count) {
  if (count > limits.maxFiles) throw new Error(`Choose no more than ${limits.maxFiles.toLocaleString('en-US')} files.`);
  if (!Number.isSafeInteger(size) || size < 0 || size > limits.maxFileBytes) throw new Error('Each uploaded file must be no larger than 32 MiB. Choose a smaller project folder.');
  if (total > limits.maxTotalBytes) throw new Error('The selected files exceed the 256 MiB upload limit. Choose a smaller project folder.');
}

export function prepareUploadSelection(items) {
  if (!items.length) throw new Error('Choose files or a folder containing files.');
  let totalBytes = 0;
  for (const item of items) { totalBytes += item.file.size; checkSize(item.file.size, totalBytes, items.length); }
  validateUploadPaths(items.map(item => item.path));
  const firstRoot = items[0].path.split('/')[0];
  const singleFolder = items.every(item => item.path.startsWith(`${firstRoot}/`));
  const files = items.map(item => ({ file: item.file, path: singleFolder ? item.path.slice(firstRoot.length + 1) : item.path }));
  if (files.length === 1 && /\.zip$/i.test(files[0].path)) throw new Error('Extract the ZIP first, then choose or drop its extracted folder here.');
  return { filename: singleFolder ? firstRoot : files.length === 1 ? files[0].path : 'Uploaded files', files, totalBytes };
}

export function selectionFromFiles(files, folder = false) {
  const items = Array.from(files, file => ({ file, path: folder ? file.webkitRelativePath : file.name }));
  if (folder && items.some(item => !item.path?.includes('/'))) throw new Error('This browser could not read the folder structure. Try Choose folder in Chrome or Edge.');
  return prepareUploadSelection(items);
}

// Capture entries synchronously during drop, before the browser protects its data store.
export async function selectionFromDrop(dataTransfer) {
  const items = Array.from(dataTransfer.items || []).filter(item => item.kind === 'file');
  const roots = items.map(item => (item.getAsEntry || item.webkitGetAsEntry)?.call(item));
  if (!roots.length || roots.some(entry => !entry)) {
    throw new Error('This browser could not read the dropped items. Use Choose files or Choose folder instead.');
  }
  const files = [];
  let totalBytes = 0, entries = 0;
  async function visit(entry, parent = '') {
    if (++entries > limits.maxEntries) throw new Error('The folder contains too many entries. Choose a smaller project folder.');
    const relative = validateUploadPath(`${parent}${entry.name}`);
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      totalBytes += file.size;
      checkSize(file.size, totalBytes, files.length + 1);
      files.push({ file, path: relative });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      // Chromium returns at most 100 entries per call; keep reading to exhaustion.
      for (;;) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        for (const child of batch) await visit(child, `${relative}/`);
      }
    } else throw new Error('A dropped item could not be read. Choose the folder again.');
  }
  for (const entry of roots) await visit(entry);
  return prepareUploadSelection(files);
}

export async function encodeUploadSelection(selection, progress = () => {}) {
  if (!selection?.files.length) throw new Error('Choose files or an extracted folder to scan.');
  const files = [];
  for (const { file, path } of selection.files) {
    let bytes;
    try { bytes = new Uint8Array(await file.arrayBuffer()); }
    catch { throw new Error('A selected file could not be read. Choose the folder again and retry.'); }
    if (bytes.length !== file.size) throw new Error('A selected file changed while being read. Choose the folder again.');
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
    files.push({ path, contentBase64: btoa(binary) });
    progress(files.length, selection.files.length);
  }
  return { kind: 'files', filename: selection.filename, files };
}
