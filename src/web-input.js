import { githubArchiveUrl } from './acquire.js';
import { WEB_UPLOAD_LIMITS } from './scan-limits.js';
import { validateUploadPath, validateUploadPaths } from './web-upload.js';
import { validateAttachments } from './scanner-import.js';
import { parseBaseline } from './risk-diff.js';

export const MAX_UPLOAD_BYTES = WEB_UPLOAD_LIMITS.maxFileBytes;
export const SUPPORTED_FILE_TYPES = Object.freeze([
  '.md', '.txt', '.json', '.jsonc', '.yaml', '.yml', '.toml', '.ini', '.conf', '.config',
]);

export class WebInputError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = 'WebInputError';
    this.statusCode = statusCode;
  }
}

const fail = message => { throw new WebInputError(message); };
const own = (value, key) => Object.hasOwn(value, key);
const fieldsByKind = Object.freeze({
  github: new Set(['kind', 'url', 'ref', 'purpose', 'aiReview', 'dependencyReview', 'externalReports', 'baseline']),
  file: new Set(['kind', 'filename', 'content', 'purpose', 'aiReview', 'dependencyReview', 'externalReports', 'baseline']),
  text: new Set(['kind', 'filename', 'content', 'purpose', 'aiReview', 'dependencyReview', 'externalReports', 'baseline']),
  files: new Set(['kind', 'filename', 'files', 'purpose', 'aiReview', 'dependencyReview', 'externalReports', 'baseline']),
});

function boundedString(value, label, maximum) {
  if (typeof value !== 'string') fail(`${label} must be text.`);
  if (value.length > maximum) fail(`${label} is too long (maximum ${maximum} characters).`);
  if (!value.isWellFormed() || value.includes('\0')) fail(`${label} contains invalid text.`);
  return value;
}

function filenameFor(value) {
  const filename = boundedString(value, 'Filename', 120);
  if (!/^[A-Za-z0-9_.-]+$/.test(filename)
      || /[. ]$/.test(filename)
      || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(filename)) {
    fail('Use a plain filename with letters, numbers, dots, underscores, or hyphens, without folders.');
  }
  const dot = filename.lastIndexOf('.');
  if (dot <= 0 || !/[A-Za-z0-9]/.test(filename.slice(0, dot))
      || !SUPPORTED_FILE_TYPES.includes(filename.slice(dot).toLowerCase())) {
    fail(`Supported file types: ${SUPPORTED_FILE_TYPES.join(', ')}.`);
  }
  return filename;
}

function dataKeys(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    fail('Send one scan request as a JSON object.');
  }

  // Read data properties only: callers must not smuggle inherited options or accessors.
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.some(key => typeof key !== 'string' || !own(descriptors[key], 'value') || !descriptors[key].enumerable)) {
    fail('Scan requests must contain ordinary JSON fields.');
  }
  return keys;
}

export function validateFileBundle(value) {
  const filename = boundedString(value.filename, 'Folder name', 120);
  try { validateUploadPath(filename); } catch (error) { fail(error.message); }
  if (filename.includes('/')) fail('Use one folder name, without a local filesystem path.');
  if (!Array.isArray(value.files) || !value.files.length) fail('Choose files or a folder containing files.');
  if (value.files.length > WEB_UPLOAD_LIMITS.maxFiles) throw new WebInputError(`The selection exceeds the ${WEB_UPLOAD_LIMITS.maxFiles.toLocaleString('en-US')} file upload limit.`, 413);
  const files = [];
  let totalBytes = 0;
  for (const file of value.files) {
    const keys = dataKeys(file);
    if (keys.length !== 2 || !keys.includes('path') || !keys.includes('contentBase64')) fail('Each uploaded file needs only a relative path and base64 content.');
    try { validateUploadPath(file.path); } catch (error) { fail(error.message); }
    if (typeof file.contentBase64 !== 'string') fail('Uploaded file content must be base64 encoded.');
    if (file.contentBase64.length > Math.ceil(WEB_UPLOAD_LIMITS.maxFileBytes / 3) * 4) throw new WebInputError('Each uploaded file must be no larger than 32 MiB.', 413);
    const bytes = Buffer.from(file.contentBase64, 'base64');
    if (bytes.toString('base64') !== file.contentBase64) fail('Uploaded file content must be valid base64.');
    totalBytes += bytes.length;
    if (bytes.length > WEB_UPLOAD_LIMITS.maxFileBytes || totalBytes > WEB_UPLOAD_LIMITS.maxTotalBytes) throw new WebInputError('Uploads are limited to 32 MiB per file and 256 MiB total.', 413);
    files.push({ path: file.path, contentBase64: file.contentBase64 });
  }
  try { validateUploadPaths(files.map(file => file.path)); } catch (error) { fail(error.message); }
  return { filename, files };
}

/** Validate browser input without accepting local paths, runtime flags, or scanner options. */
export function validateScanInput(value) {
  const keys = dataKeys(value);
  const kind = own(value, 'kind') ? value.kind : undefined;
  if (typeof kind !== 'string' || !own(fieldsByKind, kind)) {
    fail('Choose a GitHub repository, files, a folder, or pasted text.');
  }
  if (keys.some(key => !fieldsByKind[kind].has(key))) {
    fail('The scan request contains unsupported fields.');
  }

  let purpose;
  if (own(value, 'purpose')) {
    purpose = boundedString(value.purpose, 'Purpose', 1000).trim();
    if (/[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(purpose)) fail('Purpose contains invalid text.');
  }
  if (own(value, 'aiReview') && typeof value.aiReview !== 'boolean') fail('AI Review must be explicitly enabled or disabled.');
  if (own(value, 'dependencyReview') && typeof value.dependencyReview !== 'boolean') fail('Dependency review must be explicitly enabled or disabled.');
  const optionalPurpose = { ...(purpose ? { purpose } : {}), ...(own(value, 'aiReview') ? { aiReview: value.aiReview } : {}), ...(own(value, 'dependencyReview') ? { dependencyReview: value.dependencyReview } : {}) };
  try {
    validateAttachments(value.externalReports, value.baseline);
    if (value.baseline !== undefined) { parseBaseline(value.baseline); optionalPurpose.baseline = value.baseline; }
    if (value.externalReports !== undefined) optionalPurpose.externalReports = value.externalReports.map(report => ({ name: report.name, content: report.content }));
  } catch (error) { fail(error.message); }

  if (kind === 'files') return { kind, ...validateFileBundle(value), ...optionalPurpose };

  if (kind === 'github') {
    if (!own(value, 'url')) fail('Enter a GitHub repository URL.');
    const url = boundedString(value.url, 'Repository URL', 2048).trim();
    // Match the submitted root URL before URL parsing can remove dot segments,
    // interpret backslashes, decode escapes, or silently normalize credentials.
    if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/i.test(url)) {
      fail('Use a public HTTPS github.com/owner/repository URL without credentials, query parameters, or extra paths.');
    }
    const ref = own(value, 'ref') ? boundedString(value.ref, 'Git reference', 200) : 'HEAD';
    try {
      githubArchiveUrl(url, ref);
    } catch {
      fail('Enter a valid GitHub repository root URL and a branch or commit reference.');
    }
    const normalizedUrl = new URL(url);
    return { kind, url: normalizedUrl.href.replace(/\/$/, ''), ref, ...optionalPurpose };
  }

  const filename = filenameFor(own(value, 'filename') ? value.filename : kind === 'text' ? 'SKILL.md' : undefined);
  if (!own(value, 'content') || typeof value.content !== 'string') fail('File content must be UTF-8 text.');
  // Count bytes, not characters: non-ASCII text can occupy several UTF-8 bytes.
  if (Buffer.byteLength(value.content, 'utf8') > MAX_UPLOAD_BYTES) {
    throw new WebInputError('The file exceeds the 32 MiB text limit.', 413);
  }
  if (!value.content.isWellFormed() || value.content.includes('\0')) fail('File content must be valid UTF-8 text without NUL bytes.');
  if (!value.content.trim()) fail('Add some content to scan.');
  return { kind, filename, content: value.content, ...optionalPurpose };
}
