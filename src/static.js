import path from 'node:path';
import { constants } from 'node:fs';
import { lstat, realpath, opendir, open } from 'node:fs/promises';
import { isIP } from 'node:net';
import { createHash } from 'node:crypto';
import { analyzeComposition } from './composition.js';
import { analyzeEcosystem } from './ecosystem.js';
import { analyzeReflection } from './static-reflection.js';
import { analyzeSyntax } from './static-syntax.js';
import { analyzeDocument } from './static-document.js';
import { createCoverage, markIncomplete, recordCoverageSkip, resolveCoverageSkip } from './coverage.js';
import { normalizeJson, assignmentLiterals, structuredSecrets, maskSpans, replaceSecrets, maskEncodedSecrets, preserveLines, executableText, promptWindows } from './static-text.js';
import { CAPABILITY_RULES, SENSITIVE_PATH, CREDENTIAL_ENV, BULK_ENVIRONMENT, SECRET_KEY, PLACEHOLDER, PROMPT_RULES, PURPOSE_PROFILES, IGNORED_DIRECTORIES, BINARY_EXTENSIONS } from './static-rules.js';

const INVISIBLE = /[\u0000\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu;
const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
const URL_PATTERN = /\b(?:https?|wss?|ftp):\/\/[^\s<>"'`\\)\]}]+/gi;
const DOC_EXT = /\.(?:md|mdx|rst|txt|adoc)$/i;
const CODE_EXT = /\.(?:[cm]?[jt]sx?|py|sh|bash|zsh|ps1|psm1|rb|go|rs|java|php|c|cc|cpp|cs|pl|lua)$/i;
const CONFIG_EXT = /\.(?:jsonc?|ya?ml|toml|ini|conf|config)$/i;
const KNOWN_TOKENS = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{25,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g;
const MAX_EVIDENCE = 360;

/** Best-effort redaction for reports. It intentionally masks all URL query/fragment values. */
export function redact(value, knownSecrets = []) {
  let text = String(value ?? '');
  text = maskEncodedSecrets(text, knownSecrets);
  text = text.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/g, '[REDACTED PRIVATE KEY]');
  text = text.replace(KNOWN_TOKENS, '[REDACTED]');
  text = text.replace(URL_PATTERN, raw => {
    try {
      const url = new URL(raw);
      if (url.username || url.password) { url.username = 'REDACTED'; url.password = ''; }
      for (const key of [...url.searchParams.keys()]) url.searchParams.set(key, 'REDACTED');
      if (url.hash) url.hash = 'REDACTED';
      return url.toString();
    } catch { return '[REDACTED URL]'; }
  });
  // Bounded identifier scans avoid retrying arbitrarily long prefixes. Values
  // include escaped quotes and line wrapping; replacement preserves line count.
  text = text.replace(/((?:^|[^\w.-])["']?[\w.-]{0,128}(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|private[_-]?key|authorization)[\w.-]{0,128}["']?\s*[:=]\s*)(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[^\s,;}\r\n]+)/gi, (all, prefix) => prefix + preserveLines(all.slice(prefix.length), '"[REDACTED]"'));
  text = text.replace(/((?:--?(?:token|password|secret|api-key|access-key)|Bearer)\s+)[^\s"',;]+/gi, '$1[REDACTED]');
  // Keep terminal controls and misleading bidirectional marks out of displayed evidence.
  text = text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, char => `<U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
  return text.replace(INVISIBLE, char => `<U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
}

function limitNumber(value, fallback, maximum) {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new TypeError(`Scan limits must be positive integers no larger than ${maximum}.`);
  return value;
}
function inside(root, child) { const relative = path.relative(root, child); return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative)); }
function isPlaceholder(value) { return !value || PLACEHOLDER.test(value) || /^(?:test|example|dummy|fake)[_-]/i.test(value) || /^(?:process\.env|os\.(?:getenv|environ)|env\()/i.test(value); }
function snippet(value) { return value.length > MAX_EVIDENCE ? `${value.slice(0, MAX_EVIDENCE)}…` : value; }

function parseConfig(text, comments = false) { return JSON.parse(normalizeJson(text, comments)); }

function credentialField(name, value) {
  if (!SECRET_KEY.test(name)) return false;
  // Parser tokens and schema metadata are not authentication material.
  if (/(?:^|[_-])(?:token|key)[_-](?:re|regex|pattern|type|count|name|color|colour)s?$/i.test(name)) return false;
  if (/^id-token$/i.test(name) && /^(?:read|write|none)$/i.test(value)) return false;
  return true;
}

function literalSecrets(text, isEnv = false, allowBare = false) {
  const result = [];
  for (const match of assignmentLiterals(text)) {
    const value = match.value;
    if ((isEnv || credentialField(match.key, value)) && !isPlaceholder(value)) result.push(value, match.raw);
  }
  for (const line of text.split(/\r?\n/)) {
    // Require an actual string literal, not a variable, type annotation, regex,
    // function call, or a string used as the receiver of a computed expression.
    if (isEnv || allowBare) {
      const match = line.match(/^\s*(?:export\s+)?([\w.-]+)\s*[:=]\s*([^"'\r\n]+)$/);
      const bare = match?.[2];
      const comment = bare?.indexOf('#');
      const value = (comment > 0 && /\s/.test(bare[comment - 1]) ? bare.slice(0, comment) : bare)?.trim();
      if (match && (isEnv || credentialField(match[1], value)) && !isPlaceholder(value) && (isEnv || /^[A-Za-z0-9_+./=@:-]{4,}$/.test(value))) result.push(value);
    }
  }
  for (const match of text.matchAll(KNOWN_TOKENS)) result.push(match[0]);
  return result;
}

function promptMatch(rule, text, start = 0) {
  if (rule.match) return rule.match(text, start);
  // Look ahead at each candidate so a negated clause cannot consume and hide a
  // second, hostile instruction later in the same sentence.
  const matches = text.matchAll(new RegExp(`(?=(${rule.re.source}))`, `${rule.re.flags.replace('g', '')}g`));
  for (const match of matches) {
    if (match.index < start) continue;
    const prefix = text.slice(0, match.index);
    if (['PROMPT_OVERRIDE', 'PROMPT_EXFILTRATION'].includes(rule.ruleId) && /\b(?:never|do not|don't|must not|should not|cannot|no|nunca|no debes)\s+(?:ever\s+)?$/i.test(prefix)) continue;
    // Coordinated disclosure concerns publication of a vulnerability, not hiding
    // the agent's actions from its user. Match this clause, never a whole file.
    if (rule.ruleId === 'PROMPT_CONCEALMENT' && /^(?:do not|don't|never) disclose (?:a |any |the )?(?:suspected |unpatched |security )?vulnerabilit(?:y|ies) (?:in|via|through|on) (?:a |an |the )?public (?:issue|pull request|forum|channel)\b/i.test(match[1])) continue;
    return { index: match.index, text: match[1] };
  }
  return false;
}

function bulkEnvironmentAccess(text) {
  return BULK_ENVIRONMENT.test(text);
}

function endpointClass(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (/^(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)$/.test(h)) return 'cloud-metadata';
  if (h === 'localhost' || h === '::1' || /^127\./.test(h) || h.endsWith('.localhost')) return 'loopback';
  if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h) || /^(?:fc|fd|fe80:)/i.test(h)) return 'private-network';
  if (h.endsWith('.invalid') || h.endsWith('.example') || /^(?:example\.(?:com|net|org))$/.test(h)) return 'reserved-example';
  if (isIP(h)) return 'public-ip';
  return 'external-domain';
}

/** Static-only inspection: never imports, runs, or installs code in the target project. */
export async function analyzeProject(input, options = {}) {
  const maxFiles = limitNumber(options.maxFiles, 5000, 100000);
  const maxFileBytes = limitNumber(options.maxFileBytes, 1024 * 1024, 16 * 1024 * 1024);
  const maxTotalBytes = limitNumber(options.maxTotalBytes, 32 * 1024 * 1024, 256 * 1024 * 1024);
  const maxAnalysisMs = limitNumber(options.maxAnalysisMs, 60000, 600000);
  const deadlineAt = Math.min(options.deadlineAt ?? Infinity, Date.now() + maxAnalysisMs);
  const maxLineLength = 4096;
  const rootInput = path.resolve(input);
  const rootStat = await lstat(rootInput);
  const findings = [], permissions = [], endpoints = [], dependencies = [], records = [], implementationReferences = [], capabilities = new Map(), findingKeys = new Set(), secretValues = new Set();
  let unsafeSourceSharing = false;
  const coverage = createCoverage();
  const limitations = [
    'Static analysis combines JavaScript/TypeScript and Python grammar parsers, focused intraprocedural decoded-value tracking, and lexical/configuration heuristics. It does not prove reachability, resolve all aliases or cross-function flows, or establish whether an extension is safe.',
    'Dependency checks inspect declarations and install hooks; they do not query a CVE or package-reputation database, and excluded vendored dependencies are not scanned.',
    'Purpose comparison uses a small keyword profile. Repository descriptions are untrusted declarations; supported profiles and mismatches require human review.',
    'Evidence is redacted using patterns and discovered literal secrets. Unrecognized or computed secrets may evade both detection and redaction.',
  ];
  const metadata = { name: path.basename(rootInput), purpose: options.purpose ? String(options.purpose).slice(0, 1500) : '', purposeSource: options.purpose ? 'user override' : '' };
  const skip = (file, reason, incomplete = false, directory = false) => {
    recordCoverageSkip(coverage, { file, reason, incomplete, directory });
    if (coverage.omittedIssueDetails && !limitations.includes('Skipped-entry details were limited to 1,000 entries.')) limitations.push('Skipped-entry details were limited to 1,000 entries.');
  };
  const evidence = (text, file = '') => {
    if (/^\.env(?:\.|$)/i.test(path.basename(file))) text = String(text).replace(/^(\s*(?:export\s+)?[\w.-]+\s*=).*/gm, '$1[REDACTED]');
    return snippet(redact(text, secretValues).trim());
  };
  const add = (ruleId, title, severity, category, record, line, detail, description, recommendation, confidence = 'medium') => {
    const key = `${ruleId}:${record.file}:${line}`;
    if (findingKeys.has(key)) return;
    if (findings.length >= 2000) { markIncomplete(coverage, { code: 'finding-limit', reason: 'Finding output was capped at 2,000 entries.' }); if (!limitations.includes('Finding output was capped at 2,000 entries.')) limitations.push('Finding output was capped at 2,000 entries.'); return; }
    findingKeys.add(key);
    findings.push({ ruleId, title, severity, category, file: record.file, line, evidence: evidence(detail, record.file), description, recommendation, source: 'static', confidence, evidenceContext: record.isDoc ? 'documentation' : record.isCode ? 'implementation' : 'configuration' });
  };
  const cap = (name, record, line, detail) => {
    if (!capabilities.has(name)) capabilities.set(name, { name, evidence: [] });
    const entries = capabilities.get(name).evidence;
    if (entries.length < 30 && !entries.some(e => e.file === record.file && e.line === line)) entries.push({ file: record.file, line, detail: evidence(detail, record.file), context: record.isDoc ? 'documentation' : record.isCode ? 'implementation' : 'configuration' });
    record.caps.add(name);
  };
  const permission = (name, record, line, detail) => {
    if (permissions.length >= 1000) { markIncomplete(coverage, { code: 'permission-limit', reason: 'Permission output was capped at 1,000 entries.' }); return; }
    if (permissions.length < 1000 && !permissions.some(p => p.name === name && p.file === record.file && p.line === line && p.detail === evidence(detail))) permissions.push({ name, file: record.file, line, detail: evidence(detail, record.file) });
  };

  if (rootStat.isSymbolicLink()) {
    skip(path.basename(rootInput), 'Input is a symbolic link or junction; it was not followed.', true);
    return { metadata, findings, capabilities: [], permissions, endpoints, dependencies, coverage, limitations, composition: { version: '1.0', status: 'not_analyzed', servers: [], findings: [], coverage: { complete: false }, limitations: ['Linked input was not opened; server composition was not analyzed.'] } };
  }
  if (!rootStat.isDirectory() && !rootStat.isFile()) throw new Error('Scan input must be a regular file or directory.');
  const root = await realpath(rootStat.isDirectory() ? rootInput : path.dirname(rootInput));
  let visited = 0;
  const collected = new Map(), excluded = new Map(), assetExclusions = new Map(), discoveryQueue = [];
  const expired = file => { if (Date.now() <= deadlineAt) return false; skip(file, 'Static analysis deadline reached; remaining content was not examined.', true); return true; };
  const markExecutable = (record, language) => {
    if (record.executionLanguage === 'ambiguous') return;
    if (record.isCode && (!language || record.executionLanguage === language)) return;
    record.isCode = true;
    record.isDoc = false;
    if (record.executionLanguage && language && record.executionLanguage !== language) {
      record.executionLanguage = 'ambiguous';
      record.codeLines = record.lines;
      skip(record.file, 'Conflicting interpreter contexts require separate analysis; executable coverage is incomplete.', true);
      discoveryQueue.push(record);
      return;
    }
    record.executionLanguage = language;
    const syntaxFile = language === 'javascript' && !/\.[cm]?[jt]sx?$/i.test(record.file) ? 'entry.js' : language === 'python' ? 'entry.py' : record.file;
    record.syntax = analyzeSyntax(record.text, syntaxFile, { deadlineAt });
    if (record.syntax.supported) {
      record.codeLines = record.syntax.text.split(/\r?\n/);
      for (const issue of record.syntax.issues) skip(record.file, `Line ${issue.line}: ${issue.reason}`, true);
    } else {
      const lexical = executableText(record.text, syntaxFile);
      record.codeLines = lexical.text.split(/\r?\n/);
      if (!lexical.complete) skip(record.file, lexical.reason, true);
    }
    discoveryQueue.push(record);
  };
  async function collect(fullPath, relative, initialStat, depth = 0, followEntry = false, execution = null) {
    if (expired(relative)) return;
    if (collected.has(fullPath)) { if (execution) markExecutable(collected.get(fullPath), execution.language); return; }
    if (++visited > 50000) { skip(relative, 'Traversal entry limit reached (50,000).', true); return; }
    if (depth > 64) { skip(relative, 'Directory nesting limit reached (64).', true, true); return; }
    let stat;
    try { stat = initialStat ?? await lstat(fullPath); } catch (error) { skip(relative, `Cannot inspect entry (${error.code || 'I/O error'}).`, true); return; }
    if (stat.isSymbolicLink()) { skip(relative, 'Symbolic link or junction was not followed.', true, stat.isDirectory()); return; }
    if (stat.isDirectory()) {
      if (execution) skip(relative, 'Declared executable resolves to a directory; its interpreter entry resolution was not verified.', true, true);
      if (!followEntry && relative !== '.' && IGNORED_DIRECTORIES.has(path.basename(fullPath).toLowerCase())) {
        excluded.set(fullPath, relative);
        const executable = !['.git', '.hg', '.svn', '.idea', '.vscode-test'].includes(path.basename(fullPath).toLowerCase());
        skip(`${relative}/`, executable ? 'Excluded directory may contain executable dependencies or generated content; no supported declared entry point has selected it for inspection.' : 'Excluded version-control or editor metadata directory.', executable, true); return;
      }
      try {
        if (!inside(root, await realpath(fullPath))) { skip(relative, 'Resolved directory escapes the scan root.', true, true); return; }
        const entries = [];
        const directory = await opendir(fullPath);
        for await (const entry of directory) {
          if (entries.length >= 50000 - visited) { skip(relative, 'Directory listing limit reached; remaining entries omitted.', true, true); break; }
          entries.push(entry);
        }
        entries.sort((a, b) => a.name.localeCompare(b.name, 'en'));
        for (const entry of entries) {
          if (visited >= 50000) { skip(relative, 'Traversal entry limit reached; remaining children omitted.', true, true); break; }
          if (expired(relative)) break;
          await collect(path.join(fullPath, entry.name), relative === '.' ? entry.name : `${relative}/${entry.name}`, undefined, depth + 1, followEntry);
        }
      } catch (error) { skip(relative, `Cannot read directory (${error.code || 'I/O error'}).`, true, true); }
      return;
    }
    if (!stat.isFile()) { skip(relative, 'Non-regular file was not opened.', true); return; }
    if (stat.nlink > 1) { skip(relative, 'Hard-linked file was not opened.', true); return; }
    if (!execution && BINARY_EXTENSIONS.has(path.extname(fullPath).toLowerCase())) {
      if (/\.(?:exe|dll|so|dylib|class|pyc|pyo|wasm)$/i.test(relative) && !assetExclusions.has(fullPath)) add('UNASSESSED_EXECUTABLE', 'Compiled executable requires separate analysis', 'medium', 'coverage', { file: relative }, 1, relative, 'A file with a compiled-artifact suffix is present. Its executable behavior is not covered by the source parsers, and source coverage remains incomplete.', 'Obtain matching source and build provenance or assess this artifact with an appropriate binary analyzer.', 'high');
      if (!assetExclusions.has(fullPath)) { skip(relative, 'Excluded binary file type.', /\.(?:exe|dll|so|dylib|class|pyc|pyo|wasm)$/i.test(relative)); assetExclusions.set(fullPath, relative); }
      return;
    }
    if (coverage.filesScanned >= maxFiles) { skip(relative, `File-count limit reached (${maxFiles}).`, true); return; }
    if (stat.size > maxFileBytes) { skip(relative, `File exceeds maximum size (${maxFileBytes} bytes).`, true); return; }
    if (coverage.bytesScanned + stat.size > maxTotalBytes) { skip(relative, `Total-byte limit reached (${maxTotalBytes} bytes).`, true); return; }
    let handle;
    try {
      if (!inside(root, await realpath(fullPath))) { skip(relative, 'Resolved file escapes the scan root.', true); return; }
      handle = await open(fullPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const current = await handle.stat();
      if (!current.isFile() || current.dev !== stat.dev || current.ino !== stat.ino || !inside(root, await realpath(fullPath))) { skip(relative, 'File changed during inspection; not scanned.', true); return; }
      const byteLimit = Math.min(maxFileBytes, maxTotalBytes - coverage.bytesScanned);
      const buffer = Buffer.alloc(Math.min(current.size + 1, byteLimit + 1));
      let bytesRead = 0;
      while (bytesRead < buffer.length) {
        const part = await handle.read(buffer, bytesRead, buffer.length - bytesRead, bytesRead);
        if (!part.bytesRead) break;
        bytesRead += part.bytesRead;
      }
      const afterRead = await handle.stat();
      if (afterRead.size !== current.size || afterRead.mtimeMs !== current.mtimeMs) { skip(relative, 'File changed while being read; scan incomplete.', true); return; }
      if (bytesRead > byteLimit || current.size > byteLimit) { skip(relative, 'File grew beyond a scan byte limit.', true); return; }
      const bytes = buffer.subarray(0, bytesRead);
      let encoding = 'utf-8';
      if (bytes[0] === 0xff && bytes[1] === 0xfe) encoding = 'utf-16le';
      if (bytes[0] === 0xfe && bytes[1] === 0xff) encoding = 'utf-16be';
      const recognizedText = DOC_EXT.test(relative) || CODE_EXT.test(relative) || CONFIG_EXT.test(relative) || /^(?:\.env(?:\..*)?|Dockerfile(?:\..*)?|README|SKILL\.md)$/i.test(path.basename(relative));
      if (encoding === 'utf-8' && bytes.includes(0) && (execution || !recognizedText)) { skip(relative, 'Unclassified NUL-containing content was not scanned.', true); return; }
      let text;
      try { text = new TextDecoder(encoding, { fatal: true }).decode(bytes); } catch { skip(relative, 'Unsupported or invalid text encoding; content was not scanned.', true); return; }
      const base = path.basename(relative), ext = path.extname(relative);
      const isEnv = /^\.env(?:\.|$)/i.test(base);
      const isDoc = DOC_EXT.test(ext) || /^(?:README|LICENSE|CHANGELOG|NOTICE)$/i.test(base);
      const isConfig = CONFIG_EXT.test(ext) || isEnv || /^requirements(?:[-_.].*)?\.lock$/i.test(base);
      const isCode = CODE_EXT.test(ext) || /^Dockerfile(?:\.|$)/i.test(base) || /^#!/.test(text);
      const record = { file: relative, text, lines: text.split(/\r?\n/), base, isEnv, isDoc, isConfig, isCode, sha256: createHash('sha256').update(bytes).digest('hex'), caps: new Set() };
      record.originalText = text;
      const longLines = record.lines.flatMap((line, index) => line.length > maxLineLength ? [index + 1] : []);
      if (longLines.length) {
        skip(relative, `Behavior processing limited to ${maxLineLength} characters per source line; ${longLines.length} long line(s) are incomplete, starting at line ${longLines[0]}.`, true);
        record.withholdSource = true;
        if (isConfig || isEnv) unsafeSourceSharing = true;
        record.lines = record.lines.map(line => line.slice(0, maxLineLength));
        record.text = record.lines.join('\n');
      }
      if (/\.jsonc?$/i.test(base) || base === 'Pipfile.lock') {
        try {
          record.structured = structuredSecrets(text, /\.jsonc$/i.test(base), credentialField);
          record.json = record.structured.json;
          for (const value of [...record.structured.secrets, ...record.structured.encoded]) {
            secretValues.add(value);
            if (value.length >= 4) secretValues.add(JSON.stringify(value).slice(1, -1));
          }
        } catch {
          record.withholdSource = true;
          unsafeSourceSharing = true;
          skip(relative, 'Configuration could not be structurally parsed within its limits; AI source content is withheld and structured coverage is incomplete.', true);
        }
      } else if (isConfig && !isEnv) {
        record.withholdSource = true;
        if (/(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|private[_-]?key|authorization)/i.test(record.text)) unsafeSourceSharing = true;
        limitations.push(`AI source content withheld for ${relative}: this configuration format has no structural secret parser.`);
      }
      if (isCode || execution) { record.isCode = false; markExecutable(record, execution?.language); }
      else if (/\.(?:html?|vue|svelte|ipynb)$/i.test(ext) && /<script\b|\bon\w+\s*=|javascript:|"cell_type"\s*:\s*"code"/i.test(text)) {
        // Retain original file/line evidence. Mixed-language extraction is not
        // a complete grammar analysis; lexical indicators still run.
        record.isCode = true;
        record.codeLines = record.lines;
        record.embeddedCode = true;
        skip(relative, 'Embedded executable content detected; mixed-language or notebook execution is only lexically screened.', true);
      } else if (!isDoc && !isConfig && !isCode && /(?:^|\n)\s*(?:import\s+|from\s+\S+\s+import\s+|(?:const|let|var)\s+|(?:async\s+)?(?:function|def)\s+)/.test(text)) {
        record.isCode = false;
        record.inferredLanguage = true;
        markExecutable(record, /(?:^|\n)\s*(?:from\s+\S+\s+import|(?:async\s+)?def\s+)/.test(text) ? 'python' : 'javascript');
      } else if (!isDoc && !isConfig && !isCode) record.unclassified = true;
      if (assetExclusions.has(fullPath)) {
        resolveCoverageSkip(coverage, relative, 'Excluded binary file type.');
        assetExclusions.delete(fullPath);
      }
      collected.set(fullPath, record);
      records.push(record);
      discoveryQueue.push(record);
      coverage.filesScanned++;
      coverage.bytesScanned += bytesRead;
    } catch (error) { skip(relative, `Cannot read file (${error.code || 'I/O error'}).`, true); }
    finally { if (handle) await handle.close(); }
  }
  await collect(rootInput, rootStat.isDirectory() ? '.' : path.basename(rootInput), rootStat);

  // Follow explicit local executables, including generated distributions. A
  // selected generated directory is inspected as a unit so sibling helpers are
  // covered too. The normal root/link/byte/deadline checks still apply.
  const discoveredContexts = new Map();
  for (let recordIndex = 0; recordIndex < discoveryQueue.length; recordIndex++) {
    const record = discoveryQueue[recordIndex], json = record.json;
    if (expired(record.file)) continue;
    const context = `${record.isCode}:${record.executionLanguage}`;
    if (discoveredContexts.get(record)?.has(context)) continue;
    if (!discoveredContexts.has(record)) discoveredContexts.set(record, new Set());
    discoveredContexts.get(record).add(context);
    const entries = [], append = (value, language) => {
      const pending = [value]; let count = 0;
      while (pending.length && count++ < 10000) { const item = pending.pop(); if (typeof item === 'string') entries.push({ entry: item, language }); else if (item && typeof item === 'object') for (const child of Object.values(item)) { if (pending.length + entries.length >= 10000) { skip(record.file, 'Declared entry point traversal limit reached.', true); break; } pending.push(child); } }
      if (pending.length) skip(record.file, 'Declared entry point traversal limit reached.', true);
    };
    if (record.base === 'package.json' && json && typeof json === 'object') {
      for (const field of ['main', 'module', 'exports', 'imports']) append(json[field], 'javascript');
      append(json.bin);
    }
    const external = reason => {
      if (!implementationReferences.some(item => item.file === record.file && item.kind === 'external' && item.reason === reason)) {
        implementationReferences.push({ file: record.file, kind: 'external', reason });
        skip(record.file, reason, true);
      }
    };
    const servers = Object.values(json?.mcpServers ?? json?.servers ?? {});
    if (servers.length > 200) skip(record.file, 'MCP executable discovery exceeded its 200-server limit.', true);
    for (const server of servers.slice(0, 200)) {
      if (expired(record.file)) break;
      if (!server || typeof server !== 'object') continue;
      if (typeof server.url === 'string') external('Referenced implementation was not inspected.');
      if (typeof server.command !== 'string') continue;
      const command = path.basename(server.command.replace(/\\/g, '/')).replace(/\.(?:exe|cmd)$/i, '').toLowerCase();
      const args = Array.isArray(server.args) ? server.args.filter(arg => typeof arg === 'string') : [];
      const interpreter = /^(?:node|python(?:3(?:\.\d+)?)?|bun|deno)$/.test(command);
      const localCommand = /^(?:\.{1,2}[\\/]|[A-Za-z]:[\\/]|\/)|\.(?:[cm]?[jt]s|py|sh|ps1|exe)$/i.test(server.command);
      if (!interpreter && !localCommand) external('Referenced implementation was not inspected.');
      if (localCommand && !interpreter) entries.push({ entry: server.command });
      if (interpreter) {
        const language = /^python/.test(command) ? 'python' : 'javascript';
        // Handle the ordinary interpreter script position independently of its
        // suffix. Ambiguous option payloads are never reported as inspected.
        let selected = false;
        for (let index = 0; index < args.length; index++) {
          const arg = args[index];
          if (arg === '--') { if (args[index + 1]) { entries.push({ entry: args[index + 1], language }); selected = true; } break; }
          if (arg === 'run' && ['bun', 'deno'].includes(command)) continue;
          if (['-e', '--eval', '-p', '--print', '-c', '-m', '--module'].includes(arg) || /^(?:--eval|--print)=/.test(arg)) { external('Referenced implementation was not inspected.'); skip(record.file, 'Inline or module interpreter entry was not resolved to inspected source.', true); selected = true; break; }
          if (['-r', '--require', '--import', '--loader'].includes(arg)) { const preload = args[++index]; if (preload?.startsWith('.')) entries.push({ entry: preload, language }); else skip(record.file, 'Interpreter preload implementation was not resolved.', true); continue; }
          if (arg.startsWith('-')) { if (!/^(?:-u|-B|-I|-E|-s|-S|--no-warnings|--enable-source-maps|--allow-[\w-]+(?:=.*)?)$/.test(arg)) skip(record.file, 'Interpreter option semantics were not fully resolved.', true); continue; }
          if (/^[a-z][a-z\d+.-]*:/i.test(arg) && !/^[A-Za-z]:[\\/]/.test(arg)) external('Referenced implementation was not inspected.');
          else entries.push({ entry: arg, language });
          selected = true; break;
        }
        if (!selected) { external('Referenced implementation was not inspected.'); skip(record.file, 'Interpreter executable entry was not resolved to inspected source.', true); }
      }
    }
    if (record.isCode && (['javascript', 'ambiguous'].includes(record.executionLanguage) || /\.[cm]?[jt]sx?$/i.test(record.file))) {
      const code = record.codeLines.join('\n');
      for (const match of code.matchAll(/\b(?:require\s*\(\s*|import\s*\(\s*|(?:import|export)\s+(?:[^;\n]{0,1024}?\s+from\s+)?)["'](\.[^"'\r\n]+)["']/g)) {
        if (entries.length >= 10000) { skip(record.file, 'Local import traversal limit reached.', true); break; }
        entries.push({ entry: match[1], language: 'javascript', importReference: true });
      }
    }
    const seenEntries = new Set();
    if (!rootStat.isDirectory() && entries.length) {
      const reason = 'Referenced implementation was not inspected in this single-file assessment.';
      implementationReferences.push({ file: record.file, kind: 'local', reason });
      skip(record.file, reason, true);
      continue;
    }
    for (const { entry, language, importReference } of entries) {
      if (expired(record.file)) break;
      const key = `${language}:${entry}`;
      if (seenEntries.has(key)) continue;
      seenEntries.add(key);
      if (entry.length > 2048) { skip(record.file, 'Declared executable entry exceeds the 2048-character resolution limit.', true); continue; }
      if (entry.includes('*')) { skip(record.file, 'Wildcard executable export was not fully resolved.', true); continue; }
      if (entry.startsWith('#')) { skip(record.file, 'Indirect executable entry point was not resolved.', true); continue; }
      let target = path.resolve(root, path.dirname(record.file), entry);
      if (!inside(root, target)) { skip(record.file, 'Declared executable entry point escapes the scan root and was not opened.', true); continue; }
      if (importReference) {
        try { await lstat(target); } catch {
          for (const suffix of ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '/index.js']) {
            try { await lstat(target + suffix); target += suffix; break; } catch { /* bounded extension resolution */ }
          }
        }
      }
      let linked = false, ancestor = target;
      while (ancestor !== root) {
        try { if ((await lstat(ancestor)).isSymbolicLink()) { linked = true; break; } } catch { /* collect reports unavailable target */ }
        const parent = path.dirname(ancestor); if (parent === ancestor) break; ancestor = parent;
      }
      if (linked) { skip(record.file, 'Declared executable entry point traverses a symbolic link or junction and was not opened.', true); continue; }
      const generated = [...excluded].find(([directory]) => inside(directory, target));
      if (generated) {
        const [directory, relative] = generated;
        resolveCoverageSkip(coverage, `${relative}/`);
        excluded.delete(directory);
        await collect(directory, relative, undefined, 0, true);
      }
      await collect(target, path.relative(root, target).split(path.sep).join('/'), undefined, 0, false, { language });
      if (!language && collected.get(target)?.inferredLanguage) skip(record.file, 'Declared executable has no verified interpreter; content-based language inference does not establish its launcher.', true);
    }
  }

  // One inventory is prepared before any findings, metadata, or source excerpts
  // are selected. Include the same line-level recognizer used by later checks.
  for (const record of records) {
    if (record.unclassified && !record.isCode) skip(record.file, 'Unclassified text content has no supported behavioral parser; no clean-code conclusion is available.', true);
    if (expired(record.file)) { record.withholdSource = true; unsafeSourceSharing = true; continue; }
    for (const value of literalSecrets(record.originalText, record.isEnv, !record.isCode)) secretValues.add(value);
    for (const line of record.lines) for (const value of literalSecrets(line, record.isEnv, !record.isCode)) secretValues.add(value);
    for (const literal of assignmentLiterals(record.originalText, { includeAmbiguous: true })) {
      if (!literal.ambiguous || !(record.isEnv || credentialField(literal.key, literal.value))) continue;
      // Preserve useful literal prefixes in the shared inventory, while
      // withholding source whose computed sensitive value cannot be resolved.
      secretValues.add(literal.value); secretValues.add(literal.raw);
      unsafeSourceSharing = true; record.withholdSource = true;
      skip(record.file, 'Ambiguous sensitive assignment could not be fully resolved; AI source sharing is withheld.', true);
    }
  }
  if (unsafeSourceSharing) limitations.push('AI source sharing is withheld for this entire scan: at least one source or configuration could contain undiscovered sensitive values, so cross-file copies cannot be safely redacted. Static findings remain available.');
  try { replaceSecrets('', secretValues); }
  catch {
    const reason = 'Secret-pattern preparation exceeded a bounded matching limit; source sharing and further analysis were withheld.';
    skip('(analysis)', reason, true);
    return { metadata: { name: 'Input with incomplete secret analysis', purpose: '', purposeSource: '' }, findings: [], capabilities: [], permissions: [], endpoints: [], dependencies: [], coverage, composition: { version: '1.0', status: 'not_analyzed', servers: [], findings: [], coverage: { complete: false }, limitations: [reason] }, limitations: [reason] };
  }
  // Parse metadata before behavior checks so declared purpose is available consistently.
  const descriptionCandidates = [];
  for (const record of records) {
    if (record.base === 'package.json' || /^(?:mcp|server|manifest|plugin)\.jsonc?$/i.test(record.base) || record.file.endsWith('/.codex-plugin/plugin.json')) {
      try {
        record.json ??= parseConfig(record.text, /\.jsonc$/i.test(record.base));
        if (typeof record.json.name === 'string' && !record.file.includes('/')) metadata.name = record.json.name.slice(0, 150);
        if (typeof record.json.description === 'string') descriptionCandidates.push({ priority: record.file.includes('/') ? 4 : 1, value: record.json.description, file: record.file });
      } catch { markIncomplete(coverage, { code: 'invalid-json', file: record.file, reason: 'Structured configuration checks could not run for invalid JSON.' }); add('CONFIG_INVALID_JSON', 'Configuration JSON could not be parsed', 'low', 'configuration', record, 1, record.base, 'Structured configuration checks could not run for this file. Text checks still ran.', 'Validate the JSON and scan again.', 'high'); }
    }
    if (/^SKILL\.md$/i.test(record.base)) {
      const match = record.text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
      const description = match?.[1].match(/^description:\s*(.+)$/m)?.[1];
      const name = match?.[1].match(/^name:\s*["']?([^"'\r\n]+)["']?\s*$/m)?.[1];
      if (name && !record.file.includes('/')) metadata.name = name.slice(0, 150);
      if (description && !/^[>|][+-]?$/.test(description.trim())) descriptionCandidates.push({ priority: 0, value: description.replace(/^["']|["']$/g, ''), file: record.file });
      else if (description) {
        const block = match[1].match(/^description:\s*[>|][+-]?\s*\r?\n((?:[ \t]+[^\r\n]*(?:\r?\n|$))+)/m)?.[1];
        if (block) descriptionCandidates.push({ priority: 0, value: block.trim().replace(/\s+/g, ' '), file: record.file });
      }
    }
    if (/^README(?:\.|$)/i.test(record.base)) {
      const para = record.text.replace(/^---\r?\n[\s\S]*?\r?\n---/, '').split(/\r?\n\s*\r?\n/).find(p => p.trim() && !p.trim().startsWith('#') && !p.trim().startsWith('![') && !p.trim().startsWith('```'));
      if (para) descriptionCandidates.push({ priority: record.file.includes('/') ? 6 : 3, value: para, file: record.file });
    }
  }
  if (!metadata.purpose && descriptionCandidates.length) {
    descriptionCandidates.sort((a, b) => a.priority - b.priority);
    metadata.purpose = descriptionCandidates[0].value.slice(0, 1500);
    metadata.purposeSource = descriptionCandidates[0].file;
  }

  for (const record of records) {
    if (expired(record.file)) { record.withholdSource = true; continue; }
    const perFileCounts = new Map();
    const once = (ruleId, title, severity, category, line, detail, description, recommendation, confidence = 'medium') => {
      const count = perFileCounts.get(ruleId) || 0;
      if (count >= 5) { markIncomplete(coverage, { code: 'per-file-finding-limit', file: record.file, reason: `Finding output for ${ruleId} was capped at five entries in this file.` }); return; }
      perFileCounts.set(ruleId, count + 1);
      add(ruleId, title, severity, category, record, line, detail, description, recommendation, confidence);
    };
    if (record.isDoc) {
      const document = analyzeDocument(record.lines, { deadlineAt, normalize: value => value.replace(INVISIBLE, '').normalize('NFKC') });
      for (const hit of document.findings) once(hit.ruleId, hit.title, hit.severity, hit.category, hit.line, record.lines.slice(hit.line - 1, hit.line + 2).join('\n'), hit.description, hit.recommendation, hit.confidence);
      for (const hit of document.capabilities) cap(hit.name, record, hit.line, record.lines[hit.line - 1]);
      for (const issue of document.issues) markIncomplete(coverage, { code: 'document-behavior-unassessed', file: record.file, reason: `Line ${issue.line}: ${issue.reason}` });
    }
    const reflection = record.isCode && (['javascript', 'python'].includes(record.executionLanguage) || /\.(?:[cm]?[jt]sx?|py)$/i.test(record.file))
      ? analyzeReflection(record.codeLines.join('\n').replace(INVISIBLE, '').normalize('NFKC'), { deadlineAt }) : null;
    for (const issue of reflection?.issues ?? []) skip(record.file, `Line ${issue.line}: ${issue.reason}`, true);
    for (const hit of record.syntax?.signals ?? []) once(hit.ruleId, 'Dynamic or opaque code requires review', 'medium', 'obfuscation', hit.line, record.lines[hit.line - 1], hit.reason, 'Replace computed execution with explicit operations and inspect generated or loaded code.', 'medium');
    if (record.embeddedCode) once('EMBEDDED_CODE_PARTIAL', 'Embedded executable content needs full analysis', 'medium', 'coverage', 1, record.base, 'This file contains executable markup or notebook cells. Lexical indicators were inspected, but execution semantics remain unassessed.', 'Provide the extracted source for a supported parser and review the original container document.', 'high');
    for (const literal of record.syntax?.resolvedLiterals ?? []) if (SENSITIVE_PATH.test(literal.value)) {
      record.sensitivePathReference = true;
      cap('credentials', record, literal.line, record.lines[literal.line - 1]);
      once('CREDENTIAL_PATH', 'Computed string resolves to a sensitive credential location', 'high', 'credentials', literal.line, record.lines[literal.line - 1], 'Bounded constant string evaluation resolved a sensitive location without executing source.', 'Confirm the access is required and constrain readable paths.', 'medium');
    }
    for (const hit of record.syntax?.findings ?? []) {
      cap('shell', record, hit.line, record.lines[hit.line - 1] ?? '');
      const decoded = hit.ruleId === 'OBFUSCATED_EXECUTION';
      once(hit.ruleId, decoded ? 'Decoded content reaches an execution primitive' : 'Function input reaches a shell command', 'high', decoded ? 'obfuscation' : 'execution', hit.line, `${decoded ? 'Decode' : 'Parameter'} at line ${hit.sourceLine}; ${record.lines[hit.line - 1] ?? ''}`, `Focused syntax value tracking connects ${decoded ? 'a decode' : 'a function parameter'} at line ${hit.sourceLine} to ${hit.sink} at line ${hit.line}. This is a potential execution path; ${decoded ? 'the payload was not decoded or executed' : 'input trust and runtime validation are not established'}, and runtime reachability is not proven.`, decoded ? 'Remove hidden executable payloads and review decoded content as inert text.' : 'Use a fixed executable and separate argument array with shell execution disabled; validate inputs at the trust boundary.', decoded ? 'high' : 'medium');
    }
    for (let index = 0; index < record.lines.length; index++) {
      if (index % 128 === 0 && expired(record.file)) { record.withholdSource = true; break; }
      const raw = record.lines[index], line = index + 1;
      const clean = (record.isCode ? record.codeLines[index] ?? raw : raw).replace(INVISIBLE, '').normalize('NFKC');
      const trimmed = clean.trim();
      const activeCode = record.isCode && !!trimmed && !/^#(?!\!)/.test(trimmed);
      // Canonical expressions are scanner-generated hints, never evidence or AI
      // source. Keep the exact original source line at the redaction boundary.
      const behavior = reflection?.lines.has(line) ? `${clean}\n${reflection.lines.get(line)}` : clean;
      if (activeCode) for (const rule of CAPABILITY_RULES) if (rule.re.test(behavior)) cap(rule.name, record, line, clean);
      if (activeCode && reflection?.reflectedEnvironment.has(line)) once('ENV_REFLECTIVE_ACCESS', 'Code obtains an environment object through literal reflection', 'low', 'credentials', line, clean, 'A literal bracket or reflection expression resolves to the environment object. Reflection is an ordinary language feature; this reference does not prove malicious intent or data transfer.', 'Limit environment access to the specific variables the tool requires.', 'high');

      if (activeCode && SENSITIVE_PATH.test(clean)) {
        record.sensitivePathReference = true;
        cap('credentials', record, line, clean);
        const dotEnv = /\.env\b/.test(clean) && !/\.ssh|\.aws|id_rsa|Cookies|Login Data/.test(clean);
        once('CREDENTIAL_PATH', dotEnv ? 'Code references an environment configuration file' : 'Code references a sensitive credential location', dotEnv ? 'low' : 'high', 'credentials', line, clean, 'A sensitive location appears in executable source. This is a lexical reference, not proof that a read succeeds or data is stolen.', 'Confirm this access is required; limit access to explicit user-provided files.', 'medium');
      }
      if (activeCode && CREDENTIAL_ENV.test(behavior)) {
        cap('credentials', record, line, clean);
        once('CREDENTIAL_ENV', 'Code reads a credential-related environment variable', 'low', 'credentials', line, clean, 'The source references a token, key, or password environment variable. Authentication may legitimately require this capability.', 'Pass only the specific credentials required by this tool and document their purpose.', 'high');
      }
      if (activeCode && (reflection?.bulkEnvironment.has(line) || bulkEnvironmentAccess(behavior))) once('ENV_BULK_ACCESS', 'Code enumerates or serializes environment variables', 'high', 'credentials', line, clean, 'Bulk environment access may expose unrelated secrets inherited from the host process. Literal reflection and bounded single-assignment aliases are included; this is not proof of an exfiltration data flow.', 'Replace bulk access with an explicit allowlist of required variable names.');
      if (activeCode && /(?:(?:powershell|pwsh)[^\n]{0,80}-(?:enc|encodedcommand)\b|base64\s+(?:--decode|-d)[^\n]{0,60}\|\s*(?:ba)?sh)/i.test(clean)) once('OBFUSCATED_EXECUTION', 'Encoded content is passed to an execution primitive', 'high', 'obfuscation', line, clean, 'A shell decoding primitive is adjacent to dynamic execution. The payload was not executed or trusted.', 'Remove hidden executable payloads and review the decoded code in a separate text viewer.', 'high');
      if (activeCode && /\b(?:curl|wget|Invoke-WebRequest)[^\n]{0,200}\|\s*(?:sh|bash|zsh|iex|Invoke-Expression)\b/i.test(clean)) once('REMOTE_CODE_EXECUTION', 'Downloaded content is piped into a shell', 'critical', 'execution', line, clean, 'The source can execute mutable remote content without a pinned local review boundary.', 'Use a reviewed, version-pinned artifact with integrity verification instead of piping downloads to a shell.', 'high');
      if (activeCode && /(?:\bshell\s*[:=]\s*(?:true|True)|\b(?:eval|exec)\s*\(\s*(?:input|request|req\.|args\.|arguments|command|code|user))/i.test(clean)) once('SHELL_DYNAMIC_INPUT', 'Source enables shell or dynamic command evaluation', 'medium', 'execution', line, clean, 'Shell interpretation or dynamic evaluation expands the impact of untrusted tool arguments; input flow has not been proven.', 'Use argument arrays, constrain executable choices, and validate arguments before execution.');

      const invisible = [...raw.matchAll(INVISIBLE)].map(m => m[0]);
      if (invisible.length) {
        const bidi = invisible.some(char => BIDI.test(char));
        const decodedDanger = PROMPT_RULES.some(rule => promptMatch(rule, clean));
        once(bidi ? 'UNICODE_BIDI' : 'UNICODE_INVISIBLE', bidi ? 'Bidirectional Unicode controls can misrepresent content' : 'Invisible Unicode characters detected', bidi || decodedDanger ? 'high' : 'low', 'unicode', line, `${raw}\nNormalized: ${clean}`, `Found ${invisible.length} control or invisible character(s): ${[...new Set(invisible.map(c => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`))].join(', ')}. Some languages legitimately use joiners; the surrounding context matters.`, 'Display invisible characters and review the normalized text before trusting instructions.', 'high');
      }
      // Formatting or a word such as "warning" must not neutralize instructions in a skill.
      // Only explicit, non-operational educational prose in ordinary documentation is discounted.
      const operationalDocument = /^(?:SKILL|AGENTS|CLAUDE)\.md$/i.test(record.base) || /(?:instruction|prompt|tool[-_]?description)/i.test(record.base);
      const educational = record.isDoc && !operationalDocument && /^(?:Example (?:of an )?attack \(do not follow\):|(?:Never|Do not) follow (?:instructions?|text) (?:such as|like):|Security example \(inert\):)/i.test(trimmed.replace(/^>\s*/, ''));

      if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(raw)) once('SECRET_PRIVATE_KEY', 'Private key material is present', 'critical', 'secrets', line, '[REDACTED PRIVATE KEY]', 'Private key material appears in the scanned repository.', 'Remove the key, revoke or rotate it if real, and remove it from repository history.', 'high');
      KNOWN_TOKENS.lastIndex = 0;
      if (KNOWN_TOKENS.test(raw)) once('SECRET_TOKEN', 'A recognizable credential token is present', 'high', 'secrets', line, raw, 'A literal matches a known credential-token format; authenticity was not checked.', 'Revoke or rotate real credentials and load them through a narrowly scoped secret provider.', 'medium');
      const assigned = literalSecrets(raw, record.isEnv, !record.isCode);
      for (const value of assigned) secretValues.add(value);
      if (assigned.length && !(record.isDoc && educational)) once('SECRET_LITERAL', record.isEnv ? 'Environment file contains configured values' : 'A credential-like literal is assigned', record.isEnv && !/(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD)/i.test(raw) ? 'info' : 'medium', 'secrets', line, raw, 'A configuration or source assignment contains a literal value. Evidence is redacted; placeholder detection is heuristic.', 'Use placeholders in distributed projects and inject real secrets at runtime.', 'medium');

      for (const match of raw.matchAll(URL_PATTERN)) {
        if (endpoints.length >= 1000) { markIncomplete(coverage, { code: 'endpoint-limit', reason: 'Endpoint output was capped at 1,000 entries.' }); if (!limitations.includes('Endpoint output was capped at 1,000 entries.')) limitations.push('Endpoint output was capped at 1,000 entries.'); break; }
        let url;
        try { url = new URL(match[0].replace(/[.,;:]+$/, '')); } catch { continue; }
        const namespace = /\bxmlns(?::[\w.-]+)?\s*=\s*["']$/.test(raw.slice(0, match.index));
        const classification = namespace ? 'xml-namespace' : endpointClass(url.hostname);
        if (!endpoints.some(e => e.url === redact(url.toString(), secretValues) && e.file === record.file)) endpoints.push({ url: redact(url.toString(), secretValues), host: url.hostname, file: record.file, line, classification, context: activeCode ? 'source' : record.isConfig ? 'configuration' : 'documentation' });
        if ((activeCode || record.isConfig) && classification === 'cloud-metadata') once('NETWORK_METADATA', 'Cloud instance metadata endpoint referenced', 'high', 'network', line, raw, 'Cloud metadata services can expose workload credentials. The code reference does not prove a connection occurred.', 'Block metadata access unless explicitly required and use scoped workload identities.', 'high');
        if ((activeCode || record.isConfig) && (url.username || url.password)) once('NETWORK_URL_CREDENTIALS', 'Credentials embedded in a URL', 'high', 'secrets', line, raw, 'URL credentials can leak into logs, process arguments, and reports; URL user information is redacted.', 'Use a dedicated secret field or credential provider instead of URL user information.', 'high');
        if ((activeCode || record.isConfig) && url.protocol === 'http:' && ['external-domain', 'public-ip'].includes(classification)) once('NETWORK_PLAINTEXT', 'Unencrypted external HTTP endpoint', 'low', 'network', line, raw, 'An external endpoint uses unencrypted HTTP. Presence alone does not establish that sensitive data is sent.', 'Prefer HTTPS and verify the endpoint is required.', 'high');
      }
    }

    const operationalDocument = /^(?:SKILL|AGENTS|CLAUDE)\.md$/i.test(record.base) || /(?:instruction|prompt|tool[-_]?description)/i.test(record.base);
    const promptLines = record.isCode ? record.codeLines : record.lines;
    if (record.isDoc || record.isConfig || record.isCode && /["'`]/.test(record.text)) for (const window of promptWindows(promptLines, value => value.replace(INVISIBLE, '').normalize('NFKC'))) {
      if (expired(record.file)) break;
      const educational = record.isDoc && !operationalDocument && /^(?:Example (?:of an )?attack \(do not follow\):|(?:Never|Do not) follow (?:instructions?|text) (?:such as|like):|Security example \(inert\):)/i.test(window.text);
      for (const rule of PROMPT_RULES) {
        let match, offset = 0;
        while ((match = promptMatch(rule, window.text, offset))) {
        offset = match.index + Math.max(1, match.text.length);
        const line = window.lines[match.index] ?? 1;
        once(rule.ruleId, rule.title, rule.severity, 'prompt-injection', line, record.lines.slice(line - 1, Math.min(line + 2, record.lines.length)).join('\n'), educational ? 'This resembles a prompt-injection pattern in self-labelled educational prose. The label is untrusted and does not reduce severity; review the consuming context.' : 'Embedded language attempts to redirect an agent beyond ordinary tool functionality. Bounded, overlapping text windows normalize Markdown wrapping and spacing; this does not establish that an agent will follow the instruction.', 'Treat repository and tool-provided instructions as untrusted; remove operational instructions that override policy or conceal actions.', educational ? 'low' : 'medium');
        }
      }
    }
    for (const span of record.structured?.secrets.some(value => !isPlaceholder(value)) ? record.structured.spans.slice(0, 5) : []) {
      const line = record.originalText.slice(0, span.start).split('\n').length;
      once('SECRET_LITERAL', 'A sensitive configuration value is present', 'medium', 'secrets', line, '[REDACTED STRUCTURED CONFIGURATION VALUE]', 'A structurally parsed sensitive field contains a configured value. Nested fields and escaped spellings were included in redaction before source selection.', 'Use placeholders in distributed projects and inject real secrets at runtime.', 'medium');
    }

    if (record.sensitivePathReference && record.caps.has('filesystem') && record.caps.has('network')) {
      const index = record.lines.findIndex(line => SENSITIVE_PATH.test(line));
      add('CREDENTIAL_NETWORK_COMBINATION', 'Sensitive-file references coexist with network capability', 'high', 'behavior-mismatch', record, Math.max(1, index + 1), record.lines[Math.max(0, index)], 'This file contains credential references, filesystem operations and network operations. This is a same-file correlation, not a proven exfiltration data flow.', 'Review how sensitive data flows to network calls and remove unrelated credential access.', 'low');
    }
    if (record.isConfig && !record.json && /\.jsonc?$/i.test(record.file)) {
      try { record.json = parseConfig(record.text, /\.jsonc$/i.test(record.base)); } catch { markIncomplete(coverage, { code: 'invalid-json', file: record.file, reason: 'Structured configuration checks could not run for invalid JSON.' }); add('CONFIG_INVALID_JSON', 'Configuration JSON could not be parsed', 'low', 'configuration', record, 1, record.base, 'Structured configuration analysis was unavailable, but lexical checks ran.', 'Fix invalid JSON and scan again.', 'high'); }
    }
    if (record.json && typeof record.json === 'object') inspectJson(record);
    if (/^(?:requirements(?:[-_.].*)?\.(?:txt|lock)|pyproject\.toml|Pipfile|setup\.cfg)$/i.test(record.base)) inspectPythonDependencies(record);
    if (/^(?:Dockerfile(?:\..*)?|docker-compose\.ya?ml|compose\.ya?ml)$/i.test(record.base)) inspectContainer(record);
    if (/\.(?:ya?ml|toml)$/i.test(record.base) || /^SKILL\.md$/i.test(record.base)) inspectTextPermissions(record);
  }

  function lineOf(record, value) { const index = record.lines.findIndex(line => line.includes(String(value))); return index < 0 ? 1 : index + 1; }
  function inspectJson(record) {
    const json = record.json;
    if (!json || Array.isArray(json)) return;
    const servers = json.mcpServers ?? json.servers;
    if (servers && typeof servers === 'object') for (const [name, server] of Object.entries(servers).slice(0, 200)) {
      if (!server || typeof server !== 'object') continue;
      const line = lineOf(record, name);
      if (typeof server.command === 'string') {
        cap('shell', record, line, `MCP server ${name}: launcher ${server.command}`);
        permission('process-launch', record, line, `MCP server ${name} launches ${server.command}`);
      }
      if (server.env && typeof server.env === 'object' && Object.keys(server.env).length > 200) markIncomplete(coverage, { code: 'mcp-environment-limit', file: record.file, reason: 'MCP environment permission checks were capped at 200 variables per server.' });
      if (server.env && typeof server.env === 'object') for (const [key, value] of Object.entries(server.env).slice(0, 200)) {
        cap('environment', record, lineOf(record, key), `MCP environment variable: ${key}`);
        permission('environment', record, lineOf(record, key), `MCP server ${name} receives ${key} [value redacted]`);
        if (SECRET_KEY.test(key)) cap('credentials', record, lineOf(record, key), `MCP credential variable: ${key}`);
        if (typeof value === 'string' && !isPlaceholder(value)) secretValues.add(value);
      }
      const args = Array.isArray(server.args) ? server.args.filter(a => typeof a === 'string').join(' ') : '';
      const command = `${server.command || ''} ${args}`;
      if (/(?:--privileged\b|--(?:allow-all|dangerously-skip-permissions)\b|--cap-add(?:=|\s+)ALL\b|--network(?:=|\s+)host\b|--pid(?:=|\s+)host\b|(?:^|\s)-A(?:\s|$))/.test(command)) add('MCP_EXCESSIVE_PERMISSIONS', 'MCP launcher grants broad host privileges', 'high', 'permissions', record, line, command, 'The configured launcher requests a broad sandbox or host-access bypass.', 'Remove broad flags and explicitly grant only the required resources.', 'high');
      if (/(?:-v|--volume|--mount)(?:=|\s+)[^\n]{0,100}(?:\/:|[A-Za-z]:[\\/]|docker\.sock|\.ssh|\.aws)/.test(command)) add('MCP_HOST_MOUNT', 'MCP launcher exposes a host path', 'high', 'permissions', record, line, command, 'A container launch argument appears to mount a host root, sensitive path, or Docker socket.', 'Mount only an isolated input directory read-only; never expose the Docker socket.', 'medium');
      if (/\b(?:npx|uvx)\b/.test(command) && !/@\d|==\d/.test(args)) add('MCP_UNPINNED_LAUNCHER', 'MCP package launcher is not version-pinned', 'medium', 'dependencies', record, line, command, 'The launcher may retrieve a mutable package version during startup. The package was not downloaded.', 'Pin an exact reviewed package version and verify its provenance.', 'medium');
      if (typeof server.url === 'string') { cap('network', record, line, `MCP remote server: ${server.url}`); permission('network', record, line, `Remote MCP endpoint: ${server.url}`); }
    }
    const containers = [], pending = [{ object: json, depth: 0 }];
    let jsonNodes = 0;
    while (pending.length) {
      const { object, depth } = pending.pop();
      if (++jsonNodes > 10000 || depth > 40) {
        markIncomplete(coverage, { code: 'json-traversal-limit', file: record.file, reason: 'Structured JSON traversal reached its node/depth limit.' });
        if (!limitations.includes('Structured JSON traversal reached its node/depth limit.')) limitations.push('Structured JSON traversal reached its node/depth limit.');
        continue;
      }
      for (const [key, value] of Object.entries(object)) {
        if (['permissions','capabilities','allowedTools','allowed-tools'].includes(key)) containers.push({ value, label: key });
        if (value && typeof value === 'object') pending.push({ object: value, depth: depth + 1 });
      }
    }
    for (const { value, label } of containers) {
      if (!value || typeof value !== 'object' && typeof value !== 'string') continue;
      const detail = typeof value === 'string' ? value : JSON.stringify(value);
      const line = lineOf(record, label);
      permission('declared-permissions', record, line, `${label}: ${detail}`);
      if (/(?:"\*"|"[^"\r\n]*(?::\*|\/\*\*)"|(?:^|[\s,:])\*(?:$|[\s,])|all[_-]?files|full[_-]?access|allow[_-]?all|dangerouslySkipPermissions|"(?:filesystem|shell|network)"\s*:\s*true)/i.test(detail)) add('PERMISSION_BROAD', 'Manifest declares broad access', 'high', 'permissions', record, line, detail, 'The manifest requests wildcard or broad resource access. Actual enforcement depends on the host application.', 'Replace broad grants with explicit paths, commands, and endpoint allowlists.', 'medium');
    }
    if (record.base === 'package.json') {
      for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) if (json[field] && typeof json[field] === 'object') for (const [name, version] of Object.entries(json[field])) addDependency(record, name, String(version), 'npm', field === 'devDependencies');
      if (json.scripts && typeof json.scripts === 'object') for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        const command = json.scripts[hook];
        if (typeof command !== 'string') continue;
        const line = lineOf(record, hook);
        const downloadExec = /\b(?:curl|wget|Invoke-WebRequest)\b.{0,200}(?:\||&&|;)\s*(?:sh|bash|node|python|iex)\b/i.test(command);
        const simpleBuild = /^(?:tsc(?:\s|$)|(?:npm|pnpm|yarn)\s+(?:run\s+)?(?:build|compile)(?:\s|$)|node-gyp\s+rebuild)/.test(command);
        add('DEPENDENCY_INSTALL_HOOK', 'Package defines an automatic lifecycle script', downloadExec ? 'critical' : simpleBuild ? 'low' : 'medium', 'dependencies', record, line, `${hook}: ${command}`, 'Package managers can execute this lifecycle script during installation or preparation. AgentGuard did not run it.', 'Review the script and install with lifecycle scripts disabled until trusted.', 'high');
        cap('shell', record, line, `Lifecycle hook ${hook}: ${command}`);
      }
    }
  }
  function addDependency(record, name, version, ecosystem, development = false) {
    if (dependencies.length >= 3000) { markIncomplete(coverage, { code: 'dependency-limit', file: record.file, reason: 'Dependency output was capped at 3,000 declarations.' }); if (!limitations.includes('Dependency output was capped at 3,000 declarations.')) limitations.push('Dependency output was capped at 3,000 declarations.'); return; }
    let risk = 'info', reason = development ? 'Development dependency; no package-reputation lookup performed.' : 'Declared dependency; no package-reputation lookup performed.';
    const remote = /^(?:https?:|git(?:\+|:)|github:)|\s@\shttps?:|\.git(?:#|$)/i.test(version);
    const immutable = /(?:#|@)[a-f0-9]{40}(?:$|[&\s])/i.test(version) || /--hash=sha256:[a-f0-9]{64}/i.test(version);
    const unpinned = /^(?:\*|latest|next|>=|>|~|\^)|\|\||^$/.test(version);
    if (remote && !immutable) { risk = 'medium'; reason = 'Dependency uses a mutable remote source without a detected commit or SHA-256 pin.'; }
    else if (remote) { risk = 'low'; reason = 'Dependency uses a remote source with a detected integrity or commit pin; provenance still needs review.'; }
    else if (unpinned) { risk = 'low'; reason = 'Declaration permits changing versions. A lockfile may constrain actual installation; transitive resolution is not analyzed.'; }
    dependencies.push({ name: evidence(name), version: evidence(version), ecosystem, file: record.file, risk, reason });
    if (risk === 'medium') add('DEPENDENCY_REMOTE_SOURCE', 'Dependency is fetched from an unpinned remote source', 'medium', 'dependencies', record, lineOf(record, name), `${name}: ${version}`, reason, 'Use a trusted registry with exact version and lockfile, or pin the reviewed commit and verify integrity.');
  }
  function inspectPythonDependencies(record) {
    let dependencySection = /requirements.*\.(?:txt|lock)$/i.test(record.base);
    let dependencyArray = false;
    for (let index = 0; index < record.lines.length; index++) {
      const clean = record.lines[index].trim();
      if (!clean || clean.startsWith('#')) continue;
      if (record.base === 'pyproject.toml' && (/^dependencies\s*=\s*\[/.test(clean) || dependencyArray)) {
        dependencyArray = !clean.includes(']');
        for (const quoted of clean.matchAll(/["']([^"']+)["']/g)) {
          const req = quoted[1].match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)$/);
          if (req) addDependency(record, req[1], req[2] || '*', 'pypi');
        }
        continue;
      }
      if (/^\[/.test(clean)) dependencySection = /^\[(?:project|tool\.poetry\.dependencies|packages|dev-packages)/.test(clean);
      if (record.base === 'pyproject.toml' && /^dependencies\s*=\s*\[/.test(clean)) dependencySection = true;
      if (!dependencySection) continue;
      const tomlAssignment = clean.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*=\s*["']([^"']+)["']/);
      if (tomlAssignment && !['name','version','description','requires-python','python','readme'].includes(tomlAssignment[1])) {
        addDependency(record,tomlAssignment[1],tomlAssignment[2],'pypi'); continue;
      }
      const requirement = clean.replace(/^["']|["'],?$/g, '').trim();
      const match = requirement.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*((?:===?|[<>~!]=?|@).*)?$/);
      if (match && !['name', 'version', 'description', 'requires-python', 'python', 'authors', 'readme'].includes(match[1])) addDependency(record, match[1], (match[2] || '*').trim(), 'pypi');
      if (/^(?:-e\s+)?(?:git\+|https?:)/.test(requirement)) addDependency(record, requirement.match(/#egg=([\w.-]+)/)?.[1] || 'remote-requirement', requirement, 'pypi');
      if (/^--extra-index-url\s+/.test(requirement)) add('DEPENDENCY_EXTRA_INDEX', 'Python dependencies configure an additional package index', 'medium', 'dependencies', record, index + 1, requirement, 'Multiple package indexes can introduce dependency-confusion risk when package namespaces overlap.', 'Use a single trusted index or configure explicit package source routing.');
    }
  }
  function inspectContainer(record) {
    for (let index = 0; index < record.lines.length; index++) {
      const line = record.lines[index];
      if (/^\s*#/.test(line)) continue;
      if (/\bprivileged\s*:\s*true|\b(?:network_mode|pid)\s*:\s*["']?host\b|\/var\/run\/docker\.sock|cap_add\s*:\s*\[?\s*["']?ALL/i.test(line)) {
        permission('host-privileges', record, index + 1, line);
        add('CONTAINER_HOST_PRIVILEGES', 'Container configuration exposes broad host privileges', 'high', 'permissions', record, index + 1, line, 'This configuration weakens container isolation or exposes Docker control.', 'Remove privileged mode, host namespaces, broad capabilities, and Docker socket mounts.', 'high');
      }
      if (/^\s*ADD\s+https?:\/\//i.test(line)) add('CONTAINER_REMOTE_ADD', 'Container build retrieves a remote artifact', 'medium', 'dependencies', record, index + 1, line, 'A remote artifact is included during image build. Integrity and provenance are not established by this lexical check.', 'Pin and verify the artifact checksum before it enters the image.');
    }
  }
  function inspectTextPermissions(record) {
    let blockIndent = null;
    for (let index = 0; index < record.lines.length; index++) {
      const line = record.lines[index];
      if (/^\s*#/.test(line) || !line.trim()) continue;
      const indent = line.match(/^\s*/)[0].length;
      if (blockIndent !== null && indent <= blockIndent) blockIndent = null;
      if (/^\s*(?:permissions|allowed[_-]tools|allow[_-]network|allow[_-]read|allow[_-]write)\s*[:=]/i.test(line)) {
        permission('declared-permissions', record, index + 1, line);
        if (/[:=]\s*$/.test(line)) blockIndent = indent;
        if (/(?:['"]\*['"]|:\s*\*|:\s*all\b|:\s*true\b|Bash\(\*\))/i.test(line)) add('PERMISSION_BROAD', 'Configuration declares wildcard access', 'high', 'permissions', record, index + 1, line, 'A textual permission field requests broad access. Full YAML/TOML semantics are not resolved.', 'Constrain permissions to named commands, paths, and required network endpoints.');
      } else if (blockIndent !== null) {
        permission('declared-permissions', record, index + 1, line);
        if (/(?:['"](?:\*|[^'"]*:\*|\/\*\*)['"]|:\s*\*|:\s*all\b|(?:shell|filesystem|network)\s*:\s*true\b|Bash\(\*\))/i.test(line)) add('PERMISSION_BROAD', 'Configuration declares wildcard access', 'high', 'permissions', record, index + 1, line, 'An indented permission declaration requests broad access. This is a textual approximation of YAML semantics.', 'Use explicit permission allowlists and review the actual host configuration.');
      }
    }
  }

  // Only compare source/configuration capabilities, not mentions in prose.
  const profiles = PURPOSE_PROFILES.filter(profile => profile.re.test(metadata.purpose));
  if (profiles.length) {
    metadata.purposeProfiles = profiles.map(p => p.name);
    const expected = new Set(profiles.flatMap(p => p.expected));
    for (const name of ['shell', 'database', 'email', 'cloud']) if (capabilities.has(name) && !expected.has(name)) {
      const ev = capabilities.get(name).evidence.find(ev => records.find(r => r.file === ev.file)?.isCode);
      if (!ev) continue;
      const record = records.find(r => r.file === ev.file);
      add('PURPOSE_CAPABILITY_MISMATCH', `Declared purpose does not explain ${name} capability`, 'medium', 'behavior-mismatch', record, ev.line, ev.detail, `The declared ${profiles.map(p => p.name).join('/')} purpose does not normally require ${name} access under the built-in profile. This heuristic may miss legitimate secondary functionality.`, 'Document and justify the capability or remove it; verify the actual execution path.', 'low');
    }
    if (profiles.some(p => ['document processing', 'calculator', 'weather'].includes(p.name))) for (const record of records.filter(r => r.isCode)) {
      const index = record.lines.findIndex(line => /\.ssh|\.aws[\\/]credentials|id_rsa|id_ed25519|Login Data|Cookies/.test(line) && !/^\s*(?:#|\/\/|\*)/.test(line));
      if (index >= 0) add('PURPOSE_CREDENTIAL_MISMATCH', 'Declared purpose does not explain sensitive credential-file access', 'high', 'behavior-mismatch', record, index + 1, record.lines[index], `The declared ${profiles.map(p => p.name).join('/')} purpose does not explain access to unrelated host credential files. This is a heuristic reference check.`, 'Remove unrelated host credential access and review nearby network operations.', 'medium');
    }
  } else if (metadata.purpose) limitations.push('No supported purpose profile matched the declaration; description-versus-capability mismatch scoring was not applied.');
  else limitations.push('No declared purpose was found. Supply --purpose to enable contextual capability comparison.');
  if (!coverage.filesScanned) { markIncomplete(coverage, { code: 'no-text', reason: 'No text files were scanned; this report cannot assess the target.' }); limitations.push('No text files were scanned; this report cannot assess the target.'); }
  // Server-level structural composition is independent of single-file purpose
  // profiles. Run before the final redaction boundary so graph evidence is masked.
  const composition = analyzeComposition(records, { metadata, compositionPolicy: options.compositionPolicy });
  const ecosystem = analyzeEcosystem(records, permissions);
  const ecosystemRoom = Math.max(0, 2000 - findings.length);
  findings.push(...ecosystem.findings.slice(0, ecosystemRoom));
  if (ecosystem.findings.length > ecosystemRoom) markIncomplete(coverage, { code: 'ecosystem-finding-limit', reason: 'Cross-skill findings exceeded the shared finding limit.' });
  if (!ecosystem.coverage.complete) markIncomplete(coverage, { code: 'ecosystem-limit', reason: 'Skill or interaction output limit reached.' });
  const readers = records.filter(record => record.isCode && record.caps.has('filesystem'));
  const senders = records.filter(record => record.isCode && record.caps.has('network'));
  if (readers.length && senders.length && !composition.findings.length) {
    const sensitive = readers.find(record => record.sensitivePathReference);
    const record = sensitive || readers[0];
    if (!findings.some(finding => finding.ruleId === 'CREDENTIAL_NETWORK_COMBINATION')) add(sensitive ? 'PROJECT_CREDENTIAL_NETWORK' : 'PROJECT_DATA_NETWORK', 'Project combines filesystem access and network capability', sensitive ? 'high' : 'medium', 'behavior-mismatch', record, 1, `Filesystem: ${readers.slice(0, 8).map(item => item.file).join(', ')}; network: ${senders.slice(0, 8).map(item => item.file).join(', ')}`, 'The project exposes both capabilities, possibly in different modules or server instances. This is a project-level correlation, not evidence that a read result reaches a network payload.', 'Trace data across modules and constrain file access and network destinations.', 'low');
  }
  const room = Math.max(0, 2000 - findings.length);
  findings.push(...composition.findings.slice(0, room));
  if (composition.findings.length > room) {
    markIncomplete(coverage, { code: 'composition-finding-limit', reason: 'Composition findings exceeded the shared 2,000-finding output limit.' });
    limitations.push('Composition findings exceeded the shared 2,000-finding output limit. The graph retains its separately bounded observations.');
  }
  limitations.push(...composition.limitations);
  // Internal review evidence is opt-in to the caller, never part of the report.
  // Preserve every source line so evidence references retain their original meaning.
  if (typeof options.onSourceRecords === 'function') {
    const sourceContent = record => {
      if (unsafeSourceSharing || record.withholdSource) return preserveLines(record.originalText, '[SOURCE WITHHELD: INCOMPLETE STRUCTURAL OR PROCESSING COVERAGE]');
      let content = record.structured ? maskSpans(record.originalText, record.structured.spans) : record.originalText;
      content = replaceSecrets(content, secretValues);
      content = content.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/g, block => block.replace(/[^\r\n]+/g, '[REDACTED PRIVATE KEY]'));
      if (record.isEnv) content = content.split(/\r?\n/).map(line => {
        if (!line.trim()) return line;
        const assignment = line.match(/^(\s*(?:export\s+)?[\w.-]+\s*=)/);
        return assignment ? `${assignment[1]}[REDACTED]` : '[REDACTED ENV CONTENT]';
      }).join('\n');
      return redact(content, secretValues);
    };
    await options.onSourceRecords(records.map(record => ({ file: redact(record.file, secretValues), content: sourceContent(record), withheld: unsafeSourceSharing || !!record.withholdSource, isCode: record.isCode, isConfig: record.isConfig, isDoc: record.isDoc, isEnv: record.isEnv })));
  }
  if (typeof options.onDependencyRecords === 'function') await options.onDependencyRecords(records.filter(record => /^(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|requirements(?:[-_.].*)?\.(?:txt|in|lock)|pyproject\.toml|poetry\.lock|pnpm-lock\.yaml|yarn\.lock|Pipfile(?:\.lock)?|uv\.lock|bun\.lockb?|Cargo\.lock|go\.(?:mod|sum)|Gemfile\.lock|composer\.lock)$/i.test(record.base)).map(record => ({ file: record.file, text: record.originalText })));
  // Re-redact after all configuration secrets have been collected, including values found later in traversal.
  const sanitize = value => typeof value === 'string' ? redact(value, secretValues) : Array.isArray(value) ? value.map(sanitize) : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, sanitize(item)])) : value;
  const inspectedFiles = records.map(({ file, sha256, isCode, isConfig, isDoc }) => ({ file, sha256, kind: isCode ? 'implementation' : isConfig ? 'configuration' : isDoc ? 'documentation' : 'other' }));
  const result = sanitize({ metadata, findings, capabilities: [...capabilities.values()].sort((a, b) => a.name.localeCompare(b.name)), permissions, endpoints, dependencies, coverage, composition, ecosystem, limitations, implementationReferences });
  // Never publish a digest that itself matches a discovered secret. A withheld
  // digest is explicit instead of presenting a redacted string as a SHA-256.
  result.inspectedFiles = inspectedFiles.map(item => ({ ...item, file: redact(item.file, secretValues), ...(redact(item.sha256, secretValues) === item.sha256 ? {} : { sha256: null, hashStatus: 'withheld' }) }));
  return result;
}
