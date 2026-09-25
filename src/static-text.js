// Bounded lexical helpers. They inspect text only and never evaluate target code.
const identifier = char => !!char && /[\w.$-]/.test(char);
const whitespace = char => !!char && /\s/.test(char);
export const preserveLines = (text, marker = '[REDACTED]') => text.replace(/[^\r\n]+/g, marker);

export function normalizeJson(text, comments = false) {
  const chars = text.split(''); let quote = false, escaped = false;
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (quote) { if (escaped) escaped = false; else if (c === '\\') escaped = true; else if (c === '"') quote = false; continue; }
    if (c === '"') { quote = true; continue; }
    if (comments && c === '/' && chars[i + 1] === '/') { while (i < chars.length && chars[i] !== '\n') chars[i++] = ' '; i--; }
    else if (comments && c === '/' && chars[i + 1] === '*') {
      chars[i++] = ' '; chars[i++] = ' '; let closed = false;
      for (; i < chars.length; i++) { if (chars[i] === '*' && chars[i + 1] === '/') { chars[i] = chars[++i] = ' '; closed = true; break; } if (chars[i] !== '\n' && chars[i] !== '\r') chars[i] = ' '; }
      if (!closed) throw new Error('Unclosed JSON comment');
    }
  }
  if (comments) { quote = false; escaped = false; for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (quote) { if (escaped) escaped = false; else if (c === '\\') escaped = true; else if (c === '"') quote = false; continue; }
    if (c === '"') quote = true;
    if (c === ',') { let j = i + 1; while (whitespace(chars[j])) j++; if (chars[j] === '}' || chars[j] === ']') chars[i] = ' '; }
  } }
  return chars.join('');
}

// Find assignment literals in one forward pass. Unbounded identifier prefixes in
// the former regexp retried at every character of long nonmatching words.
export function assignmentLiterals(text, { includeAmbiguous = false } = {}) {
  const result = [];
  for (let i = 0; i < text.length;) {
    let keyStart = i, key = '', end;
    if (text[i] === '"' || text[i] === "'") {
      const token = quoted(text, i); i = token.end;
      if (!token.closed) continue;
      key = token.value; end = i;
    } else if (identifier(text[i])) {
      while (identifier(text[i])) i++;
      if (i - keyStart > 256) continue;
      key = text.slice(keyStart, i); end = i;
    } else { i++; continue; }
    if (!key || key.length > 256) continue;
    let j = end; while (whitespace(text[j])) j++;
    if (![':', '='].includes(text[j]) || text[j + 1] === '=' || text[j + 1] === '>') continue;
    j++; while (whitespace(text[j])) j++;
    if (text[j] === '"' || text[j] === "'") {
      const token = quoted(text, j); i = token.end;
      // A physical newline can terminate Python assignments and semicolon-free
      // JavaScript. Do not erase it while checking the literal's boundary.
      let after = token.end, newline = false, unclosedComment = false;
      while (after < text.length) {
        if (whitespace(text[after])) { newline ||= /[\r\n\u2028\u2029]/.test(text[after]); after++; }
        else if (text.startsWith('//', after)) { const end = text.indexOf('\n', after + 2); after = end < 0 ? text.length : end; }
        else if (text.startsWith('/*', after)) {
          const end = text.indexOf('*/', after + 2);
          if (end < 0) { unclosedComment = true; break; }
          newline ||= /[\r\n\u2028\u2029]/.test(text.slice(after, end + 2)); after = end + 2;
        } else break;
      }
      const continuation = newline && /[.([`+*/%?&|^<>=!\\"'-]/.test(text[after] ?? '');
      const complete = token.closed && !unclosedComment && !continuation && (newline || after === text.length || /[,;}\]#]/.test(text[after]));
      if (complete || includeAmbiguous) result.push({ key, value: token.value, raw: text.slice(j + 1, token.closed ? token.end - 1 : token.end), start: j, end: token.end, ...(complete ? {} : { ambiguous: true }) });
    }
  }
  return result;
}

function quoted(text, start) {
  const q = text[start]; let i = start + 1, escaped = false;
  for (; i < text.length; i++) { if (escaped) { escaped = false; continue; } if (text[i] === '\\') { escaped = true; continue; } if (text[i] === q) break; }
  const closed = i < text.length, raw = text.slice(start, closed ? i + 1 : i);
  let value = raw.slice(1, closed ? -1 : undefined);
  if (closed) value = value.replace(/\\(?:u\{[\da-f]{1,6}\}|u[\da-f]{4}|x[\da-f]{2}|[\\'"/nrtbfv0]|\r?\n)/gi, escape => {
    const simple = { '\\': '\\', "'": "'", '"': '"', '/': '/', n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0', '\n': '', '\r\n': '' };
    const code = escape.slice(1);
    if (Object.hasOwn(simple, code)) return simple[code];
    const point = Number.parseInt(code.startsWith('u{') ? code.slice(2, -1) : code.slice(1), 16);
    return Number.isInteger(point) && point <= 0x10ffff ? String.fromCodePoint(point) : escape;
  });
  return { value, end: closed ? i + 1 : i, closed };
}

// Recursive semantic collection and token-position masking are intentionally
// separate: spelling variants and duplicated values elsewhere are also hidden.
export function structuredSecrets(text, comments, sensitiveKey) {
  const normalized = normalizeJson(text, comments), json = JSON.parse(normalized);
  const secrets = new Set(), encoded = new Set(); let nodes = 0;
  const pending = [{ value: json, sensitive: false, depth: 0 }];
  while (pending.length) {
    const { value, sensitive, depth } = pending.pop();
    if (++nodes > 30000 || depth > 80) throw new Error('Secret traversal limit reached');
    if (typeof value === 'string' && sensitive) secrets.add(value);
    else if (value && typeof value === 'object') for (const [key, item] of Object.entries(value)) pending.push({ value: item, sensitive: sensitive || sensitiveKey(key, String(item)) || key === 'env', depth: depth + 1 });
  }
  const spans = [], stack = []; let nextSensitive = false;
  for (let i = 0; i < normalized.length;) {
    const c = normalized[i];
    if (whitespace(c) || c === ':' || c === ',') { if (c === ',') nextSensitive = false; i++; continue; }
    if (c === '{' || c === '[') { stack.push({ sensitive: nextSensitive || stack.at(-1)?.sensitive, start: i }); nextSensitive = false; i++; continue; }
    if (c === '}' || c === ']') { const entry = stack.pop(); if (entry?.sensitive) spans.push({ start: entry.start, end: i + 1 }); nextSensitive = false; i++; continue; }
    if (c === '"') {
      const token = quoted(normalized, i); let after = token.end; while (whitespace(normalized[after])) after++;
      if (normalized[after] === ':') nextSensitive = sensitiveKey(token.value, '') || token.value === 'env';
      else if (nextSensitive || stack.at(-1)?.sensitive || secrets.has(token.value)) { spans.push({ start: i, end: token.end }); secrets.add(token.value); encoded.add(text.slice(i + 1, token.end - 1)); }
      i = token.end; continue;
    }
    let end = i + 1; while (end < normalized.length && !/[\s,}\]]/.test(normalized[end])) end++;
    if (nextSensitive || stack.at(-1)?.sensitive) { spans.push({ start: i, end }); secrets.add(normalized.slice(i, end)); }
    i = end;
  }
  return { json, secrets: [...secrets], encoded: [...encoded], spans };
}

export function maskSpans(text, spans) {
  let result = '', end = 0;
  for (const span of [...spans].sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (span.start < end) continue;
    result += text.slice(end, span.start) + preserveLines(text.slice(span.start, span.end)); end = span.end;
  }
  return result + text.slice(end);
}

const matcherCache = new WeakMap();
function secretSpans(text, knownSecrets) {
  if (!knownSecrets || !knownSecrets.size && !knownSecrets.length) return [];
  const count = knownSecrets.size ?? knownSecrets.length;
  let cached = matcherCache.get(knownSecrets);
  if (!cached || cached.count !== count) {
    const nodes = [{ next: new Map(), fail: 0, length: 0 }], nativePatterns = [];
    let patterns = 0;
    for (const secret of knownSecrets) {
      if (typeof secret !== 'string' || secret.length < 4) continue;
      if (++patterns > 8192) throw new Error('Secret-pattern matching budget exceeded.');
      if (secret.length > 1024 || nodes.length + secret.length > 65536) {
        if (nativePatterns.length >= 512) throw new Error('Long-secret matching budget exceeded.');
        nativePatterns.push(secret); continue;
      }
      let state = 0;
      for (let i = 0; i < secret.length; i++) {
        const char = secret[i];
        if (!nodes[state].next.has(char)) { nodes[state].next.set(char, nodes.length); nodes.push({ next: new Map(), fail: 0, length: 0 }); }
        state = nodes[state].next.get(char);
      }
      nodes[state].length = Math.max(nodes[state].length, secret.length);
    }
    const queue = [...nodes[0].next.values()];
    for (let head = 0; head < queue.length; head++) for (const [char, child] of nodes[queue[head]].next) {
      let fallback = nodes[queue[head]].fail;
      while (fallback && !nodes[fallback].next.has(char)) fallback = nodes[fallback].fail;
      nodes[child].fail = nodes[fallback].next.get(char) ?? 0;
      nodes[child].length = Math.max(nodes[child].length, nodes[nodes[child].fail].length);
      queue.push(child);
    }
    cached = { count, nodes, nativePatterns }; matcherCache.set(knownSecrets, cached);
  }
  const { nodes, nativePatterns } = cached, spans = []; let state = 0;
  for (let i = 0; i < text.length; i++) {
    while (state && !nodes[state].next.has(text[i])) state = nodes[state].fail;
    state = nodes[state].next.get(text[i]) ?? 0;
    if (nodes[state].length) {
      let start = i + 1 - nodes[state].length;
      while (spans.length && start <= spans.at(-1).end) start = Math.min(start, spans.pop().start);
      spans.push({ start, end: i + 1 });
    }
  }
  // Native substring matching avoids allocating hundreds of thousands of trie
  // nodes for one large credential. Both fallback count and automaton size are
  // bounded. Native substring matching does not interpret regexp metacharacters.
  for (const secret of nativePatterns) {
    if (secret.length > text.length) continue;
    for (let from = 0, index; (index = text.indexOf(secret, from)) >= 0;) {
      spans.push({ start: index, end: index + secret.length }); from = index + secret.length;
      if (spans.length > 65536) throw new Error('Secret-match output budget exceeded.');
    }
  }
  const merged = [];
  for (const span of spans.sort((a, b) => a.start - b.start || b.end - a.end)) {
    const previous = merged.at(-1);
    if (previous && span.start <= previous.end) previous.end = Math.max(previous.end, span.end);
    else merged.push(span);
  }
  return merged;
}

export function replaceSecrets(text, knownSecrets) { return maskSpans(text, secretSpans(text, knownSecrets)); }

// Decode common JSON/JS escape spellings for comparison only, mapping each
// decoded code unit back to its original span. Unchanged evidence remains byte-
// for-byte text; escaped newlines never introduce new evidence lines.
export function maskEncodedSecrets(text, knownSecrets) {
  if (!text.includes('\\')) return replaceSecrets(text, knownSecrets);
  const decoded = [], starts = [], ends = [];
  for (let i = 0; i < text.length;) {
    const start = i; let value = text[i++];
    if (value === '\\' && i < text.length) {
      const escape = text[i], plain = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0', '\\': '\\', '"': '"', "'": "'", '`': '`', '/': '/' };
      if (Object.hasOwn(plain, escape)) { value = plain[escape]; i++; }
      else if (escape === 'u' || escape === 'x') {
        const count = escape === 'u' ? 4 : 2, raw = text.slice(i + 1, i + 1 + count);
        if (raw.length === count && /^[\da-f]+$/i.test(raw)) { value = String.fromCharCode(parseInt(raw, 16)); i += count + 1; }
        else if (escape === 'u' && text[i + 1] === '{') {
          const localClose = text.slice(i + 2, i + 9).indexOf('}'), close = localClose < 0 ? -1 : i + 2 + localClose;
          const rawPoint = close >= 0 ? text.slice(i + 2, close) : '';
          if (/^[\da-f]{1,6}$/i.test(rawPoint) && parseInt(rawPoint, 16) <= 0x10ffff) { value = String.fromCodePoint(parseInt(rawPoint, 16)); i = close + 1; }
        }
      }
    }
    decoded.push(value);
    for (let unit = 0; unit < value.length; unit++) { starts.push(start); ends.push(i); }
  }
  const spans = secretSpans(decoded.join(''), knownSecrets).map(span => ({ start: starts[span.start], end: ends[span.end - 1] }));
  return replaceSecrets(maskSpans(text, spans), knownSecrets);
}

/** Comment stripping with string, regex, and Python triple-string states.
 * The output retains source line positions and literals needed for path rules.
 * Unterminated lexical states are reported; no parser-completeness claim is made.
 */
export function executableText(text, filename) {
  const python = /\.py$/i.test(filename), javascript = /\.[cm]?[jt]sx?$/i.test(filename);
  if (!python && !javascript) return { text, supported: false, complete: false, reason: 'No language-aware comment tokenizer is available for this executable file type.' };
  const out = text.split(''), parentheses = []; let state = 'code', quote = '', escaped = false, regexClass = false, previous = '', template = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i], n = text[i + 1];
    if (state === 'line') { if (c === '\n') state = 'code'; else if (c !== '\r') out[i] = ' '; continue; }
    if (state === 'block') { if (c === '*' && n === '/') { out[i] = out[++i] = ' '; state = 'code'; } else if (c !== '\n' && c !== '\r') out[i] = ' '; continue; }
    if (state === 'string') {
      if (escaped) { escaped = false; continue; } if (c === '\\') { escaped = true; continue; }
      if (quote.length === 3) { if (text.startsWith(quote, i)) { i += 2; state = 'code'; previous = 'value'; } }
      else if (c === quote) { state = 'code'; previous = 'value'; }
      else if (c === '\n' && quote !== '`') return { text: out.join(''), supported: true, complete: false, reason: 'Unterminated source string; lexical behavior coverage is incomplete.' };
      else if (quote === '`' && c === '$' && n === '{') template++;
      continue;
    }
    if (state === 'regex') {
      if (escaped) { escaped = false; continue; } if (c === '\\') { escaped = true; continue; }
      if (c === '[') regexClass = true; if (c === ']') regexClass = false;
      if (c === '/' && !regexClass) { state = 'code'; previous = 'value'; }
      if (c === '\n') return { text: out.join(''), supported: true, complete: false, reason: 'Ambiguous or unterminated regular expression; lexical behavior coverage is incomplete.' };
      continue;
    }
    if (python && c === '#' || javascript && c === '/' && n === '/') { out[i] = ' '; if (javascript) out[++i] = ' '; state = 'line'; continue; }
    if (javascript && c === '/' && n === '*') { out[i] = out[++i] = ' '; state = 'block'; continue; }
    if (c === '"' || c === "'" || javascript && c === '`') { quote = python && text.startsWith(c.repeat(3), i) ? c.repeat(3) : c; if (quote.length === 3) i += 2; state = 'string'; continue; }
    if (javascript && c === '/' && (!previous || /^[=(:,!&|?;{}\[+~*%<>-]$/.test(previous) || ['return', 'throw', 'yield', 'case', 'await', 'void', 'typeof', 'delete', 'else', 'do', 'in', 'of', 'instanceof', 'control_close', '=>'].includes(previous))) { state = 'regex'; continue; }
    if (javascript && c === '=' && n === '>') { previous = '=>'; i++; continue; }
    if (javascript && c === '(') { parentheses.push(['if', 'for', 'while', 'with', 'switch', 'catch'].includes(previous)); previous = '('; continue; }
    if (javascript && c === ')') { previous = parentheses.pop() ? 'control_close' : ')'; continue; }
    if (/[A-Za-z_$]/.test(c)) { let j = i + 1; while (j < text.length && /[\w$]/.test(text[j])) j++; previous = text.slice(i, j); i = j - 1; }
    else if (!whitespace(c)) previous = c;
  }
  return { text: out.join(''), supported: true, complete: ['code', 'line'].includes(state) && !template, reason: template ? 'Template-expression lexical coverage is conservative; nested expression semantics are not parsed.' : 'Unterminated source comment, string, or regular expression; lexical behavior coverage is incomplete.' };
}

export function* promptWindows(lines, normalize, { preserveLiterals = false } = {}) {
  // Overlap by 512 normalized characters, greater than every rule's context.
  let chars = '', locations = [], previousBlank = false;
  function* flush(final = false) {
    while (chars.length >= 1024 || final && chars.length) {
      const size = Math.min(1024, chars.length);
      yield { text: chars.slice(0, size), lines: locations.slice(0, size) };
      if (size < 1024 || final && chars.length <= 1024) { chars = ''; locations = []; break; }
      chars = chars.slice(512); locations = locations.slice(512);
    }
  }
  for (let index = 0; index < lines.length; index++) {
    const line = normalize(lines[index]).replace(preserveLiterals ? /[`*]/g : /[`*_]/g, '').replace(/^\s*(?:>\s*)+/, '').replace(/\s+/g, ' ').trim();
    if (!line) { yield* flush(true); previousBlank = true; continue; }
    if (chars && !previousBlank) { chars += ' '; locations.push(index + 1); }
    chars += line; locations.push(...Array(line.length).fill(index + 1)); previousBlank = false;
    yield* flush();
  }
  yield* flush(true);
}
