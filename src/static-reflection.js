// Bounded static name resolution only. No target expression is evaluated.
// Canonical names feed existing lexical rules; they are never shared as source.
const MODULES = new Set(['os', 'subprocess', 'shutil', 'pathlib', 'requests', 'httpx', 'aiohttp', 'urllib', 'socket', 'sqlite3', 'psycopg', 'psycopg2', 'pymongo', 'sqlalchemy', 'redis', 'smtplib', 'imaplib', 'boto3', 'botocore', 'fs', 'fs/promises', 'child_process', 'http', 'https', 'net', 'axios', 'nodemailer', 'mongoose', 'mysql', 'mysql2', 'pg', 'dotenv']);
const GLOBALS = ['globalThis', 'process', 'Object', 'JSON', 'Reflect', 'Deno', 'Bun', 'fetch', 'WebSocket', 'XMLHttpRequest', 'eval', 'Function', 'require', 'getattr', 'dict', 'print'];
const identifier = value => /^[A-Za-z_$][\w$]*$/.test(value ?? '');
const environment = name => /^(?:process\.env|os\.environ|Deno\.env)$/.test(name ?? '');
const sensitiveRoot = name => !!name && (GLOBALS.includes(name.split('.')[0]) || MODULES.has(name.split('.')[0]));
const canonicalModule = name => {
  const plain = name?.replace(/^node:/, '');
  return MODULES.has(plain) ? plain.replace('/promises', '') : plain === 'process' ? 'process' : null;
};

function decodeLiteral(raw) {
  return raw.replace(/\\(?:u\{[\da-f]{1,6}\}|u[\da-f]{4}|x[\da-f]{2}|[\\'"/nrtbfv0])/gi, escape => {
    const value = escape.slice(1), simple = { '\\': '\\', "'": "'", '"': '"', '/': '/', n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' };
    if (Object.hasOwn(simple, value)) return simple[value];
    const point = parseInt(value.startsWith('u{') ? value.slice(2, -1) : value.slice(1), 16);
    return point <= 0x10ffff ? String.fromCodePoint(point) : escape;
  });
}

function tokensFor(text, maxTokens, deadlineAt) {
  const tokens = [], controlParentheses = []; let line = 1, previous = '';
  for (let i = 0; i < text.length;) {
    if (tokens.length >= maxTokens || tokens.length % 256 === 0 && Date.now() > deadlineAt) return { tokens, limited: true };
    const c = text[i], start = i, sourceLine = line;
    if (/\s/.test(c)) { if (c === '\n') line++; i++; continue; }
    if (c === '"' || c === "'" || c === '`') {
      const quote = text.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      i += quote.length; const begin = i;
      while (i < text.length && !text.startsWith(quote, i)) {
        if (text[i] === '\n') line++;
        if (text[i] === '\\') { i++; if (text[i] === '\n') line++; }
        i++;
      }
      const raw = text.slice(begin, i); i = Math.min(text.length, i + quote.length);
      tokens.push({ kind: 'string', value: raw.length <= 256 && quote.length === 1 && c !== '`' ? decodeLiteral(raw) : null, line: sourceLine, start, end: i }); previous = 'value'; continue;
    }
    // executableText has removed comments. A regex literal is still inert data.
    if (c === '/' && (!previous || /^(?:[=(:,!&|?;{}\[+~*%<>-]|return|throw|yield|case|=>|control_close)$/.test(previous))) {
      i++; let inClass = false;
      while (i < text.length) { const current = text[i++]; if (current === '\\') { i++; continue; } if (current === '[') inClass = true; if (current === ']') inClass = false; if (current === '/' && !inClass || current === '\n') break; }
      while (/[a-z]/i.test(text[i] ?? '')) i++;
      tokens.push({ kind: 'opaque', value: '', line: sourceLine, start, end: i }); previous = 'value'; continue;
    }
    if (/[A-Za-z_$]/.test(c)) { i++; while (/[\w$]/.test(text[i] ?? '')) i++; tokens.push({ kind: 'id', value: text.slice(start, i), line, start, end: i }); }
    else { const two = text.slice(i, i + 2), value = ['=>', '==', '!=', '+=', '-=', '*=', '/=', '++', '--', '?.', '**', ':='].includes(two) ? two : c; i += value.length; tokens.push({ kind: 'punct', value, line, start, end: i }); }
    const value = tokens.at(-1).value;
    if (value === '(') controlParentheses.push(['if', 'for', 'while', 'with', 'switch', 'catch'].includes(previous));
    previous = value === ')' && controlParentheses.pop() ? 'control_close' : value;
  }
  return { tokens, limited: false };
}

/** Resolve literal reflection and single-assignment aliases within one source file.
 * Reassigned names and parameter-shadowed names deliberately do not propagate.
 * This is not control-flow, interprocedural, or cross-file data-flow analysis.
 */
export function analyzeReflection(text, { maxTokens = 100000, maxBindings = 512, maxDepth = 24, deadlineAt = Infinity } = {}) {
  const { tokens, limited } = tokensFor(text, maxTokens, deadlineAt);
  const lines = new Map(), reflectedEnvironment = new Set(), bulkEnvironment = new Set(), issues = [], issueKeys = new Set();
  const issue = (line, reason) => { const key = `${line}:${reason}`; if (!issueKeys.has(key) && issues.length < 100) { issues.push({ line, reason }); issueKeys.add(key); } };
  if (limited) issue(tokens.at(-1)?.line ?? 1, 'Reflection token or time budget reached; later executable expressions were not resolved.');
  const pairs = new Map(), stack = [];
  for (let i = 0; i < tokens.length; i++) {
    const value = tokens[i].value;
    if (['(', '[', '{'].includes(value)) stack.push(i);
    else if ([')', ']', '}'].includes(value)) { const begin = stack.pop(); if (begin !== undefined && '([{'.indexOf(tokens[begin].value) === ')]}'.indexOf(value)) { pairs.set(begin, i); pairs.set(i, begin); } }
  }
  const assignments = new Map(), shadowed = new Set(), declaration = new Set(), mutatedMembers = new Map();
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i], next = tokens[i + 1]?.value;
    if (token.kind === 'id' && ['=', ':=', '+=', '-=', '++', '--'].includes(next) && !['.', '?.'].includes(tokens[i - 1]?.value)) assignments.set(token.value, (assignments.get(token.value) ?? 0) + 1);
    if (['let', 'const', 'var', 'class', 'function', 'def'].includes(token.value) && tokens[i + 1]?.kind === 'id') declaration.add(tokens[i + 1].value);
    if (token.value === '(' && pairs.has(i)) {
      const end = pairs.get(i), following = tokens[end + 1]?.value;
      const parameters = following === '=>' || ['function', 'def'].includes(tokens[i - 2]?.value) || tokens[i - 1]?.value === 'function' || following === '{' && !['if', 'while', 'for', 'switch', 'catch', 'with'].includes(tokens[i - 1]?.value);
      if (parameters) for (let j = i + 1; j < end; j++) if (tokens[j].kind === 'id' && !['.', '?.'].includes(tokens[j - 1]?.value)) shadowed.add(tokens[j].value);
    }
    if (token.kind === 'id' && next === '=>') shadowed.add(token.value);
    if (['=', ':=', '+=', '-=', '++', '--'].includes(token.value)) {
      let cursor = i - 1, member = false;
      while (cursor > 0) {
        if (tokens[cursor].value === ']' && pairs.has(cursor)) { cursor = pairs.get(cursor) - 1; member = true; }
        else if (tokens[cursor].kind === 'id' && ['.', '?.'].includes(tokens[cursor - 1]?.value)) { cursor -= 2; member = true; }
        else break;
      }
      if (member && tokens[cursor]?.kind === 'id') mutatedMembers.set(tokens[cursor].value, token.line);
    }
  }
  const names = new Map([...MODULES, ...GLOBALS].map(name => [name, { path: name, reflected: false }]));
  for (const name of [...assignments.keys(), ...declaration, ...shadowed]) names.delete(name);
  for (const [name, line] of mutatedMembers) if (names.has(name)) { names.delete(name); issue(line, 'A recognized module or built-in member is overwritten; its reflected behavior could not be resolved.'); }
  const emit = (line, value) => {
    if (!value) return;
    if (!lines.has(line)) lines.set(line, []);
    if (lines.get(line).length < 128) lines.get(line).push(value);
    else issue(line, 'Reflection expression output limit reached; additional expressions were not retained for rule checks.');
  };
  const remember = (name, value, line) => {
    if (!name || !value?.path) { if (name) names.delete(name); return; }
    if (shadowed.has(name) || (assignments.get(name) ?? 0) > 1 || mutatedMembers.has(name)) {
      names.delete(name);
      if (sensitiveRoot(value.path)) issue(line, 'A sensitive module or environment alias is reassigned or shadowed; its later uses could not be resolved.');
      return;
    }
    if (names.size >= maxBindings && !names.has(name)) { issue(line, 'Reflection alias binding limit reached; additional aliases were not resolved.'); return; }
    names.set(name, value);
  };
  const render = value => value?.path ?? (value?.emptyObject ? '{}' : '_');
  function expression(start, depth = 0) {
    const token = tokens[start];
    if (!token) return { end: start };
    if (depth >= maxDepth) { issue(token.line, 'Reflection expression nesting limit reached; nested expressions were not resolved.'); return { end: pairs.has(start) ? pairs.get(start) + 1 : start + 1 }; }
    let value = {}, end = start + 1;
    if (token.kind === 'id') value = { ...names.get(token.value) };
    else if (token.kind === 'string') value = { literal: token.value };
    else if (token.value === '(' && pairs.has(start)) {
      const close = pairs.get(start); value = expression(start + 1, depth + 1);
      if (value.end !== close) {
        // A grouping with operators/comma is not a transparent wrapper. Still
        // visit its expressions so it cannot hide a readable reflected access.
        let relevant = sensitiveRoot(value.path);
        for (let cursor = value.end; cursor < close;) { const nested = expression(cursor, depth + 1); relevant ||= sensitiveRoot(nested.path); cursor = Math.max(cursor + 1, nested.end); }
        if (relevant) issue(token.line, 'A grouped sensitive expression contains unsupported operators; its resulting alias could not be resolved.');
        value = {};
      }
      end = close + 1;
    }
    else if (token.value === '{' && tokens[start + 1]?.value === '}') { value = { emptyObject: true }; end = start + 2; }
    else return { end };
    for (let chain = 0; end < tokens.length; chain++) {
      if (chain >= maxDepth) { issue(token.line, 'Reflection member-chain limit reached; later members were not resolved.'); break; }
      const operation = tokens[end]?.value;
      if (operation === '.' || operation === '?.' && tokens[end + 1]?.value !== '(') {
        const member = tokens[end + 1]; if (member?.kind !== 'id') break;
        if (value.path) value = { path: environment(value.path) && !['get', 'items', 'values', 'keys', 'copy'].includes(member.value) ? `${value.path}[${JSON.stringify(member.value)}]` : value.path === 'globalThis' ? member.value : `${value.path}.${member.value}`, reflected: value.reflected };
        end += 2;
      } else if (operation === '[' && pairs.has(end)) {
        const close = pairs.get(end), member = tokens[end + 1];
        if (value.path && close === end + 2 && member?.kind === 'string' && identifier(member.value)) {
          value = { path: environment(value.path) && !['get', 'items', 'values', 'keys', 'copy'].includes(member.value) ? `${value.path}[${JSON.stringify(member.value)}]` : value.path === 'globalThis' ? member.value : `${value.path}.${member.value}`, reflected: true };
        } else { if (sensitiveRoot(value.path)) issue(tokens[end].line, 'A computed member on a sensitive module or environment object could not be resolved.'); value = {}; }
        end = close + 1;
      } else if ((operation === '(' || operation === '?.' && tokens[end + 1]?.value === '(') && pairs.has(operation === '(' ? end : end + 1)) {
        const open = operation === '(' ? end : end + 1, close = pairs.get(open), args = [];
        for (let cursor = open + 1; cursor < close;) {
          if (tokens[cursor].value === ',') { cursor++; continue; }
          if (args.length >= 64) { issue(token.line, 'Reflection argument limit reached; additional call arguments were not resolved.'); break; }
          const arg = expression(cursor, depth + 1); args.push(arg); cursor = Math.max(cursor + 1, arg.end);
        }
        const callee = value.path;
        if (callee === 'getattr' || callee === 'Reflect.get') {
          const [receiver, property] = args;
          if (receiver?.path && identifier(property?.literal) && args.length >= 2 && args.length <= 3) value = { path: receiver.path === 'globalThis' ? property.literal : `${receiver.path}.${property.literal}`, reflected: true };
          else { if (sensitiveRoot(receiver?.path)) issue(token.line, 'A reflected member on a sensitive module or environment object could not be resolved.'); value = {}; }
        } else if (callee === 'require') value = { path: canonicalModule(args[0]?.literal), reflected: false };
        else {
          const credentialGetter = /^(?:os\.getenv|os\.environ\.get|Deno\.env\.get)$/.test(callee ?? '');
          if (callee) emit(token.line, `${callee}(${args.map((arg, index) => callee === 'Object.assign' && index === 0 ? arg.emptyObject ? '{}' : '_' : credentialGetter && arg.literal != null ? JSON.stringify(arg.literal) : render(arg)).join(', ')})`);
          const bulk = (callee === 'Object.assign' ? args.slice(1) : ['Object.entries', 'Object.values', 'Object.keys', 'JSON.stringify', 'dict'].includes(callee) ? args.slice(0, 1) : []).some(arg => environment(arg.path));
          if (bulk) bulkEnvironment.add(token.line);
          value = bulk ? { path: args.find(arg => environment(arg.path)).path, reflected: args.some(arg => arg.reflected) } : {};
        }
        end = close + 1;
      } else break;
      if (value.path) {
        emit(token.line, value.path);
        if (environment(value.path) && value.reflected) reflectedEnvironment.add(token.line);
      }
    }
    if (value.path) emit(token.line, value.path);
    return { ...value, end };
  }
  // Imports bind only explicitly known modules. Arbitrary package objects never
  // inherit capabilities merely because a local variable has a familiar name.
  for (let i = 0; i < tokens.length;) {
    if (i % 256 === 0 && Date.now() > deadlineAt) { issue(tokens[i].line, 'Reflection analysis time budget reached; later expressions were not resolved.'); break; }
    const token = tokens[i];
    if (token.value === 'import' && tokens[i + 1]?.value !== '(') {
      let end = i + 1; while (end < tokens.length && tokens[end].line === token.line && tokens[end].value !== ';') end++;
      // Named/namespace ES imports may wrap over physical source lines. Bound
      // the declaration walk and stop before any subsequent executable statement.
      if (tokens[i + 1]?.value === '{' || tokens[i + 1]?.value === '*' || tokens[i + 2]?.value === 'from' || tokens[i + 2]?.value === ',') {
        for (let cursor = i + 1; cursor < Math.min(tokens.length, i + 128); cursor++) {
          if (tokens[cursor].value === ';' || ['const', 'let', 'var', 'function', 'def', 'import'].includes(tokens[cursor].value)) break;
          if (tokens[cursor].value === 'from' && tokens[cursor + 1]?.kind === 'string') { end = cursor + 2; break; }
        }
      }
      const row = tokens.slice(i + 1, end), from = row.findIndex(item => item.value === 'from');
      if (from >= 0) {
        const module = canonicalModule(row[from + 1]?.value);
        if (row[0]?.kind === 'id') names.delete(row[0].value);
        if (row[0]?.value === '*') names.delete(row[2]?.value);
        for (let j = row.findIndex(item => item.value === '{') + 1; j > 0 && j < from && row[j].value !== '}'; j++) if (row[j].kind === 'id') { const alias = row[j + 1]?.value === 'as' ? row[j + 2]?.value : row[j].value; names.delete(alias); if (alias !== row[j].value) j += 2; }
        if (module) {
          if (row[0]?.kind === 'id') remember(row[0].value, { path: module }, token.line);
          else if (row[0]?.value === '*') remember(row[2]?.value, { path: module }, token.line);
          for (let j = row.findIndex(item => item.value === '{') + 1; j > 0 && j < from && row[j].value !== '}'; j++) if (row[j].kind === 'id') {
            const member = row[j].value, alias = row[j + 1]?.value === 'as' ? row[j + 2]?.value : member;
            remember(alias, { path: `${module}.${member}` }, token.line); if (alias !== member) j += 2;
          }
        }
      } else {
        for (let j = 0; j < row.length; j++) if (row[j].kind === 'id') { const module = canonicalModule(row[j].value), alias = row[j + 1]?.value === 'as' ? row[j + 2]?.value : row[j].value; names.delete(alias); if (module) remember(alias, { path: module }, token.line); if (alias !== row[j].value) j += 2; }
      }
      i = end; continue;
    }
    if (token.value === 'from') {
      let end = i + 1; while (end < tokens.length && tokens[end].line === token.line && tokens[end].value !== ';') end++;
      const row = tokens.slice(i + 1, end), imported = row.findIndex(item => item.value === 'import'), module = canonicalModule(row[0]?.value);
      if (imported >= 0) for (let j = imported + 1; j < row.length; j++) if (row[j].kind === 'id') { const member = row[j].value, alias = row[j + 1]?.value === 'as' ? row[j + 2]?.value : member; names.delete(alias); if (module) remember(alias, { path: `${module}.${member}` }, token.line); if (alias !== member) j += 2; }
      i = end; continue;
    }
    if (token.kind === 'id' && ['=', ':='].includes(tokens[i + 1]?.value) && !['.', '?.'].includes(tokens[i - 1]?.value)) {
      const result = expression(i + 2), following = tokens[result.end], last = tokens[result.end - 1];
      const boundary = !following || [';', ',', ')', '}'].includes(following.value) || following.line > last?.line && !['.', '?.', '(', '[', '+', '-', '*', '/', '%', '?', '&', '|', '^', '<', '>', '='].includes(following.value);
      if (result.path && !boundary) { issue(token.line, 'A sensitive alias uses an unsupported expression; its resulting value could not be resolved.'); names.delete(token.value); }
      else remember(token.value, result, token.line);
      i = Math.max(i + 2, result.end); continue;
    }
    if (token.kind === 'id' && !['.', '?.'].includes(tokens[i - 1]?.value)) { const result = expression(i); i = Math.max(i + 1, result.end); }
    else i++;
  }
  return { lines: new Map([...lines].map(([line, values]) => [line, [...new Set(values)].join('; ')])), reflectedEnvironment, bulkEnvironment, issues, complete: issues.length === 0 };
}
