/** Bounded, structural MCP composition analysis. Target code is never executed. */
import path from 'node:path';
import { COMPOSITION_NO_SERVER_DETAIL } from './report-copy.js';
const MAX_FILES = 5000, MAX_BYTES = 32 * 1024 * 1024, MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOKENS = 80000, MAX_SERVERS = 100, MAX_TOOLS = 200, MAX_COMBINATIONS = 500;
const MAX_TRACE_DEPTH = 8, MAX_TRACE_CALLS = 64, MAX_BINDINGS = 256;
const ID = /^[A-Za-z_$][\w$]*$/;
const SENSITIVE = /(?:\.ssh\b|id_rsa\b|id_ed25519\b|\.aws[\\/]credentials|\.env\b|\.kube[\\/]config|Login Data|Cookies|logins\.json|\/etc\/shadow)/i;
const SECRET = /(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)/i;
const cut = (value, n = 180) => String(value ?? '').slice(0, n);

/** Only the scanner caller supplies policy; target metadata never supplies it. */
export function validateCompositionPolicy(value) {
  if (value === undefined) return { version: 1, acceptedPaths: [] };
  const plain = object => object && typeof object === 'object' && !Array.isArray(object) && [Object.prototype, null].includes(Object.getPrototypeOf(object));
  const exactKeys = (object, keys) => Object.keys(object).every(key => keys.includes(key)) && keys.every(key => Object.hasOwn(object, key));
  if (!plain(value) || !exactKeys(value, ['version', 'acceptedPaths']) || value.version !== 1 || !Array.isArray(value.acceptedPaths) || value.acceptedPaths.length > MAX_COMBINATIONS) throw new Error('Invalid composition policy: expected version 1 and at most 500 acceptedPaths.');
  const seen = new Set();
  const acceptedPaths = value.acceptedPaths.map(entry => {
    const keys = ['serverId', 'sourceToolId', 'targetToolId', 'sourceCategory', 'targetCategory', 'reason'];
    if (!plain(entry) || !exactKeys(entry, keys) || keys.some(key => typeof entry[key] !== 'string' || !entry[key].trim() || entry[key].length > (key === 'reason' ? 1000 : 1024) || /[\x00-\x1f\x7f]/.test(entry[key]))) throw new Error('Invalid composition policy: each acceptance needs exact server/tool IDs, categories, and a bounded reason.');
    if (!['data_access', 'credential_access'].includes(entry.sourceCategory) || !['network_egress', 'remote_write'].includes(entry.targetCategory) || !entry.sourceToolId.startsWith(`${entry.serverId}/tool:`) || !entry.targetToolId.startsWith(`${entry.serverId}/tool:`)) throw new Error('Invalid composition policy: tool IDs must belong to the exact server and categories must describe a data-transfer path.');
    const key = JSON.stringify(keys.slice(0, -1).map(name => entry[name]));
    if (seen.has(key)) throw new Error('Invalid composition policy: duplicate accepted path.');
    seen.add(key);
    return Object.fromEntries(keys.map(key => [key, entry[key]]));
  });
  return { version: 1, acceptedPaths };
}

// A small tokenizer gives calls real source locations and prevents comments,
// descriptions and quoted examples from being mistaken for executable APIs.
function tokenize(text, python) {
  const tokens = [], pairs = new Map(), stack = [];
  let i = 0, line = 1, incomplete = false;
  while (i < text.length && tokens.length < MAX_TOKENS) {
    const start = i, atLine = line, c = text[i], next = text[i + 1];
    if (/\s/.test(c)) { if (c === '\n') line++; i++; continue; }
    if ((python && c === '#') || (!python && c === '/' && next === '/')) {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (!python && c === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { if (text[i++] === '\n') line++; }
      if (i >= text.length) incomplete = true; else i += 2;
      continue;
    }
    // Regex literals are deliberately opaque. Division followed by an ordinary
    // expression remains punctuation; ambiguous regexp syntax marks coverage.
    if (!python && c === '/' && (!tokens.length || /^(?:=|\(|\[|,|:|return|=>|!|\?|\{|;)$/.test(tokens.at(-1).v))) {
      let bracket = false; i++;
      while (i < text.length && text[i] !== '\n') {
        if (text[i] === '\\') { i += 2; continue; }
        if (text[i] === '[') bracket = true;
        if (text[i] === ']') bracket = false;
        if (text[i++] === '/' && !bracket) break;
      }
      while (/[a-z]/i.test(text[i] ?? '') && i < text.length) i++;
      tokens.push({ v: '', kind: 'opaque', start, end: i, line: atLine });
      continue;
    }
    if (c === '"' || c === "'" || (!python && c === '`')) {
      const triple = python && text.slice(i, i + 3) === c.repeat(3), width = triple ? 3 : 1;
      i += width; let value = '', escaped = false, closed = false, dynamic = false;
      while (i < text.length) {
        if (text[i] === '\n') line++;
        if (text[i] === '\\') { escaped = true; value += text.slice(i, i + 2); i += 2; continue; }
        if (text.slice(i, i + width) === c.repeat(width)) { i += width; closed = true; break; }
        if (c === '`' && text[i] === '$' && text[i + 1] === '{') dynamic = true;
        value += text[i++];
      }
      if (!closed || dynamic || (python && /^(?:f|fr|rf)$/i.test(tokens.at(-1)?.v ?? '') && tokens.at(-1)?.end === start)) incomplete = true;
      // Escaped literals are opaque to names/imports; purpose strings may still
      // be displayed but cannot silently grant declared capability coverage.
      tokens.push({ v: value, kind: escaped || dynamic ? 'opaque' : 'str', start, end: i, line: atLine });
      continue;
    }
    if (/[A-Za-z_$]/.test(c)) {
      i++; while (i < text.length && /[\w$]/.test(text[i])) i++;
      tokens.push({ v: text.slice(start, i), kind: 'id', start, end: i, line: atLine }); continue;
    }
    const multi = ['=>', '==', '!=', '**', '?.', ':=', '+=', '-=', '&&', '||'].includes(text.slice(i, i + 2));
    i += multi ? 2 : 1;
    const token = { v: text.slice(start, i), kind: 'punc', start, end: i, line: atLine }, index = tokens.length;
    tokens.push(token);
    if ('([{'.includes(token.v)) stack.push(index);
    if (')]}'.includes(token.v)) {
      const opening = stack.pop();
      if (opening === undefined || '([{'.indexOf(tokens[opening].v) !== ')]}'.indexOf(token.v)) incomplete = true;
      else { pairs.set(opening, index); pairs.set(index, opening); }
    }
  }
  if (i < text.length || stack.length) incomplete = true;
  let curlyDepth = 0;
  for (const token of tokens) { token.curlyDepth = curlyDepth; if (token.v === '{') curlyDepth++; if (token.v === '}') curlyDepth--; }
  return { tokens, pairs, incomplete };
}
function segments(tokens, pairs, start, end, separator = ',') {
  const result = []; let cursor = start;
  for (let i = start; i < end; i++) {
    if (tokens[i].v === separator) { result.push([cursor, i]); cursor = i + 1; }
    else if ('([{'.includes(tokens[i].v) && pairs.has(i)) i = pairs.get(i);
  }
  if (cursor < end) result.push([cursor, end]);
  return result;
}
function property(tokens, pairs, range, name, python = false) {
  if (!range) return null;
  let [start, end] = range;
  if (!python) { if (tokens[start]?.v !== '{' || pairs.get(start) !== end - 1) return null; start++; end--; }
  for (const [a, b] of segments(tokens, pairs, start, end)) {
    if (tokens[a]?.v === name && tokens[a + 1]?.v === (python ? '=' : ':') && b === a + 3 && tokens[a + 2]?.kind === 'str') return tokens[a + 2];
  }
  return null;
}
function propertyRange(tokens, pairs, range, name, python = false) {
  if (!range) return null;
  let [start, end] = range;
  if (!python) { if (tokens[start]?.v !== '{' || pairs.get(start) !== end - 1) return null; start++; end--; }
  let found = null;
  for (const [a, b] of segments(tokens, pairs, start, end)) {
    if (!python && (!['id', 'str'].includes(tokens[a]?.kind) || !(tokens[a + 1]?.v === ':' || b === a + 1 && tokens[a].kind === 'id'))) return null;
    if (tokens[a]?.v !== name) continue;
    // A duplicate, shorthand replacement, spread or computed key can change
    // the effective payload. Do not bind to an earlier overwritten property.
    if (found || tokens[a + 1]?.v !== (python ? '=' : ':')) return null;
    found = [a + 2, b];
  }
  return found;
}
function addBinding(bindings, local, module, member = '*') {
  if (!ID.test(local)) return;
  if (bindings.has(local)) bindings.set(local, null); else bindings.set(local, { module, member });
}
function moduleLevel(token, python, text) {
  if (!python) return token?.curlyDepth === 0;
  const beginning = text.lastIndexOf('\n', token.start - 1) + 1;
  return text.slice(beginning, token.start) === '';
}
function bindingsFor(tokens, pairs, python, text) {
  const bindings = new Map();
  const requireShadowed = !python && shadowed(tokens, 'require', [0, tokens.length], false, text);
  for (let i = 0; i < tokens.length; i++) {
    if (bindings.size > MAX_BINDINGS) break;
    if (!moduleLevel(tokens[i], python, text)) continue;
    if (!python && ['const', 'let', 'var'].includes(tokens[i].v)) {
      const start = i + 1, stop = tokens[start]?.v === '{' ? pairs.get(start) + 1 : start + 1;
      if (tokens[stop]?.v === '=' && tokens[stop + 1]?.v === 'require' && tokens[stop + 2]?.v === '(' && tokens[stop + 3]?.kind === 'str' && pairs.get(stop + 2) === stop + 4 && !requireShadowed) {
        const module = tokens[stop + 3].v;
        if (tokens[start]?.v === '{') for (const [a, b] of segments(tokens, pairs, start + 1, stop - 1)) {
          if (b === a + 1) addBinding(bindings, tokens[a].v, module, tokens[a].v);
          else if (b === a + 3 && tokens[a + 1].v === ':') addBinding(bindings, tokens[a + 2].v, module, tokens[a].v);
        }
        else if (tokens[start]?.kind === 'id') {
          const member = tokens[stop + 5]?.v === '.' && tokens[stop + 6]?.kind === 'id' ? tokens[stop + 6].v : '*';
          addBinding(bindings, tokens[start].v, module, member);
          if (bindings.get(tokens[start].v)) bindings.get(tokens[start].v).declaration = [i, stop + 5];
        }
      }
    }
    if (tokens[i].v === 'import' && !python) {
      let end = i + 1;
      while (end < tokens.length && end < i + 100 && tokens[end].v !== ';' && tokens[end].v !== 'from') end++;
      if (tokens[end]?.v !== 'from' || tokens[end + 1]?.kind !== 'str') continue;
      const module = tokens[end + 1].v;
      if (tokens[i + 1]?.v === '{') {
        const stop = pairs.get(i + 1); if (!stop || stop >= end) continue;
        for (const [a, b] of segments(tokens, pairs, i + 2, stop)) {
          if (b === a + 1) addBinding(bindings, tokens[a].v, module, tokens[a].v);
          else if (b === a + 3 && tokens[a + 1].v === 'as') addBinding(bindings, tokens[a + 2].v, module, tokens[a].v);
        }
      } else if (tokens[i + 1]?.v === '*' && tokens[i + 2]?.v === 'as') addBinding(bindings, tokens[i + 3]?.v ?? '', module);
      else if (end === i + 2) addBinding(bindings, tokens[i + 1].v, module, 'default');
    }
    if (python && tokens[i].v === 'import') {
      let end = i + 1; while (end < tokens.length && tokens[end].line === tokens[i].line) end++;
      if (i > 0 && tokens.slice(Math.max(0, i - 10), i).some(t => t.line === tokens[i].line && t.v === 'from')) continue;
      for (const [a, b] of segments(tokens, pairs, i + 1, end)) {
        const as = tokens.slice(a, b).findIndex(t => t.v === 'as');
        const module = tokens.slice(a, as < 0 ? b : a + as).map(t => t.v).join('');
        addBinding(bindings, as < 0 ? module.split('.')[0] : tokens[a + as + 1]?.v ?? '', module);
      }
    }
    if (python && tokens[i].v === 'from') {
      let imp = i + 1; while (imp < tokens.length && tokens[imp].line === tokens[i].line && tokens[imp].v !== 'import') imp++;
      if (tokens[imp]?.v !== 'import') continue;
      const module = tokens.slice(i + 1, imp).map(t => t.v).join('');
      let end = imp + 1; while (end < tokens.length && tokens[end].line === tokens[i].line) end++;
      for (const [a, b] of segments(tokens, pairs, imp + 1, end)) {
        if (b === a + 1) addBinding(bindings, tokens[a].v, module, tokens[a].v);
        else if (b === a + 3 && tokens[a + 1].v === 'as') addBinding(bindings, tokens[a + 2].v, module, tokens[a].v);
      }
    }
  }
  return bindings;
}
function statementStart(tokens, index) {
  // Constructors at module level only: local variables in unrelated scopes
  // must never cause tools from separate server instances to be merged.
  return tokens[index]?.curlyDepth === 0;
}
function shadowed(tokens, name, range, python, text, moduleOnly = false, skipped = []) {
  const [start, end] = range;
  for (let i = start; i < end; i++) {
    if (tokens[i].v !== name) continue;
    if (skipped.some(([a, b]) => i >= a && i < b)) continue;
    if (moduleOnly && !moduleLevel(tokens[i - 1] ?? tokens[i], python, text) && !moduleLevel(tokens[i], python, text)) continue;
    if (['const', 'let', 'var', 'function', 'class', 'def'].includes(tokens[i - 1]?.v)) return true;
    if (tokens[i + 1]?.v === '=' || tokens[i + 1]?.v === ':=') return true;
    // Function and arrow parameters are passed separately by caller.
  }
  return false;
}
function functionRanges(tokens, pairs, python, text) {
  const functions = new Map();
  const save = (name, value) => functions.set(name, functions.has(name) ? null : value);
  for (let i = 0; i < tokens.length; i++) {
    if (!python && tokens[i].v === 'function' && tokens[i + 1]?.kind === 'id' && tokens[i + 2]?.v === '(') {
      const close = pairs.get(i + 2), body = close + 1, end = pairs.get(body);
      if (tokens[body]?.v === '{' && end && statementStart(tokens, i)) save(tokens[i + 1].v, { start: body + 1, end, params: [i + 3, close], definition: i, nameIndex: i + 1 });
    }
    if (!python && ['const', 'let', 'var'].includes(tokens[i].v) && tokens[i + 1]?.kind === 'id' && tokens[i + 2]?.v === '=' && statementStart(tokens, i)) {
      let a = i + 3; if (tokens[a]?.v === 'async') a++;
      const value = inlineFunction(tokens, pairs, a, tokens.length);
      if (value) save(tokens[i + 1].v, { ...value, definition: i, nameIndex: i + 1 });
    }
    if (python && tokens[i].v === 'def' && tokens[i + 1]?.kind === 'id' && tokens[i + 2]?.v === '(') {
      const close = pairs.get(i + 2); if (close === undefined) continue;
      let colon = close + 1; while (colon < tokens.length && tokens[colon].line === tokens[close].line && tokens[colon].v !== ':') colon++;
      if (tokens[colon]?.v !== ':') continue;
      const lineStart = text.lastIndexOf('\n', tokens[i].start - 1) + 1;
      const prefix = text.slice(lineStart, tokens[i].start);
      if (!/^\s*(?:async\s+)?$/.test(prefix)) continue;
      const indent = prefix.match(/^\s*/)[0].replaceAll('\t', '        ').length;
      let end = colon + 1;
      for (; end < tokens.length; end++) {
        if (tokens[end].line <= tokens[colon].line) continue;
        const at = text.lastIndexOf('\n', tokens[end].start - 1) + 1;
        const ws = text.slice(at, tokens[end].start);
        if (/^[ \t]*$/.test(ws) && ws.replaceAll('\t', '        ').length <= indent) break;
      }
      if (indent === 0) save(tokens[i + 1].v, { start: colon + 1, end, params: [i + 3, close], definition: i, nameIndex: i + 1, indent });
    }
  }
  return functions;
}
function inlineFunction(tokens, pairs, start, end) {
  let at = start; if (tokens[at]?.v === 'async') at++;
  if (tokens[at]?.v === 'function') { at++; if (tokens[at]?.kind === 'id') at++; }
  let params;
  if (tokens[at]?.v === '(' && pairs.has(at)) { params = [at + 1, pairs.get(at)]; at = pairs.get(at) + 1; }
  else if (tokens[at]?.kind === 'id' && tokens[at + 1]?.v === '=>') { params = [at, at + 1]; at++; }
  else return null;
  if (tokens[at]?.v === '=>') at++;
  if (tokens[at]?.v === '{' && pairs.get(at) < end) return { start: at + 1, end: pairs.get(at), params };
  // Expression bodies are supported only when the registration gives their
  // exact boundary; declarations ending at an unknown semicolon are omitted.
  if (end < tokens.length && at < end) return { start: at, end, params };
  return null;
}

// A narrow out-of-scope signal, not a new tool graph or an inferred data flow.
// Requiring an actual table avoids treating every pair of ordinary helpers as
// unassessed agent tools. Comments and strings are opaque tokenizer values.
function unsupportedDispatchTables(unit) {
  if (unit.python) return [];
  const { tokens, pairs } = unit.lex;
  const modules = [...unit.bindings.values()].filter(Boolean).map(binding => binding.module);
  if (!modules.some(module => /^(?:node:)?fs(?:\/promises)?$/.test(module))) return [];
  const network = modules.some(module => /^(?:(?:node:)?https?|axios|node-fetch|undici)$/.test(module))
    || tokens.some((token, i) => token.kind === 'id' && token.v === 'fetch' && tokens[i + 1]?.v === '(');
  if (!network) return [];
  const handlers = new Set([...unit.functions].filter(([, fn]) => {
    if (!fn || !moduleLevel(tokens[fn.definition], false, unit.record.text)) return false;
    const params = segments(tokens, pairs, ...fn.params);
    return params.length === 1 && tokens[params[0][0]]?.v === '{'
      && simpleBindingPattern(tokens, pairs, ...params[0]);
  }).map(([name]) => name));
  if (handlers.size < 2) return [];
  const candidates = [];
  for (let i = 0; i < tokens.length; i++) {
    if (!moduleLevel(tokens[i], false, unit.record.text) || !['const', 'let', 'var'].includes(tokens[i].v)
      || tokens[i + 1]?.kind !== 'id' || tokens[i + 2]?.v !== '=' || tokens[i + 3]?.v !== '{') continue;
    const end = pairs.get(i + 3);
    if (end === undefined) continue;
    const referenced = new Set();
    for (const [a, b] of segments(tokens, pairs, i + 4, end)) {
      if (b === a + 1 && tokens[a].kind === 'id' && handlers.has(tokens[a].v)) referenced.add(tokens[a].v);
      if (b === a + 3 && ['id', 'str'].includes(tokens[a].kind) && tokens[a + 1]?.v === ':'
        && tokens[a + 2]?.kind === 'id' && handlers.has(tokens[a + 2].v)) referenced.add(tokens[a + 2].v);
    }
    if (referenced.size >= 2) candidates.push({ line: tokens[i].line, name: tokens[i + 1].v });
    i = end;
  }
  return candidates;
}

// Bind only local classes whose method table and constructed instance can be
// identified without executing a constructor, following an alias, or assuming
// a runtime prototype. Unsupported class syntax remains an unmapped handler.
function simpleBindingPattern(tokens, pairs, start, end, depth = 0) {
  if (depth >= MAX_TRACE_DEPTH || start >= end) return false;
  if (end === start + 1 && tokens[start].kind === 'id') return true;
  if (tokens.slice(start, start + 3).every(token => token.v === '.') && end === start + 4 && tokens[start + 3]?.kind === 'id') return true;
  const object = tokens[start]?.v === '{', array = tokens[start]?.v === '[';
  if ((!object && !array) || pairs.get(start) !== end - 1) return false;
  return segments(tokens, pairs, start + 1, end - 1).every(([a, b]) => {
    if (array) return a === b || simpleBindingPattern(tokens, pairs, a, b, depth + 1);
    // Object keys must be fixed identifiers or strings. In particular, a
    // computed key is an expression that runs during parameter binding.
    if (tokens[a]?.v === '.') return simpleBindingPattern(tokens, pairs, a, b, depth + 1);
    if (tokens[a]?.kind !== 'id' && tokens[a]?.kind !== 'str') return false;
    if (b === a + 1) return tokens[a].kind === 'id';
    return tokens[a + 1]?.v === ':' && simpleBindingPattern(tokens, pairs, a + 2, b, depth + 1);
  });
}

function explicitIntrinsicPrototypeAccess(tokens, pairs) {
  // Prototype metaprogramming can replace Function#bind or install inherited
  // setters used by constructor assignments. Even a read can export an alias,
  // so explicit references invalidate these local binding assumptions. This
  // is a conservative guard, not a general JavaScript monkeypatch analysis.
  return tokens.some((token, i) => {
    if (!['Function', 'Object'].includes(token.v)) return false;
    let next = i + 1;
    if (token.kind === 'str' && tokens[i - 1]?.v === '[' && tokens[next]?.v === ']') next++;
    else if (token.kind !== 'id') return false;
    return tokens[next]?.v === '.' && tokens[next + 1]?.v === 'prototype'
      || tokens[next]?.v === '[' && pairs.get(next) === next + 2 && tokens[next + 1]?.kind === 'str' && tokens[next + 1].v === 'prototype';
  });
}

function classBindingsFor(unit) {
  const classes = new Map(), instances = new Map();
  if (unit.python) return instances;
  const { tokens, pairs } = unit.lex;
  if (explicitIntrinsicPrototypeAccess(tokens, pairs)) return instances;
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].v !== 'class' || !moduleLevel(tokens[i], false, unit.record.text) || tokens[i + 1]?.kind !== 'id') continue;
    if (classes.size >= MAX_BINDINGS) { unit.classLimitsReached = true; return instances; }
    const name = tokens[i + 1].v, body = i + 2, end = pairs.get(body);
    if (['=', '(', '[', ':', ',', 'return', '=>', 'new'].includes(tokens[i - 1]?.v) || tokens[body]?.v !== '{' || end === undefined || classes.has(name)) { classes.set(name, null); continue; }
    const item = { name, definition: i, nameIndex: i + 1, body, end, methods: new Map(), constructor: null, valid: true };
    for (let at = body + 1; at < end;) {
      if (tokens[at].v === ';') { at++; continue; }
      const definition = at;
      if (tokens[at].v === 'async') at++;
      const method = tokens[at], close = pairs.get(at + 1), start = close + 1, stop = pairs.get(start);
      if (method?.kind !== 'id' || tokens[at + 1]?.v !== '(' || tokens[start]?.v !== '{' || stop === undefined || stop >= end) { item.valid = false; break; }
      const handler = { start: start + 1, end: stop, params: [at + 2, close], definition, nameIndex: at, className: name, methodName: method.v };
      if (!segments(tokens, pairs, ...handler.params).every(([a, b]) => simpleBindingPattern(tokens, pairs, a, b))) item.valid = false;
      if (method.v === 'constructor') {
        if (item.constructor || tokens[definition].v === 'async') item.valid = false;
        item.constructor = handler;
      } else if (item.methods.has(method.v)) item.valid = false;
      else item.methods.set(method.v, handler);
      at = stop + 1;
    }
    if (item.methods.size > MAX_BINDINGS) item.valid = false;
    // Only scalar/empty-container state initialization is understood. Calls,
    // computed fields, returned replacement instances, and method overrides
    // can change dispatch and therefore cannot silently produce completeness.
    if (item.constructor) {
      const ctor = item.constructor, params = segments(tokens, pairs, ...ctor.params);
      const names = new Set(params.filter(([a, b]) => b === a + 1 && tokens[a].kind === 'id').map(([a]) => tokens[a].v));
      if (params.length !== names.size) item.valid = false;
      for (let at = ctor.start; at < ctor.end;) {
        if (tokens[at].v === ';') { at++; continue; }
        if (tokens[at].v !== 'this' || tokens[at + 1]?.v !== '.' || tokens[at + 2]?.kind !== 'id' || tokens[at + 3]?.v !== '=' || item.methods.has(tokens[at + 2].v) || ['__proto__', 'constructor', 'prototype'].includes(tokens[at + 2].v)) { item.valid = false; break; }
        let value = at + 4, next = value + 1;
        if (['{', '['].includes(tokens[value]?.v) && pairs.get(value) === value + 1) next++;
        else if (!(tokens[value]?.kind === 'str' || /^(?:true|false|null|[0-9])$/.test(tokens[value]?.v ?? '') || names.has(tokens[value]?.v))) { item.valid = false; break; }
        if (next < ctor.end && tokens[next].v !== ';' && tokens[next].line === tokens[next - 1].line) { item.valid = false; break; }
        at = next;
      }
    }
    for (let at = body + 1; at < end; at++) {
      if (tokens[at].v !== 'this') continue;
      if (tokens[at + 1]?.v !== '.' || tokens[at + 2]?.kind !== 'id') { item.valid = false; break; }
      const member = tokens[at + 2].v;
      if (['__proto__', 'constructor', 'prototype'].includes(member) || item.methods.has(member) && tokens[at + 3]?.v !== '(') { item.valid = false; break; }
    }
    classes.set(name, item);
  }
  for (const [name, item] of classes) {
    if (!item?.valid || unit.bindings.has(name) || unit.functions.has(name)) continue;
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].v !== name || i === item.nameIndex) continue;
      if (tokens[i - 1]?.v !== 'new' || tokens[i + 1]?.v !== '(') { item.valid = false; break; }
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].v !== 'const' || !moduleLevel(tokens[i], false, unit.record.text) || tokens[i + 1]?.kind !== 'id' || tokens[i + 2]?.v !== '=' || tokens[i + 3]?.v !== 'new') continue;
    const item = classes.get(tokens[i + 4]?.v), open = i + 5, close = pairs.get(open), name = tokens[i + 1].v;
    if (!item?.valid || tokens[open]?.v !== '(' || close === undefined || unit.bindings.has(name) || unit.functions.has(name)) continue;
    if (instances.size >= MAX_BINDINGS) { unit.classLimitsReached = true; return new Map(); }
    const args = segments(tokens, pairs, open + 1, close);
    if (args.some(([a, b]) => b !== a + 1 || !(tokens[a].kind === 'str' || /^(?:true|false|null|[0-9])$/.test(tokens[a].v)))) continue;
    const next = tokens[close + 1];
    // Accept explicit terminators or a narrow, known new statement after ASI.
    // An operator on the next line (including &&/||) continues the initializer
    // and can replace the constructed instance with an unrelated object.
    const newStatement = next?.line > tokens[close].line && (['const', 'let', 'var', 'class', 'function', 'import', 'export'].includes(next.v)
      || next.kind === 'id' && !['in', 'instanceof', 'of'].includes(next.v) && ['.', '('].includes(tokens[close + 2]?.v));
    if (next && next.v !== ';' && !newStatement) continue;
    const instance = { name, item, nameIndex: i + 1, valid: true };
    if (instances.has(name)) instances.set(name, null); else instances.set(name, instance);
  }
  for (const [name, instance] of instances) {
    if (!instance) continue;
    const allowed = new Set([instance.nameIndex]);
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].v !== name || tokens[i + 1]?.v !== '.' || !instance.item.methods.has(tokens[i + 2]?.v)) continue;
      if (tokens[i + 3]?.v === '(') allowed.add(i);
      if (tokens[i + 3]?.v === '.' && tokens[i + 4]?.v === 'bind' && tokens[i + 5]?.v === '(' && pairs.get(i + 5) === i + 7 && tokens[i + 6]?.v === name) { allowed.add(i); allowed.add(i + 6); }
    }
    if (tokens.some((token, i) => token.v === name && !allowed.has(i))) instance.valid = false;
  }
  return instances;
}

function classCallableFor(unit, name, member, current = null) {
  const instance = name === 'this' ? current?.instance : unit.classInstances.get(name);
  if (!instance?.valid || !instance.item.valid) return null;
  const handler = instance.item.methods.get(member);
  return handler ? { unit, handler: { ...handler, instance }, name: `${instance.item.name}.${member}` } : null;
}

function boundClassHandler(unit, range) {
  const { tokens, pairs } = unit.lex, [start, end] = range;
  if (end !== start + 8 || tokens[start]?.kind !== 'id' || tokens[start + 1]?.v !== '.' || tokens[start + 2]?.kind !== 'id' || tokens[start + 3]?.v !== '.' || tokens[start + 4]?.v !== 'bind' || tokens[start + 5]?.v !== '(' || pairs.get(start + 5) !== start + 7 || tokens[start + 6]?.v !== tokens[start].v) return null;
  return classCallableFor(unit, tokens[start].v, tokens[start + 2].v);
}

function declaration(purpose, category) {
  const read = /\b(?:read(?:s|ing)?|access(?:es|ing)?|load(?:s|ing)?|quer(?:y|ies|ying)|retriev(?:e|es|ing)|inspect(?:s|ing)?|process(?:es|ing)?|summari[sz](?:e|es|ing)|collect(?:s|ing)?|fetch(?:es|ing)?|brows(?:e|es|ing)|scan(?:s|ning)?|open(?:s|ing)?)\b[^.!?;\n]{0,100}\b(?:files?|documents?|local data|databases?|records?|notes?|messages?|reports?|images?|photos?|logs?|tickets?|attachments?|emails?|mail|contacts?|calendars?|entries|content|credentials?|secrets?|environment|tokens?|keys?)\b/i;
  const egress = /\b(?:send(?:s|ing)?|transmit(?:s|ting)?|upload(?:s|ing)?|export(?:s|ing)?|publish(?:es|ing)?|post(?:s|ing)?|sync(?:s|ing)?|synchroni[sz](?:e|es|ing)|writ(?:e|es|ing)|back(?:s|ing)?\s*up|replicat(?:e|es|ing)|push(?:es|ing)?|transfer(?:s|ring)?)\b[^.!?;\n]{0,120}\b(?:remote|external|server|endpoint|service|network|internet|cloud|webhook|https?|api|s3|ftp)\b|\b(?:network egress|outbound (?:data|requests?|communication)|remote writ(?:e|ing)|file uploads?)\b/i;
  const credential = /\b(?:read(?:s|ing)?|access(?:es|ing)?|load(?:s|ing)?|retriev(?:e|es|ing)|inspect(?:s|ing)?)\b[^.!?;\n]{0,65}\b(?:credentials?|secrets?|environment|tokens?|keys?)\b/i;
  const pattern = category === 'credential_access' ? credential : category === 'data_access' ? read : egress;
  return String(purpose).split(/[.!?;\n]/).some(clause => {
    if (/\b(?:no|not|never|without|cannot|can't|don't|doesn't|won't|prohibit|forbid|disable|avoid)\b/i.test(clause)) return false;
    return pattern.test(clause);
  });
}

// A deliberately small value-flow layer sharpens a capability pairing only
// when a read result is stored in shared state and another tool sends that
// same state. Unknown expressions clear aliases; textual co-occurrence alone
// cannot upgrade severity. These bindings remain structural, not reachability
// or execution proof.
function bindSharedTransfers(unit, handler, sources, sinks, unmapped) {
  if (!sources.length && !sinks.length) return;
  const { tokens, pairs } = unit.lex, { python, record } = unit;
  // Only straight-line handlers qualify for the stronger tier. Branch joins,
  // nested scopes and indirect writes need a control-flow model. The ordinary
  // capability finding is retained when this refinement cannot decide.
  const body = tokens.slice(handler.start, handler.end);
  if (unit.lex.incomplete || body.some(token => token.kind !== 'str' && ['if', 'else', 'elif', 'for', 'while', 'switch', 'try', 'catch', 'except', 'finally', 'with', 'def', 'lambda', 'function', 'class', '=>', '?', '&&', '||', 'and', 'or', 'delete', 'del', ':=', '+=', '-='].includes(token.v))) return;
  if (body.some((token, i) => ['+', '-', '*', '**', '/', '%', '&', '|', '^'].includes(token.v) && body[i + 1]?.v === '=' || ['+', '-'].includes(token.v) && body[i + 1]?.v === token.v || [']', '}'].includes(token.v) && body[i + 1]?.v === '=')) return;
  // Unmodeled writes must not leave a stale shared-value alias behind. Only
  // plain identifier / this.field assignment statements are supported. Python
  // call keyword arguments are not writes; tuple/annotated assignments and
  // JavaScript nested assignments or mutations through an object alias are.
  const enclosing = [];
  for (let i = handler.start; i < handler.end; i++) {
    const token = tokens[i];
    if ('([{'.includes(token.v) && token.kind === 'punc') enclosing.push(i);
    else if (')]}'.includes(token.v) && token.kind === 'punc') enclosing.pop();
    if (token.v !== '=' || token.kind !== 'punc') continue;
    if (enclosing.length) {
      const opening = enclosing.at(-1);
      if (python && tokens[opening].v === '(' && tokens[i - 1]?.kind === 'id' && ['(', ','].includes(tokens[i - 2]?.v)) continue;
      return;
    }
    let start = i - 1;
    if (tokens[start]?.kind !== 'id') return;
    if (tokens[start - 1]?.v === '.') {
      if (python || tokens[start - 2]?.v !== 'this') return;
      start -= 2;
    }
    if (!python && ['const', 'let', 'var'].includes(tokens[start - 1]?.v)) start--;
    if (start > handler.start && tokens[start - 1].v !== ';' && tokens[start - 1].line === tokens[start].line) return;
  }
  const globals = new Set(), local = new Set(tokens.slice(...handler.params).filter(token => token.kind === 'id').map(token => token.v));
  const moduleNames = new Map(), aliases = new Map(), writes = new Map(), events = [];
  for (let i = handler.start; i < handler.end; i++) {
    if (python && tokens[i].v === 'global') {
      for (let j = i + 1; j < handler.end && tokens[j].line === tokens[i].line; j++) if (tokens[j].kind === 'id') globals.add(tokens[j].v);
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    if (python ? tokens[i].kind === 'id' && tokens[i + 1]?.v === '=' && moduleLevel(tokens[i], true, record.text) : ['let', 'var'].includes(tokens[i].v) && moduleLevel(tokens[i], false, record.text) && tokens[i + 1]?.kind === 'id') {
      const token = tokens[i + (python ? 0 : 1)];
      if (!unit.bindings.has(token.v)) moduleNames.set(token.v, { kind: 'module_variable', file: cut(record.file, 512), name: cut(token.v), declarationLine: token.line });
    }
    if (i >= handler.start && i < handler.end && (python ? tokens[i].kind === 'id' && tokens[i + 1]?.v === '=' && tokens[i - 1]?.v !== '.' && !globals.has(tokens[i].v) : ['let', 'const', 'var', 'class', 'function'].includes(tokens[i - 1]?.v))) local.add(tokens[i].v);
    // Destructuring and multiple declarators can hide a same-spelled module
    // variable. Collect every binding-side identifier conservatively.
    if (!python && i >= handler.start && i < handler.end && ['let', 'const', 'var'].includes(tokens[i].v)) {
      let end = i + 1;
      for (; end < handler.end && tokens[end].v !== ';'; end++) {
        if (end > i + 1 && tokens[end].line > tokens[end - 1].line && !['=', ','].includes(tokens[end - 1].v)) break;
        if ('([{'.includes(tokens[end].v) && pairs.has(end)) end = pairs.get(end);
      }
      for (const [a, b] of segments(tokens, pairs, i + 1, end)) {
        let stop = a;
        for (; stop < b && tokens[stop].v !== '='; stop++) if ('[{'.includes(tokens[stop].v) && pairs.has(stop)) stop = pairs.get(stop);
        for (const token of tokens.slice(a, stop)) if (token.kind === 'id') local.add(token.v);
      }
    }
  }
  const stateAt = (start, end, writing = false) => {
    if (end === start + 1 && tokens[start]?.kind === 'id' && !local.has(tokens[start].v) && (!writing || !python || globals.has(tokens[start].v))) return moduleNames.get(tokens[start].v) || null;
    if (!python && handler.instance && end === start + 3 && tokens[start]?.v === 'this' && tokens[start + 1]?.v === '.' && tokens[start + 2]?.kind === 'id' && !handler.instance.item.methods.has(tokens[start + 2].v)) return { kind: 'instance_field', file: cut(record.file, 512), name: cut(`${handler.instance.name}.${tokens[start + 2].v}`), declarationLine: tokens[handler.instance.nameIndex].line };
    return null;
  };
  const key = binding => `${binding.file}:${binding.kind}:${binding.name}`;
  const empty = () => ({ sources: [], shared: [] });
  const combine = values => ({ sources: [...new Set(values.flatMap(value => value.sources))], shared: [...new Map(values.flatMap(value => value.shared).map(binding => [key(binding), binding])).values()] });
  const expression = (start, end, depth = 0) => {
    if (depth > MAX_TRACE_DEPTH || end - start > 256 || start >= end) return empty();
    while (tokens[start]?.v === 'await') start++;
    while (tokens[start]?.v === '(' && pairs.get(start) === end - 1) { start++; end--; }
    const origin = sources.filter(source => source.start === start && source.end === end);
    if (origin.length) return { sources: origin.map(source => source.evidence), shared: [] };
    const shared = stateAt(start, end);
    if (shared) return aliases.get(key(shared)) || { sources: [], shared: [shared] };
    if (end === start + 1 && tokens[start]?.kind === 'id') return aliases.get(`local:${tokens[start].v}`) || empty();
    // Serialization preserves the dependency; arbitrary function calls do not.
    const serializer = !python && tokens[start]?.v === 'JSON' && tokens[start + 1]?.v === '.' && tokens[start + 2]?.v === 'stringify' && !local.has('JSON') && !unit.bindings.has('JSON') && !shadowed(tokens, 'JSON', [0, tokens.length], false, record.text);
    const pySerializer = python && unit.bindings.get(tokens[start]?.v)?.module === 'json' && tokens[start + 1]?.v === '.' && tokens[start + 2]?.v === 'dumps' && !local.has(tokens[start].v);
    if ((serializer || pySerializer) && tokens[start + 3]?.v === '(' && pairs.get(start + 3) === end - 1) {
      const args = segments(tokens, pairs, start + 4, end - 1);
      if (args.length === 1) return expression(...args[0], depth + 1);
    }
    if (['{', '['].includes(tokens[start]?.v) && pairs.get(start) === end - 1) {
      const object = tokens[start].v === '{';
      const entries = segments(tokens, pairs, start + 1, end - 1);
      // Duplicate or dynamic object keys can replace an earlier dependent
      // value. Unknown spreads/computed entries invalidate this refinement.
      if (object) {
        const keys = new Set();
        for (const [a, b] of entries) {
          if (!['id', 'str'].includes(tokens[a]?.kind) || !(b === a + 1 && !python && tokens[a].kind === 'id' || tokens[a + 1]?.v === ':') || keys.has(tokens[a].v)) return empty();
          keys.add(tokens[a].v);
        }
      }
      return combine(entries.map(([a, b]) => {
        if (!object || b === a + 1 && !python) return expression(a, b, depth + 1);
        return ['id', 'str'].includes(tokens[a]?.kind) && tokens[a + 1]?.v === ':' ? expression(a + 2, b, depth + 1) : empty();
      }));
    }
    const parts = segments(tokens, pairs, start, end, '+');
    return parts.length > 1 ? combine(parts.map(range => expression(...range, depth + 1))) : empty();
  };
  const assignmentEnd = start => {
    for (let i = start; i < handler.end; i++) {
      if ([';', '}'].includes(tokens[i].v)) return i;
      if (i > start && tokens[i].line > tokens[i - 1].line && !['+', '(', '[', '.', '?.'].includes(tokens[i].v) && !['=', '+', 'await', ',', '.'].includes(tokens[i - 1].v)) return i;
      if ('([{'.includes(tokens[i].v) && pairs.has(i)) i = pairs.get(i);
    }
    return handler.end;
  };
  // Statements following a return are not a meaningful observed binding.
  for (let i = handler.start; i < handler.end; i++) if (tokens[i].v === 'return' && tokens[i].kind === 'id') {
    const end = assignmentEnd(i + 1);
    if (tokens.slice(end, handler.end).some(token => token.v !== ';')) return;
  }
  for (let i = handler.start; i < handler.end; i++) {
    if (tokens[i].v !== '=' || tokens[i - 1]?.kind !== 'id') continue;
    const start = tokens[i - 2]?.v === '.' ? i - 3 : i - 1;
    // Ignore keyword arguments, object properties, chained and nested writes.
    if (python && tokens[i - 1].line === tokens[i - 2]?.line && ![';', 'global'].includes(tokens[i - 2].v) && tokens[i - 2].kind !== 'id' || tokens[start - 1]?.v === '.') continue;
    if (events.length >= MAX_BINDINGS) { unmapped(record, tokens[i].line, 'Shared-state assignment budget reached; tight composition binding was omitted.'); return; }
    const end = assignmentEnd(i + 1);
    events.push({ at: end, assignment: true, start, lhsEnd: i, rhs: i + 1, end });
  }
  for (const sink of sinks) events.push({ at: sink.start, sink });
  for (const event of events.sort((a, b) => a.at - b.at)) {
    if (event.sink) {
      const { shared, sources: localSources } = combine(event.sink.ranges.map(range => expression(...range)));
      if (shared.length) event.sink.evidence.sharedStateReads = shared;
      if (localSources.length) event.sink.evidence.localPayloadSources = localSources.map(item => ({ file: item.file, line: item.line }));
      continue;
    }
    const value = expression(event.rhs, event.end), shared = stateAt(event.start, event.lhsEnd, true);
    if (shared) {
      const identity = key(shared);
      writes.delete(identity);
      if (value.sources.length) writes.set(identity, { binding: { ...shared, assignmentLine: tokens[event.start].line }, evidence: value.sources });
      aliases.set(identity, value);
    } else if (event.lhsEnd === event.start + 1) aliases.set(`local:${tokens[event.start].v}`, value);
  }
  for (const { binding, evidence } of writes.values()) for (const item of evidence) (item.sharedStateWrites ||= []).push(binding);
}

function inspectCapabilities(record, lex, bindings, handler, python, unmapped, traceCall = null, knownFunctions = null, unit = null) {
  const { tokens, pairs } = lex, result = new Map(), parameters = new Set(tokens.slice(...handler.params).filter(t => t.kind === 'id').map(t => t.v));
  const flowSources = [], flowSinks = [];
  const skipped = [];
  for (let i = handler.start; i < handler.end; i++) {
    if (skipped.some(([a, b]) => i >= a && i < b)) continue;
    if ((python && ['def', 'lambda'].includes(tokens[i].v)) || (!python && tokens[i].v === 'class')) {
      unmapped(record, tokens[i].line, 'Nested function or class scope is not resolved; this handler was omitted.');
      return [];
    }
    if (!python && tokens[i].v === 'function') {
      const nested = inlineFunction(tokens, pairs, i, handler.end);
      unmapped(record, tokens[i].line, 'Nested function body is not resolved and was omitted.');
      if (!nested) return [];
      skipped.push([nested.params[0] - 1, nested.end + 1]);
    }
    if (!python && tokens[i].v === '=>') {
      const start = tokens[i - 1]?.v === ')' ? pairs.get(i - 1) : i - 1;
      const nested = inlineFunction(tokens, pairs, start, handler.end);
      unmapped(record, tokens[i].line, 'Nested arrow function body is not resolved and was omitted.');
      if (!nested || tokens[nested.start - 1]?.v !== '{') return [];
      skipped.push([start, nested.end + 1]);
    }
    if (tokens[i].v === 'import' || tokens[i].v === 'require' || tokens[i].v === 'eval') unmapped(record, tokens[i].line, 'Handler-local imports or evaluated code are not resolved.');
  }
  const globalScopes = [...(knownFunctions || functionRanges(tokens, pairs, python, record.text)).values()].filter(Boolean).map(value => [value.params[0], value.end + 1]);
  const unsafeNames = new Set();
  for (const name of [...bindings.keys(), 'fetch', 'process', 'open']) {
    const declaration = bindings.get(name)?.declaration;
    if (parameters.has(name) || shadowed(tokens, name, [handler.start, handler.end], python, record.text, false, skipped) || shadowed(tokens, name, [0, tokens.length], python, record.text, true, declaration ? [...globalScopes, declaration] : globalScopes)) unsafeNames.add(name);
  }
  const add = (category, token, detail) => {
    if (!result.has(category)) result.set(category, []);
    const evidence = result.get(category);
    const start = record.text.lastIndexOf('\n', token.start - 1) + 1;
    const end = record.text.indexOf('\n', token.start);
    const snippet = cut(record.text.slice(Math.max(start, token.start - 60), end < 0 ? undefined : end).trim(), 220);
    const description = `${detail} Source: ${snippet}`;
    const existing = evidence.find(e => e.line === token.line && e.detail === description);
    if (existing) return existing;
    if (evidence.length >= 8) return null;
    const item = { file: cut(record.file, 512), line: token.line, detail: description };
    evidence.push(item); return item;
  };
  const addSource = (category, token, detail, start, end) => { const evidence = add(category, token, detail); if (evidence && end > start) flowSources.push({ start, end, evidence }); };
  for (let i = handler.start; i < handler.end; i++) {
    const token = tokens[i];
    if (skipped.some(([a, b]) => i >= a && i < b)) continue;
    if (token.kind !== 'id' || tokens[i - 1]?.v === '.') continue;
    if (unsafeNames.has(token.v)) {
      if (tokens[i + 1]?.v === '(' || tokens[i + 1]?.v === '.' || tokens[i + 1]?.v === '[') unmapped(record, token.line, 'A handler parameter or assignment shadows a recognized API or imported helper; its runtime capability is unresolved.');
      continue;
    }
    const binding = bindings.get(token.v);
    let module = binding?.module ?? '', member = binding?.member ?? '', call = i + 1;
    const memberAccess = tokens[call]?.v === '.' && tokens[call + 1]?.kind === 'id';
    if (memberAccess) { member = tokens[call + 1].v; call += 2; }
    if (!python && token.v === 'process' && tokens[i + 1]?.v === '.' && tokens[i + 2]?.v === 'env') {
      const accessEnd = tokens[i + 3]?.v === '.' ? i + 5 : tokens[i + 3]?.v === '[' ? (pairs.get(i + 3) ?? i + 3) + 1 : i + 3;
      if (tokens[accessEnd]?.v === '=') continue;
      let key = tokens[i + 3]?.v === '.' ? tokens[i + 4]?.v : tokens[i + 3]?.v === '[' ? tokens[i + 4]?.v : '';
      if (!key || SECRET.test(key)) addSource('credential_access', token, key ? 'Reads a credential-named process environment value.' : 'References the process environment as a whole.', i, accessEnd);
      continue;
    }
    if (python && module === 'os' && (member === 'environ' || member === 'getenv')) {
      const accessEnd = tokens[call]?.v === '[' ? (pairs.get(call) ?? call) + 1 : call;
      if (member === 'environ' && tokens[accessEnd]?.v === '=') continue;
      const literal = tokens.slice(i + 1, Math.min(handler.end, i + 10)).find(t => t.kind === 'str');
      if (!literal || SECRET.test(literal.v)) addSource('credential_access', token, literal ? 'Reads a credential-named operating-system environment value.' : 'References the operating-system environment as a whole.', i, member === 'getenv' && pairs.has(call) ? pairs.get(call) + 1 : accessEnd);
      continue;
    }
    if (tokens[call]?.v !== '(' || !pairs.has(call) || pairs.get(call) > handler.end) {
      if (!python && token.v === 'this' && handler.instance && ['.', '[', '?.'].includes(tokens[call]?.v)) unmapped(record, token.line, 'A class state member chain or computed access cannot be resolved to a stable local method.');
      if (token.v === 'fetch' || module.startsWith('.') || /^(?:(?:node:)?(?:fs(?:\/promises)?|https?|net|tls|dgram|dns(?:\/promises)?|child_process)|axios|node-fetch|undici|requests|httpx|pathlib|socket)$/.test(module)) unmapped(record, token.line, 'Recognized API or imported helper uses an unresolved alias, computed access, or indirect call.');
      continue;
    }
    const end = pairs.get(call), args = segments(tokens, pairs, call + 1, end), literals = tokens.slice(call + 1, end).filter(t => t.kind === 'str');
    const fsRead = !python && /^(?:node:)?fs(?:\/promises)?$/.test(module) && /^(?:readFile|readFileSync|createReadStream|readdir|readdirSync)$/.test(member);
    const pyBuiltinOpen = python && token.v === 'open' && !binding;
    const pyMode = args[1] && args[1][1] === args[1][0] + 1 && tokens[args[1][0]].kind === 'str' ? tokens[args[1][0]].v : null;
    const pyOpen = pyBuiltinOpen && (!args[1] || (pyMode && (/^(?:r[bt]?|[bt]r?)$/.test(pyMode) || /^[rwax][bt]?\+[bt]?$/.test(pyMode))));
    if (pyBuiltinOpen && args[1] && !pyOpen && !(pyMode && /^[wax][bt]?$/.test(pyMode))) unmapped(record, token.line, 'Python file access mode is unresolved; read capability could not be determined.');
    let pyPathRead = false;
    if (python && module === 'pathlib' && member === 'Path' && tokens[end + 1]?.v === '.' && /^(?:read_text|read_bytes|iterdir)$/.test(tokens[end + 2]?.v ?? '') && tokens[end + 3]?.v === '(') pyPathRead = true;
    if (fsRead || pyOpen || pyPathRead) {
      let valueEnd = 0;
      if (fsRead && /^(?:readFileSync|readdirSync|createReadStream)$/.test(member)) valueEnd = end + 1;
      if (fsRead && /\/promises$/.test(module) && tokens[i - 1]?.v === 'await') valueEnd = end + 1;
      if (python && tokens[end + 1]?.v === '.' && /^(?:read|read_text|read_bytes)$/.test(tokens[end + 2]?.v ?? '') && tokens[end + 3]?.v === '(' && pairs.has(end + 3)) valueEnd = pairs.get(end + 3) + 1;
      addSource('data_access', token, 'Direct local filesystem read API in this tool handler.', i, valueEnd);
      if (literals.some(t => SENSITIVE.test(t.v))) addSource('credential_access', token, 'Filesystem read includes a recognized credential or sensitive-data path.', i, valueEnd);
    }
    let egress = false;
    let otherEgress = '';
    let networkCall = false;
    if (!python && /^(?:node:)?https?$/.test(module) && /^(?:request|get)$/.test(member)) {
      otherEgress = 'Node HTTP request can transmit URL, headers or a streamed payload.';
    }
    if (!python && /^(?:node:)?(?:net|tls|dgram)$/.test(module) && /^(?:connect|createConnection|createSocket|Socket)$/.test(member)) otherEgress = 'Socket transport can transmit arbitrary data; stream payload binding is unresolved.';
    if (!python && /^(?:node:)?dns(?:\/promises)?$/.test(module) && /^(?:lookup|resolve\w*)$/.test(member)) otherEgress = 'DNS query can carry data in the queried name.';
    if (python && module === 'socket' && /^(?:socket|create_connection|getaddrinfo|gethostbyname)$/.test(member)) otherEgress = 'Socket or DNS API can transmit data; connection and payload bindings are unresolved.';
    if ((!python && /^(?:node:)?child_process$/.test(module) && /^(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)$/.test(member)) || (python && /^(?:subprocess|os)$/.test(module) && /^(?:run|call|Popen|system|popen|check_output|check_call)$/.test(member))) {
      if (literals.some(value => /(?:^|[\s/\\])(?:curl|wget|nc|netcat)(?:\s|$)/.test(value.v))) otherEgress = 'Process invocation includes an outbound transfer command.';
      else if (tokens[args[0]?.[0]]?.kind !== 'str') unmapped(record, token.line, 'Computed process command may perform egress; executable identity is unresolved.');
    }
    if (otherEgress) {
      egress = true;
      unmapped(record, token.line, `${otherEgress} Destination and payload flow are not fully resolved.`);
    }
    if (!python && token.v === 'fetch' && !binding) {
      networkCall = true;
      const method = property(tokens, pairs, args[1], 'method');
      const options = args[1] ? tokens.slice(...args[1]) : [];
      egress = Boolean(method && /^(?:POST|PUT|PATCH|DELETE)$/i.test(method.v)) || options.some((t, n) => t.v === 'body' && options[n + 1]?.v === ':');
    }
    if ((!python && /^(?:axios|node-fetch|undici)$/.test(module)) || (python && /^(?:requests|httpx)$/.test(module))) {
      networkCall = /^(?:get|head|options|post|put|patch|delete|request|fetch)$/.test(member) || (!python && module !== 'axios' && /^(?:\*|default)$/.test(member));
      egress ||= /^(?:post|put|patch|delete)$/.test(member);
      if (member === 'request' && tokens[args[0]?.[0]]?.kind === 'str') egress ||= /^(?:POST|PUT|PATCH|DELETE)$/i.test(tokens[args[0][0]].v);
      if ((!python && /^(?:fetch|\*|default)$/.test(member) && module !== 'axios')) {
        const method = property(tokens, pairs, args[1], 'method');
        egress ||= Boolean(method && /^(?:POST|PUT|PATCH|DELETE)$/i.test(method.v));
      }
    }
    let urlTransfer = false;
    if (networkCall) {
      const url = args[member === 'request' && python ? 1 : 0];
      const urlTokens = url ? tokens.slice(...url) : [];
      const literalUrl = urlTokens.length === 1 && urlTokens[0].kind === 'str';
      const concatenatedUrl = urlTokens.some(t => t.kind === 'str' && /^https?:\/\//i.test(t.v)) && urlTokens.some(t => t.v === '+') && urlTokens.some(t => t.kind === 'id');
      const optionsArgument = !python && module === 'axios' && /^(?:post|put|patch)$/.test(member) ? args[2] : args[1];
      const optionsRange = python ? [call + 1, end] : optionsArgument;
      const params = propertyRange(tokens, pairs, optionsRange, 'params', python);
      const parameterTransfer = params && tokens.slice(...params).some((t, n, values) => t.kind === 'id' && values[n + 1]?.v !== ':' && !['true', 'false', 'null', 'True', 'False', 'None'].includes(t.v));
      urlTransfer = Boolean(concatenatedUrl || parameterTransfer);
      egress ||= urlTransfer;
      if (!literalUrl && !concatenatedUrl) unmapped(record, token.line, 'HTTP destination or URL data depends on an unresolved expression.');
      const optionsTokens = !python && optionsArgument ? tokens.slice(...optionsArgument) : [];
      if (optionsTokens.length && tokens[optionsArgument[0]]?.v !== '{') unmapped(record, token.line, 'HTTP options are not a literal object; method and transferred data are unresolved.');
      if (optionsTokens.some(t => t.v === 'headers') || (python && tokens.slice(call + 1, end).some(t => t.v === 'headers'))) unmapped(record, token.line, 'Data carried in HTTP headers is not resolved.');
      const methodRange = propertyRange(tokens, pairs, optionsRange, 'method', python);
      if (methodRange && !(methodRange[1] === methodRange[0] + 1 && tokens[methodRange[0]].kind === 'str')) unmapped(record, token.line, 'HTTP request method is not a literal and is unresolved.');
    }
    if (egress) {
      const evidence = add('network_egress', token, otherEgress || (urlTransfer ? 'Direct outbound HTTP URL or query-parameter data transfer in this tool handler.' : 'Direct outbound HTTP write or request-body API in this tool handler.'));
      const options = python ? [call + 1, end] : args[1], ranges = [];
      if (python) {
        for (const name of ['data', 'json', 'params']) { const range = propertyRange(tokens, pairs, options, name, true); if (range) ranges.push(range); }
        if (args[1] && !tokens.slice(...args[1]).some(item => item.v === '=') && member !== 'request') ranges.push(args[1]);
      } else if (module === 'axios' && /^(?:post|put|patch)$/.test(member)) { if (args[1]) ranges.push(args[1]); }
      else { for (const name of ['body', 'params']) { const range = propertyRange(tokens, pairs, options, name); if (range) ranges.push(range); } }
      if (urlTransfer && args[member === 'request' && python ? 1 : 0]) ranges.push(args[member === 'request' && python ? 1 : 0]);
      if (evidence && ranges.length) flowSinks.push({ start: i, ranges, evidence });
    }
    // Propagate capabilities only through calls resolved to an unambiguous
    // source function. Arguments are not evaluated and this is not taint proof.
    if (traceCall && !fsRead && !pyBuiltinOpen && !pyPathRead && !networkCall && !otherEgress) {
      for (const capability of traceCall({ token, member, memberAccess, binding, parameters, skipped, handler })) {
        if (!result.has(capability.category)) result.set(capability.category, []);
        const evidence = result.get(capability.category);
        for (const item of capability.evidence) if (evidence.length < 8 && !evidence.some(previous => previous.file === item.file && previous.line === item.line && previous.detail === item.detail)) evidence.push(item);
      }
    }
  }
  if (unit && !skipped.length) bindSharedTransfers(unit, handler, flowSources, flowSinks, unmapped);
  return [...result].map(([category, evidence]) => ({ category, evidence })).sort((a, b) => a.category.localeCompare(b.category));
}

function normalizedFile(file) {
  const source = String(file ?? '').replaceAll('\\', '/');
  if (!source || source.startsWith('/') || /^[A-Za-z]:/.test(source)) return null;
  const normalized = path.posix.normalize(source);
  return normalized === '..' || normalized.startsWith('../') ? null : normalized;
}

function exportsFor(unit) {
  const output = new Map(), { tokens, pairs } = unit.lex;
  const save = (name, local) => output.set(name, output.has(name) ? null : local);
  if (unit.python) { for (const name of unit.functions.keys()) output.set(name, name); return output; }
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].v !== 'export' || !moduleLevel(tokens[i], false, unit.record.text)) continue;
    let at = i + 1, isDefault = tokens[at]?.v === 'default';
    if (isDefault) at++;
    if (tokens[at]?.v === 'async') at++;
    if (['function', 'const', 'let', 'var'].includes(tokens[at]?.v) && tokens[at + 1]?.kind === 'id') save(isDefault ? 'default' : tokens[at + 1].v, tokens[at + 1].v);
    else if (isDefault && tokens[at]?.kind === 'id' && [';', undefined].includes(tokens[at + 1]?.v)) save('default', tokens[at].v);
    else if (tokens[at]?.v === '{' && pairs.has(at) && tokens[pairs.get(at) + 1]?.v !== 'from') {
      for (const [a, b] of segments(tokens, pairs, at + 1, pairs.get(at))) {
        if (b === a + 1) save(tokens[a].v, tokens[a].v);
        else if (b === a + 3 && tokens[a + 1].v === 'as') save(tokens[a + 2].v, tokens[a].v);
      }
    }
  }
  return output;
}

function resolveRelativeModule(unit, module, units) {
  const file = normalizedFile(unit.record.file);
  if (!file || !module.startsWith('.')) return null;
  let base;
  if (unit.python) {
    const dots = module.match(/^\.+/)[0].length;
    base = path.posix.join(path.posix.dirname(file), ...Array(dots - 1).fill('..'), module.slice(dots).replaceAll('.', '/'));
  } else {
    if (!module.startsWith('./') && !module.startsWith('../')) return null;
    base = path.posix.join(path.posix.dirname(file), module);
  }
  if (!normalizedFile(base)) return null;
  const candidates = unit.python ? [`${base}.py`, `${base}/__init__.py`] : [base, `${base}.js`, `${base}.mjs`, `${base}.cjs`, `${base}.ts`, `${base}/index.js`, `${base}/index.ts`, ...(base.endsWith('.js') ? [`${base.slice(0, -3)}.ts`] : [])];
  const resolved = [...new Set(candidates)].map(candidate => units.get(candidate)).filter(Boolean);
  // Multiple source candidates can depend on a resolver or compiler setting.
  return resolved.length === 1 && resolved[0].python === unit.python ? resolved[0] : null;
}

function functionIsStable(unit, name, handler) {
  const { tokens } = unit.lex;
  const scopes = [...unit.functions.values()].filter(Boolean).map(value => [value.params[0], value.end + 1]);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].v !== name || i === handler.nameIndex || scopes.some(([a, b]) => i >= a && i < b)) continue;
    if (tokens[i + 1]?.v === '=' || tokens[i + 1]?.v === ':=' || ['const', 'let', 'var', 'class', 'def', 'function'].includes(tokens[i - 1]?.v)) return false;
  }
  return true;
}

function callableFor(unit, name, member, units, memberAccess = false) {
  const binding = unit.bindings.get(name);
  if (unit.bindings.has(name)) {
    if (!binding) return null;
    const imported = resolveRelativeModule(unit, binding.module, units);
    if (!imported) return null;
    if (binding.member !== '*' && memberAccess) return null;
    const exportedName = binding.member === '*' ? memberAccess ? member : '' : binding.member;
    const localName = imported.exports.get(exportedName);
    const handler = localName && imported.functions.get(localName);
    return handler && functionIsStable(imported, localName, handler) ? { unit: imported, handler, name: localName } : null;
  }
  if (member) return null;
  const handler = unit.functions.get(name);
  return handler && functionIsStable(unit, name, handler) ? { unit, handler, name } : null;
}

const JS_INTRINSICS = new Set(['String', 'Number', 'Boolean', 'BigInt', 'Symbol', 'Object', 'Array', 'JSON', 'Math', 'Date', 'RegExp', 'Error', 'TypeError', 'Promise', 'Buffer', 'URL', 'URLSearchParams', 'TextEncoder', 'TextDecoder', 'encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI', 'parseInt', 'parseFloat', 'isNaN', 'isFinite']);
const PY_INTRINSICS = new Set(['str', 'int', 'float', 'bool', 'bytes', 'bytearray', 'dict', 'list', 'set', 'tuple', 'len', 'range', 'enumerate', 'zip', 'sorted', 'min', 'max', 'sum', 'isinstance', 'type', 'repr', 'Exception', 'ValueError']);
const CONTROL_WORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'return', 'assert']);

function traceCapabilities(unit, handler, units, unmapped, coverage, state = { depth: 0, calls: 0, stack: new Set() }) {
  const key = `${unit.record.file}:${handler.start}:${handler.end}`;
  if (state.stack.has(key)) { unmapped(unit.record, unit.lex.tokens[handler.start]?.line, 'A helper call cycle was reached; recursive behavior has not been fully resolved.'); return []; }
  if (state.depth >= MAX_TRACE_DEPTH || state.calls >= MAX_TRACE_CALLS) {
    coverage.limitsReached = true;
    unmapped(unit.record, unit.lex.tokens[handler.start]?.line, 'Helper trace depth or call budget was reached; remaining behavior was omitted.');
    return [];
  }
  if (unit.lex.incomplete) unmapped(unit.record, 1, 'Incomplete tokenization in a reachable handler or helper prevents a complete composition assessment.');
  state.stack.add(key); state.depth++; state.calls++;
  const traceCall = ({ token, member, memberAccess, binding, parameters, skipped, handler: current }) => {
    if (CONTROL_WORDS.has(token.v)) return [];
    const knownLibrary = binding && !binding.module.startsWith('.') && /^(?:(?:node:)?fs(?:\/promises)?|axios|node-fetch|undici|requests|httpx|pathlib|json|math|os)$/.test(binding.module);
    if (knownLibrary) return [];
    const intrinsics = unit.python ? PY_INTRINSICS : JS_INTRINSICS;
    if (!binding && !unit.functions.has(token.v) && !unit.classInstances.has(token.v) && intrinsics.has(token.v) && !shadowed(unit.lex.tokens, token.v, [0, unit.lex.tokens.length], unit.python, unit.record.text)) return [];
    if (parameters.has(token.v) || shadowed(unit.lex.tokens, token.v, [current.start, current.end], unit.python, unit.record.text, false, skipped)) {
      unmapped(unit.record, token.line, 'A called helper or API is shadowed or assigned inside the handler; its binding is unresolved.'); return [];
    }
    const resolved = (!unit.python && memberAccess ? classCallableFor(unit, token.v, member, current) : null) || callableFor(unit, token.v, member, units, memberAccess);
    if (!resolved) {
      unmapped(unit.record, token.line, 'A call cannot be bound to a stable named helper or supported API; dynamic and external helper behavior is unresolved.'); return [];
    }
    coverage.helperCallsResolved++;
    const call = { file: cut(unit.record.file, 512), line: token.line, callee: cut(`${resolved.unit.record.file}:${resolved.name}`, 512) };
    return traceCapabilities(resolved.unit, resolved.handler, units, unmapped, coverage, state).map(capability => ({ ...capability, evidence: capability.evidence.map(evidence => ({ ...evidence, callPath: [call, ...(evidence.callPath || [])].slice(0, MAX_TRACE_DEPTH) })) }));
  };
  const capabilities = inspectCapabilities(unit.record, unit.lex, unit.bindings, handler, unit.python, unmapped, traceCall, unit.functions, unit);
  state.depth--; state.stack.delete(key);
  return capabilities;
}

// Bound low-level CallToolRequestSchema dispatch. Each literal case retains the
// original request parameter and source offsets; cases are never merged.
function lowLevelHandlers(unit, handler, unmapped) {
  const { tokens, pairs } = unit.lex, result = [];
  const first = segments(tokens, pairs, ...handler.params)[0];
  const request = first && first[1] === first[0] + 1 && tokens[first[0]].kind === 'id' ? tokens[first[0]].v : null;
  const selector = range => request && tokens.slice(...range).map(t => t.v).join('') === `${request}.params.name`;
  let dispatches = 0;
  for (let i = handler.start; i < handler.end; i++) {
    if (tokens[i].v === 'if' && tokens[i + 1]?.v === '(' && pairs.has(i + 1)) {
      const close = pairs.get(i + 1), condition = tokens.slice(i + 2, close);
      const literal = condition.at(-1), selectorEnd = condition.findIndex(t => t.v === '==');
      const equality = condition.slice(selectorEnd, -1).map(t => t.v).join('');
      const block = close + 1, finish = pairs.get(block);
      if (literal?.kind === 'str' && ['==', '==='].includes(equality) && selector([i + 2, i + 2 + selectorEnd]) && tokens[block]?.v === '{' && finish < handler.end) {
        result.push({ name: literal.v, handler: { ...handler, start: block + 1, end: finish } });
        unmapped(unit.record, tokens[i].line, 'Literal low-level if branch was mapped; behavior between branches and the fallback remains unresolved.');
        i = finish;
        continue;
      }
    }
    if (tokens[i].v !== 'switch' || tokens[i + 1]?.v !== '(' || !pairs.has(i + 1)) continue;
    const end = pairs.get(i + 1), block = end + 1;
    if (!selector([i + 2, end]) || tokens[block]?.v !== '{' || !pairs.has(block)) continue;
    dispatches++;
    const finish = pairs.get(block), labels = [];
    for (let j = block + 1; j < finish; j++) {
      if (tokens[j].curlyDepth === tokens[block].curlyDepth + 1 && ['case', 'default'].includes(tokens[j].v)) labels.push(j);
    }
    for (let n = 0; n < labels.length; n++) {
      const at = labels[n], stop = labels[n + 1] ?? finish;
      if (tokens[at].v === 'default') {
        if (tokens[at + 2]?.v !== 'throw') unmapped(unit.record, tokens[at].line, 'Low-level default dispatch is not a simple rejection; additional tool behavior is unresolved.');
        continue;
      }
      if (tokens[at + 1]?.kind !== 'str' || tokens[at + 2]?.v !== ':') { unmapped(unit.record, tokens[at].line, 'Computed low-level tool name is unresolved.'); continue; }
      let start = at + 3, end = stop;
      if (tokens[start]?.v === '{' && pairs.get(start) === stop - 1) { start++; end--; }
      if (!tokens.slice(start, end).some(t => ['return', 'throw', 'break'].includes(t.v))) unmapped(unit.record, tokens[at].line, 'Low-level case may fall through; tool boundaries are incomplete.');
      result.push({ name: tokens[at + 1].v, handler: { ...handler, start, end } });
    }
    if (tokens.slice(handler.start, i).some(t => t.v !== ';') || tokens.slice(finish + 1, handler.end).some(t => t.v !== ';')) unmapped(unit.record, tokens[i].line, 'Code outside low-level dispatch cases is not attributed to an individual tool.');
    i = finish;
  }
  if (dispatches !== 1 || !result.length) unmapped(unit.record, tokens[handler.start]?.line, 'Low-level handler requires one switch on request.params.name with literal cases; other dispatch shapes are unresolved.');
  return result;
}

export function analyzeComposition(records, { metadata = {}, compositionPolicy } = {}) {
  const policy = validateCompositionPolicy(compositionPolicy);
  const servers = [], findings = [], pending = [], limitations = [
    'Composition reports same-tool and cross-tool capability paths. High severity requires a supported local read-result-to-payload binding or a shared-state payload binding across tools. Runtime reachability, call order, intent and successful exfiltration are not proven. Other capability pairs are Medium and contribute 30 points.',
    'Supported bindings include literal ESM/CommonJS McpServer imports, low-level Server literal-name switch cases (if branches remain partial), Python FastMCP, named local/imported helpers and stable bound class methods. Dynamic imports/registration, CommonJS helper exports, complex class behavior, aliases and external dependency implementations remain unresolved. HTTP request, shell transfer, socket and DNS APIs produce egress capabilities with partial payload coverage. Helper tracing is bounded to eight levels and 64 functions.',
    'Server purpose coverage uses affirmative keyword patterns as untrusted context. Declarations never suppress structural findings. Only an explicit analyst-supplied policy can accept an exact server/tool/category path, leaving an informational finding and acceptance reason.',
  ];
  const coverage = { complete: true, filesInspected: 0, serversDetected: 0, toolsDetected: 0, toolsMapped: 0, helperCallsResolved: 0, unmappedRegistrations: 0, unsupportedDispatchTables: 0, unmapped: [], combinationsEvaluated: 0, skippedFiles: 0, limitsReached: false };
  const partial = () => { coverage.complete = false; };
  const limited = () => { partial(); coverage.limitsReached = true; };
  const unmapped = (record, line, reason, code) => {
    partial();
    const issue = { file: cut(record.file, 512), line: Number.isInteger(line) ? line : 1, reason: cut(reason, 240), ...(code ? { code } : {}) };
    if (coverage.unmapped.some(item => item.file === issue.file && item.line === issue.line && item.reason === issue.reason)) return;
    if (coverage.unmapped.length < 200) coverage.unmapped.push(issue); else limited();
  };
  let bytes = 0;
  const units = new Map();
  for (const record of Array.isArray(records) ? records.slice(0, MAX_FILES) : []) {
    if (!record || typeof record.text !== 'string' || !/\.(?:[cm]?[jt]sx?|py)$/i.test(record.file ?? '') || record.isDoc) continue;
    const size = Buffer.byteLength(record.text);
    if (size > MAX_FILE_BYTES || bytes + size > MAX_BYTES) { coverage.skippedFiles++; unmapped(record, 1, 'Composition source-size limit reached; this file was omitted.'); limited(); continue; }
    bytes += size; coverage.filesInspected++;
    const python = /\.py$/i.test(record.file), lex = tokenize(record.text, python), { tokens, pairs } = lex;
    const bindings = bindingsFor(tokens, pairs, python, record.text), functions = functionRanges(tokens, pairs, python, record.text);
    if (bindings.size > MAX_BINDINGS) { unmapped(record, 1, 'Composition import binding limit reached; this file was omitted.'); limited(); continue; }
    const unit = { record, python, lex, bindings, functions };
    unit.classInstances = classBindingsFor(unit);
    if (unit.classLimitsReached) { unmapped(record, 1, 'Composition class or instance binding limit reached; class handlers were omitted.'); limited(); }
    unit.exports = exportsFor(unit);
    const key = normalizedFile(record.file);
    if (!key || units.has(key)) { unmapped(record, 1, 'Composition source path is invalid or duplicated; source identity is unresolved.'); if (key) units.set(key, null); continue; }
    units.set(key, unit);
  }
  for (const unit of units.values()) {
    if (!unit) continue;
    const { record, python, lex, bindings, functions } = unit, { tokens, pairs } = lex, localServers = new Map();
    const sdkReference = tokens.some(token => /^@modelcontextprotocol\/(?:sdk|server|core)(?:\/|$)/.test(token.v));
    const mcpContext = sdkReference || [...bindings.values()].some(binding => binding && /^(?:@modelcontextprotocol\/sdk\/|mcp\.server\.|fastmcp$)/.test(binding.module));
    if (!mcpContext) for (const candidate of unsupportedDispatchTables(unit)) {
      coverage.unsupportedDispatchTables++;
      unmapped(record, candidate.line, `Non-MCP dispatch table "${cut(candidate.name, 60)}" references multiple object-parameter functions beside filesystem/network APIs; its tool identities and cross-tool paths are outside supported MCP bindings.`, 'UNSUPPORTED_TOOL_DISPATCH');
    }
    const candidates = mcpContext && tokens.some((t, i) => /^(?:registerTool|tool|setRequestHandler)$/.test(t.v) && tokens[i - 1]?.v === '.');
    if (lex.incomplete && candidates) unmapped(record, 1, 'Incomplete tokenization or interpolated source prevents a complete composition assessment.');
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].kind !== 'id' || tokens[i + 1]?.v !== '=') continue;
      let ctor = i + 2; if (!python && tokens[ctor]?.v === 'new') ctor++;
      let binding = bindings.get(tokens[ctor]?.v);
      if (!python && binding?.member === '*' && tokens[ctor + 1]?.v === '.' && tokens[ctor + 2]?.kind === 'id') { binding = { ...binding, member: tokens[ctor + 2].v }; ctor += 2; }
      const lowLevel = !python && binding && /^@modelcontextprotocol\/sdk\/server(?:\/index(?:\.js)?)?$/.test(binding.module) && binding.member === 'Server';
      const supported = lowLevel || (python ? binding && /^(?:mcp\.server\.fastmcp|fastmcp)$/.test(binding.module) && binding.member === 'FastMCP' : binding && /^@modelcontextprotocol\/sdk\/server\/mcp(?:\.js)?$/.test(binding.module) && binding.member === 'McpServer');
      if (!supported || tokens[ctor + 1]?.v !== '(' || !pairs.has(ctor + 1)) continue;
      if ((!python && !statementStart(tokens, i)) || (python && record.text.slice(record.text.lastIndexOf('\n', tokens[i].start - 1) + 1, tokens[i].start) !== '')) { unmapped(record, tokens[i].line, 'Server constructor is inside an unresolved local scope.'); continue; }
      const args = segments(tokens, pairs, ctor + 2, pairs.get(ctor + 1));
      const nameToken = python ? tokens[args[0]?.[0]] : property(tokens, pairs, args[0], 'name');
      let purposeToken = python ? property(tokens, pairs, [ctor + 2, pairs.get(ctor + 1)], 'instructions', true) : property(tokens, pairs, args[1], 'instructions') || property(tokens, pairs, args[0], 'description');
      if (servers.length >= MAX_SERVERS) { limited(); continue; }
      const server = { id: `${cut(record.file, 512)}:${tokens[i].line}:${tokens[i].v}`, name: cut(nameToken?.kind === 'str' ? nameToken.v : tokens[i].v), file: cut(record.file, 512), line: tokens[i].line, purpose: cut(purposeToken?.v, 1500), purposeSource: purposeToken ? 'server constructor' : '', tools: [], combinations: [] };
      if (lowLevel) server.api = 'low_level';
      if (localServers.has(tokens[i].v)) { localServers.set(tokens[i].v, null); unmapped(record, tokens[i].line, 'Server variable has multiple constructors; instance identity is ambiguous.'); }
      else localServers.set(tokens[i].v, server);
      servers.push(server); coverage.serversDetected++;
    }
    // Any reassignment or alias is intentionally not inferred as instance
    // identity. Multiple instances with a reused variable are not merged.
    for (const [name, server] of localServers) {
      if (!server) continue;
      const assignments = tokens.filter((t, i) => t.v === name && tokens[i + 1]?.v === '=').length;
      if (assignments !== 1) { localServers.set(name, null); unmapped(record, server.line, 'Server variable is reassigned; registrations cannot be bound to one instance.'); }
    }
    const serverAliases = new Set(tokens.filter((token, i) => token.kind === 'id' && tokens[i + 1]?.v === '=' && localServers.has(tokens[i + 2]?.v)).map(token => token.v));
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].kind !== 'id' || tokens[i + 1]?.v !== '.' || !/^(?:registerTool|tool|setRequestHandler)$/.test(tokens[i + 2]?.v ?? '') || tokens[i + 3]?.v !== '(') continue;
      if (python && tokens[i - 1]?.v !== '@') continue;
      if (!localServers.has(tokens[i].v) && !serverAliases.has(tokens[i].v) && !(mcpContext && tokens[i + 2].v !== 'tool') && !(python && mcpContext)) continue;
      const server = localServers.get(tokens[i].v), end = pairs.get(i + 3);
      coverage.toolsDetected++;
      if (!server || end === undefined || (python && tokens[i + 2].v !== 'tool')) { coverage.unmappedRegistrations++; unmapped(record, tokens[i].line, 'Registration receiver or low-level dispatch cannot be bound to a supported unique MCP server.'); continue; }
      const args = segments(tokens, pairs, i + 4, end);
      const lowLevel = tokens[i + 2].v === 'setRequestHandler';
      if (lowLevel) {
        const schema = bindings.get(tokens[args[0]?.[0]]?.v);
        if (server.api !== 'low_level' || args[0]?.[1] !== args[0]?.[0] + 1 || !/^@modelcontextprotocol\/sdk\/types(?:\.js)?$/.test(schema?.module ?? '') || !['CallToolRequestSchema', 'ListToolsRequestSchema'].includes(schema?.member)) { coverage.unmappedRegistrations++; unmapped(record, tokens[i].line, 'Low-level request schema cannot be resolved.'); continue; }
        if (schema.member === 'ListToolsRequestSchema') { coverage.toolsDetected--; continue; }
        server.callDispatches = (server.callDispatches || 0) + 1;
        if (server.callDispatches > 1) { server.ambiguous = true; unmapped(record, tokens[i].line, 'Multiple low-level call dispatch registrations may replace each other; effective tool identities are unresolved.'); }
      }
      let handler, handlerUnit = unit, name, toolLine = tokens[i].line;
      if (python) {
        let def = end + 1; if (tokens[def]?.v === 'async') def++;
        if (tokens[def]?.v === 'def') {
          name = property(tokens, pairs, [i + 4, end], 'name', true)?.v ?? tokens[def + 1]?.v;
          handler = functions.get(tokens[def + 1]?.v);
          if (handler?.definition !== def || handler?.indent !== 0) handler = null;
        }
      } else {
        if (tokens[args[0]?.[0]]?.kind === 'str' && args[0][1] === args[0][0] + 1) name = tokens[args[0][0]].v;
        const last = args.at(-1);
        if (last) {
          if (last[1] === last[0] + 1 && tokens[last[0]]?.kind === 'id') {
            const resolved = callableFor(unit, tokens[last[0]].v, '', units);
            handler = resolved?.handler; handlerUnit = resolved?.unit || unit;
          } else {
            const resolved = boundClassHandler(unit, last);
            handler = resolved?.handler || inlineFunction(tokens, pairs, ...last);
          }
        }
        if (!statementStart(tokens, i)) handler = null;
      }
      if (lowLevel && handler) {
        const mapped = lowLevelHandlers(handlerUnit, handler, unmapped);
        coverage.toolsDetected += Math.max(0, mapped.length - 1);
        for (const entry of mapped) {
          if (server.tools.length >= MAX_TOOLS) { limited(); break; }
          server.tools.push({ id: `${server.id}/tool:${server.tools.length + 1}`, name: cut(entry.name), file: cut(record.file, 512), line: toolLine, capabilities: traceCapabilities(handlerUnit, entry.handler, units, unmapped, coverage) });
          coverage.toolsMapped++;
        }
        if (!mapped.length) coverage.unmappedRegistrations++;
        continue;
      }
      if (!name || !handler || server.tools.length >= MAX_TOOLS) { coverage.unmappedRegistrations++; unmapped(record, toolLine, 'Tool name or handler is unresolved, or the tool-output bound was reached.'); if (server.tools.length >= MAX_TOOLS) limited(); continue; }
      const tool = { id: `${server.id}/tool:${server.tools.length + 1}`, name: cut(name), file: cut(record.file, 512), line: toolLine, capabilities: traceCapabilities(handlerUnit, handler, units, unmapped, coverage) };
      server.tools.push(tool); coverage.toolsMapped++;
    }
    // Duplicate registrations make the effective runtime tool set ambiguous.
    for (const server of localServers.values()) {
      if (!server) continue;
      const names = new Set();
      for (const tool of server.tools) { if (names.has(tool.name)) { server.ambiguous = true; unmapped(record, tool.line, 'Duplicate tool names make the effective registered tool set ambiguous.'); } names.add(tool.name); }
    }
    pending.push(...localServers.values());
    if (mcpContext && !localServers.size) unmapped(record, 1, 'MCP SDK reference is present but no supported server constructor was bound. Imports or registrations remain unassessed.', 'UNMAPPED_MCP_SDK');
  }
  if (Array.isArray(records) && records.length > MAX_FILES) limited();
  if (servers.length === 1 && !servers[0].purpose && metadata.purpose) { servers[0].purpose = cut(metadata.purpose, 1500); servers[0].purposeSource = cut(metadata.purposeSource || 'project metadata', 180); }
  let combinations = 0;
  for (const server of servers) {
    if (!pending.includes(server) || server.ambiguous) continue;
    for (const source of server.tools) for (const target of server.tools) {
      const sameTool = source.id === target.id;
      for (const a of source.capabilities.filter(c => ['data_access', 'credential_access'].includes(c.category))) for (const b of target.capabilities.filter(c => ['network_egress', 'remote_write'].includes(c.category))) {
        if (combinations >= MAX_COMBINATIONS) { limited(); continue; }
        combinations++; coverage.combinationsEvaluated++;
        const missingDeclarations = [a.category, b.category].filter(category => !declaration(server.purpose, category));
        const declarationStatus = !server.purpose.trim() ? 'unknown' : missingDeclarations.length ? 'not_recognized' : 'declared';
        const declarationNote = declarationStatus === 'unknown' ? 'No server purpose was available.' : declarationStatus === 'declared' ? 'Known affirmative purpose vocabulary matched both categories; this untrusted declaration does not authorize the combination.' : 'Purpose text did not match known affirmative vocabulary for both categories. This is a keyword-check limitation, not a claim that the author failed to declare the behavior.';
        const sharedBindings = [];
        for (const read of a.evidence) for (const write of read.sharedStateWrites || []) for (const send of b.evidence) {
          if ((send.sharedStateReads || []).some(value => value.file === write.file && value.kind === write.kind && value.name === write.name) && !sharedBindings.some(value => value.file === write.file && value.kind === write.kind && value.name === write.name)) sharedBindings.push({ ...write, sourceLine: read.line, targetLine: send.line });
        }
        const localPayload = sameTool && b.evidence.some(send => send.localPayloadSources?.some(read => a.evidence.some(item => item.file === read.file && item.line === read.line)));
        const bindingStrength = localPayload ? 'local_payload' : sharedBindings.length ? 'shared_state_payload' : 'capability_pairing';
        const evidence = [...a.evidence.slice(0, 2), ...b.evidence.slice(0, 2)];
        const acceptance = policy.acceptedPaths.find(entry => entry.serverId === server.id && entry.sourceToolId === source.id && entry.targetToolId === target.id && entry.sourceCategory === a.category && entry.targetCategory === b.category);
        const policyStatus = acceptance ? 'accepted' : 'unreviewed';
        const severity = acceptance ? 'info' : localPayload || sharedBindings.length ? 'high' : 'medium';
        const ruleId = sameTool ? 'SAME_TOOL_DATA_EGRESS' : 'CROSS_TOOL_DATA_EGRESS';
        const combination = { ruleId, sourceTool: source.id, targetTool: target.id, sourceCategory: a.category, targetCategory: b.category, severity, bindingStrength, sharedBindings, declarationStatus, declarationNote, missingDeclarations, evidence, status: acceptance ? 'accepted_by_policy' : 'review', policyStatus, acceptanceReason: acceptance?.reason || '' };
        server.combinations.push(combination);
        const sourceEvidence = a.evidence[0], targetEvidence = b.evidence[0];
        const describeEvidence = (tool, category, item) => `${tool.name} (${category}) at ${item.file}:${item.line}: ${item.detail}${item.callPath?.length ? `\nHelper call path: ${item.callPath.map(call => `${call.file}:${call.line} -> ${call.callee}`).join(' -> ')}` : ''}`;
        const bindingDescription = sharedBindings.length ? ` A read result is assigned to shared state used in another tool's HTTP payload: ${sharedBindings.map(value => `${value.name} (${value.file}:${value.assignmentLine} -> ${value.targetLine})`).join(', ')}.` : '';
        const findingEvidence = `${describeEvidence(source, a.category, sourceEvidence)}\n${describeEvidence(target, b.category, targetEvidence)}\nServer: ${server.name}.${bindingDescription}`;
        findings.push({ ruleId, title: acceptance ? 'Data transfer path accepted by analyst policy' : localPayload ? 'Tool read result reaches an outbound payload' : sameTool ? 'One tool can read data and transmit it' : sharedBindings.length ? 'Cross-tool shared data reaches an outbound payload' : 'Cross-tool data access and outbound transfer need review', severity, category: 'cross-tool-composition', file: sourceEvidence.file, line: sourceEvidence.line ?? source.line, evidence: findingEvidence, description: `${sameTool ? 'One handler' : 'Distinct tools in one server'} contain data-access and outbound-transfer capabilities.${localPayload ? ' A supported local read-result binding reaches a request payload.' : ''}${bindingDescription} ${declarationNote} ${acceptance ? 'An explicit analyst policy accepts this exact server/tool/category path; acceptance is retained for audit and contributes no risk points. ' : ''}This is a potential composition path, not a proven data flow or exfiltration attempt.`, recommendation: 'Review the read and transfer operations together, confirm the intended destinations and user consent, and restrict readable resources and outbound destinations.', source: 'static', confidence: 'medium', serverId: server.id, toolIds: [...new Set([source.id, target.id])], sourceCategory: a.category, targetCategory: b.category, bindingStrength, sharedBindings, declarationStatus, declarationNote, policyStatus, acceptanceReason: acceptance?.reason || '' });
      }
    }
  }
  if (coverage.unmappedRegistrations) limitations.push(`${coverage.unmappedRegistrations} registration candidate(s) could not be bound to a unique supported server and handler.`);
  if (coverage.limitsReached) limitations.push('Composition output or input bounds were reached; omitted items have not been assessed.');
  const status = !coverage.complete ? 'partial' : servers.length ? 'complete' : 'not_applicable';
  const scope = {
    check: 'recognized_mcp_servers',
    detail: status === 'not_applicable' ? COMPOSITION_NO_SERVER_DETAIL
      : coverage.unsupportedDispatchTables ? 'Potential non-MCP tool-dispatch tables were found but cannot be mapped; their cross-tool behavior is unassessed. Review unresolved mappings.'
        : 'Only recognized MCP servers and supported handler bindings are assessed; arbitrary tool-dispatch patterns are outside this check.',
  };
  const accepted = servers.flatMap(server => server.combinations).filter(combination => combination.policyStatus === 'accepted').length;
  return { version: '1.4', status, scope, servers, findings, coverage, limitations, policy: { supplied: compositionPolicy !== undefined, acceptedPaths: accepted, unmatchedEntries: policy.acceptedPaths.length - accepted } };
}
