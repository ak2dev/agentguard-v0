import { parse } from '@babel/parser';
import { parser as pythonParser } from '@lezer/python';

// Grammar parsing and bounded, intraprocedural value tracking only. Target
// modules, expressions and payloads are never imported, decoded or executed.
const UNKNOWN = Object.freeze({});
const JS_GLOBALS = ['eval', 'Function', 'atob', 'Buffer', 'String', 'globalThis', 'require', 'import'];
const PY_GLOBALS = ['eval', 'exec', 'getattr', '__import__', '__builtins__', 'base64', 'binascii', 'bytes', 'bytearray', 'os', 'subprocess'];
const MODULES = new Set(['base64', 'binascii', 'os', 'subprocess', 'child_process', 'buffer']);
const canonicalModule = value => MODULES.has(value?.replace(/^node:/, '')) ? value.replace(/^node:/, '') : null;
const jsChildren = node => Object.entries(node).flatMap(([key, value]) => ['loc', 'extra', 'comments', 'errors', 'tokens'].includes(key) ? [] : Array.isArray(value) ? value.filter(item => item?.type) : value?.type ? [value] : []);
const expressionName = name => /Expression$/.test(name) || ['VariableName', 'Number', 'String', 'Boolean', 'FormatString', 'ContinuedString', 'None'].includes(name);

/** Returns parser coverage, comment-masked source, and decoded-value sinks. */
export function analyzeSyntax(text, filename, { deadlineAt = Infinity, maxNodes = 100000, maxDepth = 80, maxBindings = 2048, maxFindings = 100 } = {}) {
  const python = /\.py$/i.test(filename), javascript = /\.[cm]?[jt]sx?$/i.test(filename);
  if (!python && !javascript) return { supported: false, complete: false, issues: [], findings: [], text };
  const issues = [], findings = [], signals = [], resolvedLiterals = [], comments = [], issueKeys = new Set(), lines = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') lines.push(i + 1);
  const lineAt = offset => { let low = 0, high = lines.length; while (low + 1 < high) { const middle = (low + high) >>> 1; if (lines[middle] <= offset) low = middle; else high = middle; } return low + 1; };
  const issue = (offset, reason) => { const line = lineAt(offset ?? 0), key = `${line}:${reason}`; if (!issueKeys.has(key) && issues.length < 100) { issueKeys.add(key); issues.push({ line, reason }); } };
  let nodes = 0;
  const budget = (offset, depth) => {
    if (++nodes > maxNodes || depth > maxDepth || Date.now() > deadlineAt) {
      issue(offset, 'Syntax or data-flow node, nesting, or time budget reached; remaining expressions were not analyzed.');
      throw new RangeError('syntax-budget');
    }
  };
  const ir = (kind, node, fields = {}) => ({ kind, start: node.start ?? node.from ?? 0, ...fields });
  function fromJs(node, depth = 0) {
    if (!node) return null;
    budget(node.start, depth);
    const convert = child => fromJs(child, depth + 1), children = () => jsChildren(node).map(convert).filter(Boolean);
    switch (node.type) {
      case 'Identifier': return ir('id', node, { name: node.name });
      case 'StringLiteral': case 'BooleanLiteral': case 'NumericLiteral': case 'NullLiteral': return ir('literal', node, { value: node.value });
      case 'RegExpLiteral': case 'TemplateElement': case 'JSXText': return ir('literal', node, {});
      case 'MemberExpression': case 'OptionalMemberExpression': return ir('member', node, { object: convert(node.object), property: node.computed ? convert(node.property) : ir('literal', node.property, { value: node.property.name }) });
      case 'CallExpression': case 'OptionalCallExpression': case 'NewExpression': return ir('call', node, { callee: convert(node.callee), args: node.arguments.map(convert), keywords: [] });
      case 'ImportExpression': return ir('call', node, { callee: ir('id', node, { name: 'import' }), args: [convert(node.source)], keywords: [] });
      case 'ImportDeclaration': return ir('imports', node, { bindings: node.specifiers.map(item => ({ name: item.local.name, path: canonicalModule(node.source.value) ? `${canonicalModule(node.source.value)}${item.type === 'ImportSpecifier' ? `.${item.imported.name ?? item.imported.value}` : ''}` : null })) });
      case 'VariableDeclarator': return ir('assign', node, { target: convert(node.id), value: convert(node.init) });
      case 'AssignmentExpression': return ir('assign', node, { target: convert(node.left), value: convert(node.right), compound: node.operator !== '=' });
      case 'UpdateExpression': return ir('assign', node, { target: convert(node.argument), value: null, compound: true });
      case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression': case 'ObjectMethod': case 'ClassMethod': case 'ClassPrivateMethod':
        return ir('fn', node, { name: node.id?.name, params: node.params.map(convert), body: convert(node.body) });
      case 'ObjectPattern': return ir('pattern', node, { properties: node.properties.map(item => item.type === 'RestElement' ? { key: null, value: convert(item.argument) } : { key: item.key.name ?? item.key.value, value: convert(item.value) }) });
      case 'AssignmentPattern': return ir('parameterDefault', node, { target: convert(node.left), value: convert(node.right) });
      case 'RestElement': return convert(node.argument);
      case 'SpreadElement': return ir('unsupported', node, { children: [convert(node.argument)], reason: 'Tracked value uses argument or container spread; expanded value flow was not resolved.' });
      case 'ObjectExpression': return ir('object', node, { properties: node.properties.map(item => item.type === 'ObjectProperty' && !item.computed ? { key: item.key.name ?? item.key.value, value: convert(item.value) } : { key: null, value: convert(item) }) });
      case 'ArrayExpression': return ir('array', node, { children: node.elements.map(convert) });
      case 'TemplateLiteral': {
        // Raw template text is inert. Retain every interpolation expression at
        // its original offset for the supplemental capability/reflection rules.
        let begin = node.start;
        for (const expression of node.expressions) { comments.push([begin, expression.start]); begin = expression.end; }
        comments.push([begin, node.end]);
        return ir('combine', node, { children: node.expressions.map(convert) });
      }
      case 'BinaryExpression': case 'LogicalExpression': return ir('combine', node, { operator: node.operator, children: [convert(node.left), convert(node.right)] });
      case 'ConditionalExpression': return ir('branch', node, { test: convert(node.test), branches: [convert(node.consequent), convert(node.alternate)] });
      case 'IfStatement': return ir('branch', node, { test: convert(node.test), branches: [convert(node.consequent), convert(node.alternate)] });
      case 'WhileStatement': case 'DoWhileStatement': case 'ForStatement': case 'ForInStatement': case 'ForOfStatement': case 'TryStatement': case 'SwitchStatement':
        return ir('branch', node, { branches: children(), uncertain: true });
      case 'TSAsExpression': case 'TSTypeAssertion': case 'TSNonNullExpression': case 'ParenthesizedExpression': case 'AwaitExpression': return ir('combine', node, { children: [convert(node.expression ?? node.argument)] });
      // Types and annotations cannot execute or carry runtime values.
      default: return ir('sequence', node, { children: /^TS/.test(node.type) && !['TSModuleDeclaration', 'TSModuleBlock', 'TSExportAssignment'].includes(node.type) ? [] : children() });
    }
  }
  function fromPy(node, depth = 0) {
    budget(node.from, depth);
    const all = [];
    for (let child = node.firstChild; child; child = child.nextSibling) all.push(child);
    if (node.type.isError) issue(node.from, 'Python grammar parser recovered from invalid or unsupported syntax; expression coverage is incomplete.');
    if (node.name === 'Comment') { comments.push([node.from, node.to]); return null; }
    const raw = item => text.slice(item.from, item.to), convert = child => child ? fromPy(child, depth + 1) : null;
    const exprs = () => all.filter(child => expressionName(child.name)).map(convert), children = () => all.map(convert).filter(Boolean);
    switch (node.name) {
      case 'VariableName': return ir('id', node, { name: raw(node) });
      case 'String': {
        const value = raw(node).match(/^[rub]*(['"])([^\\\r\n]*?)\1$/i)?.[2];
        return ir('literal', node, { value });
      }
      case 'Boolean': return ir('literal', node, { value: raw(node) === 'True' });
      case 'Number': return ir('literal', node, { value: Number(raw(node)) });
      case 'MemberExpression': {
        const object = all.find(child => expressionName(child.name)), property = all.find(child => child.name === 'PropertyName');
        return ir('member', node, { object: convert(object), property: property ? ir('literal', property, { value: raw(property) }) : convert(all.find(child => child !== object && expressionName(child.name))) });
      }
      case 'CallExpression': {
        const argList = all.find(child => child.name === 'ArgList'), args = [], keywords = [];
        const parts = []; if (argList) for (let child = argList.firstChild; child; child = child.nextSibling) parts.push(child);
        for (let i = 0; i < parts.length; i++) {
          if (parts[i].name === 'VariableName' && parts[i + 1]?.name === 'AssignOp') { keywords.push({ key: raw(parts[i]), value: convert(parts[i + 2]) }); i += 2; }
          else if (expressionName(parts[i].name)) args.push(convert(parts[i]));
          else if (parts[i].type.isError) convert(parts[i]);
        }
        return ir('call', node, { callee: convert(all.find(child => expressionName(child.name))), args, keywords, keywordSpread: parts.some(child => child.name === '**') });
      }
      case 'AssignStatement': case 'UpdateStatement': case 'NamedExpression': {
        const values = all.filter(child => expressionName(child.name));
        if (values.length !== 2) { issue(node.from, 'Destructured or chained Python assignment is outside focused value-flow analysis.'); return ir('sequence', node, { children: children() }); }
        return ir('assign', node, { target: convert(values[0]), value: convert(values[1]), compound: node.name === 'UpdateStatement' });
      }
      case 'ImportStatement': {
        // Grammar-delimited statement; only explicit standard-library names.
        const declaration = raw(node).replace(/\s+/g, ' ').trim(), bindings = [];
        const from = declaration.match(/^from ([\w.]+) import (.+)$/);
        const imports = (from?.[2] ?? declaration.replace(/^import /, '')).replace(/[()]/g, '').split(',');
        for (const item of imports) {
          const match = item.trim().match(/^([\w.]+)(?: as (\w+))?$/); if (!match) { issue(node.from, 'Wildcard or unsupported import cannot be resolved by focused value-flow analysis.'); continue; }
          const module = canonicalModule(from?.[1] ?? match[1]);
          bindings.push({ name: match[2] ?? match[1].split('.')[0], path: module ? `${module}${from ? `.${match[1]}` : ''}` : null });
        }
        return ir('imports', node, { bindings });
      }
      case 'FunctionDefinition': case 'LambdaExpression': {
        const params = all.find(child => child.name === 'ParamList'), names = [];
        if (params) for (let child = params.firstChild; child; child = child.nextSibling) {
          if (child.name !== 'VariableName') continue;
          const target = convert(child);
          if (child.nextSibling?.name === 'TypeDef') child = child.nextSibling;
          if (child.nextSibling?.name === 'AssignOp' && child.nextSibling.nextSibling) {
            child = child.nextSibling.nextSibling;
            names.push(ir('parameterDefault', target, { target, value: convert(child) }));
          } else names.push(target);
        }
        return ir('fn', node, { name: node.name === 'FunctionDefinition' && all.find(child => child.name === 'VariableName') ? raw(all.find(child => child.name === 'VariableName')) : null, params: names, body: convert(all.find(child => child.name === 'Body') ?? all.at(-1)) });
      }
      case 'IfStatement': case 'WhileStatement': case 'ForStatement': case 'TryStatement': case 'MatchStatement':
        return ir('branch', node, { branches: children(), uncertain: true });
      case 'FormatString': {
        let begin = node.from;
        const replacements = all.filter(child => child.name === 'FormatReplacement');
        for (const replacement of replacements) { comments.push([begin, replacement.from]); begin = replacement.to; }
        comments.push([begin, node.to]);
        return ir('combine', node, { children: replacements.map(convert) });
      }
      case 'BinaryExpression': return ir('combine', node, { operator: all.some(child => raw(child) === '+') ? '+' : undefined, children: exprs() });
      case 'ContinuedString': return ir('combine', node, { operator: '+', children: exprs() });
      case 'FormatReplacement': case 'ParenthesizedExpression': case 'AwaitExpression': return ir('combine', node, { children: exprs() });
      case 'ArrayExpression': case 'TupleExpression': return ir('array', node, { children: exprs() });
      case 'TypeDef': case 'Comment': return null;
      default: return ir('sequence', node, { children: children() });
    }
  }
  let root;
  try {
    if (Date.now() > deadlineAt) { issue(0, 'Syntax parsing deadline reached before parsing started.'); }
    else if (javascript) {
      const ast = parse(text, { sourceType: 'unambiguous', plugins: [...(/\.[cm]?tsx?$/i.test(filename) ? ['typescript'] : []), ...(/\.[jt]sx$/i.test(filename) ? ['jsx'] : [])], allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, allowUndeclaredExports: true, errorRecovery: true, attachComment: false });
      for (const error of ast.errors ?? []) issue(error.pos, `JavaScript/TypeScript syntax parser reported ${error.reasonCode ?? 'a syntax error'}; expression coverage is incomplete.`);
      for (const comment of ast.comments ?? []) comments.push([comment.start, comment.end]);
      root = fromJs(ast.program);
    } else {
      const tree = pythonParser.parse(text);
      // Error nodes may occur inside parameter lists, annotations or other
      // grammar structures that the focused IR intentionally does not lower.
      // Validate the whole CST before selecting expressions for value flow.
      const cursor = tree.cursor();
      let depth = 0;
      do {
        budget(cursor.from, depth);
        if (cursor.type.isError) issue(cursor.from, 'Python grammar parser recovered from invalid or unsupported syntax; expression coverage is incomplete.');
        if (cursor.name === 'Comment') comments.push([cursor.from, cursor.to]);
        if (cursor.firstChild()) { depth++; continue; }
        while (!cursor.nextSibling()) { if (!cursor.parent()) { depth = -1; break; } depth--; }
      } while (depth >= 0);
      root = fromPy(tree.topNode);
    }
  } catch (error) { if (error.message !== 'syntax-budget') issue(error.pos ?? 0, `${python ? 'Python' : 'JavaScript/TypeScript'} syntax parsing failed; expression coverage is incomplete.`); }

  const tracked = value => value?.decoded || value?.input || value?.unresolvedInput;
  const combine = values => {
    const decoded = values.find(value => value?.decoded), input = values.find(value => value?.input), unresolved = values.find(value => value?.unresolvedInput);
    return decoded || input || unresolved ? { ...(decoded ? { decoded: true, decodedLine: decoded.decodedLine } : {}), ...(input ? { input: true, inputLine: input.inputLine } : {}), ...(unresolved ? { unresolvedInput: true, inputLine: unresolved.inputLine } : {}) } : UNKNOWN;
  };
  const bind = (env, target, value, offset) => {
    if (!target) return;
    if (target.kind === 'id') {
      if (!env.has(target.name) && env.size >= maxBindings) { issue(offset, 'Syntax value-binding limit reached; additional aliases were not resolved.'); return; }
      env.set(target.name, value ?? UNKNOWN);
    } else if (target.kind === 'pattern') for (const property of target.properties) bind(env, property.value, value?.path && property.key ? { path: `${value.path}.${property.key}` } : tracked(value) ? value : UNKNOWN, offset);
    else if (target.kind === 'parameterDefault') bind(env, target.target, value, offset);
    else {
      if (target.kind === 'member') {
        let root = target.object; while (root?.kind === 'member') root = root.object;
        if (root?.kind === 'id' && env.get(root.name)?.path) {
          issue(offset, 'A recognized module or built-in member is overwritten; subsequent focused call resolution is incomplete.');
          env.set(root.name, UNKNOWN);
        }
        const container = root?.kind === 'id' ? env.get(root.name) : null;
        if (container?.properties || container?.elements) {
          container.invalidated = true;
          issue(offset, 'An object or array is mutated through a member; subsequent container value flow was not resolved.');
        }
      }
      if (tracked(value)) issue(offset, 'Tracked value is stored through an unsupported target; later object or container flow was not resolved.');
    }
  };
  const emit = (node, value, sink, ruleId) => {
    if (findings.length >= maxFindings) { issue(node.start, 'Syntax execution-finding limit reached.'); return; }
    if (!findings.some(item => item.line === lineAt(node.start) && item.ruleId === ruleId)) findings.push({ ruleId, line: lineAt(node.start), sourceLine: ruleId === 'OBFUSCATED_EXECUTION' ? value.decodedLine : value.inputLine, sink });
  };
  const signal = (node, ruleId, reason, incomplete = false) => {
    if (signals.length < maxFindings && !signals.some(item => item.ruleId === ruleId && item.line === lineAt(node.start))) signals.push({ ruleId, line: lineAt(node.start), reason });
    if (incomplete) issue(node.start, reason);
  };
  const resolved = (node, value) => {
    if (typeof value === 'string' && value.length <= 4096) {
      if (resolvedLiterals.length < maxBindings) resolvedLiterals.push({ line: lineAt(node.start), value });
      else issue(node.start, 'Resolved string budget reached.');
      return { literal: value };
    }
    return UNKNOWN;
  };
  function flow(node, env, depth = 0) {
    if (!node) return UNKNOWN;
    budget(node.start, depth);
    const visit = child => flow(child, env, depth + 1);
    switch (node.kind) {
      case 'id': return env.get(node.name) ?? UNKNOWN;
      case 'literal': {
        if (typeof node.value === 'string' && node.value.length >= 128 && /^[A-Za-z0-9+/=_-]+$/.test(node.value)) {
          const counts = new Map(); for (const char of node.value) counts.set(char, (counts.get(char) || 0) + 1);
          const entropy = [...counts.values()].reduce((sum, count) => { const p = count / node.value.length; return sum - p * Math.log2(p); }, 0);
          if (entropy > 4.5) signal(node, 'OPAQUE_ENCODED_LITERAL', 'High-entropy encoded-looking source literal requires content review; its meaning is unassessed.', true);
        }
        return { literal: node.value };
      }
      case 'imports': for (const item of node.bindings) bind(env, { kind: 'id', name: item.name }, item.path ? { path: item.path } : UNKNOWN, node.start); return UNKNOWN;
      case 'member': {
        const object = visit(node.object), property = visit(node.property);
        if (object.path && typeof property.literal === 'string') return { path: object.path === 'globalThis' ? property.literal : `${object.path}.${property.literal}`, receiver: object };
        if (!object.invalidated && object.properties?.has(property.literal)) return object.properties.get(property.literal);
        if (!object.invalidated && object.elements && Number.isInteger(property.literal)) return object.elements[property.literal] ?? UNKNOWN;
        return { ...combine([object]), receiver: object, member: property.literal };
      }
      case 'object': return { properties: new Map(node.properties.map(item => [item.key, visit(item.value)])) };
      case 'assign': {
        let value = visit(node.value);
        if (node.compound) value = combine([visit(node.target), value]);
        bind(env, node.target, value, node.start); return value;
      }
      case 'call': {
        const callee = visit(node.callee), args = node.args.map(visit), keywords = new Map(node.keywords.map(item => [item.key, visit(item.value)])), name = callee.path;
        const first = args[0] ?? keywords.get('args') ?? UNKNOWN;
        if (['require', '__import__', 'import'].includes(name) && node.args[0]?.kind !== 'literal') signal(node, 'DYNAMIC_MODULE_LOAD', 'Computed module loading is present; module identity and loaded source coverage require review.', true);
        if (name === 'require' && typeof first.literal === 'string') return canonicalModule(first.literal) ? { path: canonicalModule(first.literal) } : UNKNOWN;
        if (name === '__import__' && typeof first.literal === 'string') return canonicalModule(first.literal) ? { path: canonicalModule(first.literal) } : UNKNOWN;
        if (name === 'getattr') {
          if (node.args[1]?.kind !== 'literal') signal(node, 'DYNAMIC_REFLECTION', 'Computed reflection can select executable behavior; reflected target coverage is incomplete.', true);
          if (first.path && typeof args[1]?.literal === 'string') return { path: first.path === '__builtins__' ? args[1].literal : `${first.path}.${args[1].literal}` };
        }
        const decoded = /^(?:atob|base64\.(?:b64decode|urlsafe_b64decode|decodebytes)|binascii\.a2b_base64|(?:bytes|bytearray)\.fromhex|String\.fromCharCode)$/.test(name ?? '') || /^(?:Buffer|buffer\.Buffer)\.from$/.test(name ?? '') && /^(?:base64|base64url|hex)$/i.test(args[1]?.literal ?? '');
        if (decoded) return { ...combine(args), decoded: true, decodedLine: lineAt(node.start) };
        const shell = python ? keywords.get('shell') : args.find(arg => arg.properties?.has('shell'))?.properties.get('shell');
        const dynamic = /^(?:eval|exec|Function|os\.(?:system|popen)|child_process\.(?:exec|execSync))$/.test(name ?? '');
        const command = /^(?:os\.(?:system|popen)|child_process\.(?:exec|execSync))$/.test(name ?? '');
        const shellProcess = /^(?:subprocess\.(?:run|call|Popen|check_call|check_output)|child_process\.(?:spawn|spawnSync|execFile|execFileSync))$/.test(name ?? '');
        const input = name === 'Function' ? combine(args) : first;
        if (/^(?:eval|exec|Function)$/.test(name ?? '') && !input.decoded && typeof (name === 'Function' ? args.at(-1)?.literal : first.literal) !== 'string') signal(node, 'DYNAMIC_EVALUATION', 'Computed content reaches an evaluation primitive; generated code was not analyzed.', true);
        if (shellProcess && node.keywordSpread && tracked(input) && !keywords.has('shell')) issue(node.start, 'Expanded Python keyword arguments may enable a shell; the shell option could not be resolved.');
        if ((dynamic || shellProcess && shell?.literal === true) && input.decoded) emit(node, input, name, 'OBFUSCATED_EXECUTION');
        else if (shellProcess && input.decoded && shell && shell.literal !== false) issue(node.start, 'Decoded command reaches a process call with an unresolved shell option.');
        if ((command || shellProcess && shell?.literal === true) && input.input && !input.decoded) emit(node, input, name, 'INPUT_TO_SHELL');
        if ((command || shellProcess && shell?.literal !== false) && input.unresolvedInput) issue(node.start, 'A function input passed through an unsupported transformation before reaching a command; value-flow coverage is incomplete.');
        if (shellProcess && input.input && shell && shell.literal !== true && shell.literal !== false) issue(node.start, 'Function input reaches a process call with an unresolved shell option.');
        // Standard string/byte conversion preserves the tracked value. Unknown
        // calls do not silently invent return-value propagation.
        const member = callee.member ?? name?.split('.').at(-1);
        if (['decode', 'toString', 'trim', 'strip'].includes(member) && tracked(callee.receiver)) return callee.receiver;
        if (member === 'join' && callee.receiver?.elements && !callee.receiver.invalidated) {
          const values = callee.receiver.elements;
          if (values.length <= 256 && values.every(value => typeof value.literal === 'string') && (!args.length || typeof first.literal === 'string')) return resolved(node, values.map(value => value.literal).join(args.length ? first.literal : ','));
          return combine(values);
        }
        if (callee.receiver?.elements || callee.receiver?.properties) {
          callee.receiver.invalidated = true;
          issue(node.start, 'An unsupported container method may mutate a tracked object or array; subsequent value flow was not resolved.');
        }
        if (!dynamic && !shellProcess && combine(args).decoded) issue(node.start, 'Decoded value enters an unsupported call; its return-value flow was not resolved.');
        const inputs = combine([callee.receiver, ...args]);
        return !dynamic && !shellProcess && (inputs.input || inputs.unresolvedInput) ? { unresolvedInput: true, inputLine: inputs.inputLine } : UNKNOWN;
      }
      case 'fn': {
        if (node.name) bind(env, { kind: 'id', name: node.name }, UNKNOWN, node.start);
        const local = new Map(env);
        // Local assignment/parameter names shadow outer values for the entire
        // function; values from another function never leak into this one.
        const pending = [node.body];
        while (pending.length) {
          const item = pending.pop(); if (!item) continue;
          budget(item.start, depth + 1);
          if (item.kind === 'fn') { if (item.name) bind(local, { kind: 'id', name: item.name }, UNKNOWN, item.start); continue; }
          if (item.kind === 'assign') bind(local, item.target, UNKNOWN, item.start);
          if (item.kind === 'imports') for (const binding of item.bindings) bind(local, { kind: 'id', name: binding.name }, UNKNOWN, item.start);
          for (const value of Object.values(item)) { if (value?.kind) pending.push(value); else if (Array.isArray(value)) pending.push(...value.filter(child => child?.kind)); }
        }
        for (const param of node.params) {
          const defaultValue = param.kind === 'parameterDefault' ? flow(param.value, python ? env : local, depth + 1) : UNKNOWN;
          bind(local, param, combine([defaultValue, { input: true, inputLine: lineAt(param.start) }]), node.start);
        }
        flow(node.body, local, depth + 1); return UNKNOWN;
      }
      case 'branch': {
        visit(node.test);
        const outcomes = node.branches.filter(Boolean).map(branch => { const local = new Map(env); const value = flow(branch, local, depth + 1); return { local, value }; });
        for (const [name, value] of env) {
          const values = outcomes.map(item => item.local.get(name) ?? UNKNOWN);
          if (node.uncertain || outcomes.length < 2) values.push(value);
          env.set(name, tracked(combine(values)) ? combine(values) : values.every(item => item.path && item.path === values[0]?.path) ? values[0] : UNKNOWN);
        }
        for (const outcome of outcomes) for (const [name, value] of outcome.local) if (!env.has(name)) bind(env, { kind: 'id', name }, value, node.start);
        return combine(outcomes.map(item => item.value));
      }
      case 'combine': {
        const values = node.children.map(visit);
        if (values.length === 1) return values[0];
        if (node.operator === '+' && values.every(value => typeof value.literal === 'string') && values.reduce((n, value) => n + value.literal.length, 0) <= 4096) return resolved(node, values.map(value => value.literal).join(''));
        return combine(values);
      }
      case 'array': return { elements: node.children.map(visit) };
      case 'unsupported': {
        const value = combine(node.children.map(visit));
        if (tracked(value)) issue(node.start, node.reason);
        return value.input || value.unresolvedInput ? { unresolvedInput: true, inputLine: value.inputLine } : UNKNOWN;
      }
      default:
        if (!python) for (const child of node.children ?? []) if (child?.kind === 'fn' && child.name) bind(env, { kind: 'id', name: child.name }, UNKNOWN, child.start);
        for (const child of node.children ?? []) visit(child);
        return UNKNOWN;
    }
  }
  if (root) try { flow(root, new Map((python ? PY_GLOBALS : JS_GLOBALS).map(name => [name, { path: name }]))); } catch (error) { if (error.message !== 'syntax-budget') issue(0, 'Focused syntax value-flow analysis could not finish.'); }
  const chars = text.split('');
  for (const [start, end] of comments) for (let i = start; i < end; i++) if (chars[i] !== '\n' && chars[i] !== '\r') chars[i] = ' ';
  return { supported: true, complete: issues.length === 0, issues, findings, signals, resolvedLiterals, text: chars.join('') };
}
