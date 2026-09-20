import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { analyzeSyntax } from '../src/static-syntax.js';
import { analyzeProject } from '../src/static.js';

async function fixture(t, files) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ag-syntax-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(root, name)), { recursive: true }); await fs.writeFile(path.join(root, name), content); }
  return root;
}
const obfuscated = result => result.findings.filter(hit => hit.ruleId === 'OBFUSCATED_EXECUTION');
const shellInput = result => result.findings.filter(hit => hit.ruleId === 'INPUT_TO_SHELL');

test('Python decoded variables reach run, call and Popen across lines with original locations', async t => {
  for (const primitive of ['run', 'call', 'Popen', 'check_call', 'check_output']) {
    const source = `import base64\nimport subprocess\ncmd = base64.b64decode(encoded).decode()\n\nsubprocess.${primitive}(\n    cmd,\n    shell=True,\n)\n`;
    const result = await analyzeProject(await fixture(t, { 'main.py': source }));
    assert.equal(obfuscated(result).length, 1, primitive);
    assert.equal(obfuscated(result)[0].line, 5);
    assert.equal(obfuscated(result)[0].severity, 'high');
    assert.match(obfuscated(result)[0].description, /decode at line 3/);
    assert.equal(result.coverage.complete, true);
  }
});

test('decoded execution recognizes aliases, OS shells and Python named command arguments', () => {
  for (const source of [
    'from base64 import b64decode as decode\nfrom os import system as run\nvalue = decode(payload).decode()\nrun(value)\n',
    'import base64 as b\nimport subprocess as p\nvalue = b.b64decode(payload)\np.run(args=value, shell=True)\n',
    'import base64\nimport os\nvalue = base64.b64decode(payload)\nalias = value\nos.system(alias)\n',
    'exec(base64.b64decode(payload))\n',
  ]) {
    const result = analyzeSyntax(source, 'main.py');
    assert.equal(obfuscated(result).length, 1, source);
    assert.equal(result.complete, true, JSON.stringify(result.issues));
  }
});

test('JavaScript and TypeScript decoded flow crosses statements and template interpolation', async t => {
  for (const [name, source] of [
    ['main.js', 'const decoded = atob(payload);\nconst alias = decoded;\neval(alias);'],
    ['main.ts', 'const decoded: string = Buffer.from(payload, "base64").toString();\nnew Function(decoded);'],
    ['main.tsx', 'const view = <div>{`${eval(atob(payload))}`}</div>;'],
    ['main.js', 'const rendered = `text /* ${eval(atob(payload))} */ more`;'],
    ['main.js', 'const {exec: launch} = require("node:child_process");\nconst decoded = atob(payload);\nlaunch(decoded);'],
  ]) {
    const result = await analyzeProject(await fixture(t, { [name]: source }));
    assert.equal(obfuscated(result).length, 1, source);
    assert.equal(result.coverage.complete, true, JSON.stringify(result.coverage.issues));
  }
});

test('literal template prose stays inert while interpolation capabilities remain visible', async t => {
  const source = 'const prose = `eval(atob(payload)) process.env fetch("https://sink.invalid")`;\nconst live = `value ${JSON.stringify(process.env)}`;\n';
  const result = await analyzeProject(await fixture(t, { 'main.js': source }));
  assert.equal(obfuscated(result).length, 0);
  assert.equal(result.findings.find(hit => hit.ruleId === 'ENV_BULK_ACCESS')?.line, 2);
  assert.equal(result.coverage.complete, true);
  const parsed = analyzeSyntax(source, 'main.js');
  assert.ok(!parsed.text.includes('eval(atob(payload))'));
  assert.ok(parsed.text.includes('JSON.stringify(process.env)'));
  assert.equal(parsed.text.split('\n').length, source.split('\n').length);
});

test('decoded data alone, unrelated execution, constant reassignment and shell-free argv are negative', () => {
  for (const [filename, source] of [
    ['main.py', 'value = base64.b64decode(payload).decode()\nsubprocess.run(["echo", value], shell=False)\n'],
    ['main.py', 'value = base64.b64decode(payload).decode()\nsubprocess.run(value)\n'],
    ['main.py', 'value = base64.b64decode(payload)\nos.system("echo ready")\n'],
    ['main.py', 'value = base64.b64decode(payload)\nvalue = "echo ready"\nos.system(value)\n'],
    ['main.js', 'const value = atob(payload);\neval("2 + 2");'],
    ['main.js', 'let value = atob(payload);\nvalue = "2 + 2";\neval(value);'],
    ['main.js', 'const text = "eval(atob(payload))";\nconst pattern = /eval\\(atob\\(/;'],
    ['main.py', '# exec(base64.b64decode(payload))\ntext = """exec(base64.b64decode(payload))"""\n'],
  ]) {
    const result = analyzeSyntax(source, filename);
    assert.equal(obfuscated(result).length, 0, source);
    assert.equal(result.complete, true, JSON.stringify(result.issues));
  }
});

test('value tracking respects function scopes, parameter shadowing, and reassigned APIs', () => {
  for (const [filename, source] of [
    ['main.py', 'def decode():\n    value = base64.b64decode(payload)\ndef run():\n    os.system(value)\n'],
    ['main.py', 'def run(base64):\n    exec(base64.b64decode(payload))\n'],
    ['main.py', 'def run(os):\n    os.system(base64.b64decode(payload))\n'],
    ['main.js', 'function first(){ const value = atob(payload); }\nfunction second(){ eval(value); }'],
    ['main.js', 'function run(eval){ eval(atob(payload)); }'],
    ['main.js', 'const atob = value => value;\neval(atob(payload));'],
  ]) assert.equal(obfuscated(analyzeSyntax(source, filename)).length, 0, source);
  const mutation = analyzeSyntax('base64.b64decode = lambda value: value\nexec(base64.b64decode(payload))\n', 'main.py');
  assert.equal(obfuscated(mutation).length, 0);
  assert.equal(mutation.complete, false);
  assert.match(mutation.issues[0].reason, /overwritten/);
});

test('function parameters and local aliases reaching a shell are separate high findings', async t => {
  for (const [filename, source] of [
    ['main.py', 'import os\ndef run(command: str):\n    alias = command\n    os.system(alias)\n'],
    ['main.py', 'import subprocess\ndef run(command):\n    subprocess.run(command, shell=True)\n'],
    ['main.py', 'from os import system\ndef run(name):\n    command = f"echo {name}"\n    system(command)\n'],
    ['main.js', 'import {exec} from "node:child_process";\nexport function run(name){ const command = `echo ${name}`; exec(command); }'],
    ['main.ts', 'import cp from "node:child_process";\nexport function run(command: string){ cp.execSync(command); }'],
    ['main.js', 'const {exec} = require("child_process");\nconst run = ({command}) => exec(command);'],
  ]) {
    const result = await analyzeProject(await fixture(t, { [filename]: source }));
    assert.equal(shellInput(result).length, 1, source);
    assert.equal(shellInput(result)[0].severity, 'high');
    assert.equal(shellInput(result)[0].confidence, 'medium');
    assert.equal(obfuscated(result).length, 0);
    assert.equal(result.coverage.complete, true, JSON.stringify(result.coverage.issues));
  }
});

test('constant commands, overwritten parameters, shadowed shells, and fixed executable argv stay negative', () => {
  for (const [filename, source] of [
    ['main.py', 'def run(value):\n    subprocess.run(["echo", value], shell=False)\n'],
    ['main.py', 'def run(value):\n    os.system("echo ready")\n'],
    ['main.py', 'def run(value):\n    value = "echo ready"\n    os.system(value)\n'],
    ['main.js', 'import {execFile} from "node:child_process";\nfunction run(value){execFile("echo", [value]);}'],
    ['main.js', 'function run(exec, value){exec(value);}'],
    ['main.js', 'import {exec} from "node:child_process";\nfunction run(value){exec("echo ready");}'],
  ]) assert.equal(shellInput(analyzeSyntax(source, filename)).length, 0, source);
});

test('unsupported transforms and unresolved shell options propagate explicit incompleteness', () => {
  for (const [filename, source] of [
    ['main.py', 'def run(value):\n    os.system(sanitize(value))\n'],
    ['main.js', 'import {exec} from "child_process";\nfunction run(value){exec(sanitize(value));}'],
    ['main.py', 'value = base64.b64decode(payload)\nsubprocess.run(value, shell=setting)\n'],
    ['main.py', 'value = transform(base64.b64decode(payload))\nos.system(value)\n'],
  ]) assert.equal(analyzeSyntax(source, filename).complete, false, source);
});

test('syntax errors and exhausted grammar or value-flow budgets are incomplete', () => {
  for (const [filename, source, options] of [
    ['main.js', 'function broken( {', {}],
    ['main.py', 'def broken(:\n    pass\n', {}],
    ['main.py', 'def broken(value: ):\n    pass\n', {}],
    ['main.py', 'from os import (system as )\n', {}],
    ['main.js', 'eval(atob(payload))', { maxNodes: 2 }],
    ['main.py', 'exec(base64.b64decode(payload))', { maxDepth: 2 }],
    ['main.js', 'const x = atob(payload); eval(x);', { maxBindings: 1 }],
    ['main.py', 'exec(base64.b64decode(payload))', { maxFindings: 0 }],
    ['main.js', 'eval(atob(payload))', { deadlineAt: Date.now() - 1 }],
  ]) {
    const result = analyzeSyntax(source, filename, options);
    assert.equal(result.complete, false, source);
    assert.ok(result.issues.length > 0);
  }
});

test('executable Python defaults and simple JavaScript containers preserve decoded flow', () => {
  for (const [filename, source] of [
    ['main.py', 'def run(value=exec(base64.b64decode(payload))):\n    pass\n'],
    ['main.py', 'def run(value=base64.b64decode(payload)):\n    os.system(value)\n'],
    ['main.py', 'run = lambda value=exec(base64.b64decode(payload)): value\n'],
    ['main.js', 'const value = atob(payload);\neval([value].join(""));'],
    ['main.js', 'const value = atob(payload);\neval([value][0]);'],
    ['main.js', 'const value = { command: atob(payload) };\neval(value.command);'],
  ]) {
    const result = analyzeSyntax(source, filename);
    assert.equal(obfuscated(result).length, 1, source);
    assert.equal(result.complete, true, JSON.stringify(result.issues));
  }
});

test('uncertain container mutation and expanded arguments explicitly lower value-flow coverage', () => {
  for (const [filename, source] of [
    ['main.js', 'const value = { command: atob(payload) };\nvalue.command = "safe";\neval(value.command);'],
    ['main.js', 'const value = [atob(payload)];\nvalue[0] = "safe";\neval(value.join(""));'],
    ['main.js', 'const value = atob(payload);\neval(...value);'],
    ['main.py', 'def run(value):\n    subprocess.run(value, **options)\n'],
  ]) {
    const result = analyzeSyntax(source, filename);
    assert.equal(result.complete, false, source);
    assert.equal(obfuscated(result).length, 0, source);
  }
});

test('hoisted JavaScript functions and function-local Python imports shadow execution APIs', () => {
  for (const [filename, source] of [
    ['main.js', 'eval(atob(payload));\nfunction eval(value) { return value; }'],
    ['main.py', 'def run():\n    exec(base64.b64decode(payload))\n    import unrelated as base64\n'],
    ['main.py', 'def run(value=safe):\n    os.system(safe)\n'],
  ]) {
    const result = analyzeSyntax(source, filename);
    assert.equal(obfuscated(result).length, 0, source);
    assert.equal(shellInput(result).length, 0, source);
  }
});

test('resolving a generated entry never clears an unrelated parser failure', async t => {
  const result = await analyzeProject(await fixture(t, { 'bad.js': 'function broken( {', 'package.json': '{"main":"dist/main.js"}', 'dist/main.js': 'export const ready = true;' }));
  assert.equal(result.coverage.complete, false);
  assert.ok(result.coverage.issues.some(issue => issue.file === 'bad.js' && /parsing|parser/.test(issue.reason)));
  assert.ok(!result.coverage.issues.some(issue => issue.file === 'dist/'));
});
