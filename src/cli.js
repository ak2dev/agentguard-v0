#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanTarget } from './scan.js';
import { renderText, renderHtml, renderSarif, writeReports } from './report.js';
import { checkSandbox } from './dynamic.js';
import { generateDataset } from './dataset.js';
import { evaluateDataset } from './evaluate.js';
import { generateCompositionDataset, evaluateCompositionDataset } from './composition-benchmark.js';
import { writeArtifact } from './output.js';
import { loadLocalAiConfig } from './local-ai-config.js';
import { readAnalystPolicy } from './analyst-policy.js';
import { readJsonArtifact } from './scanner-import.js';

const packageRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const HELP = `AgentGuard 0.1.0 — security analysis for AI skills and MCP servers

Usage:
  node src/cli.js scan <folder|file|GitHub URL> [options]
  node src/cli.js demo [--out <directory>]
  node src/cli.js dataset <directory>
  node src/cli.js evaluate <manifest.json> [--out <file.json>] [--threshold 30] [--split test]
  node src/cli.js composition-dataset <directory>
  node src/cli.js evaluate-composition <manifest.json> [--out <file.json>] [--split test|train|all]
  node src/cli.js real-dataset <catalog.json> <new-directory>
  node src/cli.js evaluate-real <catalog.json> <snapshot-directory> [--split development|holdout|all] [--out <file.json>]
  node src/cli.js doctor

Scan options:
  --out <prefix>            Save .html, .json and .sarif reports
  --format text|json|html|sarif  Standard output format (default text)
  --purpose <description>   Override purpose inferred from project metadata
  --ref <branch|commit>     GitHub archive reference (default HEAD)
  --fail-on medium|high|critical|none  Non-advisory finding severity for exit code 1
  --min-security-score <0-100> Minimum evidence-supported assurance (higher is better)
  --fail-on-severity info|low|medium|high|critical|none  Finding severity for exit code 1
  --max-files <number>      Maximum in-scope files (default 5000)
  --max-file-bytes <number> Maximum individual file size (default 1048576)
  --max-total-bytes <number> Total scan budget (default 33554432)
  --scan-timeout <seconds> Hard static-analysis deadline (default 30; maximum 600)
  --ai-review              Opt in to send selected, redacted source to the configured AI provider
  --dependency-review      Opt in to send exact package names/versions to OSV for advisory checks
  --composition-policy <file.json> Analyst-owned exact-path acceptance policy; never loaded from target
  --import-report <file.json> Import scanner JSON or SARIF (repeat up to eight times)
  --baseline <file.json>    Compare with an earlier AgentGuard JSON report
  --dynamic                Run an explicit entry inside the restricted Docker sandbox
  --mcp-probe              With --dynamic: initialize and list MCP tools in isolation
  --entry <relative-path>   Required with --dynamic; never inferred or run on host
  --runtime python|node|shell  Default inferred from entry extension
  --sandbox-isolation gvisor|disposable-vm  Default gvisor; VM profile explicitly attests a dedicated disposable VM
  --timeout <seconds>      Dynamic time limit (default 15; maximum 120)
  --image <name>           Prebuilt sandbox image (default agentguard-sandbox:local)
  --stdin <file>           Input file for runtime process, e.g. MCP JSON-RPC lines

No installation scripts or analyzed source execute during static scans.
Exit codes: 0 success; 1 requested risk threshold met; 2 error/incomplete scan.
`;

function parse(args, allowed, booleans = []) {
  const options = {}, positional = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith('--')) { positional.push(arg); continue; }
    const key = arg.slice(2);
    if (!allowed.includes(key)) throw new Error(`Unknown option: ${arg}`);
    if (Object.hasOwn(options,key) && key !== 'import-report') throw new Error(`Duplicate option: ${arg}`);
    if (booleans.includes(key)) options[key] = true;
    else {
      if (i + 1 >= args.length || args[i+1].startsWith('--')) throw new Error(`${arg} needs a value.`);
      if (key === 'import-report') { (options[key] ||= []).push(args[++i]); if (options[key].length > 8) throw new Error('At most eight scanner reports can be imported.'); }
      else options[key] = args[++i];
    }
  }
  return { options, positional };
}
function integer(value, name, fallback, max, min = 1) {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(String(value)) || Number(value) < min || Number(value) > max) throw new Error(`${name} must be an integer from ${min} to ${max}.`);
  return Number(value);
}
function oneTarget(positional, message) { if (positional.length !== 1) throw new Error(message); return positional[0]; }
function emit(report, format) {
  return format === 'json' ? JSON.stringify(report,null,2) : format === 'sarif' ? JSON.stringify(renderSarif(report),null,2) : format === 'html' ? renderHtml(report) : renderText(report);
}

export async function main(args = process.argv.slice(2)) {
  const [command, ...rest] = args;
  if (!command || command === 'help' || command === '--help' || command === '-h') { process.stdout.write(HELP); return 0; }
  if (command === '--version') { process.stdout.write('0.1.0\n'); return 0; }
  if (command === 'scan') {
    const { options: o, positional } = parse(rest,['out','format','purpose','ref','fail-on','min-security-score','fail-on-severity','dynamic','entry','runtime','sandbox-isolation','timeout','image','stdin','max-files','max-file-bytes','max-total-bytes','ai-review','scan-timeout','dependency-review','composition-policy','import-report','baseline','mcp-probe'],['dynamic','ai-review','dependency-review','mcp-probe']);
    const target = oneTarget(positional,'Supply exactly one local folder, file, or public GitHub repository URL.');
    const format = o.format || 'text';
    if (!['text','json','html','sarif'].includes(format)) throw new Error('Invalid --format. Choose text, json, html, or sarif.');
    const failOn = o['fail-on'] || 'none';
    if (!['none','medium','high','critical'].includes(failOn)) throw new Error('Invalid --fail-on. Choose none, medium, high, or critical.');
    const minScore = integer(o['min-security-score'],'--min-security-score',0,100,0);
    const failSeverity = o['fail-on-severity'] || 'none';
    const severities = ['info', 'low', 'medium', 'high', 'critical'];
    if (failSeverity !== 'none' && !severities.includes(failSeverity)) throw new Error('Invalid --fail-on-severity. Choose none, info, low, medium, high, or critical.');
    if (o.dynamic && !o.entry) throw new Error('--dynamic requires an explicit --entry relative to the project root.');
    if (!o.dynamic && ['entry','runtime','sandbox-isolation','timeout','image','stdin','mcp-probe'].some(k=>o[k] !== undefined)) throw new Error('Runtime options require --dynamic.');
    if (o['mcp-probe'] && o.stdin) throw new Error('--mcp-probe cannot be combined with --stdin.');
    if (o['sandbox-isolation'] && !['gvisor', 'disposable-vm'].includes(o['sandbox-isolation'])) throw new Error('Invalid --sandbox-isolation.');
    const runtime = o.runtime || (o.entry?.endsWith('.py') ? 'python' : /\.[cm]?js$/.test(o.entry || '') ? 'node' : 'shell');
    if (!['python','node','shell'].includes(runtime)) throw new Error('Invalid runtime. Choose python, node, or shell.');
    let stdin;
    if (o.stdin) {
      if ((await fs.stat(o.stdin)).size > 65536) throw new Error('--stdin file exceeds 64 KiB.');
      stdin = await fs.readFile(o.stdin,'utf8');
    }
    const report = await scanTarget(target,{
      externalReports: await Promise.all((o['import-report'] || []).map(async filename => ({ name: path.basename(filename), content: await readJsonArtifact(filename) }))),
      baseline: o.baseline ? await readJsonArtifact(o.baseline) : undefined, mcpProbe: !!o['mcp-probe'],
      dependencyReview:!!o['dependency-review'], compositionPolicy:o['composition-policy'] ? await readAnalystPolicy(o['composition-policy']) : undefined,
      purpose:o.purpose,ref:o.ref,dynamic:!!o.dynamic,aiReview:!!o['ai-review'],entry:o.entry,runtime,stdin,image:o.image,sandboxIsolation:o['sandbox-isolation'],
      timeoutSeconds:integer(o.timeout,'--timeout',15,120),
      isolatedStatic:true,maxAnalysisMs:integer(o['scan-timeout'],'--scan-timeout',30,600) * 1000,
      maxFiles:integer(o['max-files'],'--max-files',5000,100000),
      maxFileBytes:integer(o['max-file-bytes'],'--max-file-bytes',1048576,16777216),
      maxTotalBytes:integer(o['max-total-bytes'],'--max-total-bytes',33554432,268435456)
    });
    process.stdout.write(emit(report,format)+'\n');
    if (o.out) {
      const files = await writeReports(report,o.out);
      process.stderr.write('Reports saved:\n'+files.map(f=>'  '+f).join('\n')+'\n');
    }
    if (!report.summary.coverageComplete) return 2;
    const severityMet = [failOn,failSeverity].some(threshold=>threshold !== 'none' && report.findings.some(finding => finding.source !== 'ai' && severities.indexOf(finding.severity) >= severities.indexOf(threshold)));
    return report.summary.score < minScore || severityMet ? 1 : 0;
  }
  if (command === 'demo') {
    const {options:o,positional} = parse(rest,['out']);
    if (positional.length) throw new Error('demo accepts only --out.');
    const out = path.resolve(o.out || 'reports');
    for (const name of ['benign-document-helper','suspicious-overpermissions','malicious-pattern-demo']) {
      const report = await scanTarget(path.join(packageRoot,'examples',name));
      const files = await writeReports(report,path.join(out,`example-${name}`));
      process.stdout.write(`${name}: ${report.summary.score}/100 ${report.summary.risk}\n${files.find(f=>f.endsWith('.html'))}\n\n`);
    }
    return 0;
  }
  if (command === 'dataset') {
    const {positional} = parse(rest,[]);
    const destination = oneTarget(positional,'Supply a new dataset directory.');
    process.stdout.write(JSON.stringify(await generateDataset(destination),null,2)+'\n');
    return 0;
  }
  if (command === 'evaluate') {
    const {options:o,positional} = parse(rest,['out','threshold','split','compare','dynamic'],['compare','dynamic']);
    const manifest = oneTarget(positional,'Supply a labeled dataset manifest JSON file.');
    const threshold = integer(o.threshold,'--threshold',30,100,0);
    if (o.split && !['train','test'].includes(o.split)) throw new Error('--split must be train or test.');
    const result = await evaluateDataset(manifest,{threshold,split:o.split,dynamic:!!o.dynamic,compare:!!o.compare});
    process.stdout.write(JSON.stringify(result,null,2)+'\n');
    if (o.out) await writeArtifact(o.out,JSON.stringify(result,null,2)+'\n');
    return result.errors?.length ? 2 : 0;
  }
  if (command === 'doctor') {
    if (rest.length) throw new Error('doctor accepts no options.');
    const sandbox = await checkSandbox();
    process.stdout.write(`AgentGuard 0.1.0\nNode: ${process.version}\nStatic scanner: available (no npm dependencies)\nDocker sandbox: ${sandbox.status}\n${sandbox.message || ''}\n`);
    return 0;
  }
  if (command === 'composition-dataset') {
    const { positional } = parse(rest, []);
    process.stdout.write(JSON.stringify(await generateCompositionDataset(oneTarget(positional, 'Supply a new composition dataset directory.')), null, 2) + '\n');
    return 0;
  }
  if (command === 'evaluate-composition') {
    const { options: o, positional } = parse(rest, ['out', 'split']);
    if (o.split && !['train', 'test', 'all'].includes(o.split)) throw new Error('--split must be train, test, or all.');
    const result = await evaluateCompositionDataset(oneTarget(positional, 'Supply a composition dataset manifest JSON file.'), { split: o.split || 'test' });
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    if (o.out) await writeArtifact(o.out, JSON.stringify(result, null, 2) + '\n');
    return result.errors?.length ? 2 : 0;
  }
  if (command === 'real-dataset') {
    const { positional } = parse(rest, []);
    if (positional.length !== 2) throw new Error('Supply a reviewed catalog and a new snapshot directory. This explicit command downloads its commit-pinned public sources.');
    const { prepareRealDataset } = await import('./real-benchmark.js');
    process.stdout.write(JSON.stringify(await prepareRealDataset(positional[0], positional[1], { allowNetwork: true }), null, 2) + '\n');
    return 0;
  }
  if (command === 'evaluate-real') {
    const { options: o, positional } = parse(rest, ['out', 'split']);
    if (positional.length !== 2) throw new Error('Supply a reviewed catalog and its local snapshot directory.');
    const { evaluateRealDataset } = await import('./real-benchmark.js');
    const result = await evaluateRealDataset(positional[0], positional[1], { split: o.split });
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    if (o.out) await writeArtifact(o.out, JSON.stringify(result, null, 2) + '\n');
    return result.errors?.length || result.excludedCases ? 2 : 0;
  }
  throw new Error(`Unknown command: ${command}. Run with --help for usage.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const setup = process.argv[2] === 'scan' && process.argv.includes('--ai-review')
    ? loadLocalAiConfig().catch(() => { process.stderr.write('Optional AI settings could not be loaded. Run Configure AI.cmd to repair setup; the static assessment will still be produced.\n'); })
    : Promise.resolve();
  setup.then(() => main()).then(code=>{process.exitCode=code;}).catch(error=>{
    const safe = String(error.message || error).replace(/[\x00-\x1f\x7f]/g,' ').replace(/https?:\/\/[^\s]+/g, '[URL]');
    process.stderr.write(`AgentGuard: ${safe}\n`); process.exitCode=2;
  });
}
