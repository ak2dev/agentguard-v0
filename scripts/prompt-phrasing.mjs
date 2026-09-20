import { generatePromptPhrasingDataset } from '../src/prompt-phrasing-dataset.js';
import { evaluatePromptPhrasing } from '../src/prompt-phrasing-evaluate.js';
import { writeArtifact } from '../src/output.js';

const [command, target, ...args] = process.argv.slice(2);
try {
  if (!target || !['generate', 'evaluate'].includes(command)) throw new Error('Usage: node scripts/prompt-phrasing.mjs generate DIRECTORY | evaluate MANIFEST [--split train|test] [--out REPORT]');
  if (command === 'generate') {
    if (args.length) throw new Error('Generate takes only a new destination directory.');
    console.log(JSON.stringify(await generatePromptPhrasingDataset(target), null, 2));
  } else {
    const options = {};
    let out;
    const seen = new Set();
    for (let index = 0; index < args.length; index += 2) {
      const key = args[index], value = args[index + 1];
      if (!['--split', '--out'].includes(key) || !value || seen.has(key)) throw new Error('Expected unique --split train|test or --out REPORT arguments.');
      seen.add(key);
      if (key === '--split') options.split = value;
      else out = value;
    }
    const report = await evaluatePromptPhrasing(target, options);
    if (out) await writeArtifact(out, JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify({ report: out || null, metrics: report.metrics, errors: report.errors, ...(out ? {} : { results: report.results }) }, null, 2));
    if (report.errors.length) process.exitCode = 2;
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
