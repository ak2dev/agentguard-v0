import { javascriptTests, pythonTests, succeeded } from './checks.mjs';

const args = process.argv.slice(2);
try {
  if (args.length > 1 || (args.length && !['--javascript', '--python'].includes(args[0]))) {
    throw new Error('Usage: node scripts/test.mjs [--javascript|--python]');
  }
  for (const [name, check] of [['javascript', javascriptTests], ['python', pythonTests]]) {
    if (args.length && args[0] !== `--${name}`) continue;
    console.log(`Running ${name} unit tests.`);
    const result = await check();
    if (!succeeded(result)) throw new Error(`${name} unit tests failed (exit=${result.code}, error=${result.error}, timeout=${result.timedOut}, outputLimit=${result.overflow}).`);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
