/** Reject ambiguous invocations before contacting Docker or executing fixtures. */
export function parseSmokeOptions(args) {
  if (args.at(-2) === '--sandbox-isolation' && !args.slice(0, -2).includes('--sandbox-isolation') && ['gvisor', 'disposable-vm'].includes(args.at(-1))) return { ...parseSmokeOptions(args.slice(0, -2)), sandboxIsolation: args.at(-1) };
  if (args.length === 1 && args[0] === '--run-docker') return {};
  if (args.length === 3 && args[0] === '--run-docker' && args[1] === '--image-id' && /^sha256:[a-f0-9]{64}$/.test(args[2])) return { image: args[2] };
  throw new Error('Explicit integration run required: node sandbox/smoke.mjs --run-docker [--image-id sha256:<64 hex characters>]. This executes only scanner-owned test fixtures inside Docker.');
}
