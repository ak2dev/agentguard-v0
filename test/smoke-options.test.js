import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSmokeOptions } from '../sandbox/smoke-options.mjs';

test('real smoke execution requires opt-in and permits only a full immutable build image ID', () => {
  const image = `sha256:${'a'.repeat(64)}`;
  assert.deepEqual(parseSmokeOptions(['--run-docker']), {});
  assert.deepEqual(parseSmokeOptions(['--run-docker', '--image-id', image]), { image });
  assert.deepEqual(parseSmokeOptions(['--run-docker', '--image-id', image, '--sandbox-isolation', 'gvisor']), { image, sandboxIsolation: 'gvisor' });
  assert.deepEqual(parseSmokeOptions(['--run-docker', '--sandbox-isolation', 'disposable-vm']), { sandboxIsolation: 'disposable-vm' });
  assert.throws(() => parseSmokeOptions(['--run-docker', '--sandbox-isolation', 'gvisor', '--sandbox-isolation', 'disposable-vm']));
  for (const args of [[], ['--image-id', image], ['--run-docker', '--image-id'], ['--run-docker', '--image-id', 'agentguard-sandbox:local'], ['--run-docker', '--image-id', 'sha256:abc'], ['--run-docker', '--image-id', image, '--extra']]) {
    assert.throws(() => parseSmokeOptions(args), /Explicit integration run required/);
  }
});
