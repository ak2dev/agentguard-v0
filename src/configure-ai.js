import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { saveLocalAiConfig } from './local-ai-config.js';

if (!process.stdin.isTTY || !process.stdout.isTTY) {
  process.stderr.write('Run Configure AI.cmd in an interactive terminal, or set OPENAI_API_KEY or OPENROUTER_API_KEY in the server environment.\n');
  process.exitCode = 1;
} else {
  process.stdout.write('Configure optional AI security review\n\nSupports OpenAI and OpenRouter keys; the provider is detected from the key type.\nYour key is saved in .agentguard-ai.json in this AgentGuard folder.\nKeep that private local file to yourself. It is excluded from the release package.\nAPI usage is billed to your provider account. AI Review stays opt-in for every scan.\nOpenRouter reviews send selected excerpts through OpenRouter to its OpenAI provider.\n\nPaste your API key and press Enter (input is hidden): ');
  // Suppress terminal echo, including pasted key characters and readline redraws.
  const mutedOutput = new Writable({ write(_chunk, _encoding, done) { done(); } });
  const prompt = createInterface({ input: process.stdin, output: mutedOutput, terminal: true });
  const abort = new AbortController();
  prompt.once('SIGINT', () => abort.abort());
  try {
    const key = (await prompt.question('', { signal: abort.signal })).trim();
    await saveLocalAiConfig(key);
    process.stdout.write('\n\nSaved locally; provider acceptance has not been tested. Restart AgentGuard, then select AI Review for the scan you want to review.\n');
  } catch {
    process.stderr.write('\nThe key could not be saved. Check the key and folder permissions, then try again.\n');
    process.exitCode = 1;
  } finally { prompt.close(); mutedOutput.end(); }
}
