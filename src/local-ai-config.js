import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { writeArtifact } from './output.js';

export const LOCAL_AI_CONFIG = fileURLToPath(new URL('../.agentguard-ai.json', import.meta.url));
const validKey = key => typeof key === 'string' && /^sk-[A-Za-z0-9_-]{20,}$/.test(key) && key.length <= 512 && (!key.startsWith('sk-or-v1-') || /^sk-or-v1-[a-f0-9]{64}$/i.test(key));

/** This file belongs to AgentGuard itself, never the submitted project or cwd. */
export async function loadLocalAiConfig({ env = process.env, filename = LOCAL_AI_CONFIG } = {}) {
  if (env.OPENAI_API_KEY || env.OPENROUTER_API_KEY) return false;
  let handle;
  try {
    const before = await fs.lstat(filename);
    if (!before.isFile() || before.isSymbolicLink() || before.nlink > 1 || before.size > 4096) throw new Error('Invalid local configuration.');
    handle = await fs.open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const opened = await handle.stat();
    if (opened.dev !== before.dev || opened.ino !== before.ino) throw new Error('Configuration changed.');
    const bytes = Buffer.alloc(4097);
    const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
    if (bytesRead > 4096) throw new Error('Configuration is too large.');
    const saved = JSON.parse(bytes.subarray(0, bytesRead).toString('utf8'));
    if (saved.version !== 1 || !validKey(saved.apiKey) || Object.keys(saved).some(key => !['version', 'apiKey'].includes(key))) throw new Error('Invalid local configuration.');
    env[saved.apiKey.startsWith('sk-or-v1-') ? 'OPENROUTER_API_KEY' : 'OPENAI_API_KEY'] = saved.apiKey;
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw new Error('AgentGuard could not read its local AI settings. Run Configure AI.cmd again or set the matching provider API key in the server environment.');
  } finally { await handle?.close(); }
}

export async function saveLocalAiConfig(apiKey, { filename = LOCAL_AI_CONFIG } = {}) {
  if (!validKey(apiKey)) throw new Error('Enter an OpenAI or OpenRouter API key beginning with sk-. The key was not saved.');
  await writeArtifact(filename, JSON.stringify({ version: 1, apiKey }, null, 2) + '\n');
}
