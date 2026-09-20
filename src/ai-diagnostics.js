// Scanner-owned messages only. Never substitute provider responses, keys, or paths.
export const AI_DIAGNOSTICS = Object.freeze({
  unavailable: 'AI Review is not configured on this server. Run Configure AI.cmd, restart AgentGuard, and opt in again.',
  network: 'AgentGuard could not connect to the AI provider. Check the server’s internet connection, proxy, or firewall, then retry.',
  timeout: 'The AI Review exceeded its time limit or was cancelled. Retry with a smaller repository or text sample.',
  credentials: 'The AI provider rejected the API key. Run Configure AI.cmd with a valid replacement key, restart AgentGuard, and retry.',
  model_access: 'This API account cannot access the configured AI model or service. Check model access for the configured provider and select an available model in the server settings, then restart AgentGuard.',
  billing: 'The AI provider reports insufficient credits, quota, or budget for this review. Check the API account’s billing, credits, and spending limit, then retry.',
  rate_limit: 'The AI provider temporarily rate-limited this API account. Wait briefly, reduce concurrent AI Reviews, and retry.',
  invalid_request: 'The AI provider rejected the review request. Check the configured model supports the required report format and update AgentGuard before retrying.',
  provider: 'The AI provider returned a service error. Try the review again later.',
  response_limit: 'The AI provider’s response exceeded AgentGuard’s response size limit. Retry with a smaller input.',
  refusal: 'The AI provider declined this review. Use the static findings for manual review.',
  incomplete: 'The AI provider returned an unfinished review. Retry with a smaller input.',
  invalid: 'The AI provider returned a review that AgentGuard could not validate. Retry; if it repeats, check the configured model supports the required report format.'
});

export function aiDiagnostic(code) {
  return typeof code === 'string' && Object.hasOwn(AI_DIAGNOSTICS, code) ? AI_DIAGNOSTICS[code] : null;
}

export const AI_DIAGNOSTIC_FALLBACK = 'No specific diagnostic was recorded. Retry with a small input; if it still fails, verify the server’s AI provider configuration.';
