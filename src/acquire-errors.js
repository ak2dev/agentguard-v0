import { MIB, REPOSITORY_LIMITS } from './scan-limits.js';

/** Public diagnostics are fixed messages; exception text is never sent to a client. */
export const ACQUISITION_ERRORS = Object.freeze({
  acquisition: 'The repository could not be downloaded or safely opened. Try again, or upload a supported configuration or skill file.',
  acquire_network_denied: 'AgentGuard could not connect to GitHub because network access was blocked. Check the network permissions, firewall, or restrictions for the process running AgentGuard, then retry. This does not mean the repository is private.',
  acquire_network: 'AgentGuard could not reach GitHub. Check the internet connection and DNS or proxy settings on the computer running AgentGuard, then retry.',
  acquire_timeout: 'The GitHub download timed out. Try again, or scan a smaller repository.',
  acquire_tls: 'AgentGuard could not establish a trusted secure connection to GitHub. Check the system clock, proxy, and trusted certificates on the computer running AgentGuard.',
  acquire_not_found: 'GitHub could not find this repository or reference. Check the repository URL and branch or commit. Private repositories are not supported.',
  acquire_access_denied: 'GitHub refused the repository download. Check that the repository is publicly accessible and try again later.',
  acquire_rate_limit: 'GitHub temporarily limited download requests. Wait a few minutes, then try again.',
  acquire_unavailable: 'GitHub is temporarily unable to serve the repository download. Try again shortly.',
  acquire_response: 'GitHub returned an unexpected download response. Try again later, or upload a supported configuration or skill file.',
  acquire_download_limit: `The repository download exceeds the ${REPOSITORY_LIMITS.maxDownloadBytes / MIB} MiB limit. Scan a smaller repository or upload a supported configuration or skill file.`,
  acquire_expanded_limit: `The repository archive exceeds the ${REPOSITORY_LIMITS.maxExpandedBytes / MIB} MiB expanded limit. Scan a smaller repository or upload a supported configuration or skill file.`,
  acquire_entry_limit: 'The repository archive contains more entries than the scanner allows. Scan a smaller repository or upload a supported configuration or skill file.',
  acquire_unsafe_archive: 'AgentGuard could not safely extract this repository archive because it contains unsafe or conflicting paths. Upload a supported configuration or skill file to scan it separately.',
  acquire_corrupt_archive: 'The repository download was incomplete or its archive format could not be read. Try again, or upload a supported configuration or skill file.'
});

const NETWORK_CODES = new Set(['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL', 'ECONNREFUSED', 'ECONNRESET', 'ECONNABORTED', 'ENETUNREACH', 'EHOSTUNREACH', 'ENETDOWN', 'EHOSTDOWN', 'EPIPE', 'UND_ERR_SOCKET']);
const TIMEOUT_CODES = new Set(['ETIMEDOUT', 'ERR_SOCKET_CONNECTION_TIMEOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ABORT_ERR']);
const TLS_CODES = new Set(['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'CERT_REVOKED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'ERR_TLS_CERT_SIGNATURE_ALGORITHM_UNSUPPORTED', 'ERR_SSL_CERTIFICATE_VERIFY_FAILED', 'ERR_SSL_WRONG_VERSION_NUMBER', 'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA', 'ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE']);
const NETWORK_SYSCALLS = new Set(['connect', 'getaddrinfo', 'getnameinfo', 'send', 'recv']);

/**
 * Classify structured transport/archive errors without inspecting or exposing their messages.
 * Pass network:true only at a fetch/response-body boundary: filesystem EACCES is not a
 * blocked connection. Traversal is bounded and cycle-safe for nested fetch/AggregateErrors.
 */
export function acquisitionErrorCode(error, { network = false } = {}) {
  const pending = [error], seen = new Set(), errors = [];
  while (pending.length && errors.length < 32) {
    const current = pending.shift();
    if (!current || typeof current !== 'object' || seen.has(current)) continue;
    seen.add(current);
    errors.push(current);
    if (current.cause) pending.push(current.cause);
    if (Array.isArray(current.errors)) pending.push(...current.errors.slice(0, 32));
  }

  // An explicit acquisition classification takes precedence over a lower-level cause.
  for (const current of errors) {
    if (typeof current.code === 'string' && current.code !== 'acquisition' && Object.hasOwn(ACQUISITION_ERRORS, current.code)) return current.code;
  }
  for (const current of errors) {
    const status = current.statusCode ?? current.status;
    if (status === 404) return 'acquire_not_found';
    if (status === 429) return 'acquire_rate_limit';
    if (status === 401 || status === 403) return 'acquire_access_denied';
    if (status === 408 || status === 504) return 'acquire_timeout';
    if (Number.isInteger(status) && status >= 500 && status <= 599) return 'acquire_unavailable';
    if (Number.isInteger(status) && status >= 300 && status <= 499) return 'acquire_response';
  }
  for (const current of errors) {
    if (['EACCES', 'EPERM'].includes(current.code) && (network || NETWORK_SYSCALLS.has(current.syscall))) return 'acquire_network_denied';
  }
  for (const current of errors) {
    if (TLS_CODES.has(current.code)) return 'acquire_tls';
    if (TIMEOUT_CODES.has(current.code) || (network && ['AbortError', 'TimeoutError'].includes(current.name))) return 'acquire_timeout';
    if (NETWORK_CODES.has(current.code)) return 'acquire_network';
  }
  return 'acquisition';
}
