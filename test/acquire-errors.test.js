import test from 'node:test';
import assert from 'node:assert/strict';
import { ACQUISITION_ERRORS, acquisitionErrorCode } from '../src/acquire-errors.js';

test('acquisition diagnostics classify structured nested transport failures', () => {
  const cases = [
    ['EACCES', 'connect', 'acquire_network_denied'],
    ['EPERM', 'connect', 'acquire_network_denied'],
    ['ENOTFOUND', 'getaddrinfo', 'acquire_network'],
    ['EAI_AGAIN', 'getaddrinfo', 'acquire_network'],
    ['ECONNREFUSED', 'connect', 'acquire_network'],
    ['ECONNRESET', 'read', 'acquire_network'],
    ['ETIMEDOUT', 'connect', 'acquire_timeout'],
    ['UND_ERR_CONNECT_TIMEOUT', undefined, 'acquire_timeout'],
    ['UND_ERR_BODY_TIMEOUT', undefined, 'acquire_timeout'],
    ['CERT_HAS_EXPIRED', undefined, 'acquire_tls'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', undefined, 'acquire_tls'],
    ['SELF_SIGNED_CERT_IN_CHAIN', undefined, 'acquire_tls']
  ];
  for (const [code, syscall, expected] of cases) {
    const cause = Object.assign(new Error('Never disclose private transport details'), { code, syscall });
    const error = new TypeError('fetch failed', { cause: new AggregateError([cause]) });
    assert.equal(acquisitionErrorCode(error), expected, code);
  }
});

test('filesystem permission denial is distinct from blocked network access', () => {
  const denied = Object.assign(new Error('private temporary path'), { code: 'EACCES', syscall: 'mkdir' });
  assert.equal(acquisitionErrorCode(denied), 'acquisition');
  assert.equal(acquisitionErrorCode(Object.assign(new Error(), { code: 'EPERM' })), 'acquisition');
  assert.equal(acquisitionErrorCode(denied, { network: true }), 'acquire_network_denied');
  assert.equal(acquisitionErrorCode(new DOMException('Timeout details', 'AbortError'), { network: true }), 'acquire_timeout');
  assert.equal(acquisitionErrorCode(new DOMException('Timeout details', 'AbortError')), 'acquisition');
});

test('GitHub status diagnostics distinguish missing, denied, limited and unavailable responses', () => {
  for (const [status, expected] of [
    [404, 'acquire_not_found'], [401, 'acquire_access_denied'], [403, 'acquire_access_denied'],
    [429, 'acquire_rate_limit'], [408, 'acquire_timeout'], [504, 'acquire_timeout'],
    [500, 'acquire_unavailable'], [503, 'acquire_unavailable'], [400, 'acquire_response'], [302, 'acquire_response']
  ]) {
    assert.equal(acquisitionErrorCode({ cause: { status } }), expected);
    assert.equal(acquisitionErrorCode({ statusCode: status }), expected);
  }
  assert.equal(acquisitionErrorCode({ status: '404' }), 'acquisition');
  assert.equal(acquisitionErrorCode({ status: 200 }), 'acquisition');
});

test('explicit acquisition codes take priority and only allowlisted diagnostics are returned', () => {
  for (const code of Object.keys(ACQUISITION_ERRORS).filter(value => value !== 'acquisition')) {
    assert.equal(acquisitionErrorCode({ code, cause: { code: 'ENOTFOUND' } }), code);
  }
  assert.equal(acquisitionErrorCode({ code: 'acquire_rate_limit', status: 403 }), 'acquire_rate_limit');
  for (const code of ['__proto__', 'constructor', 'toString', '<script>private data</script>', 'arbitrary']) {
    assert.equal(acquisitionErrorCode({ code }), 'acquisition');
  }
  assert.equal(acquisitionErrorCode(new Error('EACCES HTTP 404 token=secret C:\\private\\archive.tar')), 'acquisition');
});

test('diagnostic traversal is bounded, handles cycles and prefers blocked connection evidence', () => {
  const cyclic = { cause: null }; cyclic.cause = cyclic;
  assert.equal(acquisitionErrorCode(cyclic), 'acquisition');
  let deep = { code: 'acquire_not_found' };
  for (let index = 0; index < 50; index++) deep = { cause: deep };
  assert.equal(acquisitionErrorCode(deep), 'acquisition');
  assert.equal(acquisitionErrorCode(new AggregateError([
    Object.assign(new Error(), { code: 'ENETUNREACH' }),
    Object.assign(new Error(), { code: 'EACCES', syscall: 'connect' })
  ])), 'acquire_network_denied');
  for (const value of [null, undefined, false, 'private error text', 404]) assert.equal(acquisitionErrorCode(value), 'acquisition');
});
