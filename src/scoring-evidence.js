import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync, lstatSync } from 'node:fs';

export const canonical = value => JSON.stringify(value, (_, item) => item && typeof item === 'object' && !Array.isArray(item)
  ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
export const digest = value => createHash('sha256').update(typeof value === 'string' ? value : canonical(value)).digest('hex');
export const sha256 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

/** Wilson interval for Bernoulli detector validation, not a project safety probability. */
export function wilson(successes, trials) {
  if (!Number.isSafeInteger(trials) || trials < 1 || !Number.isSafeInteger(successes) || successes < 0 || successes > trials) return null;
  const z = 1.959963984540054, p = successes / trials, z2 = z*z;
  const center = (p + z2/(2*trials))/(1+z2/trials);
  const radius = z*Math.sqrt(p*(1-p)/trials+z2/(4*trials*trials))/(1+z2/trials);
  return { lower:Math.max(0,center-radius), upper:Math.min(1,center+radius), confidence:0.95 };
}

const timestamp = value => typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value) ? Date.parse(value) : NaN;

export function verifyEvidence(envelopes, keys, binding, profile) {
  const assertions = [], rejected = [], accepted = [];
  if (!Array.isArray(envelopes) || envelopes.length > 24) throw new Error('Assurance envelope limit');
  const at = timestamp(binding.assessedAt);
  for (const envelope of envelopes) {
    const id = digest(envelope);
    try {
      const {keyId,payload,signature} = envelope;
      const registered = keys[keyId];
      if (!registered || !Array.isArray(registered.roles) || !payload || typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) throw new Error('Untrusted signer or invalid envelope');
      const key = createPublicKey(registered.publicKey);
      if (key.asymmetricKeyType !== 'ed25519' || !verify(null,Buffer.from(canonical(payload)),key,Buffer.from(signature,'base64'))) throw new Error('Invalid signature');
      if (!sha256(binding.artifactHash) || payload.artifactHash !== binding.artifactHash || !sha256(binding.policyHash) || payload.policyHash !== binding.policyHash || payload.profileHash !== binding.profileHash || payload.boundary !== binding.boundary) throw new Error('Evidence binding mismatch');
      if (!sha256(binding.deploymentHash) || payload.deploymentHash !== binding.deploymentHash) throw new Error('Deployment identity mismatch or unavailable');
      const issued = timestamp(payload.issuedAt), expires = timestamp(payload.expiresAt);
      if (![at,issued,expires].every(Number.isFinite) || issued > at || expires <= at || expires <= issued || at-issued > profile.maxEvidenceAgeHours*3600000) throw new Error('Evidence expired, future-dated or timestamp missing');
      if (!Array.isArray(payload.assertions) || payload.assertions.length > 48 || !sha256(payload.threatModelHash)) throw new Error('Missing bounded threat model/assertions');
      const rows = [];
      for (const claim of payload.assertions) {
        if (!profile.domains.some(row=>row.id===claim.domain) || !profile.layers.includes(claim.layer) || !registered.roles.includes(claim.layer) || claim.result !== 'pass' || !sha256(claim.evidenceHash) || typeof claim.verifier !== 'string' || !claim.verifier || typeof claim.verifierVersion !== 'string' || !claim.verifierVersion || !['observed','enforced'].includes(claim.evidenceKind)) throw new Error('Invalid assertion provenance');
        if (claim.layer === 'controls' && claim.evidenceKind !== 'enforced') throw new Error('Controls require enforcement evidence');
        if (claim.layer === 'analysis') {
          const allowed = profile.domains.find(row=>row.id===claim.domain).checks.flat();
          if (claim.domain==='code') allowed.push('bandit');
          if (!Array.isArray(claim.checks) || !claim.checks.length || claim.checks.length>10 || claim.checks.some(row=>!allowed.includes(row.name) || !['completed','not_applicable'].includes(row.status) || !sha256(row.evidenceHash) || !row.version || !row.ruleVersion || ['unknown','unavailable'].includes(row.version) || ['unknown','unavailable'].includes(row.ruleVersion) || row.status==='not_applicable' && (row.absenceVerified!==true || typeof row.reason!=='string' || !row.reason.trim()))) throw new Error('Invalid independently verified check or applicability proof');
        }
        if (claim.layer === 'validation') {
          const quality = claim.qualification;
          const recall = wilson(quality?.truePositives,quality?.positives), fpr = wilson(quality?.falsePositives,quality?.negatives);
          if (claim.method !== 'adversarial-test' || !Number.isSafeInteger(claim.testsPassed) || claim.testsPassed < 1 || claim.testsPassed !== claim.testsRequired || quality?.independent !== true || !sha256(quality?.datasetHash) || !recall || !fpr || recall.lower < profile.qualification.minimumRecallLowerBound || fpr.upper > profile.qualification.maximumFalsePositiveUpperBound) throw new Error('Validation quality or test coverage insufficient');
        }
        rows.push({...claim,envelopeHash:id,keyId,threatModelHash:payload.threatModelHash});
      }
      assertions.push(...rows); accepted.push(id);
    } catch (error) { rejected.push({envelopeHash:id,reason:error.message}); }
  }
  return {assertions,accepted:[...new Set(accepted)].sort(),rejected:rejected.sort((a,b)=>a.envelopeHash<b.envelopeHash?-1:a.envelopeHash>b.envelopeHash?1:0)};
}

function operatorJson(filename) {
  const stat = lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 256*1024) throw new Error('Invalid operator assurance file');
  return JSON.parse(readFileSync(filename,'utf8'));
}

/** Only application/operator configuration, never artifact-relative configuration. */
export function operatorEvidence() {
  const path = process.env.AGENTGUARD_ASSURANCE_EVIDENCE;
  const trust = process.env.AGENTGUARD_ASSURANCE_KEYS;
  if (!path && !trust) return {envelopes:[],keys:{}};
  if (!path || !trust) throw new Error('Assurance evidence and trust registry must both be configured');
  return {envelopes:operatorJson(path),keys:operatorJson(trust),deploymentHash:process.env.AGENTGUARD_ASSURANCE_DEPLOYMENT};
}
