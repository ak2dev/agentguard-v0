# AgentGuard scoring 2.0: design and mathematical contract

## Meaning and limits

The Security Assurance Score measures the proportion of a **fixed, versioned
security assurance case supported by admissible evidence**, subject to unresolved
risk gates. Higher is better. One point is one percentage point of that assurance
case, before an explicitly disclosed risk gate and downward rounding. It is not
the probability of avoiding a breach, a CVSS score, or a safety certification.

No representative, independently labelled outcome dataset exists in this
repository. Consequently this release is **not empirically calibrated**.
Assessment confidence as a probability is unavailable, rather than an invented
94%. Coverage and evidence counts are measurements with explicit denominators.
Synthetic tests verify mathematical behavior; they cannot establish predictive
accuracy. A later probabilistic model requires independent calibration evidence
and a new methodology version.

## Audit of the replaced model

`src/risk.js` version 1.3 added 4/12/28/45 severity points, special-cased some
composition rules at 30, added credential breadth penalties, and applied
30/60/80 severity floors. Those values were uncalibrated. Detection confidence,
exposure and exploit likelihood did not affect them. Grouping by rule conflated
independent vulnerabilities in different locations while different scanner IDs
could count one vulnerability twice. Missing coverage mostly changed a label.
The core Python report had severity-based CI decisions but no shared score.
Historical reports keep their recorded numbers and old higher-is-worse direction.
New and historical scores must not be numerically compared.

## Fixed assurance case

Twelve domains cover secrets, permissions, dependencies, static code, prompt
injection, network, MCP configuration, command execution, purpose/behavior,
supply chain, isolation, and governance. Each has four distinct obligations:

1. **Scope:** the evaluated artifact and relevant inspection surface are identified.
2. **Analysis:** all mandatory checks for this domain completed within scope.
3. **Controls:** effective preventive controls were independently verified.
4. **Validation:** adversarial and negative tests validated those controls within
   an explicit threat model, with independent detector-quality evidence.

There are 48 obligations. Each contributes exactly `100/48` assurance points.
These are equal units of *evidence obligations*, not equal estimates of risk or
loss. Category weights are therefore `4/48`, derived from the declared assurance
case, not fitted severity penalties. Risk significance is handled separately and
cannot be averaged away. Adding scanners, harmless checks, files or repeated
findings never creates additional obligations or points. Small and large
repositories use the same case; only completed scope evidence earns credit.

Scope/check credit requires scanner-owned provenance. A scan with no matches
supplies bounded negative detection evidence only; it does not establish a
preventive control or adversarial resistance. Controls/validation require a
trusted, signed, artifact-bound evidence envelope. A target's claims, supplied
reports, policy declarations, self-reported MCP annotations and LLM output do
not confer that trust. Missing, failed, unsupported and partial runs stay distinct.
Not-applicable domains require externally verified absence/control evidence;
unchecking an analyzer never shrinks the denominator.

## Mathematical model

For obligation `j`, let `a_j` equal 1 only when its evidence and prerequisites
are admissible and no unresolved finding contradicts it; otherwise it is 0.
`B = 100 × Σ a_j / 48` is the uncapped evidence-supported score.

Each distinct unresolved risk produces a ceiling `c_i`. Let
`C = min(100, c_1, ..., c_n)` and `S = floor(min(B, C))`.

This is a noncompensatory evidence index, **not a weighted average of scanner
scores**. A critical risk bounds the result regardless of the number of clean
checks. Findings never earn points. Duplicate evidence cannot improve confidence
merely by appearing in more scanner outputs. Independent issues stay visible,
but their ceilings are not summed: vulnerability counts have no known linear
relationship to aggregate loss.

Every withheld obligation, contradicting risk, ceiling, binding ceiling,
gate deduction `max(0, B-C)` and rounding remainder is retained. The identity
includes the methodology/profile hash and normalized scoring input hash.

### Risk gates and their rationale

Ceilings are transparent **risk-acceptance policy**, not empirically fitted
probabilities. Their values follow the four assurance stages: 25 (scope),
50 (analysis), 75 (controls), and 100 (validated case). A material unresolved
issue always excludes 100 (ceiling 99). These stage boundaries are normative;
no standard or mathematical theorem establishes universal numeric risk caps.

| Evidence supporting the finding | Critical | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: |
| Demonstrated harmful behavior in the evaluated scope | 25 | 50 | 75 | 99 |
| Substantiated static/advisory evidence | 50 | 75 | 99 | 99 |
| Weak/unverified indicator | 75 | 99 | 99 | 99 |

All material substantiated findings invalidate control and validation claims
in their affected domains. Weak indicators invalidate validation claims pending
review. A conflicting clean analyzer cannot dismiss positive evidence. A
completed sandbox process, file read or outbound attempt is not automatically a
demonstrated exploit. Demonstration needs a bound, trusted harmful-behavior
assertion. LLM findings remain advisory and cannot establish or dismiss a gate.

Severity records technical impact, with CVSS used as supporting standardized
severity evidence where supplied. CWE and OWASP are classification/taxonomy,
not point weights. Exposure, reachable exploit evidence, environmental impact,
confidence and their unknown states are retained separately. Unknown exposure
or an untested compensating control never reduces risk. Exact KEV matches
increase urgency; they do not prove exploitation in this deployment. EPSS, if
supplied with a dated CVE-bound observation, is an external 30-day exploitation
estimate and prioritization signal, never a multiplier purporting to estimate
project compromise. No independence assumption or sum of CVSS scores is used.

## Bands and the meaning of 100

| Score | Label (assurance, not breach probability) |
| --- | --- |
| 0–24 | Insufficient security evidence |
| 25–49 | Basic assessed posture |
| 50–74 | Partially verified posture |
| 75–89 | Substantially verified posture |
| 90–99 | Strong evaluated posture |
| 100 | Fully evidenced posture within the stated scope |

Risk severity and incomplete coverage are displayed beside the score. A low
score caused by missing evidence does not mean a vulnerability was demonstrated.
100 requires every applicable obligation, full mandatory analysis coverage,
verified current controls, high-quality independent validation, complete scope,
no material unresolved findings/conflicts, and no unknown applicability. Ordinary
static scans cannot obtain 100. Even 100 is bounded by the recorded threat model,
time, artifact and deployment, and cannot promise protection against every future
or unknown attack.

## Implementation and reproduction

One deterministic JavaScript engine and immutable profile serve the Node CLI and
the Python worker through the existing bounded bridge. Adapters normalize source
findings, scanner status, CVE/package identities and evidence provenance; they do
not choose weights. Signed assurance evidence is supplied by the operator, never
loaded from the scanned artifact. JSON/SARIF, text/HTML, dashboard, CI and change
comparison use the same output and explicit score direction. Historical reports
are rendered as historical; they are not silently rescored.

Regression tests cover the requested clean/critical/high/low/uncertain/partial/
conflicting/duplicate/MCP/prompt/malicious/small/large cases, signed evidence
forgery, deterministic ordering, monotonicity, scope omission and score gaming.
A reproducible sensitivity artifact records severity/confidence sweeps and
duplicate/benign-volume invariance. Calibration evaluation is a separate tool
with group/temporal separation and explicitly measured uncertainty.

Each JSON report includes the exact bounded `replay` input (already redacted
findings, versioned runs, timestamp, signed envelopes, public verification keys,
and artifact/policy/deployment bindings). `inputHash` is SHA-256 over canonical
JSON with sorted object keys and deterministic array order. No clock is read by
the scoring engine. Replaying requires the recorded implementation and profile;
`assessSecurity(report.scoring.replay)` reproduces a core score. The Node report
stores this object under `summary`. Verification keys are public; private signing
keys are never read by the scanner. Report storage/access controls and the audit
trail authenticate report provenance; an arbitrary imported report is not trusted
merely because it carries its own keys.

The immutable profile is `src/scoring-profile.json`. Its hash and normalized
implementation hash are captured on module initialization and stored separately.
Any interpretation change needs a new
methodology version, a sensitivity run, migration notes, and independent review.
Even same-version implementation/profile hash changes prevent numerical change
comparisons. Old JSON is never silently recalculated. Scoring failures produce
an unavailable score and a deny CI decision, rather than zero findings or 100.

### Mandatory domain coverage and weighting rationale

Each domain has the same four evidence obligations and `4/48` of the uncapped
assurance case. These are auditable evidence units, **not estimates that all
domains cause equal losses**. NIST, CVSS, CWE and OWASP do not prescribe project
category weights; claiming that they do would be misleading. The case deliberately
does not normalize by file count, check count, number of clean packages, or scanner
alert volume. Domain definitions are normative policy choices, versioned openly.

| Domain | Required analysis (AND; alternatives indicated) | Assurance claim requiring independent controls/validation |
| --- | --- | --- |
| Secrets | AgentGuard + Gitleaks | Scoped credentials, protected storage, redaction |
| Permissions | AgentGuard | Actual least privilege, independent of declarations |
| Dependencies | Inventory + (offline threat DB or Trivy) | Verified deployed identities and mitigation applicability |
| Code | AgentGuard + Semgrep + Bandit when Python exists | Unsafe paths prevented, including relevant language coverage |
| Prompt injection | AgentGuard + (Cisco Skill or MCP) | Untrusted input cannot alter authority |
| Network | AgentGuard | Destination and data-release controls before side effects |
| MCP | AgentGuard + Cisco MCP | Authentication, protocol, definitions and configuration enforced |
| Execution | AgentGuard + Semgrep | Command/argument scope constrained before execution |
| Purpose | AgentGuard | Exercised behavior and effective grants match approved purpose |
| Supply chain | AgentGuard + Trivy | Artifact identity, provenance and update/install trust |
| Isolation | Sandbox | Actual host/process/filesystem/network boundary |
| Governance | Independently attested host-controls check | Authorization, approvals, audit and resource limits |

Completion means every run for the selected required scanner completed with
known scanner/rule identities and trusted provenance. An additional completed run
cannot hide an earlier failed run. Python adds a required Bandit check; file count
does not alter the domain weights. Multiple domains may share one check, so the
coverage percentage measures domain-check obligations, not independent tests.
The default profile has 19 requirements, or 20 with Python. Missing/failed/partial/
unsupported states earn no completion credit. Signed absence proofs can establish
inapplicability while retaining the original denominator. Claimed completion with
unknown versions or untrusted provenance is `unverified`, and earns no credit.
Empty input without a
verified scope earns zero. Completion of a source scan identifies only the supplied
artifact surface; remote internals and uninspected dependency code remain outside it.

### Severity, certainty and context

Scanner severity is retained alongside effective severity. A supplied CVSS 3.1/4.0
numeric score with a matching vector version may conservatively raise severity:
0 informational, `(0,4)` low, `[4,7)` medium, `[7,9)` high, `[9,10]` critical. This
uses the publisher's reported number; it does not recompute a vector or infer
deployment impact. Missing advisory severity stays explicitly unknown in its
finding description and uses the scanner's medium review priority. No CVSS number
is invented. CWE/OWASP provide threat classification only.

`high` detection confidence means substantiated detector evidence; `medium`,
`low` or absent confidence means an indicator. These are ordinal classes, not
probabilities. Demonstrated harm requires observed evidence, high confidence and
trusted `harm_demonstrated`/`evidence_verified` assertions; recorded attempts alone
do not qualify. A verified reachable, reproduced exploit also invokes the
demonstrated gate. Unverified imports remain indicators regardless of their claims.
No current generic sandbox event automatically emits a demonstrated-harm assertion.

Exact known-exploited CVE matches on high/critical findings cap assurance at 50.
Unknown exposure, alleged containment, low/missing EPSS and absence from KEV never
discount severity. EPSS observations require a CVE alias match, a date and a value
in `[0,1]`; they are retained for context and do not multiply a project risk estimate.
Live EPSS retrieval and calibrated project-likelihood inference are not implemented.

The most restrictive **individual evidence pair** determines a correlated group's
cap. A weak critical suspicion and confirmed low issue cannot be combined into a
fabricated confirmed critical exploit. Component identity uses ecosystem, exact
version, normalized package name and advisory aliases. Otherwise only precise
file/line plus an explicit scanner-owned mechanism, or identical evidence identity,
can correlate. Broad CWE/category similarity or model-supplied correlation keys
cannot merge findings. The individual records and correlation rationale remain
visible. Known unresolved risk blocks affected controls/validation even if a clean
analyzer or signed positive claim conflicts with it. Adjudication/remediation must
be independently established in a new assessment; no suppression switch earns credit.

### Signed evidence admission protocol

Set these **operator-owned**, absolute configuration paths/values on the worker or
CLI process; never derive them from uploaded files or scan options:

```
AGENTGUARD_ASSURANCE_EVIDENCE=<JSON array of envelopes>
AGENTGUARD_ASSURANCE_KEYS=<JSON object keyed by signer ID>
AGENTGUARD_ASSURANCE_DEPLOYMENT=<SHA-256 of the reviewed deployment identity/configuration>
```

Each file is limited to 256 KiB and must be a regular, non-symlink file. At most 24
envelopes are admitted. The registry maps each signer ID to `{publicKey, roles}`,
where `publicKey` is PEM Ed25519 and roles are `analysis`, `controls`, `validation`.
Keys must belong to approved independent verifiers; registry administration is a
security boundary. The application verifies signatures and bindings, **not the
truth of a dishonest trusted verifier's assertions**. Review signer independence,
dataset quality and deployment identity before registering it.

An envelope is `{keyId, payload, signature}`. Sign the UTF-8 canonical JSON payload
(recursive sorted object keys, preserved array order, no whitespace) with Ed25519;
encode the signature as standard base64. The payload requires:

```
artifactHash, policyHash, profileHash, deploymentHash, boundary,
issuedAt, expiresAt, threatModelHash, assertions
```

All identity hashes are SHA-256. Artifact, policy, deployment, profile and boundary
must exactly match the scoring input. Timestamps are ISO 8601 with timezone;
`issuedAt <= assessedAt < expiresAt`, with maximum age 24 hours. This 24-hour window
is a conservative operational refresh policy, not an empirically estimated period
of safety. Threat models and immutable evidence objects must be retained by the
verifier using the referenced hashes, with access controls and retention policy.

Each assertion requires `{domain, layer, result:'pass', evidenceKind, evidenceHash,
verifier, verifierVersion}`. A controls assertion requires `evidenceKind:'enforced'`.
A validation assertion additionally requires `method:'adversarial-test'`, equal
positive integer `testsPassed`/`testsRequired`, and `qualification`:

```
independent: true, datasetHash, truePositives, positives, falsePositives, negatives
```

Qualification uses two-sided 95% Wilson intervals with `z=1.959963984540054`.
For count `k` out of `n`, `p=k/n`, the bounds are
`(p+z²/(2n) ± z√(p(1−p)/n+z²/(4n²))) / (1+z²/n)`.
The recall lower bound must be at least .95 and false-positive upper bound at most
.05. These are explicit normative acceptance limits for a high-quality validation
method, not measured project confidence. With no misses/false positives, at least
73 positive and 73 negative independent examples meet the bounds. Tiny perfect
benchmarks fail. The intervals are per qualification dataset; they do not give
simultaneous 95% confidence across domains or establish unseen-threat recall.
Synthetic regressions in this repository cannot qualify a production verifier.

An `analysis` assertion may provide `checks:[{name,status,version,ruleVersion,
evidenceHash}]` for a missing independently executed check, such as host controls.
`status:'not_applicable'` additionally requires `absenceVerified:true` and a
nonempty evidence-backed reason. It can explain an unsupported/unexecuted check,
but cannot erase failed or partial execution, or contradict completed execution.
This does not let a project exclude inconvenient domains. Each assertion is
domain-bound, requires an authorized signer, and still needs scope prerequisites.

Invalid/expired evidence is recorded with reasons and confers no credit. Any
rejected envelope or unresolved requested non-advisory check also caps the score
at 99. LLM results cannot create gates or earn assurance credit. Absence of their
optional advice does not masquerade as missing deterministic evidence.

### Exact explanations, coverage and limitations

The ledger records `100/48` or zero for every obligation, its prerequisites,
evidence class, references, and contradicting risk groups. Let `G=max(0,B-C)` and
`R=min(B,C)-floor(min(B,C))`. Then `score=B-G-R` exactly, with all terms retained.
Risk gates are nonadditive; do not sum every listed ceiling as a deduction.
Only binding minimum gates constrain the result. Rejected evidence and incomplete
requested checks have separately named administrative gates.

Scan coverage is `floor(100 × completed mandatory domain-check obligations /
required obligations)`. Evidence strength is `floor(100 × domains with credited
qualified validation / 12)`. Neither is statistical assessment confidence;
`assessmentConfidencePercent` remains `null`. A report's ordinary execution
status still describes the checks the caller requested, separately from the fixed
assurance profile. All three dimensions must remain visible.

[The generated sensitivity study](../data/scoring/sensitivity-v2.json) records 34
scenarios, including confidence/severity sweeps, missing coverage, several high
issues, many low issues, MCP permissions, prompt injection, malicious skill
behavior, duplicate volume, and tiny/large repositories. Critical demonstrated
behavior limits full assurance to 25; clean scans without controls score 50;
fully evidenced synthetic cases reach 100. Same-domain alert volume can leave
the score unchanged, and sparse evidence can dominate the risk ceiling. These
are intentional limitations of a noncompensatory assurance rubric, not hidden
claims that risks are equivalent. New findings remain visible independently.
Dropping one required check can withhold three successive obligations (analysis,
controls, validation). Small changes at gate thresholds are discontinuous by
design; interpretation is ordinal, not linear expected loss.

### Independent calibration evaluation

Run `node scripts/evaluate-assurance.mjs holdout.json result.json` on a version-1
dataset with `methodologyHash`, `frozenAt`, explicit `endpoint`, `population`,
`selection`, `trainingGroups`, and `records`. Each record contains a unique
`artifactHash`, independent repository/family `group`, `score`, boolean
`materialIssue`, `independentlyAudited:true`, `assessedAt`, and `auditedAt`.
Holdout assessments must follow the methodology freeze and independent audits
must follow assessment. Duplicate artifacts, related groups, training overlap
and invalid dates are rejected. Selection representativeness and undisclosed
family relationships still require independent review.

The evaluator reports sampled issue fractions and Wilson intervals per band,
empty bands as null, and issue-ranking AUC (lower assurance should rank issues
higher). It never calls these breach probabilities. An optional separately frozen
`predictorHash` plus explicit `predictedRisk` on **every** record enables Brier
score `mean((p−y)²)` and ten-bin ECE `Σ(n_b/n)|mean(p_b)−mean(y_b)|`.
No model is fitted on holdout data; assurance/100 is never used as a probability.
Release calibration requires a reviewed representative dataset, sufficient
independent outcomes across bands and populations, prespecified acceptance
criteria, time/group holdout evaluation and uncertainty review. That evidence does
not exist yet, so all production reports remain explicitly uncalibrated.

## Validation recorded for this redesign

The final verification run passed 557 JavaScript tests (one existing skip),
89 core Python tests including a real local OPA authorization integration,
27 sandbox observer tests and four Rego tests. Fifty-three focused scoring and
evaluation tests cover the numerical model, trust boundary and reporting rules.
The 34-scenario sensitivity study and all 31 security regression probes passed.
The dashboard production build passed. A real local browser smoke test verified
authentication, worker-produced scoring, the evidence ledger, exports already
covered by API tests, and desktop/mobile layout without horizontal overflow.
No hostile workload or hosted-isolation validation was run for this scoring change.
These results establish implementation behavior, not empirical security accuracy.

## Primary references

- [NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final): risk assessment, likelihood, impact and uncertainty.
- [FIRST CVSS 4.0](https://www.first.org/cvss/v4.0/specification-document): vulnerability severity and environmental/threat context.
- [FIRST EPSS guidance](https://www.first.org/epss/using-epss): prediction scope and probability interpretation.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): evidence of exploitation in the wild.
- [MITRE CWE](https://cwe.mitre.org/): weakness taxonomy.
- [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/): agent threat coverage, not category weights.
