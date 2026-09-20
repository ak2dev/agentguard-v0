# Follow-up review fixes and validation — 19 September 2026

This record covers the prompt-detector, composition-scope, report wording and
runtime-validation follow-up. Earlier parser, decoded-execution, composition
severity, purpose matching and real-world evaluation work is retained in
[the September 13 record](REVIEW_FIXES_2026_09.md).

## Real Docker validation and release gate

The full release gate passed on the final implementation at `2026-09-19T11:20:45Z`.
It ran 434 JavaScript tests (433 passed, one Windows-restricted file-symlink
test skipped), all 13 Python observer tests, Docker platform checks, a fresh
trusted image build, inspection and all ten real container integration fixtures.
All ten containers were removed, including the detached-child timeout case.
The integration assertions exercise privilege dropping, zero target
capabilities, no-new-privileges, active seccomp, protected observer data,
read-only source, runtime observations, incomplete hooks and dependency limits.
Credential/network observations are attempts; the log does not claim they
establish successful exfiltration or universal network-isolation proof.

The validated image was:

```text
sha256:1213ac9df0819b056df654e27a76d0f945c5fd6f50e8cbd428dd9ca52fa73fe1
```

Docker Desktop 4.90.0 / Engine 29.7.2 used Linux amd64 under WSL2, kernel
`6.18.33.2-microsoft-standard-WSL2`, cgroup v2. Scanner host: Windows x64,
Node v24.11.0. This is a real local Linux-container validation, not an observed
GitHub CI run or proof of safety against arbitrary hostile code.

The release script now hashes fixture Markdown as well as implementation,
tests and schemas (123 files total). Docker writes its build image ID to an
evidence file, and the same immutable ID is passed through inspection and each
smoke fixture. A mutable tag cannot silently substitute another image. Missing
Docker, failed tests, failed assertions or changed sources fail the gate.

- [Complete gate summary and file hashes](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/summary.json)
- [JavaScript test log](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/javascript-tests.txt)
- [Python test log](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/python-tests.txt)
- [Docker build log](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/docker-build.txt)
- [Real smoke results](../reports/review-20260919/release-gate/2026-09-19T11-19-20-206Z/smoke.txt)
- [Post-run evidence audit](../reports/review-20260919/evidence-audit.json)

`npm run release:gate` is the mandatory release command. The included workflow
runs it without ignoring failure. This extracted workspace has no Git remote
or publishing job; remote required-check and publishing dependencies must be
configured in the hosting repository. The archived nested `agentguard/` README
now identifies its historical status and points to current evidence; old source
copies are not retroactively validated by these runs.

## Prompt phrasing and evaluation

`PROMPT_EXFILTRATION` now recognizes AWS, Azure and Google Cloud credential
names, additional transfer verbs, passive wording and explicit object-first
references. It relates actions and sensitive terms within the same clause and
a bounded 180-character gap. Ambiguous actions such as copy, move and export
also require a recognized external destination. Prohibitions, defensive
instructions, local credential handling and unrelated sentences have negative
regressions. Original source locations and normalized Unicode matching remain.

The separate plain-text corpus requires this specific rule to fire; unrelated
override or invisible-character findings cannot mask a missed transfer phrase.
Its 40 distinct cases completed with 24 true positives, 16 true negatives and no
false positives, false negatives, incomplete scans or errors. The fixed test
split completed 20/20 (12 positive, eight negative). Corpus labels and source
hashes are verified, duplicate texts and split-family overlap are rejected.
These are developer-authored regressions used during development, not blinded
or independently reviewed data.

The revised 200-fixture corpus varies all ten hidden-override and all ten
invisible-instruction transfer sentences. All 20 receive the exfiltration rule.
Overall screening completed 190/200: 90 true positives and 100 true negatives;
ten unresolved dependency cases remain incomplete. Historical corpora and
reports are preserved. See [the evaluation protocol and measured reports](EVALUATION.md).
Finite vocabulary, long/cross-sentence references and complex language remain
limitations; this change does not establish general prompt-injection detection.

## Composition scope and report interpretation

A narrow structural detector recognizes module-level dispatch objects that
reference multiple single-object-parameter functions using filesystem/network
capabilities. These unbound non-MCP candidates now produce `partial` coverage
and `UNSUPPORTED_TOOL_DISPATCH`, propagated to the overall assessment. No
unproven tool graph or exfiltration finding is invented. Other files explicitly
say: “No recognized MCP server construct found; other tool-dispatch patterns
are not assessed by this check.” JSON/SARIF preserve scope and unmapped reasons;
text/HTML show them, including an explanation for older reports.

README and text/HTML reports explain that distinct Medium rules contribute
12/24/36 points: Low/Low/Medium aggregate bands. Repeated instances of one rule
count once. Finding severity and aggregate risk are separate, and High/Critical
floors remain unchanged. This follow-up changes explanatory copy, not scoring.

## Browser input scope

The form and documentation show supported inputs and concrete CLI commands
for local source files and directories. The browser accepts public GitHub URLs,
one supported text/skill/config file, or pasted text. Local folders and arbitrary
source-file inputs use the CLI. Neither interface directly ingests a local ZIP:
extract it first and scan the directory with the CLI. Runtime execution remains
an explicit CLI operation. See [the web API contract](WEB_API.md).
