# Validation record — AgentGuard 0.1.0

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

## Reflection, class-handler and report-contract follow-up — 12 September 2026

The current follow-up adds bounded literal reflection and aliases, local bound
class-method composition tracing, distinct source/overall coverage fields, and
adversarial GPT transport checks. Its end-to-end reproductions are in
[`reports/reflection-followup/summary.json`](../reports/reflection-followup/summary.json).
The exact JavaScript environment-copy/POST example now scores **60 / High**,
records environment and network capabilities, and retains the literal endpoint.
The fixture source is inspected as text and never executed. No live provider or
advisory request is made by these checks.

**Docker is now validated on the recorded local platform.** The real ten-fixture
smoke run passed on Docker Desktop / WSL2 Linux amd64, including actual privilege
separation, seccomp, protected observer files, late credential detection and
container cleanup. [The runtime record](RUNTIME_VALIDATION.md) contains the image
identity, host details and per-fixture results. The earlier unavailable/preflight
records below remain historical. This is a specific platform/workload result;
native Linux, ARM64, remote CI, installed-dependency support and an independent
hostile-malware audit are not established by it.

The nine runtime/image/test/workflow source hashes recorded with that run still
match this follow-up (`reports/reflection-followup/runtime-source-check.json`).
This follow-up did not change the sandbox or rerun the live Docker workload.

Static and composition tests establish the named regression cases. The GPT tests
intercept serialized requests and supply controlled responses; they establish
application invariants, not live-model prompt-injection resistance or detection
accuracy. The independent real-world evaluation gap remains open.

Verification on Windows x64 / Node.js v24.11.0:

| Check | Result |
| --- | --- |
| Full Node suite | 384 tests: **383 passed, 0 failed, 1 skipped** for Windows file-symlink privileges. `reports/reflection-followup/node-tests.log`. |
| Added regressions | 14 reflection, 38 class binding, 7 adversarial GPT and 2 coverage-contract tests. Includes computed parameters, replaced bind, constructor continuation and inherited-setter controls found by independent code review. |
| End-to-end report exports | Four isolated static scans passed assertions and saved JSON, HTML, text and SARIF under `reports/reflection-followup/`. |
| Running application | Normal background restart succeeded. Session-authenticated local HTTP scan confirmed schema 1.1, source labels and an Unassessed pinned implementation reference; GPT/advisories/runtime were off and the test job was removed. `reports/reflection-followup/live-check.json`. |
| Existing synthetic evaluation | Unchanged: 190/200 usable, 10 partial, TP90/TN100/FP0/FN0 conditional on usable inputs. `reports/reflection-followup/synthetic.json`. |
| Existing real-world case study | Unchanged: 0/2 usable, 2 partial, two unmatched known-vulnerable expectations; conditional accuracy/precision/recall undefined. `reports/reflection-followup/real-world.json`. |

## Earlier hardening release — 11 September 2026

The following measurements describe that earlier revision. Windows x64,
Node.js v24.11.0: **283 Node tests; 282 passed, zero failed, one skipped**.
The existing skip requires Windows file-symlink privileges. All eight supervisor
lifecycle tests passed. The Python observer suite passed **13 tests** with mocked
execution. Use `npm test` and `python -B -m unittest discover -s sandbox -p test_monitor.py`.

The new tests reproduce multiline/escaped configuration secret disclosure,
JavaScript string/regex comment-marker bypasses, excluded declared executable
entries, wrapped Markdown/Unicode prompt instructions, and expensive long-line
processing. Mocked AI request tests cover both passes, source and metadata
withholding, zero-request privacy gates and worker handoff. No live GPT request
was made for this release. Additional checks exercise exact lock inventories,
advisory opt-in/failure, analyst policies, helper propagation, incomplete reporting
and hard static worker deadlines.

`reports/long-line-hardening.json` contains three repeated local timing probes
per size with one warmup. Median 32,000-byte scan time was **2.11 ms** and 1 MiB
was **3.37 ms**. Above 4,096 characters per line, the scanner inspects only the
bounded prefix and reports incomplete/Unassessed. These timings must not be
presented as complete analysis of the larger lines.

A real OSV integration check of the public package `lodash@4.17.20` completed
with one exact version checked and five returned advisories; source code,
credentials and private package names were not sent. Its timestamp, source,
coverage and results are in `reports/advisory-live-check.json`. Advisory results
can change over time and do not prove exploitability.

Current evaluation results are separate:

| Dataset | Completed / selected | Result |
| --- | ---: | --- |
| Synthetic screening | 190 / 200 | 90 TP, 100 TN, 0 FP/FN; 10 missing-lock inventory exclusions |
| Synthetic family test split | 70 / 70 | 40 TP, 30 TN, 0 FP/FN |
| Composition v2 | 48 / 48 | 30 TP, 18 TN, 0 FP/FN |
| Pinned real-source case study | 0 / 2 | Two partial scans; two known-vulnerable advisory expectations unmatched; accuracy rates undefined |

Reports are `evaluation-hardened.json`, `evaluation-hardened-test.json`,
`composition-benchmark-v2.json` and `real-world-baseline.json` in `reports/`.
The real case study covers one correlated upstream project family, selected files
and two advisories. An independent human-reviewed, representative holdout remains
future research. Synthetic 100% accuracy is conditional on completed fixtures;
it is not general scanning accuracy.

Observer v2 separates target identity/capabilities and trace storage from the
trusted observer. **Docker was unavailable at that revision.** The explicit
`node sandbox/smoke.mjs --run-docker` run failed at preflight and executed no
target. The implementation, 17 Node lifecycle tests and 13 Python tests do not
establish live kernel tracing or tamper resistance. Rebuild the scanner-owned
v2 image and run the integration assertions on a Docker Linux host before use.

The normal background launcher cooperatively restarted the live application
successfully. At `2026-09-11T15:08:15.275Z`, HTTP checks verified the updated
advisory form and report sections, wrapped-instruction detection, multiline secret
redaction, and a long-line **Unassessed** result on `127.0.0.1:43188`.
`reports/live-hardening-check.json` records those checks. GPT and OSV were off for
all local HTTP probes, and verification jobs were removed. Source-level checks
also passed for client control IDs, report JSON round trips, CSS tokens and
screen/print contrast. No browser interaction or visual audit was performed.

## Historical record

Original prototype validated on 6 September 2026 (Asia/Kolkata), Windows x64, Node.js v24.19.0. The web application was subsequently validated on 8 September 2026, Windows x64, Node.js v24.11.0.

## Automated checks

- **Latest Node suite:** 175 tests; 174 passed, 0 failed, 1 skipped (10 September 2026, Asia/Kolkata). Run `node --test test/*.test.js` from the project folder. The original prototype run had 58 tests.
- **Python observer suite:** 7 tests passed with mocked processes. Run `python -B -m unittest discover -s sandbox -p test_monitor.py` on a machine with Python 3.
- The skipped Node test needs permission to create a file symbolic link, which this Windows session does not have. Directory junction rejection and hard-link-safe report replacement were tested successfully.
- Static regression cases cover contextual capabilities, nested MCP permissions, JSONC, skill frontmatter, credential references, redaction, injection, Unicode and NUL obfuscation, dependency manifests, file limits, malformed input, junctions and hard links.
- Acquisition checks cover URL restrictions, bounded mocked HTTPS downloads, tar checksums, path traversal, links, and temporary-directory cleanup.
- Reporting checks cover hostile HTML and embedded JSON, SARIF locations, scoring, output-path links, and atomic replacement. CLI checks exercise machine-readable output, saved reports, explicit dynamic entry requirements, error handling and risk-threshold exit codes.
- Runtime checks cover restrictive Docker arguments, staged source limits, preflight failure, mocked process lifecycle, trace parsing, output validation, environment-key hooks, timeouts and cleanup failures.

## Report interface

Opened the generated Critical example in the browser and visually inspected the report. Verified search by rule ID, severity filtering, the no-matches state and the runtime tab. The interface correctly displayed runtime analysis as **not run**. No browser warning/error logs were observed during these interactions. Browser resizing and a full accessibility audit were not performed.

Included demonstration results:

| Example | Score | Classification |
| --- | ---: | --- |
| Benign document helper | 0 | Low |
| Suspicious overpermissions | 60 | High |
| Malicious instruction patterns | 100 | Critical |

## Measured static evaluation

Decision threshold: score **30 or greater** is a positive detection. Suspicious and malicious-pattern labels are positives. Benign labels are negatives.

| Metric | All fixtures | Family-held-out test fixtures |
| --- | ---: | ---: |
| Samples | 200 | 70 |
| Independent template families | 20 | 7 |
| True positives | 100 | 40 |
| True negatives | 100 | 30 |
| False positives | 0 | 0 |
| False negatives | 0 | 0 |
| Accuracy | 100% | 100% |
| Precision | 100% | 100% |
| Recall | 100% | 100% |
| F1 | 1.00 | 1.00 |
| False-positive rate | 0% | 0% |
| False-negative rate | 0% | 0% |
| Mean scan time | 2.227 ms | 2.572 ms |
| Excluded/error samples | 0 | 0 |

Raw measurements, per-sample scores and timings are in `reports/evaluation.json` and `reports/evaluation-test.json`. Timings are single local runs over tiny fixtures without repeated-trial or warmup correction.

**Interpretation:** This is a synthetic regression benchmark, not measured real-world detection accuracy. The 200 fixtures are cosmetic variants from 20 hand-designed families; scanner rules and fixture concepts were developed together. Family-held-out splitting prevents identical family variants crossing train/test, but does not establish independent evaluation. A production or academic efficacy claim needs separately curated real repositories, commit-pinned provenance, reviewed labels, more benign complexity and external held-out testing. No real malware was executed.

## Unverified paths and limits

- **The real Docker build and smoke suite passed locally on 12 September 2026.** Docker Desktop 4.90.0 and Engine 29.7.2 ran Linux amd64 containers on a WSL2 backend. The explicit command is `node sandbox/smoke.mjs --run-docker`; it fails when Docker or an assertion is unavailable. See the [smoke output](../reports/runtime-validation-desktop/smoke.txt) and [runtime validation record](RUNTIME_VALIDATION.md) for the platform and immutable image evidence. Remote CI and other platform combinations remain unverified.
- Mocked lifecycle tests and synthetic traces are supplemented by the real smoke assertions for target identity, capabilities, active seccomp, observer protection, trace availability, and detached-child cleanup. The live run also detected credential access after 30,000 trace lines. A JSON-RPC fixture with a vendored helper completed; a fixture requiring excluded `node_modules` failed as expected. These checks exercise selected workloads and controls, not comprehensive sandbox escape resistance or ordinary installed MCP package compatibility.
- **No static-plus-dynamic detection improvement is claimed.** The evaluator supports paired comparison, but the synthetic dataset deliberately contains no authorized runtime workloads.
- A live GitHub download and web scan were verified on 8 September 2026, as recorded below. Bounded mocked responses also exercise acquisition failures and unsafe archives. Local scanning and example report generation were exercised end to end.
- Dependency checks use local declarations and heuristics, without a live vulnerability or reputation service. Native data-flow analysis and comprehensive adversarial detection are outside this prototype.

The deliverable remains an experimental local research prototype. Its real Docker integration has passed on the recorded Windows Docker Desktop/Linux amd64 combination; this does not certify installation safety or validate other deployment environments.

## Frontend refresh

The earlier interface followed the supplied visual references with a charcoal/orange palette, dotted margins, thin framed sections, horizontal pill navigation, a circular score display and an orange installation-guidance band. All three bundled HTML examples were regenerated from their original JSON findings. Informational findings now appear in the severity legend, and the expand/collapse control stays synchronized with manual disclosure changes. Responsive styles, keyboard navigation, readable severity colors and a light print layout were included. The Apple-inspired redesign recorded below supersedes this appearance.

All six reporting and CLI checks passed after this change, covering hostile-content escaping, embedded JSON, inline-script syntax, SARIF, saved reports and machine-readable output. The browser interaction results recorded above refer to the original interface; no additional browser interaction or visual audit was performed for this refresh. Scanner behavior and the recorded evaluation results are unchanged.

The subsequent font update embeds the user-supplied FT Kunst Grotesk trial Regular, Medium and Bold OpenType files in every HTML report. All seven reporting and CLI checks passed, including a new check that decodes the embedded font data, compares it byte-for-byte with the supplied assets and confirms the content security policy allows only embedded font resources. OpenType names and weight metadata were inspected before integration. Browser rendering was not separately audited for this font update.

## Web application — 8 September 2026

The local web application now accepts GitHub repository URLs, text-file uploads,
and pasted skill/configuration content. Its JSON API uses private cookie sessions
and CSRF tokens, bounded background workers, deadlines, temporary-file cleanup,
and one-hour in-memory report retention. These are local application boundaries;
the service is not exposed as a public hosted scanner.

All 81 Node tests completed: 80 passed and the existing Windows file-symlink
privilege test was skipped. New cases cover input allowlists, UTF-8 byte limits,
real upload/paste scans, private report ownership, cancellation, queue capacity,
timeouts, temporary-source deletion, report downloads, session expiry, and an
upload that finishes after session expiry. HTTP tests also exercise Host, Origin,
CSRF, media-type, and content-size rejection. Client JavaScript syntax was checked
and a revision guard prevents old history polls from undoing successful mutations.

A separate live integration check submitted
`https://github.com/modelcontextprotocol/quickstart-resources` through the HTTP API
at 2026-09-08T13:34:48.770Z. The scan completed with 62 files scanned, 14 findings,
a heuristic score of 20, complete static coverage, and 6252.35 ms scan duration.
Its HTML report rendered through the report endpoint with embedded fonts and
navigation back to the scanner. Runtime analysis was not requested. This is an
integration check, not an independent accuracy evaluation or safety judgment of
that repository; a later repository revision may yield different results.

The scan page returned HTTP 200 and was opened in the app. No browser interaction,
responsive screenshot, or full accessibility audit was performed for this web
release. The CLI's Docker integration remains subject to the earlier limitations.

## Apple-inspired redesign — 8 September 2026

At this stage, the scan workspace and generated reports used a shared light design
system with opaque content cards, a translucent navigation bar, segmented
controls, restrained blue accents, and the supplied FT Kunst Grotesk faces.
Semantic risk colors remain separate from interface accents. The score display
uses a single severity-colored ring with clearly separated score and denominator.
Responsive rules cover narrow screens, report actions can wrap, keyboard focus
is visible, and motion/transparency preferences have fallback styles.

The complete Node suite passed again: 80 passed, zero failed, and the existing
Windows file-symlink test was skipped. These checks cover scan/API behavior,
report generation, escaping, exports, and embedded font integrity. Code review
covered responsive CSS and retained client hooks. No browser interaction,
screenshot, or complete accessibility audit was performed for this redesign.

## Dark mode

The approved dark concept is now applied to the scanner and reports. Charcoal
surfaces, soft white text, lighter blue links, and blue action buttons use shared
theme tokens. Fields, segmented controls, progress states, history, API examples,
findings, and empty states all use the dark palette. The supplied FT Kunst
Grotesk fonts and existing layouts remain in place. Report printing switches to
light surfaces and darker severity colors using semantic CSS variables.

All 81 Node tests completed again: 80 passed, zero failed, and the existing Windows
file-symlink test was skipped. Source and HTTP checks verified the served dark
theme, preserved control references, defined style tokens, and unchanged JSON
data in all three regenerated example reports. Calculated contrast was at least
4.7:1 for the checked button text and at least 5.07:1 for the checked interface
text on its relevant dark surfaces. Printed severity colors passed 4.5:1 against
white. These are source-based contrast checks, not a complete accessibility or
browser-rendering audit.

## Public repository download failure — 8 September 2026

The reported failure for `https://github.com/cathrynlavery/diagram-design` was
reproduced as a denied outbound connection (`fetch` caused by `connect EACCES`).
After granting network access, the same repository downloaded and extracted
successfully without changing its URL, reference, or archive restrictions.
The former generic worker error had incorrectly suggested checking repository
visibility for this environment failure.

Acquisition now carries structured diagnostic codes through the worker and job
manager. Fixed public messages distinguish transport failures, GitHub status
errors, size limits, and archive validation failures. Filesystem permission
denials remain distinct from network denials. Error response bodies are cancelled,
and temporary extraction cleanup remains in place. Tests exercise nested
AggregateError connection denial through the real worker, error-code allowlists,
private diagnostic redaction, HTTP statuses, interrupted streams, and unsafe
archive cleanup. The full suite completed with 91 passed, zero failed, and one
existing Windows file-symlink skip (92 total).

The restarted application at `http://127.0.0.1:43188` then accepted the exact
repository through its session-authenticated scan API. Verification at
2026-09-08T17:41:57.264Z completed in 5868.88 ms with 321 text files scanned,
87 files excluded/skipped, 34 findings, and complete in-scope static coverage.
The heuristic score was 100; this integration check does not validate those
findings or establish malicious intent. Runtime analysis was not run. JSON and
standalone HTML outputs are saved as `reports/diagram-design-report.*`.

## Larger repository support — 8 September 2026

GitHub acquisition now allows 100 MiB compressed, 512 MiB expanded and 25,000
archive entries. Download/decompression writes a bounded temporary TAR file;
validated file ranges are then copied to the extraction directory as streams.
Both compressed and expanded byte limits apply to actual streamed bytes, with
response cancellation and temporary-file cleanup on failure. The web job budget
is five minutes, with 256 MiB of old-generation heap per worker and up to 5,000
text files / 32 MiB of text analyzed. The acquisition deadline is three minutes.
The page and session API expose the increased repository limits.

The complete Node suite passed with 97 passed, zero failed and the existing
Windows file-symlink test skipped (98 total). New tests download and extract real
inert archives larger than the former 20 MiB compressed and 64 MiB expanded
limits, verify extracted file hashes, and check cleanup. Streamed responses
without Content-Length stop at the new 100 MiB cap. Repeated gzip members verify
the 512 MiB expansion cap without a large in-memory fixture. Workspace-creation
failure cancels the unused response while retaining the filesystem error code.

The restarted local application advertised the new limits through its live
session API, including a 300-second scan deadline. A live scan of
`https://github.com/cathrynlavery/diagram-design` completed at
2026-09-08T18:00:46.996Z in 4434.48 ms, scanning 321 text files with 87 excluded or
skipped files and complete in-scope static coverage. This verifies GitHub and
report integration; the larger archive boundaries were verified with controlled
fixtures. No browser interaction or new detection-accuracy claim is made.

## Cloudflare-inspired style restored — 8 September 2026

The user-requested charcoal/orange direction replaces the Apple-inspired styling
on both the scanner and reports. Dotted gutters, thin connected frames, corner
markers, outlined pill navigation and orange controls restore the reference's
visual motifs. FT Kunst Grotesk, semantic risk colors and the separated score and
denominator remain. Source review addressed narrow-screen tab and score wrapping;
print styles remove decorative dots and markers.

All 14 relevant report, CLI and web-server tests passed. Source and live HTTP
checks verified client control references, the orange stylesheet, embedded fonts,
style tokens, report JSON preservation, and the displayed 100 MiB download limit.
Calculated text contrast was at least 5.48:1 across the checked dark surfaces;
primary button text was 6.30:1. Checked printed severity colors passed 4.5:1.
These checks do not constitute browser rendering or a full accessibility audit.
All four saved HTML assessments were regenerated with the restored theme.

After restart, the public diagram-design repository scan completed again at
2026-09-08T18:12:43.453Z in 4008.59 ms with 321 files scanned and complete in-scope
static coverage. Repository limits, scan behavior, API ownership and report
privacy were not changed by the frontend restoration.

## Static precision and opt-in AI Review — 9 September 2026

Eight paired static regression cases distinguish literal credentials from parser
variables and CI secret references, named environment reads from bulk access,
protective instructions from hostile clauses, XML namespace identifiers from
outbound HTTP calls, and diagram descriptions from operational database intent.
Malicious-pattern counterparts remain detectable. Scoring version 1.1 preserves
static weights while preventing double-counted GPT corroboration at one
unambiguous, compatible static source location; six new scoring cases exercise
that boundary, including ambiguous matches and separate issues.

The optional Responses integration is off by default for each scan. Seventeen
provider tests cover two-pass structured review, redaction, fabricated evidence,
duplicate identifiers, disagreement, refused or incomplete output, bounded source
selection and responses, timeouts, cancellation and safe provider failures.
Integration tests exercise the real worker with a mocked provider, per-request
opt-in, unavailable configuration, private local setup, output privacy and
retained static results. Report checks include hostile GPT content and incomplete
review states. The complete Node suite passed with 141 passed, zero failed and
one existing Windows file-symlink skip (142 total).

**No live OpenAI request was made: no API key was configured.** Mocked responses
validate integration behavior, not model quality, account access, billing or
real-world detection accuracy. AI Review and source coverage remain explicitly
reported, and a second same-model pass does not prove exploitability. Docker was
not newly validated by this upgrade.

The existing synthetic dataset was re-evaluated with static scanning only.
`reports/evaluation-current.json` records 200 fixtures from 20 families with
100 true positives, 100 true negatives and no false positives or negatives;
mean scan time was 2.812 ms. `reports/evaluation-current-test.json` records the
70-fixture, seven-family test split with 40 true positives, 30 true negatives,
no errors and mean scan time 3.151 ms. These are controlled regression results,
subject to the limitations above, and do not establish perfect scanning.

The live application scanned `https://github.com/cathrynlavery/diagram-design`
again at 2026-09-08T18:41:10.273Z (9 September local time). It completed in
3633.18 ms with 321 text files scanned, 87 excluded/skipped files and complete
in-scope static coverage. After the context fixes, it reported eight findings
and a heuristic score of 60 (High), compared with 34 findings and a score of 100
in the earlier run. This repository has no independent security label here:
the change demonstrates different rule behavior, not a measured accuracy gain
or a benign verdict. No GPT or runtime analysis was requested for this check.
The latest JSON and HTML outputs are saved as `reports/diagram-design-report.*`.

Source and live HTTP checks passed for the preserved charcoal/orange theme,
client control references, report data, embedded fonts and defined style tokens.
Checked text contrast remains at least 5.48:1, with primary button text at 6.30:1.
No browser interaction, visual rendering or full accessibility audit was performed
for this engine upgrade.

## AI provider routing and diagnostics — 10 September 2026

The reported generic GPT failure was traced to an OpenRouter key stored in the
earlier OpenAI-only configuration. A live request using an inert synthetic sample
received HTTP 401 (`invalid_api_key`) from the direct OpenAI endpoint. Provider
selection now detects supported OpenRouter keys, including the existing local
file format, and sends them only to OpenRouter's fixed Responses endpoint.
Direct OpenAI keys remain on OpenAI's endpoint. Both configured environment keys,
mismatched key types and unsupported model/provider overrides are rejected.

OpenRouter uses the `openai/` model namespace, pins downstream routing to OpenAI,
disables fallback, requires parameter support and requests `data_collection: deny`.
The public model catalog listed `openai/gpt-6-astra` with reasoning and structured
output support when checked. This is not proof of account-specific access or a
successful generation. The source-disclosure text now identifies the configured
provider, and GPT remains off until explicitly selected for each scan.

Provider errors have stable allowlisted codes with fixed next-step messages.
Authentication, payment/quota, model access, rate limits, network problems,
invalid requests and incomplete responses are distinguished. Error bodies are
bounded by the existing response-size and time limits; raw provider text, keys
and request identifiers are not displayed in diagnostics. The original static
findings and report remain available after a GPT failure.

The full Node suite completed with 174 passed, zero failed and the existing
Windows file-symlink skip (175 total). New mocked tests exercise two-pass
OpenRouter requests, credential-domain separation, fixed downstream routing,
disabled fallback, local setup compatibility, strict per-scan consent, payment
failures, hostile diagnostic text and error-stream cancellation. These checks
do not measure GPT detection accuracy.

The restarted application's real scan API was verified at
2026-09-10T03:40:58.686Z using an inert title-formatting skill. The page
returned HTTP 200; the scan produced its static report with complete static
coverage in 765.11 ms. OpenRouter rejected the GPT request with HTTP 402 and the
app correctly reported `aiErrorCode: billing` with an actionable explanation in
the result and HTML report. The request returned no generation token usage.
**Successful live AI Review remains unverified because the account needs
sufficient credits or budget for the request.** No real repository source was
sent during this diagnostic, and no funds or account settings were changed.

## Cross-tool composition and Windows recovery — 10 September 2026

Outcome 6a is implemented as a separate server-level graph and declaration
check. The example `examples/cross-tool-composition` produces one medium
`CROSS_TOOL_DATA_EGRESS` finding, with a heuristic score of 12. Its two tools
expose filesystem reading and outbound transmission; no prompt-injection or
existing purpose-profile mismatch rule is needed to identify this case. The
report records a potential path, not a proven exfiltration event.

The dedicated result in `reports/composition-benchmark.json` covers 48 synthetic
cases from 16 correlated families: TP 24, TN 24, FP 0, FN 0, with no exclusions.
Accuracy, precision, recall and F1 are 1.0, and both error rates are 0 on these
fixtures. Mean measured scan time was 3.049 ms. All cases are regression tests;
there is no independent holdout. These results do not establish real-world
accuracy or a lower false-positive rate than semantic purpose matching.

The original 200-case screening benchmark was also rerun. The separate
`reports/evaluation-with-composition.json` records TP 100, TN 100, FP 0, FN 0,
no exclusions, and mean scan time 4.689 ms. Its original binary risk-threshold
metric remains distinct from the composition finding-presence metric.

The authoritative suite (`npm test`, scoped to `test/*.test.js`) passed with
218 passed, zero failed and one existing Windows file-symlink skip, 219 total.
Checks cover server boundaries, distinct tools, declarations and negation,
source comments and strings, named handlers, import aliases, Python decorators,
scoped API shadowing, nested-scope omissions, variable-bearing GET requests,
environment writes, evidence redaction, partial coverage, report escaping,
SARIF related locations and benchmark validation. Target source was never
executed, dependencies were not installed, and GPT was not requested.

At 2026-09-10T17:28:16.839Z the running application returned HTTP 200 and
completed an inert skill scan in 25.32 ms. HTML and SARIF included the separate
composition result; a skill without server source correctly reported
`not_applicable`. Positive server detection was verified separately through
scanner integration tests and the composition benchmark. This was an HTTP
check, without browser interaction or visual rendering.

The Windows background supervisor passed eight lifecycle tests, including
crash and unresponsive-child recovery, duplicate starts, shutdown ownership,
restricted account lookup and private logs. The current Startup shortcut and
healthy running instance were verified. Windows denied an attempted child
restart from this coding session; the existing instance was left running.
Use `Restart AgentGuard.cmd` from the normal Windows session to refresh cached
report rendering after this update. Actual Windows sign-in execution was not
tested. See `docs/WINDOWS_STARTUP.md` for the operating constraints and controls.
