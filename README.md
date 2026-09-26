# AgentGuard

**Core application:** The repository now also includes a Python/FastAPI shared
core, React dashboard, durable static and sandbox job queues, immutable scan
history, policies, approvals, and a separate OPA-backed runtime gateway.
[Run the application and review its architecture, integrations and deployment limits](docs/CORE_APPLICATION.md).
The existing Node CLI and local scanner below remain available.

**Offline threat database:** Core scans now use a versioned OSV npm/PyPI snapshot
with CISA exploited-vulnerability enrichment. Run **Update Threat Database.cmd**
to refresh, then **Start AgentGuard Core.cmd** to open the dashboard.
[Sources, verified snapshot, matching scope and refresh instructions](docs/THREAT_DATABASE.md).

**New ecosystem capabilities:** Combine external scanner reports, inspect skills,
MCP tools, source and locked packages in one explainable graph, compare risk across
versions, review least privilege and potential cross-skill interactions, and run
bounded MCP discovery inside the restricted sandbox.
[Usage, supported formats and limits](docs/ECOSYSTEM_CAPABILITIES.md).

**A research prototype for static security screening of AI agent skills and MCP servers, with optional experimental Docker runtime analysis.**

**SKILL.md coverage is limited:** Document bodies receive materially narrower
analysis than parsed JavaScript/TypeScript or Python source. They now receive
credential-path, credential-environment, bulk-environment and execution-indicator
checks as well as prompt-wording checks, including text inside comments and code
fences. These remain bounded patterns, not semantic interpretation of prose or
data-flow analysis of embedded code. Unfamiliar paraphrases and indirect
references can still pass unmatched. Every report with documents explicitly
shows the checks applied and the analyses not performed, even with zero findings.
Recognized dynamic, encoded or remote execution instructions make coverage
incomplete. [Document scope and regression results](docs/STATIC_HARDENING.md#document-body-instructions).

**Scoring v2:** Higher is better. Security assurance is the fraction of a fixed
evidence case that is supported, constrained by unresolved-risk gates. Missing
evidence withholds credit. Finding severity is shown separately. Neither low
nor high assurance certifies safety. The scanner cannot rule out dynamic code, unfamiliar prompt wording,
uninspected dependencies or compiled behavior. The current runtime defaults to
gVisor and refuses execution when it is unavailable. Both gVisor and disposable-VM
profiles passed real Linux CI validation for commit `f8d2b93`; this does not
establish isolation on every deployment host. [Runtime evidence](docs/RUNTIME_VALIDATION.md#latest-verified-ci-run)
and [current changes, tests and limits](docs/SECURITY_REVIEW_FOLLOWUP.md).

AI Review is optional and advisory. Malicious source can still influence either
model pass; exact quotes and structured output do not solve prompt injection.
AI output cannot change deterministic assurance scores, remove findings or complete a missing
analysis phase. [Review its trust boundary](docs/AI_REVIEW.md).

AgentGuard scans a local project, a single text file, or a public GitHub repository. It explains what resources the extension appears able to access, flags risky patterns, compares capabilities with its declared purpose, and produces interactive HTML, JSON, and SARIF security reports.

The current review regression suite contains reconstructed same-tool, CommonJS,
low-level SDK, HTTP/process/socket/DNS, computed-code, markup/notebook and prompt
wording probes. These examples were developed with the fixes, not held out.

| Evaluation | Current observation | What it establishes |
| --- | --- | --- |
| Review probes | 21/21 expected rules; four additional abstention cases; 6/6 benign controls; 15 partial scans overall | Regression behavior only; [case results](reports/security-probes.json) |
| Document-body regressions | 28/28 required-rule detections, 16/16 benign controls; 7 incomplete execution assessments | Before this fix: 0/28 detections, one false positive. Authored regressions, not semantic accuracy or a holdout; [method and baseline](dataset/document-body-v1/README.md) |
| Synthetic screening | 190/200 completed: 90 TP, 100 TN; 10 incomplete | Correlated, developer-authored template checks; [results](reports/security-screening.json) |
| Historical cross-tool benchmark | 48/48 completed; 30 TP, 18 TN | Its narrow cross-tool criterion only; same-tool regressions are measured above; [results](reports/security-composition.json) |
| Published advisory snapshots | 1/4 known issues detected; all 6 scans partial across 3 projects | Important misses remain; completed-case accuracy is undefined; [results](reports/security-real-world.json) |

Run `npm run evaluate:probes` to reproduce the review suite. No model, sample
execution or outbound data transfer is used. There is no new independent
holdout, and the assurance index remains uncalibrated against independent outcomes.

Run `npm run evaluate:documents -- --out work/document-body.json` for the
separate SKILL.md/README.md corpus. Its expected rule IDs prevent an unrelated
prompt or aggregate score from satisfying a credential/execution test; incomplete
cases remain in the detection denominator.

The September review fixes cover executable discovery, cross-file secret redaction,
runtime parser completeness, required dependency edges, literal reflection and
supported local class-method handlers. Reports now identify
assessment scope, highest finding severity and inspected-content hashes. Pinned
MCP launch commands do not imply implementation coverage. See the
[remediation record and remaining plan](docs/REVIEW_REMEDIATION.md), including the
analyst-supplied source workflow and real Docker CI gate.

The September 13 fixes add syntax-based multiline decoded execution detection,
stronger shared-state composition scoring, explicit purpose-vocabulary uncertainty,
and centralized coverage accounting. The local release gate passed **415
JavaScript tests (one host-restricted skip), 13 Python tests, the Docker build,
and ten real smoke checks**. The expanded holdout detected **1/2 known issues**;
all six real-world scans remain incomplete. [Read the fixes, reproductions and measured limits](docs/REVIEW_FIXES_2026_09.md).

The September 19 follow-up broadens prompt-transfer phrasing, flags recognized
non-MCP dispatch tables as unassessed, and explains risk bands and browser input
limits in the interface. The final local release gate passed **433 JavaScript
tests (one host-restricted skip), 13 Python tests, the Docker build, and all ten
real container checks**. The direct exfiltration-rule corpus detected 24/24
transfer instructions with no findings on 16 benign controls. These are
developer-authored regressions, not independent accuracy measurements.
[Read the follow-up changes and retained evidence](docs/REVIEW_FIXES_2026_09_19.md).

Use `assessmentCoverage.complete` for the overall assessment and
`coverage.sourceAnalysisComplete` for source processing. The old
`coverage.complete` field is retained as a deprecated source-level alias.
[Coverage fields and JSON schema](docs/REPORT_SCHEMA.md) explain the difference.

Static analysis runs locally with locked JavaScript/TypeScript and Python grammar parsers. Install the scanner's dependencies once with `npm ci --ignore-scripts`; local rules need no API key, hosted service, or AI model. Analyzed code is never imported or executed during a static scan. Optional AI Review is available with your own OpenAI or OpenRouter API key and explicit consent for each scan. A separate **Check dependency advisories** option sends only exact package identities and versions to OSV; it is off by default and needs no API key.

## Start here

Install **Node.js 22.18+ (22.x) or 24.11+** and open a terminal in this folder. Run:

```console
npm ci --ignore-scripts
npm start
```

Open **http://127.0.0.1:43188**. Paste a public GitHub repository URL, upload a skill/configuration file, or paste its content. AgentGuard runs a real static scan in the background, shows its current stage, and generates the interactive report. Windows users can also double-click `Start AgentGuard.cmd`.

On Windows, **Start AgentGuard.cmd** runs a hidden background supervisor that
restarts the local server after a crash or failed health checks. Double-click
**Enable automatic startup.cmd** to start it when you sign in. Use
**Restart AgentGuard.cmd** after updating the scanner or changing GPT settings, and **Stop AgentGuard.cmd**
to stop it. A launch from your normal Windows session is independent of this
coding session. See [Windows startup and recovery](docs/WINDOWS_STARTUP.md).
`npm start` remains a foreground development command and stops with its terminal.

The new web application includes private browser sessions, one-hour scan history, cancellation/removal, report downloads, and a documented JSON API. It runs locally with no account or API key. See [web application and API instructions](docs/WEB_API.md) for supported inputs, limits, privacy, and request examples. ZIP uploads and web-triggered runtime execution are outside this first web release.

| Input or operation | Browser / web API | CLI |
| --- | --- | --- |
| Public GitHub repository | Yes | Yes |
| One supported skill/configuration/text file | Upload or paste, up to 32 MiB | Local file |
| Local repository folder or source file | **Upload files** → **Choose folder** / **Choose files**, or drag and drop; nested paths preserved | `node src/cli.js scan ./my-extension` |
| ZIP archive | Extract first, then **Choose folder**; no CLI needed | Extract first, then scan the extracted folder; no direct ZIP ingestion |
| Docker runtime workload | Not exposed | Explicit `--dynamic --entry ...` |

Folder uploads support **25,000 files, 32 MiB per file, and 256 MiB total** in both interfaces. Core ZIP uploads allow **256 MiB compressed / 512 MiB extracted**. Oversized selections are rejected; unsupported files remain visible in report coverage.
Repository downloads support up to **100 MiB compressed / 512 MiB expanded**.
The web scanner has five minutes to complete, with up to 5,000 text files and
32 MiB of text input per scan. Reports explain any skipped files or incomplete
coverage. Archive processing streams through temporary files to limit memory use.
CLI scans also have a hard 30-second static-analysis deadline, configurable with
`--scan-timeout 60` (maximum 600 seconds). Individual text lines are inspected up
to 4,096 characters; omitted content, unsupported executable syntax and unresolved
entry points make coverage incomplete. A zero-finding incomplete scan displays
**Unassessed**, not a completed low-risk verdict.

Generate the original offline examples with `node src/cli.js demo`.

For optional AI Review, run **Configure AI.cmd** to save your OpenAI or OpenRouter
API key locally, restart AgentGuard, then select **Add AI Review** for an individual scan.
The page identifies the provider before sending anything. Two GPT
passes examine selected, redacted source excerpts and check proposed findings
against source evidence. Reports show coverage, uncertainty and provider errors;
GPT opinions do not erase static findings. See [GPT setup, privacy and limits](docs/AI_REVIEW.md).

Open one of the generated `reports/example-*.html` files in your browser. The reports work offline and include searchable findings, severity filters, expandable evidence, capability maps, endpoints, dependency assessments, runtime status, scoring explanations, coverage exclusions, JSON export, and print support.

The scanner and reports share a Cloudflare-inspired dark interface: warm charcoal surfaces, orange controls, dotted margins, thin framed sections, and outlined pill navigation. Semantic risk colors identify severity, with a clearly separated score and denominator and readable evidence/action views. Layouts adapt to smaller screens, keyboard focus remains visible, and printing uses a light layout with every report section included. Shared typography and color tokens live in `src/ui-theme.js`; scanner styles live in `src/web-style.js` and report styles in `src/report-style.js`. Every generated HTML report remains self-contained with no external fonts, images, or scripts.

Typography uses the supplied FT Kunst Grotesk trial fonts by Formula Type for headings and interface text. Regular (400), Medium (500), and Bold (700) are embedded directly in each HTML report, so they work offline without installing fonts. Code and technical references use a system monospace font, including Consolas on Windows. Body text uses a 16px base, controls and labels use 14–16px, and secondary metadata uses 12–13px with default browser settings. Font assets and attribution are in `src/fonts/`; they retain their original terms and are separate from the project's MIT-licensed code.

Pre-generated examples are included: [benign document helper](reports/example-benign-document-helper.html), [excessive permissions](reports/example-suspicious-overpermissions.html), and [malicious instruction patterns](reports/example-malicious-pattern-demo.html). See [validation results](docs/VALIDATION.md) for what has actually been tested.

Scan your own extension:

```console
node src/cli.js scan "C:\path\to\extension" --out reports/my-extension
node src/cli.js scan ./my-skill --purpose "Summarize local PDF documents" --out reports/my-skill
node src/cli.js scan ./SKILL.md --format json
node src/cli.js scan https://github.com/OWNER/REPOSITORY --ref COMMIT_SHA --out reports/repository
node src/cli.js scan ./my-tool --dependency-review --scan-timeout 60 --out reports/advisories
node src/cli.js scan ./my-tool --fail-on-severity medium --out reports/ci-review
```

Use a commit SHA for a reproducible remote scan. Public GitHub acquisition downloads a bounded HTTPS archive; it does not clone, run checkout hooks, install dependencies, follow links, or initialize submodules. Remote scanning requires Internet access. Private repositories can be scanned from a local checkout. The remote archive is deleted after scanning.

## What works

| Area | Prototype capability |
| --- | --- |
| Repository preprocessing | Bounded read-only traversal, link exclusions, supported text/config/source recognition, coverage reporting |
| Skills and MCP configuration | `SKILL.md` including permission frontmatter, README, nested JSON/JSONC metadata, MCP commands/args/environment, source and manifest inspection |
| Capability mapping | Filesystem, shell, networking, environment, credential, database, email, and cloud patterns with evidence |
| Permission analysis | Broad filesystem, privileged containers, dangerous launch flags, declared permissions and environment settings |
| Credential detection | Sensitive path references, environment access patterns, embedded token/key patterns; redacted evidence |
| Prompt injection | Instruction override, hidden actions, credential requests, and other suspicious embedded instruction patterns |
| Unicode and obfuscation | Invisible and bidirectional characters, encoded execution patterns; visible explanations |
| Syntax and focused input flow | Grammar parsing for JavaScript, TypeScript, JSX and Python; decoded values and function inputs tracked through local assignments into execution primitives, including shell-enabled subprocess calls |
| Network analysis | Extracted endpoints, insecure transports, suspicious destination characteristics and download/execute patterns |
| Dependencies | Exact npm lock and supported Python inventories, including transitive versions; opt-in OSV advisory checks; manifest and install-hook rules |
| Purpose comparison | Explainable keyword profiles compared with source capabilities; unmatched purposes are reported as a limitation |
| Cross-tool composition (Outcome 6a) | Server-scoped capability graph with bounded same-file and relative-import helper tracing; data-access plus egress/write paths remain scored regardless of purpose declarations; exact analyst acceptances are audited |
| Runtime sandbox | Explicit Python, Node, or shell entry points inside a restricted, prebuilt Docker image; traced process/file/network activity |
| Scoring and reports | Versioned evidence-based assurance, noncompensatory risk gates, coverage, exact ledger, replay evidence, HTML/JSON/SARIF |
| Evaluation | Separate review probes, correlated synthetic regressions and small published-advisory snapshots; explicit misses and abstentions |
| Composition benchmark | Separately labelled server-level fixtures and metrics based on composition findings, independent of the overall score, prompt injection and single-tool purpose mismatch |

Cross-tool composition runs automatically in static scans. Open **Cross-tool
composition** in a new report to inspect each recognized server, its tool
capabilities and potential paths. Tool descriptions alone do not count as
implementation evidence. Capability-only combinations receive a medium finding;
an observed shared-state binding from a read to an outbound payload can raise it
to high. Purpose declarations cannot suppress either tier. An explicit CLI
`--composition-policy analyst-policy.json` can accept an exact reviewed path,
retaining an informational finding and the analyst's reason. Policies are never
automatically read from scanned repositories. Unsupported registrations and unresolved
bindings are reported as coverage limits. This is a structural check, not an
interprocedural data-flow proof. See [Outcome 6a and its dedicated benchmark](docs/CROSS_TOOL_COMPOSITION.md).

```console
node src/cli.js composition-dataset work/composition-dataset
node src/cli.js evaluate-composition work/composition-dataset/manifest.json --split test --out reports/composition-test.json
```

This is a heuristic research prototype. Grammar parsers expose supported JavaScript/TypeScript and Python expressions, including template interpolation, while focused value tracking detects specific execution paths. Other checks remain heuristic. Local checks normalize wrapped prompt instructions, follow declared executable entries and structurally redact JSON/JSONC credentials before excerpt selection. Unsupported sensitive configurations withhold source from GPT. Parser failures, unsupported flows and cutoffs remain visible in the central coverage ledger. Optional AI Review and OSV add context; none establishes complete interprocedural data flow, comprehensive malware detection or complete runtime coverage. See [static hardening and limits](docs/STATIC_HARDENING.md), [dependency review](docs/DEPENDENCY_REVIEW.md), [the threat model](docs/THREAT-MODEL.md) and [evaluation methodology](docs/EVALUATION.md).

## Runtime analysis

Docker with a **Linux container backend** is optional for static scans and required for runtime analysis. Build AgentGuard's supplied sandbox image yourself:

```console
docker build -t agentguard-sandbox:local ./sandbox
node src/cli.js doctor
node src/cli.js scan ./my-tool --dynamic --entry main.py --runtime python --out reports/runtime
node src/cli.js scan ./my-server --dynamic --entry server.js --runtime node --stdin requests.jsonl --timeout 20 --out reports/mcp-runtime
node sandbox/smoke.mjs --run-docker
```

`requests.jsonl` can contain the MCP initialization and tool-call JSON-RPC lines you choose to exercise. Entry selection and protocol inputs are explicit; AgentGuard does not autonomously discover or invoke every tool. Dependency installation is disabled. Package-dependent examples need an analyst-prepared image; do not build a Dockerfile supplied by an untrusted extension. No host credentials are injected.

The runner separates the trusted observer from the target identity. Target execution is non-root with no Linux capabilities; the trusted observer retains only the privileges required to trace and drop identities. Read-only filesystems and source mounts, isolated networking, `no-new-privileges`, process/CPU/memory limits, bounded trace collection and timeout cleanup still apply. Observer logs are private to its identity. This observer design remains experimental; run the real Docker integration checks on each deployment environment. Staging is capped at 5,000 files, 5,000 directories, 10,000 total entries, depth 32, 1 MiB per file and 32 MiB total. The sandbox never falls back to host execution. Network events show attempted communication, not successful Internet access.

The selected Python entry has best-effort hooks for `os.environ` / `os.getenv` access that record key names, never values. Native access, bypassed hooks, child interpreters, and Node/shell environment reads are not covered. These hooks are not a tamper-resistant security boundary. The supplied image uses Node 22; pin reviewed image digests for reproducible deployments.

**Both gVisor and disposable-VM release gates passed on Linux CI on 22 September 2026 (UTC)** for commit `f8d2b937fcf359822486c7b955c1db4a41c6ef43`. Each job passed 499 JavaScript tests, 25 Python tests, a fresh image build and all 12 real smoke cases, including asserted isolation controls, MCP discovery, credential detection after 30,000 trace lines and container cleanup. The runners used Ubuntu 24.04 x86_64 with Docker Engine 28.0.4. See the [completed CI run](https://github.com/ak2dev/agentguard/actions/runs/35778937798) and [runtime validation record](docs/RUNTIME_VALIDATION.md#latest-verified-ci-run) for image identities and limits. Local Docker Desktop was reachable but lacked gVisor, so its default smoke invocation refused execution. Other platform combinations still need validation. Read [sandbox details](sandbox/README.md) for monitoring gaps and image setup.

Rebuild older sandbox images: observer v2 deliberately rejects the v1 compatibility
label. The explicit smoke command fails when Docker or an assertion is unavailable;
it does not convert missing runtime coverage into success. See [runtime validation](docs/RUNTIME_VALIDATION.md).

`npm test` runs both JavaScript and Python unit tests (Python 3.10+ is required).
`npm run release:gate` runs both suites, builds the trusted sandbox image, and
requires the real Docker smoke suite to pass. The CI workflow runs the same gate
and retains its logs, source hashes and image identity; missing Docker fails it.

## Dataset and measured evaluation

The prepared dataset is already included in `dataset/`. Re-run it with `node src/cli.js evaluate dataset/manifest.json --out reports/evaluation.json`. To create a separate fresh dataset:

```console
node src/cli.js dataset work/dataset
node src/cli.js evaluate work/dataset/manifest.json --threshold 30 --out reports/evaluation.json
node src/cli.js evaluate work/dataset/manifest.json --split test --out reports/evaluation-test.json
```

The dataset contains 100 benign, 50 suspicious, and 50 malicious-pattern fixtures. They are synthetic, inert examples made from documented template families. They contain fake values and non-routable reserved example destinations. They are not 200 independently collected real-world extensions. Family-held-out splits reduce template leakage, but results remain a controlled smoke benchmark; high accuracy is not evidence of real-world generalization.

Binary evaluation treats suspicious and malicious-pattern labels as positives. V2 flags non-advisory medium-or-higher findings, independently of the assurance score; historical reports use their recorded risk threshold. Errors are counted and excluded from scored denominators. Optional static-versus-runtime comparisons only claim paired results when runtime actually completes. See the evaluation guide for the manifest format and limitations.

The historical hardened baseline completed **190/200** fixtures; ten remote-dependency
fixtures now have incomplete exact-version inventory and are excluded. Reported
100% accuracy applies only to the 190 completed synthetic cases. The separate
composition v2 baseline completed 48 cases (30 positives, 18 negatives). Saved
baseline metrics describe their original scanner version; current results are
recorded separately in `reports/review-fixes/`.

An additional advisory-grounded case study includes two commit-pinned revisions
from the official MCP filesystem server, SHA-256-verified source snapshots and
upstream licenses. It currently records two partial scans and no advisory-specific
detections. Those misses are visible, and accuracy metrics are undefined because
neither scan has complete coverage. This small case study is not an independently
human-reviewed holdout. Reproduce it offline:

```console
node src/cli.js evaluate-real dataset/real-world/catalog.json dataset/real-world/snapshots --out reports/real-world-baseline.json
```

Exit code 2 is expected for that baseline's incomplete coverage. To download a
new verified copy explicitly, use `node src/cli.js real-dataset dataset/real-world/catalog.json work/real-sources`.
See [real-world evaluation](docs/REAL_WORLD_EVALUATION.md).

The expanded catalog contains **six pinned snapshots from three repositories**,
with upstream advisories, credited external reporters and before/fix source
diffs. Repository and family boundaries separate two development snapshots from
four holdout snapshots. Development is the default; holdout evaluation is explicit:

```console
node src/cli.js evaluate-real dataset/real-world/catalog-expanded.json dataset/real-world/snapshots-expanded --split holdout --out reports/review-fixes/real-holdout.json
```

Reports show detection yield over all requested known issues alongside
incomplete-scan and failure rates, plus conditional completed-scan metrics.
These externally reported cases are not a commissioned independent audit.
See [split policy, provenance and label uncertainties](docs/REAL_WORLD_EVALUATION.md#expanded-catalog-and-separate-holdout).

## Scoring and installation guidance

Scoring **2.0.0** replaces severity-point addition with a fixed assurance case:

`score = floor(min(100 × verified obligations / 48, unresolved-risk ceiling))`.

The 12 domains each require scope, completed analysis, independently verified
controls, and qualified adversarial validation. No matches alone can earn at
most 50. A demonstrated critical exploit caps the score at 25, regardless of
clean checks. Duplicate findings do not multiply deductions. Scanner failures,
unsupported checks and unexecuted checks remain explicit.

100 requires all 48 obligations, complete mandatory coverage, signed evidence
bound to the artifact, policy and deployment, no material unresolved findings,
and independently qualified control validation. It remains scoped and time-bound.
The signing registry is operator-owned; repository content cannot provide trust.

| Score | Assurance band |
| --- | --- |
| 0–24 | Insufficient security evidence |
| 25–49 | Basic assessed posture |
| 50–74 | Partially verified posture |
| 75–89 | Substantially verified posture |
| 90–99 | Strong evaluated posture |
| 100 | Fully evidenced posture within scope |

The score is **not empirically calibrated** and is not a breach probability.
Assessment confidence is unavailable; mandatory scan coverage and validated
evidence have explicit measured denominators. Historical v1 scores retain their
opposite direction and cannot be compared numerically with v2.

Use `--fail-on medium` (or `--fail-on-severity medium`) for finding severity;
use `--min-security-score 75` for a minimum assurance requirement. Missing
requested coverage still exits 2. Core policies accept `min_security_score`.
LLM advice cannot change the deterministic score or severity CI gate.

Read the [complete mathematical model, assumptions, thresholds and evidence protocol](docs/SCORING_MODEL.md).
Run `node scripts/scoring-sensitivity.mjs` for the synthetic sensitivity study.
`node scripts/evaluate-assurance.mjs holdout.json result.json` evaluates supplied
independent audit data without treating assurance/100 as a probability.

## Automation and library use

```console
node src/cli.js scan ./extension --out reports/ci --fail-on high
node src/cli.js scan ./extension --format sarif
npm test
```

Exit codes: **0** completed; **1** requested risk threshold met; **2** error or incomplete requested coverage. Static-only scans do not require Docker. Report files are written before returning an incomplete-analysis exit code when a report is available.

```javascript
import { scanTarget } from './src/scan.js';
import { writeReports } from './src/report.js';

const report = await scanTarget('./extension', { purpose: 'Summarize PDFs' });
await writeReports(report, './reports/extension');
console.log(report.summary.score, report.summary.recommendation);
```

Reports can contain project names, filenames, endpoint hostnames and redacted source excerpts. Keep reports private when the analyzed project is private. Redaction is pattern-based and cannot guarantee removal of every possible proprietary value.

Report writes reject linked parent directories and symbolic-link destinations, and atomically replace ordinary files. Use a trusted output directory outside an untrusted project when possible.

## Project layout

```text
src/          Scanner, scoring, acquisition, Docker orchestration, reporting and CLI
sandbox/      Trusted Docker image and runtime monitoring assets
examples/     Three small, readable demonstration extensions
test/         Security, behavior, reporting, evaluation and integration tests
docs/         Threat model, architecture, evaluation and validation notes
reports/      Generated sample assessments and measured evaluation results
```

## Reference documentation

The runtime restrictions follow Docker's documented [container run options](https://docs.docker.com/reference/cli/docker/container/run/), [security guidance](https://docs.docker.com/engine/security/), and [default seccomp policy](https://docs.docker.com/engine/security/seccomp/). Containers share a kernel and are not a sufficient boundary for all hostile workloads. Use a disposable dedicated VM for deliberately malicious samples.

MCP tool interfaces and invocation behavior are documented in the [MCP tools specification](https://modelcontextprotocol.io/specification/2025-06-18/server/tools). AgentGuard analyzes the files and invocations provided, rather than asserting complete MCP conformance.

MIT license. Version 0.1.0.
