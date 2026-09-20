# Threat model and practical limits

AgentGuard's inputs are untrusted files, repository archives, metadata, descriptions, package manifests and runtime output. The scanner must treat those inputs as data throughout acquisition, analysis, scoring and rendering.

## Protected assets and trust boundaries

The analyst's host files, credentials, environment and network are outside the target's intended access. Static scanning never imports analyzed modules, runs commands from metadata, installs packages, evaluates encoded strings, or uses repository-defined plugins. GitHub acquisition uses an allowlisted HTTPS host and bounded archive extraction. Symlinks, hardlinks, special files and nonportable paths are excluded or rejected.

The Docker daemon and AgentGuard image are trusted infrastructure. Analyzed images and Dockerfiles are not used. Runtime analysis requires an explicit target entry, restricted staged source, no host secrets, no host network or Docker socket, and no host execution fallback. The trusted observer holds a restricted capability set for tracing and identity dropping; the target runs under a separate non-root identity after clearing all capabilities. Trace storage belongs to the observer. Docker image preparation is a separate analyst action that downloads trusted base images and packages. The recorded ten-fixture real validation covers Docker Desktop / WSL2 Linux amd64; each deployment platform still needs its own validation. See [actual runtime evidence](RUNTIME_VALIDATION.md).

The report boundary escapes untrusted HTML, keeps JSON out of executable code, blocks external connections in its content policy, and redacts recognizable credential values. Findings must retain enough evidence to explain the alert without exposing recognized secrets. Endpoint strings are displayed as text, never as executable links.

## What is observable

Optional AI Review adds an external data boundary. Only an explicit per-scan
opt-in authorizes sending selected source excerpts to the displayed provider's
fixed HTTPS Responses endpoint: OpenAI, or OpenRouter and its OpenAI model provider.
OpenRouter keys never go to the direct OpenAI endpoint, and downstream routing
is restricted to OpenAI with fallback disabled. Provider configuration comes from the server environment or
AgentGuard's own private local settings, never the submitted repository or web
request. The local key file is plaintext and relies on host file access controls.
Known secrets and credential files are filtered, but unrecognized secrets may
remain in excerpts. `store: false` does not promise zero provider retention.

JSON/JSONC values are discovered recursively before excerpt selection, including
multiline values, escaped strings and sensitive object subtrees. Known spellings
are redacted across source files. A sensitive configuration that cannot be
structurally interpreted withholds all source from GPT; other unsupported
configuration formats are individually withheld. This does not guarantee removal
of arbitrary encoded, computed or proprietary secrets.

Dependency advisory lookup is a separate explicit opt-in. Original lockfile data
stays inside the scanner; only validated exact package identity triples go to
fixed OSV endpoints without authentication. Package names themselves may be
private information. Failed, unsupported, truncated or unrequested checks do not
imply an absence of vulnerabilities. An offline snapshot or composition policy
must be supplied explicitly by the analyst, never discovered in target files.

The model receives untrusted source and metadata as data without tools or
execution access. Structured responses, exact source references and a second
review constrain fabricated findings; they cannot eliminate prompt injection or
shared model errors. Matching evidence is not proof of exploitability. GPT
opinions never suppress static findings, and provider failure preserves the
static assessment while marking the requested combined review incomplete.
Source, response, request-count and duration limits bound review work; they do
not guarantee a particular monetary charge. See [AI Review](AI_REVIEW.md).

The two passes are not independent security boundaries against source-originated
instructions. They can both be persuaded to miss a problem or produce misleading
advisory text. The scanner enforces fixed request routing, no model tools, local
schema/evidence checks and preservation of static findings and coverage outside
the model. These controls limit the consequences of a manipulated response;
they do not establish that the model ignored the attack. Mocked-provider tests
verify those application invariants without measuring a model's real resistance.

Static rules can recognize literal patterns in supported text files. Findings identify potential behavior and often cannot prove that a code path executes, is malicious, or is reachable. Generic legitimate shell or networking functionality is not equivalent to an exploit. Source-level references carry more behavior evidence than documentation mentions. Metadata descriptions remain attacker-controlled.

Runtime tracing records selected system calls and instrumented observations for one entry invocation. It is time-bounded and depends on permissions and monitoring availability. Outbound Internet access is blocked, so events describe attempts. Environment variable reads are often memory operations with no syscall; language hooks can observe only some reads and can be bypassed. Native binaries, alternate runtimes, child processes, thread behavior, hook tampering, observer interference and unexercised code paths constrain coverage.

## Known limits

- Rule-based scanning is not full AST, taint or control-flow analysis. A language-aware lexer and bounded helper graph close particular bypasses, but computed paths, generated code, encodings, languages and framework abstractions can still bypass patterns.
- Language/config support is heterogeneous. Text heuristics for non-JSON formats do not guarantee schema interpretation.
- Source inference does not establish actual OS permissions or authorization. A capability map describes apparent code capabilities.
- Metadata-based purpose matching can be spoofed and is limited to supported purpose profiles. Independent findings must still be reviewed.
- Opt-in dependency analysis queries OSV for supported exact direct/transitive versions. It does not verify publishers, detect every typo-squat, prove exploitability, cover every ecosystem or establish an absence of unknown vulnerabilities. Missing and unsupported lock inventory is explicit.
- File limits, generated/vendor exclusions, unsupported files, I/O failures, links and archive exclusions affect coverage. Inspect the coverage section before interpreting a low score.
- `coverage.sourceAnalysisComplete` concerns source processing only. `assessmentCoverage.complete` includes composition, dependency inventory and requested advisory/runtime/GPT gates. Legacy `coverage.complete` is not the overall assessment. See [the coverage contract](REPORT_SCHEMA.md).
- URL classifications are heuristic. No live reputation, DNS, IP ownership or destination trust verdict is supplied.
- Static and dynamic findings can be correlated without proving credential-to-network data flow. Do not describe correlation as confirmed exfiltration.
- Source changes during a local scan can produce inconsistent observations. Scan an immutable checkout/archive for reproducibility.
- Containers share a kernel. Security flags reduce exposure but do not make deliberately hostile native code safe to run on a valuable host. For research, use a disposable dedicated VM with patched Docker.
- The target and observer use separate identities and private trace storage but share a container kernel. Target-instrumented Python environment events remain untrusted and can be forged or bypassed. Trace loss, observer failure and incomplete execution must be reviewed; runtime “completed” is not comprehensive coverage.
- Pattern redaction is not comprehensive data-loss prevention. Reports are sensitive artifacts.

## Scope of evaluation

Synthetic fixture metrics establish that the implementation recognizes intended patterns and avoids selected controls. Repeated templates, hand-designed labels, tune/test overlap at the concept level and narrow benign examples limit external validity. A defensible study additionally needs independently curated real repositories, analyst label review, commit-pinned provenance, family-aware splits, held-out testing, reported confidence intervals and documented runtime workload coverage.

No result certifies installation safety. Installation decisions remain with the analyst after reviewing the source, publisher, permissions and report.
