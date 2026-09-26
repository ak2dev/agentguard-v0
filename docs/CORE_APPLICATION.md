# AgentGuard core application

The repository now includes a Python shared core, FastAPI control plane, Typer CLI,
React/TypeScript dashboard, durable scan workers, and a separate runtime gateway.
It reuses the existing JavaScript analysis engine through a bounded subprocess
adapter. Existing `npm start` and `node src/cli.js` workflows remain available.
The new control plane is launched with `agentguard-core serve`.

This is a working development application. Container orchestration, PostgreSQL
roles, external scanner packages and host isolation must be validated on the
deployment host before accepting hostile submissions. See the capability and
validation tables below; a component being present does not certify its coverage.

## Architecture

```mermaid
flowchart TD
  UI[CLI, React dashboard, CI] --> API[Core API]
  API --> SQL[(PostgreSQL / development SQLite)]
  API --> CAS[Content-addressed artifacts]
  SQL --> DIS[Outbox dispatcher]
  DIS --> Q[Celery / Redis]
  Q --> STATIC[Static worker process]
  Q --> VM[Sandbox worker in disposable Linux VM]
  STATIC --> E[Evidence and inventory tables]
  VM --> E
  HOST[Agent host] --> GW[Runtime gateway process]
  GW --> MCP[MCP servers]
  GW <--> OPA[OPA / Rego decisions]
  HOST --> HOOK[Replaceable host adapter]
  HOOK --> OPA
  GW --> AUDIT[Append-only audit]
  E --> REPORT[JSON, SARIF, CycloneDX and CI decisions]
  SQL --> OPA
```

The API ingests bounded bytes and queues a scan ID; it does not start a submitted
server or scanner. Static workers claim requests atomically, verify artifact
bytes, and give each analyzer its own temporary copy. Dynamic requests checkpoint
the static results and move to a separate sandbox queue. Only the sandbox worker
starts the isolated workload. SQL owns job status; Redis delivery is retryable.
Gateway authorization and execution run in a separate process from both workers.

| Location | Responsibility |
| --- | --- |
| `platform/agentguard_core/contracts.py` | Shared Pydantic contracts, immutable identity, common findings |
| `ingestion.py`, `network.py`, `catalog.py` | Bounded snapshots, pinned network connections, metadata inventory |
| `analyzers.py`, `scripts/core-bridge.mjs` | Analyzer interface, existing scanner, external scanner adapters |
| `database.py`, `worker.py`, `jobs.py` | Durable requests, claims, evidence, separate static/sandbox queues |
| `api.py`, `cli.py`, `dashboard/` | Authenticated project, scan, report and policy workflows |
| `policy.py`, `gateway.py`, `auth.py` | Resource authorization, approvals, verified identities, enforcement |
| `host.py`, `policies/runtime.rego` | Replaceable host hook contract and OPA decisions |
| `schemas/core-*.schema.json` | Exported report and policy contracts |
| `deploy/` | Container build, process roles, image checks and retention policy |

## Run locally

On this prepared Windows workspace, double-click **Start AgentGuard Core.cmd**.
It initializes the local workspace when needed, starts the API and static worker
in the background, and opens the dashboard signed in. Repeated clicks reopen the
running app. **Stop AgentGuard Core.cmd** stops those launcher-owned processes.
The older **Start AgentGuard.cmd** still opens the original Node scanner.
The new button uses a one-hour local token passed in a URL fragment, which the
dashboard immediately removes from history; it is never sent in an HTTP URL.
It does not start a sandbox, gateway, or hosted deployment.

Use Python 3.12 and a Node version supported by the root `package.json`.
From the repository root, in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .
npm ci --ignore-scripts
npm --prefix dashboard ci --ignore-scripts
npm --prefix dashboard run build
.\.venv\Scripts\agentguard-core.exe init
$projectId = .\.venv\Scripts\agentguard-core.exe project "My project" --subject alice
.\.venv\Scripts\agentguard-core.exe token alice --agent document-agent
.\.venv\Scripts\agentguard-core.exe serve --port 8000
```

Open `http://127.0.0.1:8000` and paste the issued token. The dashboard keeps the
token in memory, not local storage. The default token expires in one hour; only a
hash is persisted. Token issuance and schema initialization are operator CLI
operations, not remotely exposed APIs. Do not expose the development server on
the public network. On Linux/macOS substitute `.venv/bin/` for `.venv\Scripts\`.

In another terminal, from the same directory:

```powershell
.\.venv\Scripts\agentguard-core.exe work --role static
```

The dashboard supports projects, file/folder and ZIP uploads, exact-commit public
GitHub snapshots, saved MCP configuration/catalogs, explicit live inspection,
scan history, coverage, evidence inventory, comparisons, exports, policies,
approvals and audit review. Project owners may add admins or viewers through the
API. Dynamic execution and cloud analysis are explicit API/CLI options; they are
not silently enabled by the dashboard.

An entirely local scan using only the included analyzer:

```powershell
$scanId = .\.venv\Scripts\agentguard-core.exe scan examples/benign-document-helper --project $projectId --subject alice --analyzers agentguard
.\.venv\Scripts\agentguard-core.exe work --role static --once
.\.venv\Scripts\agentguard-core.exe report $scanId --subject alice --format json --out work/core-report.json
```

Report export exits with code 2 when the CI policy denies. Default scan options
also request the offline threat database, Gitleaks, Semgrep, Bandit and Trivy.
Run `agentguard-core threat-update` to download a verified OSV/CISA snapshot;
see [threat database scope, freshness and provenance](THREAT_DATABASE.md).
Unless installed and pinned, each external scanner
is reported as `unsupported`; the default completeness policy denies that scan.
Selecting fewer analyzers changes the recorded scope, not the absent tools'
coverage. Jobs that cannot produce a report have a separate failed status and
sanitized error code. Re-submit to create a new immutable attempt.

## Inputs and identity

| Adapter | Implemented boundary |
| --- | --- |
| Local skill folder / files | Includes documents, scripts, references and assets; excludes `.git`, `node_modules`, virtual environments and `__pycache__`; never imports submitted code |
| MCP configuration | Saved JSON with `mcpServers` or `servers`; inventories declarations, destinations and credential names without launching configured commands |
| Repository snapshot | Public GitHub repository root plus exact 40-character commit, downloaded from `codeload.github.com`; no Git checkout/install hooks, submodule fetches or dependency installation |
| Saved catalog | Bounded JSON `tools`, `prompts`, `resources`; records definition hashes and declared evidence; descriptions and annotations remain untrusted |
| Live MCP | Explicit `inspection_enabled: true`, operator host allowlist, pinned protocol revision, discovery and catalog reads only; no tool execution |
| ZIP | Portable file paths, no extraction links/devices, cumulative limits; no tar or arbitrary archive format guessing |

Ingestion limits: compressed archive 256 MiB, expanded/local content 512 MiB,
file 32 MiB, 25,000 files, 50,000 combined file/directory entries (including implicit
parent folders), 25,000 traversed local directories, 32 path components, 512-character relative paths,
200:1 per-file archive expansion. Absolute/traversal paths, case collisions,
Windows device names, hard links, symlinks, reparse points and encrypted ZIP
entries are rejected. File handles are checked before bytes are read; POSIX
parent traversal uses directory descriptors with no-follow flags. File/folder
uploads accept 256 MiB total. The dashboard reads its limits from authenticated
`GET /api/upload-limits`; client validation, API models and ingestion agree.
These are ingestion limits, not claims that all content was analyzed: individual
static, dependency, composition and sandbox budgets still apply and report gaps.

HTTP scan ingestion allows 448 MiB JSON (including base64 and escaped path
overhead), or 256 MiB raw ZIP, with a five-minute upload deadline. Other endpoints
retain the 32 MiB / 20-second budget. One upload is admitted per API process at a
time (429 with Retry-After when busy). Authentication and project upload permissions
are checked before buffering an upload and again at submission. Content-Length is checked before reading;
streamed bytes are counted even when that header is absent. Outbound acquisition uses
HTTPS, a fixed host allowlist, public addresses only, DNS result validation and a
pinned connection with the original TLS hostname. Redirects, proxy environment
variables, URL credentials, query strings, fragments and alternative ports are
rejected. Controlled private-network inspection needs a separate reviewed
transport adapter; weakening this default is not necessary for static scans.

Each scan captures the artifact manifest hash, immutable request hash, commit
where available, timestamp, options hash, policy hash, core source hash, and every
analyzer/rule version. Acquired repository bytes and live catalog snapshots have
their own artifact hash, separate from the original request descriptor. The final
identity has its own hash; reports and evidence rows are append-only. A local
working tree is identified by its bytes and does not pretend to be a clean commit.
Retaining matching artifacts, scanner runtimes and rule/database snapshots is
required to reproduce deterministic results. LLM output is not deterministic.

## Scanners and cloud processing

`Analyzer.analyze(AnalysisContext) -> AnalyzerResult` is the common interface.
Each result carries findings, execution status, versions, limitations, evidence,
inventory and graph relationships. Standard scanner results are normalized
through the existing tested import adapters. The existing JavaScript CLI also
continues to accept saved external reports without executing their scanners.

| Adapter | Invocation / scope |
| --- | --- |
| AgentGuard | Existing parsed-code and document checks, purpose/capability mismatch, permissions and possible tool-combination paths |
| Gitleaks | Local directory scan, explicit operator config, redacted JSON |
| Semgrep | Explicit local rules, JSON, metrics and version checks disabled |
| Bandit | Python source scan, explicit config, `nosec` suppression ignored |
| Trivy | Filesystem vulnerability/misconfiguration/secret scan, offline database/check updates disabled; operator must preload and pin databases |
| Cisco Skill Scanner | Offline skill scan with explicit policy and SARIF output; cloud options are not supplied |
| Cisco MCP Scanner | Offline saved-catalog scan with YARA only; documented raw envelope normalized; no server startup |
| Snyk | Saved output import in the existing scanner; live external processor adapter remains unsupported, even with consent |
| LLM | Existing bounded, redacted advisory review; separate consent, dedicated provider credential, no tools or policy authority |

Set `AGENTGUARD_SCANNERS` to an **operator-owned** JSON manifest, never one supplied
by a submission:

```json
{
  "bandit": {
    "executable": "/opt/scanners/bin/bandit",
    "version": "1.8.6",
    "sha256": "<SHA-256 of executable bytes>",
    "rules": "/opt/scanners/policies/bandit.yaml",
    "rules_sha256": "<SHA-256 of policy bytes>",
    "runtime_files": [
      {"path":"/opt/scanners/lib/bandit/core/manager.py","sha256":"<SHA-256>"}
    ]
  }
}
```

The adapter verifies these files before running. Include all relevant package,
plugin, rule and database files in `runtime_files`, and pin the worker image too;
a launcher checksum alone cannot identify its imported code. Scanner identity
includes the entire manifest hash. Cisco's bundled YARA rules must be covered by
that runtime manifest. Its `rules` entry is an inventory anchor, not a CLI flag
that replaces the bundled Cisco rules. External scanners are not auto-installed.

Scanners run with shell execution disabled, a minimal environment, temporary
home, bounded output and deadlines. This subprocess wrapper is not an isolation
boundary. The deployment must also deny scanner egress and restrict filesystem,
CPU, memory and process access. Static parser compromise remains a worker risk.
On Windows, the wrapper kills the scanner parent; hosted scanning must use the
Linux process/container isolation profile to constrain descendants.

Benchmark before adding overlapping detectors:

```powershell
.\.venv\Scripts\agentguard-core.exe benchmark examples/core-benchmark.json work/core-benchmark.json
```

The benchmark retains failed/partial/unsupported runs, per-scanner rule IDs and
case-level co-detection. Add independently labeled cases using each case's
`expected` mapping to measure expected-rule misses. The supplied authored
examples are regression material, not a held-out accuracy study. Cisco is not
installed in the development environment used for this change, so its benchmark
rows explicitly remain unsupported. No Cisco quality or overlap claim is made.

For advisory review, project policy must set `allow_cloud: true`, and the request
must set both `cloud_data_sharing: true` and `advisory_llm: true`. A dedicated
analysis provider credential is passed only to that adapter. Its findings cannot
change policy or determine the CI outcome. Redaction is pattern based; review
data-sharing requirements before enabling an external processor. The included
deployment denies egress, so cloud processing requires an explicit worker/network
configuration. See also [the existing advisory boundary](AI_REVIEW.md).

## Evidence and controlled execution

`declared`, `inferred`, `observed` and `enforced` have separate meanings in both
reports and inventory. The graph uses ordinary SQL tables and connects agents,
skills, tools, resources, credential names and destinations. Configured grants
remain declarations until the gateway or host records an enforcement event.
Static composition paths always have `demonstrated_data_flow: false`. A document
reader and external uploader may form a risk path without proving exfiltration.

Dynamic execution requires project `allow_dynamic`, request `dynamic`, an
explicit relative `entry`, and a separate sandbox worker. `mcp_probe` additionally
opts into starting the submitted MCP server and listing descriptions. Neither
dependency installation nor arbitrary host execution is a fallback. The core
adapter requires gVisor `runsc`, an already-built trusted sandbox image and Linux
Docker; missing prerequisites produce `unsupported` coverage.

Run the sandbox orchestrator inside a disposable Linux VM. The existing workload
profile provides synthetic credentials/data, read-only sample mounts, temporary
writable space, no network, non-root target UID 65532, dropped target capabilities,
no-new-privileges, and CPU/memory/PID/output/time limits. The trusted root monitor
is separate from the submitted target and observes file, process and network
attempts. The target receives no host Docker socket, database credentials or
personal-directory mount. Python environment hooks are supplementary telemetry;
they can be bypassed or fabricated by the target and are labeled accordingly.

Start `agentguard-core work --role sandbox` in that VM for the development queue,
or a Celery worker restricted to the `sandbox` queue for a deployment. Transport
only the content-addressed artifacts and scoped worker credentials to the VM.
Do not mount the control-plane host's Docker socket into a workload. Build and
test the observer image from current source; old image labels do not establish
that the July 2026 probe is present. [Runtime validation](RUNTIME_VALIDATION.md)
and [the existing sandbox instructions](../sandbox/README.md) describe the
host-specific checks. Current Windows validation did not run a Linux VM or Docker.
For hostile hosted workloads, evaluate microVMs or gVisor with an independent
isolation review before enabling submissions.

## Policy, gateway and protocol support

Start OPA with `policies/runtime.rego`, set `AGENTGUARD_OPA_URL`, and start
`agentguard-core serve --role gateway --port 8001`. OPA receives structured input
and returns `allow`, `deny` or `require_approval`. An unavailable, malformed or
undefined decision denies execution. The gateway performs identity, definition,
schema and resource checks before contacting an upstream, then rechecks the
current policy and atomically consumes approval/rate/cost allowances immediately
before forwarding. If the policy or tool definition changes during inspection,
the old invocation is blocked and reassessment is required.

`examples/core-policy.json` is a complete example. Publish with
`agentguard-core policy PROJECT_ID examples/core-policy.json --subject alice`.
Approval requests appear in the dashboard. An approval expires in five minutes,
is single-use, and binds the verified user/agent, issuer, audience, scopes, exact
arguments, action, resource, definition, protocol revision and policy version.
Redacted arguments are accompanied by their hash. The same approval cannot be
reused for modified arguments or concurrent invocations.

Configure `AGENTGUARD_UPSTREAMS` with a trusted registry:

```json
{
  "PROJECT_ID:read_document": {
    "resource":"documents",
    "endpoint":"https://mcp.example.com/mcp",
    "protocol_revision":"2026-07-28",
    "credential_env":"DOCUMENT_SERVER_ACCESS_TOKEN"
  }
}
```

Also set `AGENTGUARD_LIVE_HOSTS=mcp.example.com`. Upstream credentials are separate,
audience-specific operator credentials; the caller's bearer token is never
forwarded. Scoped argument paths are absolute POSIX paths and reject traversal
or normalization ambiguity. Destinations are configured exact HTTPS origins or
exact URLs. Schema support is deliberately bounded: recursive references,
composition and regex features are rejected rather than incompletely validated.
Remote filesystem symlinks and server internals require host/OS enforcement.
Cost limits use the registered estimated cost; billing reconciliation is outside
this prototype. Upstream side effects are never automatically retried.

| Protocol surface | Implemented profile |
| --- | --- |
| July 28, 2026 outbound HTTP | Stateless requests, per-request version/client metadata, `server/discover`, method/name/annotated argument headers, bounded catalog pagination |
| Legacy outbound HTTP | Explicit 2025-11-25 and 2025-06-18 adapters with initialize/session handling; no silent HTTP downgrade |
| Gateway `/mcp/PROJECT_ID` | Modern authenticated discovery, filtered tool listing and per-call authorization; invocation is rechecked even if discovery hid a tool |
| Sandbox stdio probe | Modern discovery first, bounded legacy fallback for an unsupported method; recognized modern version/capability errors never trigger downgrade |
| Streaming/continuations | SSE, MRTR and server-requested actions are unsupported and fail closed in this bounded HTTP profile |

The cache-key helper includes protocol revision, verified authorization context
and tool definition hash. The current gateway deliberately fetches the catalog
on every invocation, so it does not serve stale cached authorizations.

Remote HTTP MCP requires `AGENTGUARD_JWT_ISSUER`, `AGENTGUARD_JWT_AUDIENCE`, and a
pinned `AGENTGUARD_JWT_PUBLIC_KEY`. Only configured RS256/ES256 signatures are
accepted; issuer, audience, expiry, subject and a verified `agent_id` claim are
checked independently of MCP metadata. Use a trusted IdP and TLS reverse proxy
for hosted access. Protected-resource metadata is exposed. The OAuth helper
implements S256 PKCE, state/issuer binding, a five-minute one-use attempt and
resource indicators. Automated IdP discovery, registration, JWKS rotation,
browser callbacks, token exchange/storage and refresh are deployment integrations,
not an authorization server supplied by this repository.

`host.py` provides a replaceable private hook contract for tool, retrieval and
memory pre-actions. It is the seam for ACS v0.1.0 integration, not a claim of
certified ACS wire compatibility. A host integration must translate the actual
versioned events, authenticate its principal and enforce decisions before action.
Direct shell/native file access cannot be protected solely by an MCP gateway.
Response redaction cannot undo a side effect that already occurred.

## Deployment, reporting and retention

`deploy/Dockerfile` builds the Python core and React UI together with the existing
Node scanner. Supply a reviewed Python 3.12 Debian-compatible image **by digest**
with `--build-arg PYTHON_IMAGE=...@sha256:...`. Python and JavaScript dependencies
are version-pinned in lockfiles. The Python lock is version pinned, not a signed
or hash-complete supply-chain attestation. Sign the built image and retain SBOM,
source commit, dependency artifacts and build provenance for the release.

`deploy/compose.yaml` separates API, static worker, dispatcher and gateway users.
Core processes have read-only roots, dropped capabilities, no-new-privileges,
bounded temporary storage and resource limits. The gateway does not mount source
artifacts. The control network is internal; remote acquisition, cloud analysis
and upstream forwarding need an explicit restricted egress profile. The template
does not make those connections work by weakening the default network boundary.

Before starting services:

1. Build and record immutable core, PostgreSQL, Redis and OPA image references;
   `python deploy/validate_images.py` rejects mutable deployment references.
2. Initialize schema once with a migration administrator. Apply `deploy/roles.sql`
   and provision separate LOGIN users inheriting the API, worker, dispatcher or
   gateway role. The four service URLs must use the appropriate credentials.
3. Set a Redis password and a matching authenticated `AGENTGUARD_REDIS_URL`.
   Provision Redis's persistent volume for the image's configured UID 999; adjust
   the UID if your reviewed image uses another identity. Provision artifact
   storage for shared group 2100 with setgid directories.
4. Mount the trusted scanner and upstream registries read-only as needed. Inject
   IdP/upstream credentials only into the gateway, and dedicated analysis API
   credentials only into an explicitly enabled advisory worker.
5. Run the sandbox worker in its disposable VM. Test network, mount, identity,
   resource and observer boundaries there before admitting untrusted workloads.

This Compose/role template has not been executed on a PostgreSQL/Redis/container
stack in this Windows session. SQLite development tests do not establish database
permissions or container isolation on a deployment host. Separate service
credentials are mandatory there; SQLite itself cannot enforce per-process roles.

JSON reports preserve the full normalized evidence; SARIF 2.1.0 represents
findings and execution coverage; CycloneDX 1.6 represents locked components and
artifact identity. Inventory does not assert that packages were installed,
reachable or independently vulnerability-scanned. Comparison distinguishes
new/no-longer-reported findings and marks differently configured or incomplete
scans as not directly comparable.

Audit events are access-controlled, redacted, append-only and hash-linked. SQL
triggers and role grants prevent ordinary service updates/deletes. A storage
administrator remains capable of changing the underlying system; publish signed
external checkpoints for stronger tamper evidence. Artifact bytes intentionally
retain their original contents in access-restricted storage, not in audit logs.
Pattern redaction cannot identify every secret format.

`deploy/retention.json` defines the initial operational limits: artifacts 30 days,
reports 90 days, audit 365 days, with explicit legal-hold overrides. A separate
archive administrator must export/checkpoint and rotate expired data and backups;
the application does not run an automatic destructive retention job. Record that
operation and preserve required provenance before deleting artifacts. Deployment
is incomplete until that archival schedule and storage encryption are configured.

Worker completion logs are structured JSON with scan IDs and status. Analyzer
spans use OpenTelemetry and never attach submitted contents or raw exceptions.
Set `AGENTGUARD_TRACE_CONSOLE=1` for local trace export, or initialize an approved
SDK/exporter in the process bootstrap for a deployment collector.

## Validation and reference guidance

Development validation on Windows, September 25, 2026:

| Check | Result |
| --- | --- |
| Python core security/integration suite | 84 passed, including real local OPA decision/approval integration and offline feed/matching tests |
| Existing JavaScript suite | 511 passed, 1 platform-dependent skip |
| Python sandbox observer/probe suite | 27 passed |
| Rego tests, official OPA 1.8.0 | 4 passed; downloaded binary checked against its published SHA-256 |
| Installed Bandit 1.8.6 adapter | Two Python fixtures completed, three non-Python artifacts explicitly unsupported; unsafe expression detected; source never executed |
| Dashboard | TypeScript/Vite production build and headless Edge desktop/mobile smoke passed |
| Live official threat feeds | Downloaded and verified; vulnerable fixtures matched; dependency updates removed 37 matches, with explicit partial coverage retained |
| Linux VM, Docker, PostgreSQL, Redis and installed Cisco scanners | Not validated in this session; deployment/coverage limitations remain explicit |

Reproduce the core checks with `python -m pytest platform_tests`,
`opa test policies -v`, `npm test`, and `npm --prefix dashboard run build`.
Set `AGENTGUARD_TEST_OPA_URL` to an OPA instance serving `runtime.rego` to include
the optional live integration test; otherwise that test is explicitly skipped.
On Windows set `AGENTGUARD_PYTHON` if Python is not discoverable by the npm runner.
The optional UI smoke script uses Playwright and the synthetic local preview in
`scripts/core-preview.py`; it never controls a personal browser profile.

The current design was checked against primary sources. These are threat and
implementation references, not compliance certifications:

- [MCP latest specification](https://modelcontextprotocol.io/specification/latest)
  resolved to [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic),
  including [HTTP transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
  and [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
- [OWASP Agentic Applications Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  and the [OWASP LLM Top 10 project](https://genai.owasp.org/llm-top-10/) inform
  injection, tool misuse, excessive permissions, supply-chain and data-exposure
  coverage. The implementation does not claim every risk is detected.
- [Agent Control Standard](https://agentcontrolstandard.org/) remains a replaceable
  host integration target; verify the actual release contract before binding it.
- [Agent Skills specification](https://agentskills.io/specification) describes
  `allowed-tools` as experimental; declarations are not enforcement evidence.
- [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) informs per-resource
  authorization; [SLSA](https://slsa.dev/spec/v1.2/) informs provenance requirements.
  Stored hashes alone do not constitute a SLSA level.
- [OPA REST API](https://www.openpolicyagent.org/docs/rest-api) specifies the
  structured policy-decision boundary.
- [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) and
  [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) inform the
  offline adapters and the benchmark workflow.


## Security assurance scoring v2

Workers call the same versioned assurance engine as the CLI. Reports include a
0–100 score (higher is better), a 48-obligation ledger, mandatory coverage,
qualified evidence strength, correlated risk ceilings, and replayable scoring
input. Statistical confidence is explicitly unavailable. Historical reports
without scoring remain unscored. JSON and SARIF retain the scoring evidence;
CycloneDX retains methodology identity alongside its component inventory.

Policies may specify `min_security_score: 75` in addition to `fail_severity` and
`require_complete`. Missing scoring or a scoring failure cannot meet a minimum;
a scoring-engine failure always denies CI. LLM advice cannot change deterministic
gates. Differently versioned methods cannot produce numerical score deltas.

The dashboard shows finding severity independently of security assurance. A
clean static scan is insufficient for 100. Read [the complete scoring contract,
signer configuration and qualification requirements](SCORING_MODEL.md).
