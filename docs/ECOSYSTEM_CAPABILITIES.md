# Ecosystem security capabilities

AgentGuard now connects its own assessment to external scanner findings, a shared
capability graph, skill permission reviews, cross-skill checks, version diffs and
an explicit isolated MCP discovery workload. All static features run locally.

## Browser and CLI

Start a scan as usual. Expand **Compare versions and combine scanner results**
to attach scanner reports and/or an earlier AgentGuard JSON report. The report
adds **Skills & permissions**, **Capability graph**, **Scanners**, and
**Version changes**. Graph search selects a node, displays its neighborhood and
lists the evidence behind its relationships. JSON exports contain the entire
bounded graph; the diagram shows up to six neighbors and 50 evidence links.

```console
node src/cli.js scan ./project --import-report semgrep.json --import-report cisco.sarif --baseline previous.json --out reports/current
node src/cli.js scan ./project --dynamic --entry server.mjs --mcp-probe --out reports/discovery
node scripts/ecosystem-demo.mjs
```

Repeated `--import-report` accepts up to eight files. Reports and baseline together
are limited to 4 MiB. Attachments are explicit; reports found inside the scanned
repository are never automatically trusted or imported. Imports do not run or
install any external scanner. The web API accepts `externalReports` as an array
of `{ "name": "scan.json", "content": "JSON text" }` and `baseline` as JSON text.
Runtime remains CLI-only; web requests cannot provide runtime options.

## Unified scanner results

| Scanner | Supported report input |
| --- | --- |
| Semgrep | Native JSON or SARIF 2.1.0 |
| Bandit | Native JSON or a SARIF export |
| Trivy | Native JSON vulnerabilities, secrets and misconfigurations, or SARIF |
| Gitleaks | Native JSON array or SARIF |
| Snyk Agent Scan | v0.5 path-keyed scan JSON and v0.6 `scan_path_responses` JSON |
| Cisco Skill Scanner | SARIF 2.1.0 (`--format sarif`) |
| NVIDIA SkillSpector | SARIF 2.1.0 (`--format sarif`) |

Original scanner/rule/version, report hash and a finding fingerprint are retained.
Imported findings join the ordinary finding list, heuristic score and SARIF output.
Exact duplicates from the same scanner are merged, retaining the highest severity.
Cross-scanner overlap remains separate because equivalent semantics cannot be
assumed. Native Snyk v0.6 indicators receive medium review priority with their
original 0–1000 score described; this is not a conversion to CVSS.

Reports are supplied by the analyst: AgentGuard cannot verify their target,
authenticity, freshness, suppressed findings or original scan coverage. Import
completion only means supported data was parsed. Invalid inputs, scanner-reported
errors and output limits make the import gate incomplete; the CLI exits 2.
At most 2,000 external findings are retained. Raw code and secret-match fields
are withheld; known secret formats and native secret values are redacted.
Messages can still contain sensitive context; review before sharing exports.
Absolute/external paths are not guessed into local source paths. Generate
repository-relative locations when possible.

Adapters follow the upstream [Semgrep schema](https://github.com/semgrep/semgrep-interfaces/blob/main/semgrep_output_v1.jsonschema),
[Bandit JSON format](https://bandit.readthedocs.io/en/latest/formatters/json.html),
[Trivy reports](https://trivy.dev/v0.38/docs/vulnerability/examples/report/),
[Gitleaks output](https://github.com/gitleaks/gitleaks), and
[Snyk versioned JSON reference](https://github.com/snyk/agent-scan/blob/main/docs/json-output.md).
[Cisco](https://github.com/cisco-ai-defense/skill-scanner) and
[NVIDIA](https://github.com/NVIDIA/SkillSpector) publish SARIF exporters. Native
schemas not listed above are rejected; an arbitrary JSON object is never accepted
as an empty clean result.

## Graph and skill extensions

The graph links inspected source, skills, recognized MCP servers/tools,
capabilities, permission declarations, locked packages and findings. Every edge
has a named relationship. Containment and inventory do not prove execution or
dependency reachability. Source capability evidence and tool registration evidence
are inspectable. The graph is capped at 12,000 nodes and 24,000 edges; reaching a
limit lowers assessment coverage.

A file belongs to its nearest ancestor `SKILL.md` directory. Nested skills do not
inherit one another's source capabilities. Least-privilege review highlights broad
grants and grants with no matching observed capability in their packaging scope.
These are recommendations: dynamic/unrecognized behavior may still require a
grant, and AgentGuard does not change or enforce the host's permissions.

When one skill has source evidence of filesystem/database/environment/credential
access and another has network/email access, AgentGuard records a medium-priority
potential interaction. This requires co-installation and an orchestrator able to
pass data between them; neither is established by directory proximity. Prose alone
does not count as implementation evidence. The limit is 200 skills and 200 paths;
omissions are explicit. Existing MCP composition checks remain independently active.

## Version comparison

`riskDiff` reports new, no-longer-reported and severity-changed findings, plus
capability, permission and exact package version changes. Line-only movement is
ignored; duplicate occurrences are counted. Renames and altered evidence may
appear as removal/addition. Scores are capped, so inspect added findings even
when the numeric delta is zero.

Scanner hashes, requested phases, limits, runtime settings, policy and advisory
snapshot hashes, purpose, import sets and coverage are compared. Changed settings
or incomplete coverage mark the comparison non-comparable. Imported report scopes
cannot be verified, so comparisons involving them carry that limitation. A
disappearing finding is labelled **no longer reported**, never certified fixed.
The caller must choose two versions of the intended project.

## Isolated MCP discovery

Rebuild the trusted supplied image before using `--mcp-probe`:

```console
docker build -t agentguard-sandbox:local ./sandbox
node src/cli.js scan ./server --dynamic --entry server.py --mcp-probe --timeout 15 --out reports/server
```

Discovery runs a bounded stdio client inside the same sandbox, after dropping
target privileges. It follows the supported
[MCP 2025-06-18 lifecycle](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)
and [tool listing](https://modelcontextprotocol.io/specification/2025-06-18/server/tools):
initialize, initialized notification, then at most four pages / 100 tool names.
The response budget is 256 KiB and 300 messages, with an eight-second protocol
deadline inside the outer runtime timeout. It never calls tools, handles server
requests, supplies host roots or installs dependencies. `--stdin` cannot be
combined with discovery. HTTP MCP and other protocol versions are unsupported.

The default still requires gVisor `runsc`, an inspected local immutable image,
read-only staged source, no network, no host credentials and resource limits.
Unavailable controls fail closed; there is no host execution fallback. The existing
disposable-VM profile requires explicit operator attestation. The image must also
carry the trusted `org.agentguard.mcp-probe=1` compatibility label.

Tool names are **untrusted target-originated metadata**, distinct from protected
system-call observations. A malicious process can falsify its advertised catalog.
Python environment hooks do not cover this discovery workload. Tool invocation
behavior still requires an explicit reviewed workload through the existing runner.
This remains experimental isolation, not a guarantee that an unknown server is safe.

## Validation

The test suite covers native/SARIF imports, failure propagation, redaction,
deduplication, bounded graph construction, nested skill ownership, risk diffs,
web validation, protocol ordering/pagination, unsupported requests and isolation
preconditions. Protocol tests mock subprocesses; they never run a sample on the
host. `sandbox/smoke.mjs` includes real container discovery checks for a suitable
deployment environment. Docker is unavailable in the September 20 development
environment, so those new integration checks have not been run here.

Final local validation: **498 JavaScript tests passed, one existing host-restricted
test skipped, and 18 Python tests passed**. The full run is retained in
[`reports/capabilities-test.log`](../reports/capabilities-test.log). Browser testing
verified report and baseline uploads through the real queue/worker and confirmed
the new report tabs and graph evidence view. An offline demonstration is available
at [`reports/ecosystem-demo.html`](../reports/ecosystem-demo.html).
