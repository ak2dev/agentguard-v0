# Report coverage fields

The September 20 additive fields are `ecosystem` (skills, least-privilege reviews
and interactions), `capabilityGraph` (typed nodes and evidence edges), `unified`
(imported scanner runs and normalized findings), and `riskDiff` (baseline
comparison or `not_requested`). They are preserved in JSON and SARIF run
properties. External findings carry `provenance` with original rule/scanner,
report hash and fingerprint. `dynamic.mcpDiscovery` records optional bounded
discovery, explicitly labelled target-originated.

Two new gates are `scannerImports` (null unless requested; true means parsing
completed, not independent verification) and `capabilityGraph` (false on output
limits). Ecosystem limits also lower source coverage. Existing fields remain
compatible; consumers must inspect every gate rather than a fixed allowlist.
See [ecosystem contracts and limits](ECOSYSTEM_CAPABILITIES.md).

Reports use schema version `1.1`. The [coverage JSON schema](../schemas/report.schema.json) includes field descriptions and marks the old source-level name deprecated. The change adds explicit fields while preserving the previous booleans for consumers of 1.0 reports.

| Field | Scope | Use |
| --- | --- | --- |
| `coverage.sourceAnalysisComplete` | Source collection, grammar parsing and supported checks, including executable resolution and processing limits | Diagnose source-analysis omissions. |
| `assessmentCoverage.complete` | All required phases of this scan | Overall CI completeness verdict. False causes exit 2. |
| `assessmentCoverage.gates` | Individual source, composition, inventory, advisory, runtime and GPT gates | Identify the incomplete phase. Null means the optional phase was not requested. |
| `coverage.complete` | Legacy alias of `coverage.sourceAnalysisComplete` | Deprecated. This has never been a sufficient overall assessment verdict. |
| `summary.coverageComplete` | Alias of `assessmentCoverage.complete` | Preserved for existing CLI/API consumers. |
| `coverage.issues` | Central source ledger with code, file and reason | Every cutoff, failed parser and unresolved entry remains incomplete until that exact omission is resolved. |
| `coverage.omittedIssueDetails` | Number of source issues beyond the 1,000-detail display limit | Truncating the report never removes an incomplete verdict. |
| `assessmentCoverage.issues` | Phase and reasons for each failed required gate | Diagnose dependency, composition, runtime and GPT failures alongside source issues. |
| `scope.documentation` | Document-specific checks and unsupported analyses | Distinguish no pattern matches from semantic/embedded-code analysis that was never performed. |

`scope.documentation.status` is `not_present`, `pattern_checks_only`, or
`incomplete`. `filesInspected` and `files` identify every read document with its
`matchedRules` and `patternChecksComplete`. `supportedChecks` lists the applied
rule families. `semanticAnalysis` and `embeddedCodeDataFlow` are explicitly
`not_supported`. These additive fields are optional when reading older reports;
their absence means unrecorded document scope, not comprehensive coverage.

The visible HTML document-coverage panel and text output show this distinction
even when the finding list is empty. A known dynamic, encoded or remote execution
instruction adds `document-behavior-unassessed` to `coverage.issues`, causing the
ordinary incomplete verdict and CLI exit 2. No parallel coverage flag overrides
that ledger. Otherwise `pattern_checks_only` can coexist with complete processing
of supported checks; it never asserts that arbitrary prose semantics were
assessed. Findings carry `evidenceContext` and capability evidence carries
`context` to distinguish documentation from implementation/configuration.

The source scanner and acquisition layer share `src/coverage.js`. Reopening a generated executable resolves only its original exclusion, preserving unrelated parse failures and output limits. The report, scoring and all three evaluation runners use the same required-phase contract. An optimistic legacy flag cannot override an explicitly failed assessment gate.

`manifest.scanner.sourceSha256` includes scanner source files, `package.json`, and the dependency lock digest, so grammar-parser dependency changes alter the scanner fingerprint.

Source coverage includes more than filesystem traversal: a file may be read fully while an unresolved executable or unsupported syntax still makes its source analysis incomplete. Composition has a separate semantic mapping step. For example, a registration with a dynamically selected handler may produce:

```json
{
  "schemaVersion": "1.1",
  "coverage": {
    "scope": "source-analysis",
    "sourceAnalysisComplete": true,
    "complete": true
  },
  "assessmentCoverage": {
    "complete": false,
    "gates": {
      "sourceAnalysis": true,
      "composition": false,
      "dependencyInventory": true,
      "advisoryLookup": null,
      "runtimeWorkload": null,
      "aiExcerpts": null
    }
  },
  "summary": {
    "coverageComplete": false,
    "assessmentStatus": "incomplete"
  }
}
```

This is an excerpt; other report fields are omitted. A zero-finding result in this state is Unassessed and exits 2. It cannot become complete because GPT supports a clean result. Unrequested optional phases remain unassessed even when overall coverage is complete for the requested scope. `scope` retains phase status, inspected implementation references, and workload/excerpt limitations.

For a 1.0 report, read `summary.coverageComplete` as overall completeness and `coverage.complete` as source completeness. Do not substitute the latter when the former is absent; overall coverage is then unrecorded.
