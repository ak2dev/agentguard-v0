# Architecture

```mermaid
flowchart TD
  A[Local path or public GitHub repository] --> B[Bounded acquisition and preprocessing]
  B --> C[Static rules and capability evidence]
  C --> D[Purpose comparison]
  C --> N[Server / registered-tool capability graph]
  N --> O[Distinct-tool data-access + egress/write pairs]
  O --> P[Structural paths + explicit analyst policy: Outcome 6a]
  P --> I
  B --> E{Explicit dynamic request?}
  E -->|Yes| F[Restricted Docker invocation]
  E -->|No| G[Runtime marked not run]
  F --> H[Bounded trace parsing and observations]
  D --> I[Versioned assurance ledger and risk ceilings]
  H --> I
  G --> I
  I --> J[HTML / JSON / SARIF reports]
  K[Labeled dataset manifest] --> L[Evaluator]
  L --> A
  J --> L
  L --> M[Confusion matrix and measured metrics]
  Q[Server-level composition fixtures] --> R[Dedicated composition evaluator]
  R --> A
  J --> R
  R --> S[Composition-only confusion matrix and coverage]
```

`acquireTarget()` resolves an analyst-selected local input or downloads a public GitHub archive. Compressed and expanded size limits guard acquisition. Extraction permits regular files and directories under one archive root, excluding links and rejecting traversal, malformed tar checksums and nonportable names. GitHub scans are isolated in a temporary directory with guaranteed cleanup.

`analyzeProject()` performs bounded traversal and classifies textual evidence. It follows declared package and MCP executable entries through normally excluded build directories, while unresolved/excluded executable content lowers coverage. Bounded language-aware lexical processing distinguishes comments and literals in supported JavaScript/Python constructs. Overlapping normalized text windows preserve original line locations for prompt findings. Structured JSON/JSONC credential collection and redaction precede AI excerpt selection. Unsupported sensitive configuration can withhold all source from GPT. See `STATIC_HARDENING.md` for boundaries.

CLI `scan` runs static CPU work in a killable worker through `analyzeWithDeadline()`; the parent retains acquisition and cleanup ownership. A timeout/resource failure produces incomplete coverage rather than a clean report. Web jobs already use a bounded worker. Neither worker executes target source.

`reviewDependencies()` receives bounded original manifest/lockfile records through a private callback, separate from redacted AI evidence. Inventory maps exact supported npm/Python versions. Explicit advisory opt-in sends identity triples to fixed OSV endpoints; an explicit library-supplied snapshot is an offline alternative. Raw records are discarded after review. Missing/unsupported inventory and failed requested lookup lower overall coverage.

`analyzeComposition()` maps supported MCP server registrations to handler source
and capability evidence. It pairs capabilities belonging to distinct tools in
the same server, tracing bounded named helpers and supported relative imports.
Purpose declarations provide context but do not lower structural findings.
Only an explicit analyst-owned exact-path policy can record an acceptance;
accepted findings, reasons and unmatched policy entries remain auditable.
It does not merge arbitrary repository capabilities,
execute target code, or ask a model to interpret purpose. The graph, candidate
paths and mapping limits are included in `report.composition`; its findings
enter the existing per-rule scoring engine under `cross-tool-composition`.
Incomplete detected bindings are reflected in overall assessment coverage.
Reports keep the graph separate from single-tool mismatch and prompt injection.

`evaluateCompositionDataset()` measures composition finding presence against
independent fixture labels. It does not substitute the overall risk threshold
for the composition prediction. See [Outcome 6a](CROSS_TOOL_COMPOSITION.md).

`runDynamic()` validates prerequisites and the analyst's entry point, stages source with safe traversal, invokes only the supplied Docker monitoring image, parses bounded output and cleans up. Absence of Docker or monitoring support yields an unavailable/failed state. The scanner still emits the static findings and requested-runtime failure state.

`scanTarget()` coordinates acquisition, static analysis and optional runtime analysis; records elapsed time; merges findings; sanitizes output strings; and produces a versioned report. `assessSecurity()` evaluates a fixed evidence case with noncompensatory risk ceilings. The shared adapters retain the exact ledger, scoring input, methodology hash and risk groups for reproduction. See [the mathematical contract](SCORING_MODEL.md).

`renderHtml()` creates a single offline report artifact. The browser only displays local report data. Its fixed script controls tabs, text/severity filters, evidence expansion, print and JSON export. Untrusted strings are HTML escaped and embedded JSON uses Unicode escapes for dangerous delimiter characters. The report does not fetch resources or run target content.

`evaluateDataset()` invokes the same scanner for labeled inputs and calculates binary detection metrics at a chosen threshold, with labels and errors preserved. Synthetic dataset generation and evaluation are explicit commands, not part of a normal scan.

## Extending the prototype

Add rules in the static rule module with precise context requirements, evidence, redaction, severity and remediation. Add regression cases that contrast malicious patterns with legitimate comparable behavior. Prefer reducing false alerts over adding broad keywords without context. Version scoring changes and re-run the evaluation.

For production maturity, extend full language parsers and proven data flow, schema-aware MCP variants, supported lockfile ecosystems, independently annotated real-world samples, reproducible image digests, richer MCP invocation workloads and signed policies. Runtime identity separation still shares a container kernel and needs real integration validation. Preserve the no-execution static boundary and explicit incomplete coverage throughout.
