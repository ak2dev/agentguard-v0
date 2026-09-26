# Outcome 6a: cross-tool capability composition

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

AgentGuard evaluates data access and outbound transfer within one tool and across tools exposed by the same recognized MCP server. `SAME_TOOL_DATA_EGRESS` and `CROSS_TOOL_DATA_EGRESS` identify these separately. The declared purpose is context, not authorization. See [current review results and remaining limits](SECURITY_REVIEW_FOLLOWUP.md).

For example, `read_document` can have a reasonable description and read a local file, while `submit_item` can have a reasonable description and POST caller-supplied text. Their individual descriptions need not be suspicious. If the server advertises only document reading, the combined surface can provide a path from local data to an external service. AgentGuard reports the two contributing tools, their source evidence, and the declaration coverage needed for review.

## Structural check

The graph contains recognized servers, tools and handler capability evidence. A data-access and egress pair in one handler produces the same-tool rule; a pair across tools in one server produces the cross-tool rule. Separate servers are not joined. Independent project-level filesystem/credential/network correlations can still span modules or server instances, with explicit wording that no data flow is established.

The mapper recognizes JavaScript/TypeScript `McpServer` registrations, literal ESM and CommonJS SDK/API imports, named handlers, and Python `FastMCP` decorators. SDK v1 low-level `Server` registrations use `CallToolRequestSchema`: literal cases in a switch on `request.params.name` are mapped, while recognized if branches retain partial fallback coverage. SDK references without mapped constructors remain partial. Other SDK versions and dynamic dispatch are not implicitly supported. HTTP/HTTPS request, process-based curl/wget, socket and DNS APIs now produce egress evidence with partial destination/payload coverage. Plain literal public GET controls still do not establish a transfer.

The `not_applicable` status means: **No recognized MCP server construct found; other tool-dispatch patterns are not assessed by this check.** JSON and SARIF preserve this explanation in `composition.scope.detail`, and HTML and text reports display it explicitly. An empty or ordinary source file can still have complete source coverage; this status does not establish that arbitrary agent-tool code has no composition risk.

A narrow scope check also recognizes potential JavaScript dispatch tables outside MCP: a module-level object referencing at least two distinct module-level functions, each with a single simple destructured-object parameter and a block body, alongside a filesystem import and either a supported network import or a `fetch(...)` call. These candidates produce `partial` composition coverage with an `UNSUPPORTED_TOOL_DISPATCH` unresolved reason and source location. The incomplete phase propagates to overall assessment coverage. This does not create a tool graph or a risk finding. Mere pairs of helper functions, quoted/commented tables, one-handler tables, nested tables, and files without both API categories do not trigger this heuristic. Other dispatch forms remain outside this check and retain the explicit scope explanation.

Named module-level helper calls propagate capabilities back to the registered tool. The mapper follows same-file named functions, JavaScript relative named/default/namespace imports with explicit source exports, and Python explicit relative imports of named functions. For example, a handler in `server.js` calling `loadDocument()` from `./files.js` carries that helper's supported filesystem-read evidence. Source files are indexed from already acquired scanner records; the mapper does not import or execute them, resolve packages from the host, or fetch missing source. Distinct servers retain separate tool sets even when they share helper files.

Local JavaScript classes support `const handlers = new Handlers()` followed by `server.registerTool('read', {}, handlers.read.bind(handlers))`. The receiver must be the same stable instance. The mapper follows direct `this.helper()` calls and retains their source locations and call paths. Simple scalar or empty-container constructor state is supported, as are ordinary state reads and writes inside mapped methods. A bounded shared-state refinement, described below, recognizes a read result stored in an instance field and used in another method's payload. Imported classes, inheritance, class fields, accessors, instance aliases, method/prototype replacement, extra bound arguments, side-effecting constructors or parameter defaults, computed parameter keys, and computed dispatch remain explicitly partial. Simple nested destructuring is supported. Continued constructor expressions and explicit `Object.prototype` or `Function.prototype` metaprogramming invalidate local class assumptions. A detached `handlers.read` is not assumed to preserve its receiver. These checks do not reconstruct arbitrary proxies, getters or mutations imported from elsewhere.

Capability evidence contains a bounded `callPath` with caller file, line, and resolved callee. This is interprocedural capability propagation, not argument-level taint analysis or proof that a value returned by one tool can be transferred by another. A trace visits at most 64 functions and eight levels per tool. Cycles, unresolved helpers, shadowed names, ambiguous source extensions, missing source, malformed reachable source, and exceeded bounds explicitly make composition coverage partial. Assigned aliases, dynamic imports/dispatch, re-exports, CommonJS helper exports, external packages, nested closures, and object-oriented dispatch outside the local-class subset remain unresolved.

Capability pairs have **Medium** severity and contribute 30 points. A supported local read result sent in the same handler has **High** severity and `bindingStrength: local_payload`. A read result assigned to module state or one stable instance field and sent by another tool remains **High** with `shared_state_payload`. For example, `const data = readFileSync(a.path); fetch(url, {method:'POST',body:data})` qualifies within one tool. Neither case proves runtime reachability or successful exfiltration.

Scoring version 1.3 raises Medium composition contributions from 12 to 30. Supported payload bindings retain the High 60 floor. Isolated broad declarations and credential references have a separate 30 floor; other High findings retain 60. Ordinary Medium rules still weigh 12. Zero/complete is No known patterns matched; incomplete scores below 30 are Unassessed. Weights remain uncalibrated.

The stronger tier follows straight-line local assignments, simple container values, string concatenation, and `JSON.stringify` / imported `json.dumps`. It distinguishes Python function locals from explicit globals and JavaScript local declarations from module state. Explicit overwrites, shadowed bindings, unrelated payloads, separate class instances, and unawaited filesystem promises do not establish the stronger tier. Branches and short-circuit expressions, nested scopes, compound/destructuring/annotated writes, object-alias mutations, duplicate or dynamic payload keys, arbitrary transformations, argument/return-value propagation through helpers, and runtime mutations are outside this refinement. Such pairings retain their ordinary capability finding. A helper's direct shared-state read/write evidence can propagate with its call path; this does not reconstruct arbitrary effects of helper calls. Neither tier proves invocation order, reachability, permissions, consent, malicious intent, or successful exfiltration.

Server purpose comes from supported server metadata, with a repository-purpose fallback only when a single recognized server makes that attribution unambiguous. Declaration coverage remains a keyword check. It recognizes affirmative verbs such as read, retrieve, process, sync, send, and back up, and nouns including notes, messages, reports, images, logs, tickets, files, and credentials. Inflected forms are included. The vocabulary is finite and does not interpret arbitrary prose or other languages.

Declaration status is `declared` when both categories match, `unknown` when purpose text is absent, or `not_recognized` when available text does not match both categories. A `declarationNote` explains that a failed vocabulary match is not a claim that the author failed to disclose the behavior. `missingDeclarations` is retained for compatibility and names categories without a recognized affirmative match; it does not establish author intent. Version 1.2 replaces the earlier `undeclared` output; historical reports keep their original values. Declarations never lower either severity tier. Adding a claim such as "read local notes and sync notes to a cloud backup endpoint with user consent" cannot authorize the transfer or reduce its score.

Both transfer rules retain category `cross-tool-composition` for compatibility. Graph combinations include `severity`, `bindingStrength` (`capability_pairing`, `local_payload`, `shared_state_payload`) and relevant evidence. Same-tool findings have one tool ID; cross-tool findings have two. JSON, HTML, text and SARIF retain these distinctions. The historical benchmark below intentionally measures only `CROSS_TOOL_DATA_EGRESS`; the [review probe suite](../reports/security-probes.json) separately tests same-tool detection, scoring and honest abstention.

The HTML report has a **Cross-tool composition** tab; text exports retain the
tool-to-tool paths, and SARIF includes related source locations for both tools.
Evidence includes bounded source snippets and passes through the scanner's
secret-redaction boundary. Unresolved mappings include source locations and
reasons, and make the overall assessment partial. A fixed public GET is excluded
from egress; recognized variable-bearing URL/query requests can establish an
egress capability. Nested scopes and unresolved destinations are covered by
explicit limitations rather than inferred as completed analysis.

## Analyst-controlled acceptance policy

An analyst can explicitly accept a reviewed graph path using the scanner-side `compositionPolicy` option or a CLI policy file:

```powershell
node src/cli.js scan path/to/server --composition-policy path/to/analyst-policy.json
```

Copy exact identities from a prior JSON report's `composition.servers` graph:

```json
{
  "version": 1,
  "acceptedPaths": [
    {
      "serverId": "server.js:3:server",
      "sourceToolId": "server.js:3:server/tool:1",
      "targetToolId": "server.js:3:server/tool:2",
      "sourceCategory": "data_access",
      "targetCategory": "network_egress",
      "reason": "Reviewed document upload; deployment restricts source directories and outbound destinations."
    }
  ]
}
```

All fields are required. Policy supports exact string equality only: there are no regular expressions, wildcard matches, automatic repository-wide exceptions, or target-discovered policy files. Unknown keys, duplicate entries, incompatible categories, and malformed or oversized fields are rejected. The maximum is 500 accepted paths and a 1,000-character reason per path. The API does not take policy from `metadata`; policy must be supplied by the scanner caller independently of the scanned target.

Accepted paths remain in the graph and findings with `policyStatus: "accepted"`, `acceptanceReason`, and informational severity (zero risk points). Unaccepted paths retain their Medium or High severity according to binding strength. This acceptance changes only the identified server/tool/category combination; it is not a verification of a destination, permission boundary, deployment, or source revision. Review the evidence again after source changes. Reports summarize matched acceptances and unmatched policy entries; edits to server identities or registration order can make an old acceptance stop matching. A policy does not make partial source coverage complete.

Try the included [two-tool example report](../reports/example-cross-tool-composition.html)
or scan it locally with `node src/cli.js scan examples/cross-tool-composition`.
The current pre-generated dataset lives in `dataset/composition-v2`; its measured
result is `reports/composition-benchmark-v2.json`. The old `dataset/composition`
and report remain historical artifacts using the superseded declaration-based
criterion.

## Separate composition benchmark

Generate and evaluate the dedicated local dataset:

```powershell
node src/cli.js composition-dataset work/composition-dataset
node src/cli.js evaluate-composition work/composition-dataset/manifest.json --split test --out reports/composition-evaluation.json
```

The generator creates **48 synthetic server-level fixtures across 16 template families**: 30 expected positives and 18 expected negatives. Three variants per family change document and endpoint identifiers; these are correlated cases, not independent real-world samples. All generated samples are regression tests, with **no training set or independent holdout**. The rules and fixtures were developed together. Helper-tracing and acceptance-policy regressions are additionally tested in `test/composition.test.js`; shared-state severity and declaration vocabulary are tested in `test/composition-shared-state.test.js`. Those unit tests are not counted as independent benchmark samples.

Positive families cover modern and legacy JavaScript registration, named handlers, aliased SDK imports, Python decorators, and servers with complete, incomplete, or missing declarations. Individual tool descriptions remain ordinary functional descriptions. Negative families cover a single tool containing both capabilities, capabilities split across separate servers, public GET-only networking, documentation decoys, and servers containing only one side of the combination. Fixtures with both capabilities declared are positive under the current structural-risk criterion; earlier releases counted them as negative and allowed declarations to suppress the finding. Results across that criterion change are not directly comparable.

The evaluator uses `expectedComposition: true|false` labels and predicts positive only when an unaccepted `CROSS_TOOL_DATA_EGRESS` finding occurs in category `cross-tool-composition`. It does **not** threshold the overall risk score or treat prompt-injection/purpose-mismatch findings as composition detections. Thus a negative composition fixture can still receive a high score from other rules. Target declarations are not acceptance policies and do not turn a structural positive into a benchmark negative.

Output includes true positives, false positives, true negatives, false negatives, accuracy, precision, recall, F1-score, false-positive rate, false-negative rate, and average scanner wall-clock time. Missing, failed, or incomplete static/composition coverage is excluded from accuracy denominators and listed explicitly. The evaluator uses the central `reportCoverageComplete()` contract, requiring explicit source and summary completion and rejecting any failed overall phase gate. A rate with a zero denominator is `null`, not a measured zero. Scan time excludes manifest/source-path validation and has no warmup or repeated-trial correction.

Custom manifests must use `version: 1`, `benchmark: "cross-tool-composition"`, and a nonempty `samples` array. Each sample needs a unique `id`, a contained relative directory `path`, a `family`, a `split` of `train` or `test`, and a boolean `expectedComposition`. A family cannot occur in both splits. `--split all` evaluates both. Links, junctions, hard-linked source files, traversal, and duplicate sample paths are rejected or excluded before scanner entry. Generation refuses to overwrite an existing dataset.

All benchmark operations are static and local. They never import fixture handlers, install SDK dependencies, execute a tool or sandbox, or enable AI Review. Network endpoints in generated source use `.invalid` names.

## Interpretation and limitations

- This is a **potential combination of capabilities**, not proof of a reachable end-to-end data flow, malicious intent, or completed exfiltration. Output schemas, access controls, runtime consent, and data transformations can prevent a proposed composition.
- Analysis covers supported source registrations and bounded helper paths. It is not a complete interprocedural call graph and cannot establish the absence of composition in arbitrary languages, generated registrations, dynamically loaded plugins, or uninspected dependencies. Read the graph coverage beside the result.
- Keyword declaration coverage is narrower than semantic purpose matching. Synonyms, misleading declarations, and ambiguous prose can misclassify declaration context, but cannot suppress the structural finding. Legitimate tools intentionally combining these capabilities will still need review or a recorded analyst acceptance.
- A lower false-positive rate than semantic purpose matching is a **research hypothesis**, not an established result. It requires independently labelled real-world server examples and a controlled comparison. This regression benchmark makes no such claim.
- A composition-negative result means this separate rule did not identify its target condition within the analyzed scope. It is not an installation approval or a general safety classification.

This separate endpoint closes an evaluation gap: success on single-tool prompt injection and purpose mismatch alone does not demonstrate that a scanner detects risks arising from the capabilities of several tools considered together.
