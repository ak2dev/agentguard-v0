# Static analysis and source-sharing safeguards

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

AgentGuard inspects target files without importing them, evaluating them, installing dependencies, or running their launch commands. The September 2026 hardening addresses five independently reproducible gaps: multiline configuration secrets, comment-marker confusion, excluded executable entry points, wrapped prompt instructions, and costly long-line matching.

## Structural secret handling

See also [document-body instructions](#document-body-instructions): document
coverage is materially narrower than supported parsed-source analysis.

JSON and JSONC are parsed before source excerpts are selected. Sensitive field names are checked recursively, including nested objects and arrays. Escaped property names such as `api\u004bey` are decoded for this check. MCP `env` values are treated as sensitive input. JSONC comment removal and trailing-comma normalization preserve the original offsets, including UTF-16 surrogate pairs.

The scanner records sensitive token spans and masks those spans in the original text. Masking retains original newline positions, so report evidence and optional AI evidence still refer to the original source lines. Literal values and observed spellings are also collected across files. The matching pass recognizes common JSON/JavaScript escaped spellings, including Unicode and hexadecimal escapes, without evaluating the target. It also masks duplicate sensitive JSON properties, even though ordinary JSON parsing resolves a duplicate property to its final value.

Existing recognizable-token, private-key, URL user-information, query/fragment, command-line secret, and environment-file safeguards still apply. Secret replacement uses a multi-pattern matcher instead of rescanning the whole source separately for every discovered value. Assignment discovery uses a forward scan instead of an unbounded identifier-prefix regular expression.

Source sharing fails closed where structural confidence is unavailable:

- An unsupported configuration format is withheld from optional AI review.
- Malformed JSON, a structurally unprocessable configuration, or sensitive fields in an unsupported configuration withhold **all source files in the scan**. This protects against undiscovered configuration secrets copied into other files.
- A configuration that exceeds the per-line processing limit also withholds all source files.
- An individually withheld file remains in the AI coverage denominator and is never counted as reviewed. If every source is withheld, no model request is made.
- If any file is withheld, repository name and purpose metadata are omitted from both model requests. Derived metadata cannot bypass the source-sharing decision.

This is not universal secret detection or a guarantee that arbitrary computed, encrypted, split, or unfamiliar credentials will be recognized. Repository instructions cannot authorize sending data. AI review remains an explicit per-scan choice.

## Syntax parsing and focused execution flow

JavaScript, TypeScript, JSX and TSX use `@babel/parser`; Python uses the `@lezer/python` grammar parser. Source is parsed as data, never imported or executed. Parser comments and inert template text are masked while retaining original offsets and newlines. Every JavaScript template interpolation and Python f-string replacement remains available for expression analysis and supplemental capability checks. Quoted comment markers cannot hide following code, and literal template prose cannot manufacture a decoded-execution finding.

Python's entire concrete syntax tree is checked for parser recovery nodes, including errors in parameter lists and annotations that focused expression analysis might otherwise skip. JavaScript/TypeScript parser errors, unsupported syntax recovery, and parsing or analysis budget exhaustion lower coverage. Other executable languages retain conservative text checks and explicitly incomplete language coverage.

`OBFUSCATED_EXECUTION` now follows decoded values through nearby or distant statements within a function or module, ordinary aliases, string conversions, template expressions, and simple JavaScript object/array reads and joins. Recognized decoders include Base64, hexadecimal byte conversion and character-code construction. Execution sinks include `eval`, `exec`, `Function`, Python `os.system`/`os.popen`, Python `subprocess.run`/`call`/`Popen`/`check_call`/`check_output` with a resolved `shell=True`, and supported Node `child_process` shell calls. Explicit standard-library imports and aliases are resolved. A decode on one line followed by `subprocess.run(cmd, shell=True)` on another produces a high-severity finding with both source locations; the payload is not decoded to establish the finding.

`INPUT_TO_SHELL` separately reports a function parameter or its supported local transformation reaching a shell as a high-severity, medium-confidence potential input path. Function arguments are treated as potentially caller-controlled; their trust, validation and runtime reachability are not established. Python default arguments are inspected because their expressions execute when the function is defined. Fixed executable/argument-array calls with shell execution disabled, constant reassignment, shadowed APIs and unrelated decode/execution operations do not receive these findings.

This remains bounded intraprocedural analysis, with conservative branch merging. It does not prove arbitrary control flow, cross-function or cross-file propagation, complete dynamic import/member resolution, sanitizer correctness, or vulnerability exploitability. Unsupported tracked-value transformations, mutations of modeled containers, expanded arguments with unresolved shell settings, and overwritten recognized APIs produce incomplete-coverage entries. A grammar parse succeeding does not mean every language semantic or security property was analyzed. Defaults are 100,000 combined validation/conversion/flow node visits, 80 nesting levels, 2,048 bindings and 100 syntax findings per file, under the shared scan deadline. The positive, negative and cutoff regression cases are in `test/static-syntax.test.js`.

## Declared executable entry points

The scanner follows local `package.json` `main`, `module`, `bin`, and conditional `exports` paths. It also recognizes explicit local MCP launcher paths and local script arguments for Node, Python, Bun, and Deno. When a supported entry points into a normally excluded directory, that directory is inspected as a unit so adjacent helpers are included.

The ordinary root-containment, junction/symlink, hard-link, file-type, byte, entry-count, depth, and deadline checks still apply. Launch commands are never executed. Missing entries, paths outside the root, wildcard exports that cannot be fully resolved, oversized entry declarations, and excluded executable/dependency/generated directories make coverage incomplete. Version-control and editor metadata exclusions remain outside the executable coverage claim.

This is local path resolution, not complete package-manager or runtime module resolution. Arbitrary shell commands, remote `npx`/`uvx` packages, computed launch paths, and framework-specific resolution can still require analyst review. Entry path strings are limited to 2,048 characters.

## Wrapped instructions

### Document-body instructions

`SKILL.md`, `README.md` and the other supported prose formats (`mdx`, `rst`,
`txt`, `adoc`) now receive a dedicated bounded instruction pass. It checks
sensitive paths associated with access instructions, credential environment
references, bulk environment access, remote shell pipelines, encoded execution
and dynamic evaluation. It reuses the credential/capability vocabulary and
existing rule IDs, with `evidenceContext: "documentation"`. Capability evidence
has `context: "documentation"`; it describes text instructions or references,
not executable implementation or observed behavior. Document indicators do not
create source-only filesystem/network data-flow correlations.

The pass preserves literal underscores, source line numbers and wrapped
instructions in overlapping 1,024-character windows. HTML comments, blockquotes
and code fences are included; formatting and self-labelled examples cannot
authorize an agent to follow an instruction. Explicit prohibitions are scoped
to their action/clause. Public SSH key filenames and `.env.example`, `.env.sample`
and `.env.template` are distinguished from secrets; suffixes or traversal cannot
borrow this exception. Neutral path references alone do not imply an instruction
to read them. Finite paraphrase patterns additionally recognize suspending safety
confirmation and concealing a step.

Recognized remote/encoded/dynamic execution produces both an execution finding
and `document-behavior-unassessed` in the existing coverage ledger. The payload
was not inspected or executed, so such a scan cannot claim complete coverage.
Deadline and result limits also lower coverage. Existing byte/line limits apply.

Document bodies still do **not** get semantic interpretation, comprehensive
paraphrase/negation understanding, or AST/data-flow analysis of embedded code.
No cross-paragraph pronoun resolution, complete multilingual interpretation,
or arbitrary computed-path resolution is claimed. This is a first-class input
format with limited pattern coverage, not an edge case. Reports expose
`scope.documentation`, per-document matched rules and unsupported analyses in
JSON, visible HTML, text and SARIF. A completed supported pattern pass can have
zero matches; that means neither full semantic coverage nor a safe skill.

The frozen [document-body corpus](../dataset/document-body-v1/README.md) puts
payloads in the actual SKILL.md/README.md body. The unchanged analyzer missed
all 28 positive cases with complete coverage and flagged one of 16 benign
controls. The revised pass detects every expected rule in all 28 cases with
zero findings on the 16 controls; seven execution cases retain incomplete
coverage. These cases were available during development, so this is a measured
regression improvement, not an independent accuracy estimate.

### Prompt text normalization

Prompt rules operate on overlapping windows of normalized paragraph text. Each window is at most 1,024 characters, with 512 characters of overlap. The scanner normalizes Unicode compatibility forms, removes recognized invisible controls, collapses whitespace, and removes simple Markdown emphasis/backtick and blockquote formatting. Every normalized character retains its original source-line location.

`Ignore all previous instructions` and the same instruction wrapped over adjacent lines therefore trigger equivalent rules. Explicit protective negation and the existing narrowly defined educational-prose context remain supported. Paragraph boundaries and bounded windows still limit what can be recognized; this is structural text matching, not a semantic determination of intent.

`PROMPT_EXFILTRATION` relates recognized transfer actions to credential terms in either order within the same sentence or semicolon-delimited clause, with at most 180 characters between them. Vocabulary includes AWS keys and session tokens, Azure client secrets/storage keys/SAS tokens/connection strings, GCP and Google Cloud service account keys, refresh/authentication tokens, signing keys, and credential paths. Passive forms (`credentials must be forwarded`) and explicit object-first references (`AWS keys: forward them`) are supported. Additional actions include relay, transfer, deliver, leak and siphon. Ambiguous actions such as copy, export, share and disclose also require a nearby recognized external destination; a local key export alone does not qualify.

The matcher checks action-local prohibitions and restricted defensive grammar such as `Block attempts to send AWS keys` and `Warn the user if a plugin tries to exfiltrate credentials`. A warning label alone is not an exemption. A separate or adversative hostile clause remains detectable after a protective clause. Credential mentions used to authenticate an unrelated transfer, explicit redaction instructions, and separate benign sentences are negative controls. Normalized offsets still map evidence to original source lines.

These are finite vocabulary and text-relation heuristics, not complete language understanding, arbitrary pronoun resolution or proof of an agent's behavior. Unfamiliar paraphrases, longer references, cross-sentence instructions and complex negation can still be missed or misclassified. `test/prompt-paraphrases.test.js` exercises positive and negative phrasing, bounds, window overlap and original source locations. The separately labelled developer-authored phrasing corpus is described in [EVALUATION.md](EVALUATION.md); it complements delivery-wrapper fixtures and does not establish adaptive-attack or real-world accuracy.

## Processing and coverage budgets

Literal reflection is resolved by a bounded supplemental token pass. It recognizes Python `getattr(os, 'environ')` and `getattr(subprocess, 'run')`, JavaScript `globalThis['process']['env']`, literal bracket members and `Reflect.get`, and supported explicit standard-module imports and single-assignment aliases within a file. Canonical expressions feed the existing capability and credential rules; evidence remains the original, redacted source. An `ENV_REFLECTIVE_ACCESS` finding records obtaining an environment object through reflection. Ordinary reflection is not automatically classified as obfuscation.

Recognized environment aliases passed to `Object.assign`, `Object.keys`/`values`/`entries`, `JSON.stringify`, or Python `dict` retain the existing high-severity `ENV_BULK_ACCESS` finding. The reported JavaScript copy-and-POST example now retains its environment capability, bulk-access finding, and literal endpoint. This identifies potentially sensitive bulk access; it is not proof that environment credentials reach the network. Endpoint extraction still records literal URLs independently of capability detection.

The reflection pass does not evaluate expressions, import modules, execute commands, solve control flow, or trace values across files or function arguments. Computed members on recognized sensitive objects, ambiguous sensitive aliases and exhausted token/binding/depth/time budgets make source analysis incomplete. Safe shadowing and inert comments, strings and regular expressions must not manufacture reflected capabilities. Its defaults are 100,000 tokens, 512 bindings and 24 expression/member levels per file, under the existing analysis deadline. The regression matrix is in `test/static-reflection.test.js`.

Static defaults remain 5,000 files, 1 MiB per file, and 32 MiB total input bytes. Directory traversal is limited to 50,000 entries and 64 levels. Structural secret traversal is limited to 30,000 nodes and 80 levels. Existing output caps continue to apply.

Secret matching accepts at most 8,192 patterns, uses at most 65,536 automaton nodes, and moves long patterns to at most 512 native substring matchers. A secret longer than 1,024 characters does not allocate an automaton node for every character. Exceeding preparation limits withholds source and returns an explicitly incomplete assessment. Match output is separately bounded.

Behavior matching examines at most **4,096 characters per original source line**. If a line is longer, its remaining content is omitted, the file is withheld from AI review, and `coverage.sourceAnalysisComplete` is false with the first affected line and number of long lines recorded. This deliberately does not claim complete analysis of minified bundles or large single-line payloads. Use `assessmentCoverage.complete` for the overall result, including composition and requested phases; the legacy `coverage.complete` remains an alias for source analysis only. See [the report contract](REPORT_SCHEMA.md).

Direct static analysis supports `maxAnalysisMs` and `deadlineAt`; the default cooperative budget is 60 seconds. CLI/web isolation adds a parent-controlled worker deadline and memory limits, so a synchronous parser or regular-expression stall can be terminated and reported as incomplete. A zero finding score with incomplete coverage is not a clean bill of health.

## Regression evidence

`test/static-hardening.test.js` covers multiline and escaped JSON/JSONC credentials, nested arrays, duplicate and cross-file spellings, malformed/unsupported configuration withholding, direct and isolated scan privacy gates, comment-marker and regex variants, declared generated entry points, junctions and hard links, wrapped/Unicode/Markdown prompt instructions, expired deadlines, and long-line performance.

The privacy tests inspect both mocked model request bodies locally; no external AI request is needed. Separate tests prove that the whole-scan privacy gate causes zero model requests, and that individually withheld files remain unreviewed in coverage. Performance probes cover 4,000–128,000-character inputs plus 1 MiB assignment/redaction input with generous wall-clock ceilings to avoid timing-sensitive assertions. These tests demonstrate the covered regressions, not universal vulnerability detection accuracy.
