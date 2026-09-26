# Review remediation and remaining work

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

This change responds to the 11 September 2026 review of AgentGuard 0.1.0. It changes the active project at the workspace root; the nested `agentguard/` archival copy and historical evaluation reports are unchanged. The scanner remains a heuristic research prototype. A completed assessment describes its stated scope, not installation safety.

## Correctness boundaries implemented

| Review finding | Change | Regression evidence |
| --- | --- | --- |
| Executable hidden by an asset suffix | Entry context selects the language independently of its suffix. Already-read documents can become code; explicit assets can be read through the bounded collector. Main, module, bin, exports, supported relative imports and MCP interpreter entries are followed. Unsupported or unresolved paths lower coverage. | `test/static-review-regressions.test.js`: `.js`, `.png`, `.txt`, extensionless rename matrices, Python interpreter context, import chains and retained bounds. |
| Secret detected but absent from shared inventory | Whole-file and line-level literals populate the same inventory before evidence. Newline boundaries and escaped spellings are handled; ambiguous sensitive expressions withhold source. Later discoveries join the same inventory and the final redaction pass. | Serialized requests for both GPT passes are intercepted locally. Python/JavaScript final and nonfinal assignments, decoded/escaped cross-file copies and structured JSON controls are checked. No live provider request is used. |
| Runtime parser silently discards late events | All lines in the supported parser byte budget are processed. Analysis limits and unresolved paths carry explicit incompleteness into runtime status, summary, scope and SARIF. Observation presentation limits are separate. Late rule types survive the finding-evidence cap. | Below/at/above the former 30,000-line threshold, observation and finding caps, parser byte limits, orchestration and report propagation. |
| Relative source writes missed | Track cwd changes and process inheritance; reassemble interrupted syscalls. Unknown directory-descriptor path resolution is explicitly incomplete. | Initial `/sample`, `chdir`, forks, unfinished/resumed calls, unknown descriptors and harmless `AT_EMPTY_PATH` metadata operations. |
| Missing required transitive dependencies reported complete | Resolve required edges through the npm lock hierarchy; distinguish optional edges and peers; compare manifest and lock declarations. Inventory issues also prevent completed advisory coverage. | Missing transitive offline snapshot, valid hoisting/nesting/scoped packages, optional/peer controls, aliases and inconsistent manifests. |

Path containment, link rejection, byte/file/traversal limits, static no-execution, per-scan GPT consent and separate advisory consent remain in force. Npm validation is structural and does not reproduce the full range/override/platform solver. The runtime parser does not reconstruct a complete directory-descriptor lifecycle; unresolved paths remain visible.

## Scope, score and reproducibility

The reflection/class-handler follow-up adds bounded literal `getattr`, bracket and `globalThis` resolution with single-assignment aliases, local class instance `.bind` mapping with `this.method()` helper tracing, and explicit incompleteness for supported detection paths that cannot be resolved. The new tests are `test/static-reflection.test.js` and `test/composition-class.test.js`; their supported subsets are documented in [static hardening](STATIC_HARDENING.md) and [composition tracing](CROSS_TOOL_COMPOSITION.md). These are supplementary lexical checks, not a general language parser or data-flow engine.

Report schema 1.1 names source processing `coverage.sourceAnalysisComplete` and the combined requested assessment `assessmentCoverage.complete`, with separate phase gates. Legacy booleans retain their original meaning. [Inline schema descriptions and migration guidance](REPORT_SCHEMA.md) explain why complete source analysis can coexist with an incomplete composition assessment.

The GPT follow-up re-redacts generated first-pass text before verification and requires static-review evidence to include the original finding line. Adversarial intercepted-request tests preserve fixed instruction roles, routing, no tools, strict accepted output, static score/findings, and incomplete coverage. Both passes remain vulnerable to model persuasion; these enforceable application controls do not solve prompt injection. See [AI Review](AI_REVIEW.md).

JSON, text, HTML and SARIF reports distinguish configuration, implementation source, dependency inventory, advisory lookup, AI excerpts and the runtime workload. An `npx`, `uvx`, remote service or unresolved command reference leaves implementation coverage incomplete, including a version-pinned reference and a scan containing unrelated source files. A zero-score incomplete result is Unassessed.

Reports show the highest finding severity beside aggregate risk and coverage. Score weights and bands are unchanged. CI can select finding severity directly:

```console
node src/cli.js scan ./source --fail-on-severity medium --out reports/source-review
```

Exit 1 means the requested score or severity threshold was met; incomplete assessment takes precedence with exit 2. `--fail-on` retains its aggregate-score behavior. There is no option that turns incomplete coverage into successful CI output.

The scan manifest includes per-file SHA-256 values from the exact bytes read, an aggregate content identity, scanner JavaScript source digests, enabled phases, static limits, analyst-policy and supplied advisory-snapshot identities, and runtime entry/interpreter/input/image identities. Digests that match discovered secrets are withheld and provenance is incomplete. Commit provenance is read from ordinary local Git metadata or GitHub archive metadata when available; missing/linked/worktree metadata is explicitly unresolved. The inspected-file hashes still identify local modifications or mutable branch content. This is a record of successfully read files, not an atomic filesystem snapshot, signed attestation, or hash of excluded content.

## Workflow for referenced implementations

Static scans do not fetch or execute the package named by an MCP command. To assess one, the analyst can provide its corresponding unpacked source:

1. Select the exact package release or repository commit and obtain its source using the analyst's existing artifact-review process. Retain the package identity and integrity information. Do not run an installer or lifecycle scripts to prepare this scan.
2. Scan the configuration and supplied source separately, saving both reports:

   ```console
   node src/cli.js scan ./mcp.json --out reports/mcp-configuration
   node src/cli.js scan ./reviewed-package-source --out reports/package-source
   ```

3. Compare the configured package/version to the supplied artifact, record the mapping, and review both manifests and coverage gaps. A source scan does not automatically establish that it is the artifact a launcher will use. Configuration coverage remains explicit.
4. Request `--dependency-review` or `--ai-review` only for the scan whose data transfer is intended. Both remain off by default. Static inspection never runs installation scripts or source.

An integrated package resolver remains future work: an explicit selected pinned artifact, allowlisted registry retrieval, integrity verification, bounded archive extraction, no lifecycle scripts, and a report binding configuration references to inspected content. Do not implement it as an implicit `npx` or package installation.

## Real sandbox gate

`.github/workflows/runtime-validation.yml` runs the Node/Python suites and explicitly builds and runs the scanner-owned sandbox on an Ubuntu 24.04 Linux Docker host. It retains image inspection (including immutable image ID and available repository digests), kernel/Docker/Node versions, scanner commit/file digests and smoke output. The smoke command fails when Docker or any assertion is unavailable. It covers actual seccomp state, target identity and capabilities, protected observer data, detached-child cleanup, a JSON-RPC workload with a vendored helper, and failure when a required `node_modules` dependency is excluded from staging.

After Docker became available, the image build and ten-fixture real smoke suite passed on Windows Docker Desktop 4.90.0 / WSL2 Linux amd64 with Engine 29.7.2. Live testing found and fixed missing build-context entries for the Python runner/launcher and incompatible compression of a single retained local log file. The late-credential workload processed 30,635 trace lines with complete analysis and its credential finding retained. The image identity, platform, source hashes and per-fixture results are in [the runtime validation record](RUNTIME_VALIDATION.md). The workflow has been added locally; no remote CI run or branch-protection requirement has been configured. Native Linux, ARM64 and other deployment combinations still need their own recorded runs. Dependency installation inside the sandbox remains unsupported.

The action inputs follow the upstream [checkout](https://github.com/actions/checkout), [setup-node](https://github.com/actions/setup-node) and [artifact retention](https://docs.github.com/en/actions/tutorials/store-and-share-data) documentation.

## Next milestones and acceptance gates

1. **Independent evaluation.** Recruit independent label reviewers and add unrelated repositories with immutable source, licenses and vulnerable/fixed issue-level labels. Keep project/vulnerability families together, freeze scanner source hashes and label mappings before holdout execution, and adjudicate disagreement without tuning on the holdout. Report usable-assessment, partial/error/abstention rates and observed missed issues alongside conditional precision/recall and per-project false positives. A partial result stays in the requested denominator. Renaming/formatting variants are metamorphic regressions, not extra independent projects.
2. **Parser-backed analysis.** Introduce bounded parser adapters for JavaScript/TypeScript and Python with explicit unsupported/error states. First support entry/import/alias resolution, then user-controlled tool arguments reaching process/filesystem operations, then credentials reaching network operations. Preserve original source ranges, confidence and unresolved-flow reasons. Compare against frozen independent cases before changing scores. Parser failure must never produce a completed clean result.
3. **Score calibration.** Keep maximum finding severity and completeness policies available independently of the aggregate score. Propose revised weights/bands only after measuring legitimate and malicious inputs from independent projects, publishing misses, false positives and abstentions.
4. **Deployment validation.** The local Docker Desktop / WSL2 Linux amd64 gate has passed. Run the gate on other deployment platforms, retain immutable image evidence and make its named check required in the repository. Add realistic reviewed installed-dependency workloads before expanding platform support.

That earlier baseline used two revisions of one project with no completed cases; its undefined accuracy, precision and recall remain null. The September 13 follow-up adds grammar parsing, focused input/decode-to-execution tracking, structural shared-state composition severity, a central coverage ledger and six externally labelled snapshots across three repositories with an explicit holdout. This remains bounded analysis, not complete interprocedural proof or commissioned independent human review. See [the updated evaluation policy](REAL_WORLD_EVALUATION.md#expanded-catalog-and-separate-holdout) and [current validation evidence](REVIEW_FIXES_2026_09.md). Live provider validation is not claimed. The Docker result covers only the recorded platform and scanner-owned workloads.

## Verification of this change

The subsequent reflection/class/GPT follow-up passed **383 Node tests with zero
failures and one Windows file-symlink skip**, four isolated end-to-end report
reproductions, and a local HTTP check after restarting AgentGuard. The new evidence
is under `reports/reflection-followup/`; see [the current validation record](VALIDATION.md).
The measurements below preserve the earlier correctness-boundary release.

Executed with Node v24.11.0 on Windows x64:

| Check | Recorded result |
| --- | --- |
| Full Node suite, including background lifecycle tests | 322 passed, 0 failed, 1 skipped because this host cannot create file symlinks. See `reports/review-node-tests.log`. |
| Python monitor/hook tests | 13 passed. See `reports/review-python-tests.log`. |
| Real Docker smoke follow-up | Exit 0; ten fixtures passed their expected success/failure/timeout assertions, including credential detection after 30,000 trace lines and removal of all ten containers. See `reports/runtime-validation-desktop/smoke.txt`. The earlier unavailable attempt remains in `reports/review-docker-smoke.log`. |
| Runtime/assessment tests after live corrections | 31 passed, 0 failed. See `reports/runtime-validation-desktop/node-tests.txt`. |
| Synthetic corpus rerun | 190/200 usable assessments (95%), 10 partial (5%). Conditional accuracy/precision/recall remain 1 on those correlated synthetic cases; this is not independent accuracy. See `reports/review-synthetic.json`. |
| Real-world baseline rerun | 0/2 usable, 2 partial, null conditional accuracy/precision/recall, two observed unmatched known-vulnerable expectations. See `reports/review-real-world.json`. |
| Report artifact | `reports/review-example.html`, `.json` and `.sarif` demonstrate scope, severity and provenance on the benign example. |

Both evaluation commands return exit 2 for incomplete coverage while writing their measured results. Historical reports remain unchanged. Live Windows launcher interaction, real provider calls and remote CI execution were not validated by these checks.
