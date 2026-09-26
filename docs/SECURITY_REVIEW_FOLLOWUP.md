# Security review follow-up

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

This record applies to the active workspace root. The nested `agentguard/` directory is an archive. Historical reports retain their original scanner versions and conclusions.

## Implemented changes

| Reported issue | Current behavior |
| --- | --- |
| Same-tool read and POST invisible | `SAME_TOOL_DATA_EGRESS` records both capabilities in one handler. A supported straight-line read-result-to-payload binding is High (`local_payload`); other pairs are Medium. |
| CommonJS reported not applicable | Literal destructured, renamed and namespace `require` imports are mapped. SDK references whose constructors/handlers cannot be mapped make composition partial. Computed module loading also makes source coverage incomplete. |
| Low-level SDK API | `Server` + `CallToolRequestSchema` supports literal cases in a switch on `request.params.name`; literal if branches produce findings with partial fallback coverage. Dynamic dispatch remains partial. |
| Egress API gaps | Node HTTP/HTTPS request, curl/wget process invocations, sockets and DNS produce egress capability evidence. Destination/payload resolution remains partial for these APIs. |
| Weak composition score | Medium composition pairs contribute 30 points independently. Supported local/shared payload bindings retain the High 60-point floor. Separate servers remain separate graphs; a project-level correlation can still flag filesystem/network exposure. |
| Dynamic construction | Parser-based bounded string concatenation/join resolves simple sensitive paths. Computed require/import/reflection/evaluation and high-entropy encoded-looking literals produce findings and explicit coverage issues. Aliases and shadowing have regressions. |
| Suffix-based inert content | Unclassified text is incomplete, recognizable code is classified from content, and script-bearing HTML/Vue/Svelte or notebook code is screened with explicit partial coverage. Full mixed-language parsing remains unsupported. |
| Prompt paraphrases and languages | Added obsolete-instruction phrasing and a bounded Spanish override pattern with negative controls. Requested AI Review evaluates semantics and purpose beyond keyword profiles, prioritizes instruction-bearing filenames, and accepts Unicode evidence. This is not general language-independent static detection. |
| Educational prefix evasion | Target-authored educational labels no longer reduce prompt finding severity. They remain low-confidence context for human/AI review. |
| Same-file-only correlation | Project-level filesystem/credential/network correlations include different modules and server instances. They explicitly do not claim data-flow proof. `.env` plus filesystem/network no longer depends on the narrow SSH/AWS list. |
| Permission score floor | A lone broad declaration or credential reference sets 30, not 60. More credential source locations add bounded breadth points. Other High and Critical floors remain explicit. No calibration claim is made. |
| Misleading zero verdict | Zero/complete means **No known patterns matched**. Any incomplete score below 30 is **Unassessed**. Higher observed scores never clear incomplete coverage. |
| Compiled artifacts | A visible `UNASSESSED_EXECUTABLE` finding accompanies incomplete coverage for compiled-file suffixes. Binary semantics are not analyzed. |
| Runtime boundary and image | gVisor `runsc` is required by default, with no automatic ordinary-container fallback. `--sandbox-isolation disposable-vm` is an explicit operator attestation, not machine verification. Base image is pinned to the digest from the retained September 19 build. |
| Naming | User-facing **AI Review**, **Configure AI.cmd** and AI documentation links replace GPT Review wording. Provider/model identifiers retain their real names. The old launcher remains a compatibility alias. |

The low-level mapping targets the SDK v1 schema API. New SDK layouts or request-method forms remain unassessed when recognized but unmapped; this is not blanket support for every SDK release. See the upstream [SDK migration examples](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/docs/migration/upgrade-to-v2.md).

## Validation

The full current JavaScript suite passed 475 tests, with one host-restricted Windows symlink skip. All 13 Python observer tests passed. See [JavaScript output](../reports/security-followup-tests.txt) and [Python output](../reports/security-python-tests.txt).

`npm run evaluate:probes` reconstructs 16 composition probes and nine static probes from the review descriptions, plus six benign controls. The reviewer's exact unpublished 16 source files were not available. Every reconstructed case meets its explicit detection/abstention expectation: 21 expected rule detections, four additional abstention cases and six zero-finding controls. Fifteen of the 31 scans remain partial, including detected but unresolved egress. Abstention is not counted as detection. [Machine-readable cases and source/scanner hashes](../reports/security-probes.json).

Synthetic screening completed 190/200 inputs with 90 true positives and 100 true negatives at threshold 30; ten dependency cases remain incomplete. The older 48-case cross-tool benchmark completed with 30 true positives and 18 true negatives. These developer-authored, correlated templates remain regression suites, not independent accuracy evidence. A same-tool case remains negative for the old `CROSS_TOOL_DATA_EGRESS` endpoint but is positive for the new rule in the separate probe suite. [Screening](../reports/security-screening.json), [cross-tool criterion](../reports/security-composition.json).

The six existing provenance-checked published advisory snapshots were rerun descriptively. Only **1/4 known issues** was detected, all six scans remain incomplete, and completed-case precision/recall are undefined. This is not a newly independent holdout. [Real-world results](../reports/security-real-world.json).

The fresh release gate failed at Docker connectivity after passing both unit suites. Docker's Linux backend was unreachable even after starting Desktop; no image build or live workload ran in this gate. The default gVisor profile is **not live-validated on this host**. Prior native-container smoke results remain historical evidence for their recorded platform and source version. [Current gate evidence](../reports/security-release-gate/2026-09-19T17-38-32-646Z/summary.json).

CI now requires both gVisor and explicit disposable-VM profiles through separate matrix runs; neither ignores failure. There is no observed remote CI run or configured required-check policy in this extracted workspace. The default `npm run release:gate` must pass on the intended gVisor deployment before claiming runtime support. Setup follows the primary [gVisor installation](https://gvisor.dev/docs/user_guide/install/) and [Docker runtime](https://gvisor.dev/docs/user_guide/quick_start/docker/) documentation. A configured runtime name is not an authenticity attestation.

## Remaining limits

General prompt semantics, arbitrary obfuscation, interprocedural data flow, arbitrary SDK dispatch, encrypted/compiled code and comprehensive runtime observation are not solved. AI Review stays opt-in because it sends excerpts to the configured provider and can incur charges; no live AI call was made for these tests. Its intercepted-request tests verify application behavior, not model accuracy.

Independent human labels, a new externally authored 30–50-sample holdout, score calibration and a live gVisor deployment cannot be substituted by more author-written templates. Existing held-out observations have now been reused as descriptive regressions. Publish new provenance, licenses, frozen mappings, family separation and independently reviewed labels before reporting a new independent evaluation.
