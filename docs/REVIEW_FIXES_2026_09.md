# September 13 review fixes and measured results

The reported multiline decode and shared-state transfer examples now both produce **60/100, High, Do Not Install**, with complete coverage for those small fixtures. A declared read-and-sync purpose is recognized as `declared`; it does not reduce transfer severity. These are local static reproductions, not executions of the fixture programs.

| Review item | Implemented behavior | Evidence |
| --- | --- | --- |
| Decode followed by execution on another line | Grammar-based local value tracking recognizes aliases and conversions into Python `eval`/`exec`, `os.system`/`popen`, shell-enabled subprocess APIs, JavaScript `eval`/`Function` and supported process APIs. | [Multiline reproduction](../reports/review-fixes/multiline-decode.html), [JSON](../reports/review-fixes/multiline-decode.json), `test/static-syntax.test.js`. |
| Code understanding | Locked Babel JavaScript/TypeScript/JSX parser and Lezer Python grammar parser; template/f-string expressions and executable defaults are inspected. Focused function-input-to-shell flow is a separate High finding. | [Supported patterns and explicit limits](STATIC_HARDENING.md). |
| Cross-tool severity ceiling | Shared module variables or stable instance fields connecting a read result to another tool's HTTP payload can yield High. Capability-only pairings remain Medium. Overwrites, shadowing, duplicate keys and unsupported conditional refinements cannot manufacture the higher tier. | [Notes reproduction](../reports/review-fixes/shared-notes.html), [JSON](../reports/review-fixes/shared-notes.json), `test/composition-shared-state.test.js`. |
| Purpose vocabulary and claim strength | Notes, messages, reports, images, logs, tickets and other ordinary wording are recognized. Unmatched text is `not_recognized`, with a visible explanation of the keyword limitation. | [Composition contract](CROSS_TOOL_COMPOSITION.md). |
| Coverage accounting | Source omissions and cutoffs use a common ledger. Resolving one excluded executable cannot clear another failure. Required phase gates and evaluation completeness use shared contracts; source/phase reasons appear in reports. | [Coverage fields](REPORT_SCHEMA.md), `test/coverage-ledger.test.js`, `test/coverage-contract.test.js`. |
| Runtime release validation | `npm test` runs JavaScript and Python. `npm run release:gate` also requires a trusted Docker image build and real smoke run, saving source digests, image identity and logs. The same gate is configured in CI. | [Passed final gate](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/summary.json). |
| Real-world evaluation | Six immutable snapshots across three repositories, externally reported upstream issues, separate repository/family holdout, frozen rule mappings, detection yield and incomplete/failure denominators. | [Provenance, split policy and label uncertainties](REAL_WORLD_EVALUATION.md#expanded-catalog-and-separate-holdout). |

## Final Docker release gate

The full gate passed on **13 September 2026**, from `03:13:59Z` to `03:14:31Z`, on Windows x64 with Node v24.11.0 and Docker Desktop's Linux amd64 WSL2 backend. Source hashes were checked again at the end; this extracted workspace has no Git checkout, so commit identity is explicitly `null` rather than invented.

JavaScript: **415 passed, zero failed, one skipped** out of 416 tests. The skipped file-symlink test records that this Windows host does not permit creating file symlinks. Python: **13 passed**, with no skips. A separate final read-only audit verified all **104 recorded source hashes**, all **13 pinned upstream source-file hashes**, catalog provenance and scanner fingerprints against the current bytes.

The final gate built and tested:

```text
sha256:a5ee2f635f01bbe6b2b5fac7e1bb197070cec2d728d72d6ef3262fb2bf9b7abb
```

All ten scanner-owned smoke fixtures met their expected assertions, including expected failures for incomplete hooks, excluded package dependencies and timeouts. All ten containers were removed. Credential detection remained present after 30,635 trace lines. See [the final smoke output](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/smoke.txt), [image inspection](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/image-inspect.txt), [JavaScript log](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/javascript-tests.txt), and [Python log](../reports/review-fixes/release-gate/2026-09-13T03-13-59-773Z/python-tests.txt).

The earlier focused September 13 smoke used image `4dc2fce8…`; it is separate evidence from this final rebuild. [Runtime validation](RUNTIME_VALIDATION.md) retains both that focused run and the historical September 12 run. Remote CI execution, branch-protection configuration, other platforms and an independent hostile-code audit remain unverified.

## Frozen benchmark measurements

| Dataset | Completed / requested scans | Incomplete rate | Measured detection result |
| --- | --- | --- | --- |
| Synthetic screening | 190 / 200 | 5% | 100% accuracy on completed cases only; 90 true positives, 100 true negatives, 10 excluded cases. |
| Synthetic composition v2 | 48 / 48 | 0% | All 30 positive and 18 negative fixtures classified correctly. |
| Real development: original filesystem snapshots | 0 / 2 | 100% | 0 / 2 labelled known issues detected; completed-case accuracy and recall are undefined. |
| Real holdout: two additional repositories | 0 / 4 | 100% | 1 / 2 labelled known issues detected (50% requested-known-issue yield); no mapped fix-control detections observed. Completed-case accuracy and recall are undefined. |

Saved reports: [synthetic](../reports/review-fixes/synthetic.json), [composition](../reports/review-fixes/composition.json), [development](../reports/review-fixes/real-development.json), [holdout](../reports/review-fixes/real-holdout.json). No evaluation scan failed; incomplete scans remain in requested-input denominators. All six real-source scans recorded the same scanner fingerprint, including its parser dependency lock:

```text
8edda6daa3213398c431ad4ac337078444dbbac20813b6ff876fcc928cda4864
```

The holdout detected `INPUT_TO_SHELL` in the vulnerable port-tool snapshot and none in its fix control. The git-add advisory remained unmatched. The original filesystem path-validation advisories also remain unmatched. Unsupported spread/container flow, reflection limits, composition mapping and dependencies or referenced source outside the selected snapshots keep scans incomplete. These results are preserved; the rules were not tuned after viewing the holdout output.

## Remaining research limits

Proper grammar parsing does not provide whole-program semantics. Interprocedural flow, arbitrary aliases and computed transformations, all imports/dependencies, path-validation vulnerability classes and comprehensive composition reasoning remain outside the focused analysis. The stronger composition tier is structural evidence, not proof of call order or successful exfiltration.

The expanded corpus uses public externally reported advisories and upstream fixes. It is not a commissioned independent human audit, a representative population estimate or evidence that legitimate tools have been comprehensively reviewed. A future evaluation needs independent source-to-label review, legitimate-tool controls, disagreement resolution and a new untouched holdout if these results guide further development.
