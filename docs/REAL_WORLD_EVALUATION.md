# Commit-pinned real-world evaluation

> Scoring note: numeric scores and floors in historical results below belong to the
> recorded older method. Current scans use [assurance scoring v2](SCORING_MODEL.md),
> with higher scores meaning stronger evidence. Do not compare the two numerically.

The real-world runner evaluates **specific vulnerabilities in immutable source snapshots**. It keeps those measurements separate from the synthetic 200-fixture screening corpus and the 48-case composition benchmark. A high overall score, a nearby unrelated finding, and a known-fix revision are not substitutes for a correctly localized vulnerability finding.

## Original case-study provenance

The initial catalog, `dataset/real-world/catalog.json`, contains two revisions of the official `modelcontextprotocol/servers` repository. Both belong to one filesystem-server family. Each source file has a fixed SHA-256 digest, and the upstream MIT license is included with both snapshots.

| Snapshot | Immutable commit | Meaning |
| --- | --- | --- |
| Before the security fix | `b7c48c79ee4096c1d3fdebe0089d81122d6cc051` | Direct parent of the upstream fix; affected validation source matches the removed code in its diff. |
| Fix control | `d00c60df9d74dba8a3bb13113f8904407cda594f` | Upstream security change addressing path-prefix and symlink validation. This is not a benign label for the whole repository. |

The issue-level labels come from the upstream maintainers' [path-prefix advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w) and [symlink-handling advisory](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-q66q-fx2p-7w4m). The [security fix](https://github.com/modelcontextprotocol/servers/commit/d00c60df9d74dba8a3bb13113f8904407cda594f) and [merge commit](https://github.com/modelcontextprotocol/servers/commit/cc99bdabdcad93a58877c5f3ab20e21d4394423d) supply revision provenance. Parent/fix source locations were inspected while preparing the catalog. This source-to-advisory mapping is documented developer analysis; no independent human review commissioned by AgentGuard has taken place.

Only the selected implementation files are scanned: `src/filesystem/index.ts`, and `src/filesystem/path-validation.ts` where present. Dependencies and the rest of the repository are outside this case study's scope. The files are preserved as upstream source, not reduced synthetic rewrites. The runner does not install, import or execute them.

## Reproduce

The included snapshots support a fully offline evaluation:

```powershell
node src/cli.js evaluate-real dataset/real-world/catalog.json dataset/real-world/snapshots --out reports/real-world-rerun.json
```

To independently download the same pinned files into a **new** directory:

```powershell
node src/cli.js real-dataset dataset/real-world/catalog.json work/real-sources
node src/cli.js evaluate-real dataset/real-world/catalog.json work/real-sources --out reports/real-world-rerun.json
```

Preparing a dataset explicitly opts into public source downloads from `raw.githubusercontent.com`. URLs contain the fixed repository, 40-character commit and catalog file path. Redirects, credentials, arbitrary network hosts and mutable references are not accepted. Downloads have time and byte limits; mismatched hashes abort preparation. Existing dataset directories are never overwritten. A failed preparation has no completed provenance record and cannot be evaluated as a verified dataset.

The local evaluator verifies catalog provenance, exact source files, absence of links, and source hashes both before and after scanning. Extra, missing, modified or linked source is excluded before it can influence metrics. AI Review, runtime execution and dependency-service requests are disabled. No external request is made by the evaluator.

## What counts as a detection

Each case declares advisory-specific expectations, original source intervals, and any analyst-reviewed mapping to scanner rule IDs. A matching finding must overlap one of those intervals and either name that advisory or have one of those explicitly mapped rule IDs. An unmapped generic finding does not count as a true positive. The current catalog has **no rule-ID mappings**, because AgentGuard has not validated a specific rule for these two path-validation advisories. Future mappings must be justified and fixed before evaluation, rather than selected from whichever findings a run happens to produce.

The report separately records candidate findings near advisory source, generic screening scores, exact matches, and incomplete coverage. Fix-control negatives concern only the cited issue. They never establish that a project has no other vulnerabilities. Partial scans retain their observations but are excluded from accuracy denominators; no evaluated denominator is represented by `null`, not a perfect score or a measured zero.

New reports include `assessmentCoverage` with usable-assessment, abstention,
incomplete and failure rates over every requested case. `advisoryObservations`
also counts requested, observed and unobserved expectations and reports an
observation rate. The `projects` array provides the same measures for each
repository. Its `falsePositives` counts completed-case advisory matches on fix
controls; `falsePositivesIncludingPartial` includes observed matches from partial
scans. These are issue-specific counts, not a count of every generic warning.
`unmatchedKnownIssuesIncludingPartial` lists observed unmatched known issues with
case, advisory and completion status. `unobservedAdvisoryExpectations` separately
lists expectations for failed cases: an unobserved issue is not a measured miss.
Existing saved reports retain their original schema and measurements until rerun.

## Historical baseline and remaining gap

`reports/real-world-baseline.json` records the earlier offline run on this machine. Both snapshots had partial coverage because their template expressions exceeded that version's tokenizer coverage. Both had score 0 and no advisory-specific matches. Neither snapshot qualified for completed-coverage accuracy metrics. That historical report has **0 completed cases, 2 excluded cases, and undefined accuracy/precision/recall**; it is preserved rather than overwritten with a newer scanner's results.

This exposes a real detection gap that the synthetic results do not show. A zero score with partial coverage is not evidence of safety. The included data and runner do not claim that these vulnerabilities have now been detected or that the engine is perfect.

## Extending the study

Add unrelated projects with maintained primary-source advisories, explicit source licenses, immutable revisions, source digests and justified vulnerable/fix labels. Keep all versions, copied code and advisories from the same project family together. Freeze rules, label criteria and rule mappings before the evaluation; obtain independent reviewers and record disagreement resolution. Broaden beyond published vulnerabilities to independently reviewed legitimate tools before drawing general false-positive conclusions. Add adversarial variants as a separate regression stratum, not as extra independent real-world projects.

The original two snapshots and four correlated advisory observations are a small case study, not four independent projects or a measured comparison with semantic purpose matching.

## Expanded catalog and separate holdout

`dataset/real-world/catalog-expanded.json` freezes six snapshots from three unrelated repositories. `snapshots-expanded/` contains the exact upstream source bytes and a catalog-bound provenance record. No target source is executed. Labels come from public upstream advisories, external reporters, and direct before/fix commit diffs. This broadens the externally reviewed evidence; it does **not** claim a commissioned independent human audit or representative population sample.

| Repository | Split | Before / fix commits | Advisory and label evidence |
| --- | --- | --- | --- |
| `modelcontextprotocol/servers` | Development | `b7c48c79…` / `d00c60df…` | Original filesystem path-prefix and symlink case study above; previously exposed during development. |
| `cyanheads/git-mcp-server` | Holdout | `f30169ec…` / `0dbd6995…` | [GHSA-3q26-f695-pp76](https://github.com/cyanheads/git-mcp-server/security/advisories/GHSA-3q26-f695-pp76), externally reported by dellalibera; [fix](https://github.com/cyanheads/git-mcp-server/commit/0dbd6995ccdf76ab770b58013034365b2d06c4d9) replaces shell commands with `execFile`. Selected `gitAdd/logic.ts`, with MIT license. |
| `akoskm/create-mcp-server-stdio` | Holdout | `32e03b89…` / `48c26bbe…` | [GHSA-3ch2-jxxc-v4xf](https://github.com/akoskm/create-mcp-server-stdio/security/advisories/GHSA-3ch2-jxxc-v4xf), reported by Liran Tal; [fix](https://github.com/akoskm/create-mcp-server-stdio/commit/48c26bbe1f8c62764e4592f33c8300d1cadd2eac). Original `package.json` declares ISC; no LICENSE file is shipped at these revisions. |

The last advisory's published version ranges disagree with the advisory database. The immutable parent/fix source diff determines these labels. Its port input also has a numeric schema, so the catalog preserves upstream attribution and this uncertainty rather than asserting a new exploitability proof. A fixed revision is only a control for the named issue.

All revisions of a repository and all related families must remain in one split; the validator rejects leakage. The runner defaults to **development**, so routine evaluation does not consume the holdout:

```console
node src/cli.js evaluate-real dataset/real-world/catalog-expanded.json dataset/real-world/snapshots-expanded --out reports/review-fixes/real-development.json
node src/cli.js evaluate-real dataset/real-world/catalog-expanded.json dataset/real-world/snapshots-expanded --split holdout --out reports/review-fixes/real-holdout.json
```

An explicit `--split all` supports a descriptive combined report but is not a holdout accuracy estimate. Holdout mappings were frozen before scanning: only `INPUT_TO_SHELL` at the advisory-specific command locations qualifies, because that rule requires syntax-based input flow into a shell command. Process capabilities, composition warnings, and generic scores do not qualify. Original filesystem cases retain empty mappings: no rule for those vulnerabilities has been validated.

`advisoryObservations.requestedKnownIssueDetectionRate` reports localized detections, including partial scans, divided by **all requested known issues**. Failed and incomplete scans remain in this denominator; they are not reclassified as completed false negatives. Read it beside `assessmentCoverage.incompleteRate`, `failureRate`, completed-case recall, and `unmappedExpectations`. Reports retain failed phase reasons and scanner fingerprints, including the dependency lock.

Once holdout results guide changes, the set becomes a regression set and a new holdout is required for an independent estimate. Source-to-advisory mapping still needs independent human review and disagreement resolution before making broad accuracy claims.

The first frozen September 13 run is saved in [the development report](../reports/review-fixes/real-development.json) and [holdout report](../reports/review-fixes/real-holdout.json). Development detected **0/2** known issues; holdout detected **1/2** (50% requested-known-issue yield), with zero mapped findings on fix controls. **All six scans were incomplete**, so completed-case accuracy and recall remain `null`. There were no failed scans. Original filesystem issues and the git-add issue remain unmatched; the port-tool source had an `INPUT_TO_SHELL` finding. No rules were tuned after viewing these results. [The review record](REVIEW_FIXES_2026_09.md) lists exact scanner identity and the incomplete phase reasons.
