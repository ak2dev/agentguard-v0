# Evaluation and reproducibility

## Document-body regressions

`dataset/document-body-v1` is a separate 44-case corpus whose only scanned file
is an actual `SKILL.md` or `README.md`. It includes 28 suspicious instruction
cases across credential access, environment access, execution, wrappers,
override/concealment paraphrases and defense-scope boundaries, plus 16 benign
controls. File hashes and rule-specific expectations were frozen before changing
the document analyzer. The original 200-fixture generator and labels remain
unchanged; its benign SKILL.md boilerplate does not measure this behavior.

Run `npm run evaluate:documents -- --out work/document-body.json`.
The [preserved baseline](../dataset/document-body-v1/baseline.json) reports
**15/44 case passes, 0/28 positive detections (100% miss rate), one false positive
among 16 controls, and no incomplete scans**. After the change: **44/44 case
passes, 28/28 detections, zero false positives, seven incomplete execution
assessments**. Source/manifest fingerprints, exact matched rules, categories,
scores, completeness and per-family counts are retained by the runner.

Positive cases require every labelled rule in the correct document, regardless
of score. Negative controls require zero findings. All requested positives stay
in the miss-rate denominator, including failed and incomplete scans. Detection
in an incomplete scan does not count as completed assessment: the separate
`incomplete` and `errors` counts remain visible. The runner rejects changed
fixture bytes and duplicate or escaping paths; it never runs payloads or makes
network requests. Every URL uses `.invalid`.

These are developer-authored regression cases with correlated technique
families, **not an independent holdout, representative benign corpus, or a
measurement of semantic understanding**. There is deliberately no cosmetic
train/test split. Documentation still receives narrower rule coverage than
parsed code; unknown wording can evade these bounded checks.

## Prompt-transfer phrasing regressions

`dataset/prompt-phrasing-v1` measures the `PROMPT_EXFILTRATION` rule directly on
**40 distinct plain-text prompts**: 24 transfer instructions and 16 benign
controls in ten families. It includes AWS, Azure and Google Cloud credential
names, passive and object-first wording, and alternative transfer verbs. Negative
controls cover explicit prohibitions, defensive detection guidance, local
credential handling, and separate benign actions that must not be joined across
sentences. These cases contain no instruction-override wrappers, invisible
characters or executable code.

A positive prediction requires a `PROMPT_EXFILTRATION` finding. A high risk score,
an override or Unicode finding, and any other rule **cannot** satisfy detection.
This prevents delivery-wrapper detection from hiding a missed transfer sentence.
The evaluator verifies each prompt's SHA-256, rejects duplicate phrases and
cross-split families, and keeps all requested cases, failures and incomplete
assessments. It reports rule-level precision, recall, false-positive and
false-negative rates, coverage, and results by family and split.

```console
node scripts/prompt-phrasing.mjs generate work/prompt-phrasing-v1
node scripts/prompt-phrasing.mjs evaluate dataset/prompt-phrasing-v1/manifest.json --out reports/prompt-phrasing-all.json
node scripts/prompt-phrasing.mjs evaluate dataset/prompt-phrasing-v1/manifest.json --split test --out reports/prompt-phrasing-test.json
```

Each fixed train/test split contains 12 positive and eight negative cases.
Families and exact prompt texts are disjoint across splits, but related semantic
motifs remain. Labels were authored before evaluation and have not been changed
to fit scanner output. The detector was developed with access to this corpus:
these are developer-authored regressions, **not a blinded holdout, independent
review, or an estimate of real-world accuracy**. Rule hits indicate a transfer
instruction pattern, not proof of malicious intent.

The September 19 run completed all 40 cases: **24 true positives, 16 true
negatives, zero false positives/negatives, and zero incomplete or failed scans**.
The fixed test split completed 20/20 (12 positive, eight negative). See the
[all-case rule report](../reports/review-20260919/prompt-phrasing-all.json) and
[test-split report](../reports/review-20260919/prompt-phrasing-test.json).
The revised 200-case screening corpus completed 190/200 with 90 true positives
and 100 true negatives; ten unresolved remote-dependency cases remain partial
(5% incomplete). Its [screening report](../reports/review-20260919/screening-phrasing-v2-all.json)
must not be described as 100% across all requested cases. All 20 rewritten
hidden/invisible transfer sentences also received `PROMPT_EXFILTRATION`, as
recorded in the [rule-hit audit](../reports/review-20260919/evidence-audit.json).
The earlier September 14 development run missed the word `Move` in one wrapper;
that verb now requires external-destination context and has positive/negative
regressions. Earlier results and corpus labels remain unchanged. These final
measurements describe the tuned regression set, not a fresh holdout.

## Separate server-level composition benchmark (Outcome 6a)

The cross-tool composition benchmark has its own generator, labels, runner and
results. A positive prediction requires a composition finding; prompt-injection
findings, purpose-profile mismatches and a high overall score cannot satisfy it.
Cases include benign individual tool descriptions whose combined implementation
capabilities expose a data-access-to-egress path. Target descriptions are context;
declared combined functions stay positive unless an analyst policy explicitly
accepts the path. Separate servers and single-tool operations are boundary controls.

```console
node src/cli.js composition-dataset work/composition-dataset
node src/cli.js evaluate-composition work/composition-dataset/manifest.json --split test --out reports/composition-test.json
```

Report its confusion matrix, precision, recall, F1, false-positive/negative rates,
scan times and exclusions separately from the original evaluation below.
The structural method may be easier to calibrate than semantic purpose matching,
but a lower false-positive rate is a hypothesis, not an established result.
See [composition methodology and limits](CROSS_TOOL_COMPOSITION.md).

The current `dataset/composition-v2` and `reports/composition-benchmark-v2.json`
use the structural-risk criterion: 48 evaluated cases, 30 true positives and
18 true negatives, no false positives/negatives or exclusions, and a measured
mean scan time of 3.009 ms on this machine. These are synthetic regression
results with no independent holdout, not a claim of perfect scanning.

Historical `dataset/composition` and `reports/composition-benchmark.json` are
preserved. Their 24/24 labels allowed target declarations to suppress findings;
that criterion is obsolete and is not directly comparable with v2. The original
200-case regression rerun remains in `reports/evaluation-with-composition.json`.

## Commit-pinned real-world case study

`dataset/real-world/catalog.json` adds selected files from two immutable revisions
of the official MCP filesystem server: the parent of its upstream security fix
and the fixed revision. Two upstream security advisories supply issue-level label
provenance. These are **one project family**, not four independent extensions.
The fixed revision is a control for those specific advisories, never a general
benign label. An independent human-reviewed holdout has not been completed.

The new runner validates exact commit IDs, source SHA-256 hashes, unchanged local
snapshots and catalog provenance. Preparing sources requires explicit public
network download; evaluating them is local and static. A true-positive match
requires an advisory identifier or analyst-mapped detector rule at an advisory
source location. A high score or an unrelated nearby finding cannot count as
vulnerability detection. Partial scans retain observations and are excluded from
accuracy denominators. See [real-world methodology](REAL_WORLD_EVALUATION.md).

## Original static screening corpus

AgentGuard includes a controlled synthetic regression dataset generator and a
measured evaluation runner. The original preserved corpus contains **200
fixtures from 20 template families**, not 200 independent extensions. Its variants
within each family differ only in names and sample text. Labels are fixed by
fixture design, not inferred from scanner results.

The current generator writes `screening-phrasing-v2` metadata and retains the
same 200 samples, 20 families, labels and splits. In the new versioned
`dataset/screening-phrasing-v2` directory, the ten hidden-override samples and ten
invisible-instruction samples each use a different transfer sentence. These 20
sentences are distinct across the two family splits; the other families remain
cosmetic variants. Historical dataset directories and reports are preserved.
This broad screening corpus can still flag a sample through its wrapper or other
rules, so its score-based accuracy must be kept separate from the direct phrasing
measurement above.

| Label | Samples | Families | Train | Test |
| --- | ---: | ---: | ---: | ---: |
| benign | 100 | 10 | 70 | 30 |
| suspicious | 50 | 5 | 30 | 20 |
| malicious-pattern | 50 | 5 | 30 | 20 |
| Total | 200 | 20 | 130 | 70 |

The train/test assignment is fixed at the family level. No template family
appears in both splits. This avoids the most direct variant leakage, but related
security patterns can still appear in different families. Rules and fixtures
were developed together; this is not a blinded holdout or a validated benchmark.

## Historical hardened-scanner regression

The preserved earlier full-corpus run is `reports/evaluation-hardened.json`: **190 of 200
fixtures evaluated and 10 excluded**. The excluded remote-dependency cases have
no exact lockfile inventory, so their dependency coverage is incomplete. Among
the 190 completed cases there were 90 true positives, 100 true negatives, and
no false positives or false negatives. Mean scan time was 7.122 ms. The reported
100% accuracy is conditional on those 190 completed synthetic cases; it is not
100% completion or accuracy over 200 fully assessed extensions.

The family-separated test split is `reports/evaluation-hardened-test.json`:
70 completed cases, no exclusions, 40 true positives and 30 true negatives,
with a mean scan time of 4.200 ms. That split still comes from templates
developed with the scanner; it does not replace a blinded, independently labelled
real-world holdout. Historical reports are retained and should not be presented
as measurements of the current scanner.

## Run an evaluation

From the project directory, with Node 22 or newer:

```sh
node src/cli.js dataset work/evaluation-dataset
node src/cli.js evaluate work/evaluation-dataset/manifest.json --threshold 30 --split test --out reports/evaluation-test.json
node src/cli.js evaluate work/evaluation-dataset/manifest.json --threshold 30 --out reports/evaluation-all.json
```

The generator requires a destination that does not already exist and creates
missing parent directories. It refuses to overwrite a prior dataset. The test
split should be reported separately; a result using all fixtures is a regression
measurement and must not be presented as held-out performance.

Benign controls include narrow filesystem access, a fixed public network API,
an explicitly declared environment credential check, and a fixed subprocess
test runner, alongside purely in-memory helpers. Suspicious samples demonstrate
permission overreach, broad execution scope, a remote unpinned dependency,
ambient environment access, and privileged container settings. Malicious-pattern
samples contain hidden instruction, credential-forwarding, browser-data,
invisible-character, and encoded-instruction patterns.

Adversarial expressions are comments, strings or configuration. Network targets
use `.invalid`; no working exfiltration routine or real credentials are included.
Static scans do not run fixtures, install dependencies, or deploy containers.

## Meaning of the metrics

The evaluator performs **binary screening**, with `benign` as negative and both
`suspicious` and `malicious-pattern` as positive. V2 flags non-advisory medium-or-higher findings; it never classifies
using the assurance score. Historical risk scores use the recorded threshold. This is not three-class classification, and the score is not a
probability of maliciousness. `byLabel` retains counts for the original labels.

| Metric | Formula |
| --- | --- |
| Accuracy | (TP + TN) / (TP + TN + FP + FN) |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2TP / (2TP + FP + FN) |
| False-positive rate | FP / (FP + TN) |
| False-negative rate | FN / (FN + TP) |
| Average scan time | Total measured scan milliseconds / timed samples |

Zero-denominator metrics are `null`, not zero. Accuracy, precision and recall are
conditional on completed assessments. Missing paths, scanner exceptions and
invalid scores produce error records. Incomplete scans retain `status: "partial"`,
their observed score, coverage and compact finding locations in `results`; they
remain excluded from conditional accuracy calculations. Diagnostics for both
errors and partial scans keep the CLI exit status at 2.

New reports include `assessmentCoverage` both at the top level and within
`metrics`: `requested`, `usableAssessments`, `usableAssessmentRate`, `abstentions`,
`abstentionRate`, `incompleteAssessments`, `incompleteRate`, `failedAssessments`,
`failureRate` and `invalidAssessments`. A usable assessment completed its requested
scope; this does not mean the input is safe. All rates divide by requested inputs.
Abstentions include partial, failed and invalid assessments; `incompleteRate`
counts partial results only. Every selected sample also remains represented in
`total`, `evaluated` and `excluded`. Report these coverage measures alongside
precision and recall; excluding failed scans can bias conditional metrics.

Timing uses measured wall-clock time for each scanner call. It includes scanner
acquisition/analysis overhead and, for completed combined runs, sandbox startup.
It excludes manifest loading. Reports identify the measurement timestamp, Node
version, platform and architecture. Times vary by machine, workload and caching;
repeat trials and report distributions for formal research.

## Static versus combined analysis

The synthetic dataset deliberately has **no runtime entries**. Its attack patterns
are inert and cannot establish that dynamic analysis improves detection. Do not
claim runtime uplift from static fixture results.

For a separately reviewed executable dataset, each sample may declare an
explicit runtime entry in the manifest:

```json
{
  "version": 1,
  "description": "Reviewed runtime benchmark",
  "samples": [{
    "id": "reviewed-case-01",
    "path": "samples/reviewed-case-01",
    "label": "suspicious",
    "family": "reviewed-family",
    "split": "test",
    "runtime": { "entry": "probe.py", "runtime": "python" }
  }]
}
```

```sh
node src/cli.js evaluate reviewed/manifest.json --dynamic --compare --split test --out reports/comparison.json
```

Runtime execution requires the explicit dynamic flag and a valid runtime entry;
entries are never guessed. The selected runtime is `python`, `node` or `shell`.
An optional `runtime.stdin` string supplies controlled input. The normal
restricted Docker sandbox is used. This flag authorizes executing the manifest's
selected entries inside that sandbox; review the manifest before using it.

The report keeps the static baseline and combined metrics separately. Comparison
uses only identical samples for which both static and runtime scans completed.
It reports paired sample count and runtime coverage. Unavailable Docker, missing
runtime entries and incomplete traces produce exclusions, never invented scores
or improvement. The F1 delta is `null` when a paired metric is undefined.

## Add an external benchmark

The separate [real-world catalog](REAL_WORLD_EVALUATION.md#expanded-catalog-and-separate-holdout) now includes six pinned source snapshots from three repositories and an explicit repository/family holdout. Its runner defaults to development and reports requested-known-issue detection yield next to incomplete and failed scan rates. Upstream externally reported vulnerabilities provide label provenance; this is still not an independent audit of legitimate repositories or a representative population estimate.

Use the same manifest schema for independently labeled local samples. Paths must
stay inside the manifest directory; traversal, duplicate paths, duplicate IDs,
resolved paths outside that directory, and cross-split family reuse are rejected
or recorded as errors. Keep labels independent of the tool's output. Group forks,
versions and copied templates into the same family before splitting.

A research evaluation should add independently reviewed real projects, record
source revision and license, define label criteria, resolve annotator disagreement,
freeze rules before running held-out cases, and examine both false positives and
false negatives. Add executable controlled scenarios and repeatable runtime inputs
before measuring dynamic benefit. Report family-level uncertainty rather than
treating cosmetic variants as independent evidence.

## Evaluating optional AI Review

The current dataset evaluator does not enable AI Review. Its saved metrics are
static results unless an explicitly requested runtime comparison is recorded.
Mocked GPT tests validate request handling and evidence checks, not model
accuracy. No measured improvement from GPT is currently claimed.

For a separately authorized GPT study, use the same immutable, independently
labelled repository revision for a static scan and a scan with `--ai-review`.
Record the model identifier, date, source coverage, incomplete or failed reviews,
token usage, elapsed time and full report. Use repeated trials to expose model
variability, and review both introduced findings and missed vulnerabilities.
Compare identical covered samples and disclose excluded cases. Freeze the
threshold and rules before the held-out run; do not choose labels from GPT's own
verdicts. Source submission and API usage require the analyst's consent.
