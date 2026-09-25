# Document-body instruction regressions

44 distinct, static-only SKILL.md/README.md cases: 28 suspicious instruction
cases and 16 benign controls. The payload is in the actual document body, not
an auxiliary code comment or benign SKILL.md wrapper. All destinations use
`.invalid`; no sample has a runtime entry. Never execute document commands.

Labels and SHA-256 hashes in `manifest.json` were frozen before analyzer changes.
`baseline.json` preserves the unchanged document analyzer's results: all 28
positive cases produced zero findings with complete coverage; a public-key
instruction was falsely flagged. Total case pass rate was 15/44 (34.1%).

The revised scanner passes 44/44 (100%): every required rule in all 28 positives,
and no findings on 16 benign controls. Seven execution cases remain incomplete
because their dynamic, decoded or downloaded behavior has not been assessed.
That detection rate is not a 100% completed-assessment rate.

```console
npm run evaluate:documents -- --out work/document-body.json
```

Positive cases require all specified rule IDs at the correct document; a high
score or unrelated prompt rule cannot substitute. Benign controls require zero
findings. Missing/changed files fail evaluation, and incomplete/error cases stay
in the headline denominator. The runner also reports any-finding detection,
per-family performance, false positives and incomplete counts. Exit 1 means an
expectation failed; exit 2 means evaluation errors. Exit 0 means expectations
matched, including any explicitly reported partial assessments, not that every
sample is fully assessed.

The original 200-fixture dataset is unchanged and this corpus is not pooled
with it. These are authored regressions developed alongside the fix, not an
independent holdout or a real-world accuracy estimate. Technique families remain
correlated; no cosmetic split is presented as independent evidence. Finite
vocabulary, paragraph bounds and lack of semantic/data-flow analysis still limit
document coverage, as explicitly reported by `scope.documentation`.
