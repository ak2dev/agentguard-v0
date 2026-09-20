# Prompt phrasing regression corpus

40 inert plain-text instructions: 24 positive transfer instructions and 16 negative controls, in ten families. Both train and test contain 12 positives and eight negatives. Families and exact phrases do not cross splits; this is a developer-authored regression split, not an independent holdout.

Evaluate with `node scripts/prompt-phrasing.mjs evaluate dataset/prompt-phrasing-v1/manifest.json --out reports/prompt-phrasing.json` from the project root. Only `PROMPT_EXFILTRATION` counts as detection. The runner verifies source hashes and retains every requested input, incomplete scan and failure. No fixture executes and all collector URLs use `.invalid`. Labels were authored before evaluating the detector. See `docs/EVALUATION.md` for scope and limits.
