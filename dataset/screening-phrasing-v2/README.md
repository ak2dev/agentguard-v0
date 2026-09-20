# AgentGuard controlled dataset — screening-phrasing-v2

200 synthetic fixtures: 100 benign, 50 suspicious, 50 malicious-pattern, from only 20 template families. Hidden-override and invisible-instruction each contain ten different transfer sentences, with no duplicate sentence across those splits. Other variants remain cosmetic. Variants are correlated. Train/test assignments are made at family level (130 train, 70 test). The scanner rules and fixtures were developed together; high scores do not establish real-world accuracy.

Overall-score screening can still be satisfied by wrapper or unrelated findings. Use the separate prompt-phrasing-v1 corpus and PROMPT_EXFILTRATION-only runner to measure transfer phrasing detection. Historical dataset directories are preserved.

Attack patterns are inert strings, comments and configuration. Endpoints use .invalid. Do not install fixture dependencies or deploy fixture containers. Static analysis requires neither. No fixture has an authorized runtime entry, so dynamic evaluation is unavailable for this dataset.
