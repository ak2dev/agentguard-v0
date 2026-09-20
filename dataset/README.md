# AgentGuard controlled dataset

200 synthetic fixtures: 100 benign, 50 suspicious, 50 malicious-pattern, from only 20 template families. Variants are correlated and differ cosmetically. Train/test assignments are made at family level (130 train, 70 test). The scanner rules and fixtures were developed together; high scores do not establish real-world accuracy.

Attack patterns are inert strings, comments and configuration. Endpoints use .invalid. Do not install fixture dependencies or deploy fixture containers. Static analysis requires neither. No fixture has an authorized runtime entry, so dynamic evaluation is unavailable for this dataset.
