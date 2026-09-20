# Cross-tool composition regression benchmark

48 synthetic server-level fixtures, 16 template families, 30 expected positives and 18 expected negatives. Three cosmetic variants per family are correlated. All samples use the test split; there is no independent holdout.

Positive means distinct tools in the same recognized server expose data access and network egress regardless of whether target-controlled purpose text declares both categories. Negative means the separate composition rule should not fire; it does not mean the server is safe. Single-tool risky behavior and separate servers are explicit negative boundary controls.

The evaluator performs local static analysis only. It never imports or invokes these tool handlers, installs SDK dependencies, enables GPT review, or runs a sandbox. Do not execute fixture source. Endpoint names use .invalid.

Metrics use CROSS_TOOL_DATA_EGRESS findings, independently of overall risk scores, prompt injection, and single-tool purpose mismatch. Scanner rules and fixtures were developed together. These results cannot establish real-world accuracy or a lower false-positive rate than semantic matching.
