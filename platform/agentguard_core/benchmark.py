"""Report measured adapter coverage and overlap without treating missing runs as clean."""
from itertools import combinations
from pathlib import Path
from .contracts import ScanOptions, digest
from .ingestion import ArtifactStore
from .worker import analyze_isolated_snapshot


def benchmark(cases, settings, analyzers):
    if not isinstance(cases, list) or not 1 <= len(cases) <= 100:
        raise ValueError("Benchmark needs 1–100 explicit local cases")
    results = []
    for case in cases:
        artifact = ArtifactStore(settings.storage).local(Path(case["path"]), kind=case.get("kind", "skill"))
        runs = analyze_isolated_snapshot(artifact, settings, ScanOptions(analyzers=analyzers), "benchmark")
        for run in runs:
            actual = {row.rule_id for row in run.findings}
            expected = set(case.get("expected", {}).get(run.analyzer, []))
            results.append({"case": case["name"], "artifact_sha256": artifact.sha256, "analyzer": run.analyzer,
                "version": run.version, "rule_version": run.rule_version, "status": run.status.value,
                "findings": len(actual), "rule_ids": sorted(actual), "expected": sorted(expected),
                "matched": sorted(expected & actual), "missed": sorted(expected - actual),
                "categories": sorted({row.category for row in run.findings}), "limitations": run.limitations})
    overlap = []
    for left, right in combinations(analyzers, 2):
        l = {r["case"] for r in results if r["analyzer"] == left and r["findings"]}
        r = {r["case"] for r in results if r["analyzer"] == right and r["findings"]}
        overlap.append({"left": left, "right": right, "cases_with_findings_in_both": sorted(l & r)})
    return {"schema_version": "1.0", "cases": len(cases), "results": results, "overlap": overlap,
        "limitations": ["Case-level co-detection is not semantic detector equivalence.",
            "Unsupported, failed and partial runs remain visible in the denominator; no accuracy is reported without explicit per-scanner labels.",
            "Existing authored examples are regression material, not an independent holdout."]}
