from unittest.mock import patch
import pytest
from agentguard_core.analyzers import import_cisco_mcp, AdvisoryAnalyzer, configured_analyzers
from agentguard_core.contracts import ScanOptions
from agentguard_core.reports import ci_decision
from agentguard_core.contracts import Policy


def test_cisco_offline_normalization_preserves_missing_coverage():
    report = {"requested_analyzers": ["yara"], "scan_results": [{"status": "partial", "is_safe": False,
        "findings": {"yara_analyzer": {"severity": "HIGH", "total_findings": 1,
            "threat_names": ["PROMPT INJECTION"], "threat_summary": "Suspicious instructions"}}}]}
    result = import_cisco_mcp(report)
    assert result["findings"][0]["severity"] == "high"
    assert result["coverage"]["complete"] is False
    with pytest.raises(ValueError):
        import_cisco_mcp({**report, "requested_analyzers": ["llm", "api"]})


def test_optional_cloud_requires_both_consents_and_never_sends_without_key():
    with pytest.raises(ValueError): ScanOptions(analyzers=["llm"])
    with pytest.raises(ValueError): ScanOptions(advisory_llm=True)
    with patch.dict('os.environ', {}, clear=True):
        assert AdvisoryAnalyzer(True).analyze(None).status.value == "unsupported"


def test_advisory_model_cannot_make_ci_decision():
    report={"status":"partial", "identity":{"policy_version":"v"}, "coverage":[{"analyzer":"agentguard","status":"completed"},{"analyzer":"llm","status":"failed"}],
        "findings":[{"analyzer":"llm","severity":"critical"}]}
    assert ci_decision(report,Policy(name="test"))["outcome"]=="allow"
    report["findings"].append({"analyzer":"agentguard","severity":"high"})
    assert ci_decision(report,Policy(name="test"))["outcome"]=="deny"


def test_native_locations_and_original_rule_ids_survive_verified_adapter(settings):
    from agentguard_core.analyzers import normalize_locations, convert_findings, AnalysisContext
    from agentguard_core.ingestion import ArtifactStore
    storage = ArtifactStore(settings.storage)
    artifact = storage.ingest([("unsafe.py", b"def f(x): return eval(x)", False)], kind="skill")
    context = AnalysisContext(artifact, storage.verify(artifact), settings.repo_root, "policy")
    native = {"results":[{"filename":str(context.root / "unsafe.py")}, {"filename":"/outside/secret.py"}]}
    normalized = normalize_locations(native, context)
    assert normalized["results"][0]["filename"] == "unsafe.py"
    assert normalized["results"][1]["filename"] == "/outside/secret.py"
    rows = [{"ruleId":"EXTERNAL_HASH", "provenance":{"originalRuleId":"B307"}, "title":"Unsafe eval", "category":"code", "severity":"medium", "file":"unsafe.py"}]
    assert convert_findings(rows, context, "bandit", "1.8.6", "rules")[0].rule_id == "B307"
