import json
import pytest
from jsonschema import validate
from agentguard_core.contracts import Policy, ScanOptions
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.worker import process_scan
from agentguard_core.reports import ci_decision, sarif, compare
from agentguard_core.scoring import operator_evidence
from agentguard_core.analyzers import AnalysisContext, bridge


def test_worker_uses_shared_versioned_score_and_exports_replay(settings, store, project):
    artifact = ArtifactStore(settings.storage).document({"tools": []}, "mcp_catalog")
    scan_id = store.submit(project, "alice", artifact, ScanOptions(analyzers=["agentguard"]))
    report = process_scan(scan_id, settings=settings)
    score = report["scoring"]
    assert score["status"] == "completed", score
    assert score["scoringVersion"] == "2.0.0" and score["scoreDirection"] == "higher-is-better"
    assert 0 <= score["score"] <= 50 and score["scanCoverage"]["percent"] < 100
    assert score["calibration"]["assessmentConfidencePercent"] is None
    assert len(score["ledger"]) == 48 and score["replay"]["artifactHash"] == artifact.sha256
    validate(score, json.loads((settings.repo_root / "schemas/scoring-v2.schema.json").read_text()))
    assert report["identity"]["scoring_methodology"] == score["methodology"]
    assert sarif(report)["runs"][0]["properties"]["scoring"] == score
    # Bridge must calculate, never accept the previous score embedded in a report.
    report["scoring"]["score"] = 100
    recomputed = bridge(AnalysisContext(artifact, settings.storage, settings.repo_root, report["identity"]["policy_version"]), "score", report=report)
    assert recomputed["score"] < 100


def test_scoring_failure_is_explicit_and_ci_fails_closed(settings, store, project, monkeypatch):
    from agentguard_core import scoring
    def unavailable(*args):
        raise FileNotFoundError("test-only failure")
    monkeypatch.setattr(scoring, "score_report", unavailable)
    store.set_policy(project, "alice", Policy(name="Permissive", require_complete=False))
    artifact = ArtifactStore(settings.storage).document({"tools": []}, "mcp_catalog")
    report = process_scan(store.submit(project, "alice", artifact, ScanOptions(analyzers=["agentguard"])), settings=settings)
    assert report["scoring"]["score"] is None and report["scoring"]["status"] == "failed"
    assert report["ci_decision"]["outcome"] == "deny" and report["ci_decision"]["reason"] == "Scoring unavailable"


def test_minimum_assurance_and_severity_are_independent_ci_constraints():
    report = {"identity": {"policy_version": "a"*64}, "findings": [], "coverage": [{"analyzer": "agentguard", "status": "completed"}], "scoring": {"score": 50}}
    assert ci_decision(report, Policy(name="Evidence", min_security_score=75))["outcome"] == "deny"
    assert ci_decision(report, Policy(name="Evidence", min_security_score=50))["outcome"] == "allow"
    report["findings"] = [{"analyzer": "bandit", "severity": "critical"}]
    report["scoring"]["score"] = 100
    assert ci_decision(report, Policy(name="Evidence"))["outcome"] == "deny"
    report["findings"][0]["analyzer"] = "llm"
    assert ci_decision(report, Policy(name="Evidence"))["outcome"] == "allow"
    del report["scoring"]
    assert ci_decision(report, Policy(name="Evidence", min_security_score=1))["outcome"] == "deny"


def test_operator_evidence_is_bounded_and_deployment_bound(tmp_path, monkeypatch):
    evidence, keys = tmp_path / "evidence.json", tmp_path / "keys.json"
    evidence.write_text("[]"); keys.write_text("{}")
    monkeypatch.setenv("AGENTGUARD_ASSURANCE_EVIDENCE", str(evidence))
    monkeypatch.delenv("AGENTGUARD_ASSURANCE_KEYS", raising=False)
    with pytest.raises(ValueError): operator_evidence()
    monkeypatch.setenv("AGENTGUARD_ASSURANCE_KEYS", str(keys))
    monkeypatch.setenv("AGENTGUARD_ASSURANCE_DEPLOYMENT", "a"*64)
    assert operator_evidence() == {"envelopes": [], "keys": {}, "deploymentHash": "a"*64}
    evidence.write_text(" "*300000)
    with pytest.raises(ValueError): operator_evidence()


def test_historical_and_different_methodologies_have_no_numeric_comparison():
    identity = dict(analyzers=[], policy_version="p", options_sha256="o", core_sha256="c")
    before = {"status": "completed", "findings": [], "identity": identity, "scoring": {"score": 70, "methodology": {"version": "2", "profileHash": "a"}}}
    after = {**before, "scoring": {"score": 75, "methodology": before["scoring"]["methodology"]}}
    assert compare(before, after)["score_change"] == 5
    after["scoring"]["methodology"] = {"version": "3", "profileHash": "b"}
    assert compare(before, after)["score_change"] is None
    before["scoring"] = None
    assert compare(before, after)["comparable"] is False
