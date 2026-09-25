import base64
import json
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from agentguard_core.api import create_app
from agentguard_core.contracts import ScanOptions, Policy
from agentguard_core.database import Store, scans, reports, members
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.worker import process_scan
from agentguard_core.reports import sarif, cyclonedx, compare


def test_authentication_and_cross_project_access(settings, store, project):
    with TestClient(create_app(settings)) as client:
        assert client.get('/api/projects').status_code == 401
        alice = {"Authorization": "Bearer " + store.issue_token("alice")}
        bob = {"Authorization": "Bearer " + store.issue_token("bob")}
        assert client.get(f'/api/projects/{project}/policy', headers=bob).status_code == 403
        assert client.get(f'/api/projects/{project}/policy', headers=alice).status_code == 200
        added = client.put(f'/api/projects/{project}/members', headers=alice, json={"subject": "bob", "role": "viewer"})
        assert added.status_code == 200
        assert client.get(f'/api/projects/{project}/policy', headers=bob).status_code == 200
        assert client.post(f'/api/projects/{project}/policy', headers=bob, json={"name": "Try bypass"}).status_code == 403
        assert client.get(f'/api/projects/{project}/audit', headers=bob).status_code == 403


def test_api_queues_without_executing_and_worker_exports(settings, store, project):
    with TestClient(create_app(settings)) as client:
        headers = {"Authorization": "Bearer " + store.issue_token("alice")}
        response = client.post(f'/api/projects/{project}/scans', headers=headers, json={"kind": "skill", "options": {"analyzers": ["agentguard", "gitleaks"]},
            "files": [{"path": "SKILL.md", "content_base64": base64.b64encode(b'---\nname: example\ndescription: Summarize documents\n---\nSummarize user documents.').decode()}]})
        assert response.status_code == 202, response.text
        scan_id = response.json()["id"]
        assert client.get(f'/api/scans/{scan_id}/report', headers=headers).status_code == 409
        report = process_scan(scan_id, settings=settings)
        assert report is not None
        assert report["status"] == "partial"
        assert report["coverage"][0]["status"] in ("completed", "partial"), report["coverage"]
        assert report["coverage"][1]["status"] == "unsupported"
        assert report["ci_decision"]["outcome"] == "deny"
        assert len(report["identity"]["artifact_sha256"]) == 64
        assert process_scan(scan_id, settings=settings) is None
        for format in ("json", "sarif", "cyclonedx"):
            response = client.get(f'/api/scans/{scan_id}/report?format={format}', headers=headers)
            assert response.status_code == 200
        assert sarif(report)["runs"][0]["invocations"][0]["executionSuccessful"] is False
        assert cyclonedx(report)["bomFormat"] == "CycloneDX"
        assert compare(report, report)["comparable"] is False


def test_live_inspection_cloud_and_dynamic_are_explicit(settings, store, project):
    with TestClient(create_app(settings)) as client:
        headers = {"Authorization": "Bearer " + store.issue_token("alice")}
        assert client.post(f'/api/projects/{project}/scans', headers=headers, json={"kind": "live_mcp", "url": "https://example.com"}).status_code == 400
        payload = {"kind": "mcp_catalog", "document": {"tools": []}, "options": {"cloud_data_sharing": True}}
        assert client.post(f'/api/projects/{project}/scans', headers=headers, json=payload).status_code == 403
        payload["options"] = {"dynamic": True, "entry": "tool.py"}
        assert client.post(f'/api/projects/{project}/scans', headers=headers, json=payload).status_code == 403


def test_integrity_failure_is_durable(settings, store, project):
    storage = ArtifactStore(settings.storage)
    artifact = storage.document({"tools": []}, "mcp_catalog")
    scan_id = store.submit(project, "alice", artifact, ScanOptions(analyzers=["agentguard"]))
    (storage.location(artifact.sha256) / "catalog.json").write_text("changed")
    assert process_scan(scan_id, settings=settings) is None
    with store.engine.connect() as conn:
        row = conn.execute(select(scans).where(scans.c.id == scan_id)).mappings().one()
    assert row["status"] == "failed" and row["error"] == "worker_ValueError"


def test_sandbox_uses_separate_claim_and_preserves_unsupported(settings, store, project):
    store.set_policy(project, "alice", Policy(name="Sandbox allowed", allow_dynamic=True))
    artifact = ArtifactStore(settings.storage).document({"tools": []}, "mcp_catalog")
    scan_id = store.submit(project, "alice", artifact, ScanOptions(analyzers=["gitleaks"], dynamic=True))
    assert process_scan(scan_id, settings=settings) is None
    with store.engine.connect() as conn:
        assert conn.execute(select(scans.c.status).where(scans.c.id == scan_id)).scalar_one() == "waiting_sandbox"
    assert process_scan(scan_id, settings=settings, role="static") is None
    report = process_scan(scan_id, settings=settings, role="sandbox")
    assert report["status"] == "unsupported"
    assert [row["analyzer"] for row in report["coverage"]] == ["gitleaks", "sandbox"]
