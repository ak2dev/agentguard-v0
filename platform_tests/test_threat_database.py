import io
import json
import sqlite3
import zipfile
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
import pytest
from agentguard_core import threat_db as db
from agentguard_core.threat_match import affected_version,version_key
from agentguard_core.threat_analyzer import ThreatAnalyzer
from agentguard_core.analyzers import AnalysisContext
from agentguard_core.contracts import digest,canonical,ScanOptions
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.database import Store,scans
from sqlalchemy import select


def osv(ecosystem="npm",withdrawn=False):
    record={"id":"TEST-"+ecosystem,"modified":"2026-09-01T00:00:00Z","aliases":["CVE-2026-12345"],"summary":"Synthetic advisory",
        "affected":[{"package":{"ecosystem":ecosystem,"name":"fixture-package"},"ranges":[{"type":"SEMVER" if ecosystem=="npm" else "ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}
    if withdrawn:record["withdrawn"]="2026-09-02T00:00:00Z"
    return record


def zipped(record,filename=None):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(filename or record["id"]+".json",json.dumps(record))
    return stream.getvalue()


@pytest.fixture
def snapshot(tmp_path,monkeypatch):
    def download(url,destination,maximum):
        ecosystem="npm" if "/npm/" in url else "PyPI" if "/PyPI/" in url else None
        content=zipped(osv(ecosystem)) if ecosystem else json.dumps({"count":1,"catalogVersion":"test-v1","dateReleased":"2026-09-01","vulnerabilities":[{"cveID":"CVE-2026-12345","dateAdded":"2026-09-01"}]}).encode()
        destination.write_bytes(content)
        return {"url":url,"sha256":digest(content),"bytes":len(content)}
    monkeypatch.setattr(db,"download",download)
    root=tmp_path/"feeds"
    result=db.update_database(root,progress=lambda _:None)
    return root,result


@pytest.mark.parametrize("ecosystem,version,events,expected",[
    ("npm","1.2.3",[{"fixed":"1.2.4"},{"introduced":"0"}],True),
    ("npm","1.2.4",[{"introduced":"0"},{"fixed":"1.2.4"}],False),
    ("npm","1.2.4-beta.1",[{"introduced":"0"},{"fixed":"1.2.4"}],True),
    ("npm","1.2.4+build",[{"introduced":"0"},{"fixed":"1.2.4"}],False),
    ("npm","2.0.0",[{"introduced":"0"},{"last_affected":"2.0.0"}],True),
    ("npm","2.0.1",[{"introduced":"0"},{"last_affected":"2.0.0"}],False),
    ("npm","2.0.0",[{"introduced":"0"},{"limit":"2.0.0"}],False),
    ("npm","2.0.0",[{"introduced":"0"},{"limit":"*"}],True),
    ("npm","2.0.0",[{"introduced":"0"},{"fixed":"1.0.0"},{"introduced":"3.0.0"}],False),
    ("PyPI","1.0rc1",[{"introduced":"0"},{"fixed":"1.0"}],True),
    ("PyPI","1.0.post1",[{"introduced":"0"},{"fixed":"1.0"}],False),
    ("PyPI","1!1.0",[{"introduced":"0"},{"fixed":"2.0"}],False),
    ("npm","invalid",[{"introduced":"0"}],None),
    ("npm","1.0.0",[{"introduced":"1.0.0"},{"fixed":"1.0.0"}],None),
    ("npm","1.0.0",[{"introduced":"0"},{"fixed":"2.0.0"},{"last_affected":"3.0.0"}],None),
])
def test_version_boundaries(ecosystem,version,events,expected):
    assert affected_version(version,ecosystem,{"ranges":[{"type":"SEMVER" if ecosystem=="npm" else "ECOSYSTEM","events":events}]}) is expected


def test_unsupported_ranges_and_prerelease_ordering():
    assert affected_version("1.0.0","npm",{"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}) is None
    assert affected_version("1.0.0","npm",{"versions":["1.0.0"],"ranges":[{"type":"GIT"}]}) is True
    assert version_key("1.0.0-alpha.2","npm") < version_key("1.0.0-alpha.10","npm") < version_key("1.0.0-beta","npm") < version_key("1.0.0","npm")


def test_atomic_feed_publication_and_failure_preserves_previous(snapshot,monkeypatch):
    root,result=snapshot
    assert db.current_snapshot(root)==result["snapshot_id"]
    assert db.read_manifest(root,result["snapshot_id"],True)["counts"]["cisa-kev"]["records"]==1
    monkeypatch.setattr(db,"download",lambda *args: (_ for _ in ()).throw(ValueError("failed feed")))
    with pytest.raises(ValueError):db.update_database(root,progress=lambda _:None)
    assert db.current_snapshot(root)==result["snapshot_id"]


def test_tampered_database_and_manifest_rejected(snapshot):
    root,result=snapshot
    path=root/result["snapshot_id"]
    with (path/"database.sqlite").open("ab") as output:output.write(b"tampered")
    with pytest.raises(ValueError,match="hash"):db.read_manifest(root,result["snapshot_id"],True)
    (path/"manifest.json").write_text('{}')
    with pytest.raises(ValueError,match="changed"):db.read_manifest(root,result["snapshot_id"])


def test_feed_traversal_and_withdrawal(tmp_path):
    archive=tmp_path/"feed.zip"
    with sqlite3.connect(":memory:") as connection:
        db.create_tables(connection)
        archive.write_bytes(zipped(osv(),"../escape.json"))
        with pytest.raises(ValueError,match="Unsafe"):db.import_osv(connection,archive,"npm")
        archive.write_bytes(zipped(osv(withdrawn=True)))
        assert db.import_osv(connection,archive,"npm")["withdrawn"]==1
        assert connection.execute("SELECT count(*) FROM advisory").fetchone()[0]==0


def test_offline_matching_kev_enrichment_and_missing_snapshot(snapshot,settings):
    root,result=snapshot
    storage=ArtifactStore(settings.storage)
    artifact=storage.ingest([("requirements.lock",b"fixture-package==1.0.0",False)])
    context=AnalysisContext(artifact,storage.verify(artifact),settings.repo_root,"policy")
    inventory={"coverage":{"inventoryComplete":True},"packages":[{"name":"fixture-package","version":"1.0.0","ecosystem":"PyPI","file":"requirements.lock","line":1}]}
    with patch('agentguard_core.analyzers.bridge',return_value=inventory),patch.object(db,"download",side_effect=AssertionError("scan attempted network")):
        report=ThreatAnalyzer(root,result["snapshot_id"]).analyze(context)
    assert report.status.value=="completed" and len(report.findings)==1
    assert "CISA" in report.findings[0].evidence and report.findings[0].severity=="high"
    assert report.metadata["snapshot_id"]==result["snapshot_id"]
    assert ThreatAnalyzer(root,None).analyze(context).status.value=="unsupported"


def test_stale_snapshot_status(snapshot):
    root,result=snapshot
    manifest={**result["manifest"],"fetched_at":(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()}
    identifier=digest(manifest)
    (root/identifier).mkdir()
    (root/identifier/"manifest.json").write_text(canonical(manifest))
    (root/"current.json").write_text(canonical({"snapshot_id":identifier}))
    assert db.database_status(root)["status"]=="stale"


def test_scan_request_pins_snapshot_before_worker(snapshot,settings,store,project):
    root,result=snapshot
    scoped=Store(settings.database_url,threat_root=root)
    artifact=ArtifactStore(settings.storage).document({"tools":[]},"mcp_catalog")
    scan=scoped.submit(project,"alice",artifact,ScanOptions(analyzers=["threat-db"]))
    (root/"current.json").write_text(canonical({"snapshot_id":"0"*64}))
    with store.engine.connect() as connection:
        options=json.loads(connection.execute(select(scans.c.options).where(scans.c.id==scan)).scalar_one())
    assert options["threat_snapshot"]==result["snapshot_id"]
