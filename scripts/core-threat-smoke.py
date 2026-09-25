"""Exercise the installed offline snapshot through durable requests and the worker.

No feed refresh, package installation or sample execution occurs here.
Detailed local reports go to ignored work/threat-validation/.
"""
import json
from pathlib import Path
from agentguard_core.contracts import ScanOptions
from agentguard_core.database import Store
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.reports import sarif, cyclonedx
from agentguard_core.settings import Settings
from agentguard_core.threat_db import current_snapshot, read_manifest
from agentguard_core.worker import process_scan


def main():
    settings = Settings.load()
    identifier = current_snapshot(settings.storage / "threat-db")
    manifest = read_manifest(settings.storage / "threat-db", identifier, verify_database=True)
    store = Store(settings.database_url, threat_root=settings.storage / "threat-db")
    store.initialize()
    project = store.create_project("Threat database verification", "local-desktop")
    artifacts = ArtifactStore(settings.storage)
    cases = {
        "known-vulnerable": [
            ("requirements.lock", b"requests==2.19.1\n", False),
            ("package-lock.json", json.dumps({"lockfileVersion":3,"packages":{
                "":{"dependencies":{"lodash":"4.17.20"}},
                "node_modules/lodash":{"version":"4.17.20"}}}).encode(), False)
        ],
        "agentguard-dependencies": [
            (name, (settings.repo_root / name).read_bytes(), False)
            for name in ("package.json", "package-lock.json", "dashboard/package.json",
                         "dashboard/package-lock.json", "requirements.lock", "pyproject.toml")
        ],
    }
    output = settings.repo_root / "work/threat-validation"
    output.mkdir(parents=True, exist_ok=True)
    summary = {"snapshot_id":identifier, "fetched_at":manifest["fetched_at"], "scans":[]}
    for name, files in cases.items():
        artifact = artifacts.ingest(files)
        scan_id = store.submit(project, "local-desktop", artifact, ScanOptions(analyzers=["threat-db"]))
        report = process_scan(scan_id, settings=settings)
        assert report, "Worker did not produce a report"
        coverage = report["coverage"][0]
        assert coverage["metadata"]["snapshot_id"] == identifier
        assert coverage["status"] in ("completed", "partial")
        if name == "known-vulnerable":
            assert any("requests@2.19.1" in row["evidence"] for row in report["findings"])
            assert any("lodash@4.17.20" in row["evidence"] for row in report["findings"])
        for suffix, data in (("json",report),("sarif",sarif(report)),("cdx.json",cyclonedx(report))):
            (output / f"{name}.{suffix}").write_text(json.dumps(data, indent=2), encoding="utf-8")
        summary["scans"].append({"name":name, "scan_id":scan_id, "status":report["status"],
            "packages_checked":coverage["metadata"]["packages_checked"], "findings":len(report["findings"]),
            "limitations":coverage["limitations"]})
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
