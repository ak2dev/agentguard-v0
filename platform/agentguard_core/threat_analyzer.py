import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime,timezone
from urllib.parse import quote
from .contracts import AnalyzerResult, Finding, Status, EvidenceKind, digest
from .redaction import redact
from .threat_db import read_manifest, MAX_AGE_HOURS, normalized_name, file_hash
from .threat_match import affected_version


class ThreatAnalyzer:
    name = "threat-db"

    def __init__(self, root, snapshot):
        self.root,self.snapshot=root,snapshot

    def analyze(self, context):
        from .analyzers import bridge, unsupported
        if not self.snapshot:
            return unsupported(self.name,"No threat snapshot was available when this scan was requested. Run agentguard-core threat-update and submit a new scan.")
        manifest=read_manifest(self.root,self.snapshot,verify_database=True)
        database=self.root/self.snapshot/"database.sqlite"
        inventory=bridge(context,"inventory")
        issues=[]
        if not inventory["coverage"]["inventoryComplete"]:
            issues.append("Dependency inventory is incomplete; unpinned, unsupported or omitted dependencies were not fully checked.")
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(manifest["fetched_at"])).total_seconds()/3600
        if age<0 or age>MAX_AGE_HOURS:
            issues.append("Threat snapshot is stale or has a future timestamp; refresh before treating coverage as current.")
        findings=[]
        checked=0
        deadline=time.monotonic()+60
        rules=digest({"matcher":digest((context.repo/"platform/agentguard_core/threat_match.py").read_bytes()),
                      "inventory":inventory.get("scanner_identity",{})})
        with closing(sqlite3.connect(database.as_uri()+"?mode=ro&immutable=1",uri=True)) as connection:
            for package in inventory["packages"]:
                ecosystem=package["ecosystem"]
                if ecosystem not in manifest["ecosystems"]:
                    issues.append("Unsupported dependency ecosystem.")
                    continue
                candidates=connection.execute("SELECT a.body,p.body FROM affected p JOIN advisory a ON a.id=p.advisory_id WHERE p.ecosystem=? AND p.name IN (?, '*') ORDER BY a.id,p.body LIMIT 1001",(ecosystem,normalized_name(package["name"],ecosystem)))
                matched=set()
                for index,(raw,affected) in enumerate(candidates):
                    if index>=1000 or time.monotonic()>deadline:
                        issues.append("Advisory candidate or execution-time budget exceeded.")
                        break
                    advisory,affected=json.loads(raw),json.loads(affected)
                    result=affected_version(package["version"],ecosystem,affected)
                    if result is None:
                        issues.append("An advisory range could not be evaluated; GIT/custom ranges and malformed versions are not assumed safe.")
                    if result is not True or advisory["id"] in matched:
                        continue
                    matched.add(advisory["id"])
                    aliases=advisory.get("aliases",[])
                    kev=[]
                    for cve in [advisory["id"],*aliases]:
                        row=connection.execute("SELECT body FROM kev WHERE cve=?",(cve,)).fetchone()
                        if row:kev.append(json.loads(row[0]))
                    severity=str(affected.get("database_specific",{}).get("severity",advisory.get("database_specific",{}).get("severity","unknown"))).lower().replace("moderate","medium")
                    severity=severity if severity in ("critical","high","medium","low") else "medium"
                    if kev and severity not in ("critical","high"):severity="high"
                    finding=Finding(rule_id=advisory["id"],title=redact(str(advisory.get("summary",advisory["id"])))[:500],category="dependencies",
                        severity=severity,confidence="high",file=package["file"],line=package.get("line",1),
                        evidence=redact(f"{ecosystem} {package['name']}@{package['version']} matches {advisory['id']} in offline OSV snapshot {self.snapshot}." +
                            (" CISA lists " + ", ".join(item["cveID"] for item in kev) + " as exploited in the wild; this scan does not demonstrate exploitation here." if kev else " Package installation and runtime reachability are unverified.")),
                        remediation=f"Review https://osv.dev/vulnerability/{quote(advisory['id'],safe='')} and update to a maintained version outside the affected range.",
                        evidence_kind=EvidenceKind.inferred,analyzer=self.name,analyzer_version="offline-osv-v1:"+self.snapshot,
                        rule_version=rules,artifact_sha256=context.artifact.sha256,policy_version=context.policy_version,
                        risk_context={"aliases":aliases,"known_exploited":bool(kev),"package":{"name":package["name"],"version":package["version"],"ecosystem":ecosystem},
                            "advisory_source":"OSV","snapshot_id":self.snapshot,"exposure":"unknown"})
                    findings.append(finding)
                    if len(findings)>=2000:
                        issues.append("Finding budget reached; additional results omitted.")
                        break
                checked+=1
                if len(findings)>=2000 or time.monotonic()>deadline:break
        if file_hash(database)!=manifest["database_sha256"]:
            raise ValueError("Threat database changed during analysis")
        return AnalyzerResult(analyzer=self.name,version="offline-osv-v1:"+self.snapshot,rule_version=rules,
            status=Status.partial if issues else Status.completed,findings=findings,inventory=inventory["packages"],
            metadata={"snapshot_id":self.snapshot,"fetched_at":manifest["fetched_at"],"sources":manifest["sources"],
                "counts":manifest["counts"],"packages_checked":checked,"database_sha256":manifest["database_sha256"],
                "inventory_scanner":inventory.get("scanner_identity",{}),"inventory_issues":inventory["coverage"].get("issues",[])},
            limitations=list(dict.fromkeys(issues))+["Only npm and PyPI exact locked versions are matched. No source or package inventory is transmitted.",
                "Unknown or unpublished threats and non-package agent behavior require the other analyzers. Advisory matches do not prove runtime exploitation.",
                "CISA KEV increases priority only after an exact OSV package/version and CVE alias match; absence from KEV does not mean unexploitable.",
                "Missing severity labels use medium review priority, not an invented CVSS score."])
