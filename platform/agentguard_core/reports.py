"""Findings (SARIF) and inventory (CycloneDX) retain their different meanings."""
from urllib.parse import quote
from .contracts import canonical, digest, Policy


def ci_decision(report, policy: Policy):
    severities = ["info", "low", "medium", "high", "critical"]
    blocked = any(f["analyzer"] != "llm" and severities.index(f["severity"]) >= severities.index(policy.fail_severity) for f in report["findings"])
    incomplete = any(row["analyzer"] != "llm" and row["status"] != "completed" for row in report["coverage"]) or not any(row["analyzer"] != "llm" for row in report["coverage"])
    scoring = report.get("scoring") or {}
    scoring_failed = scoring.get("status") == "failed"
    below_minimum = policy.min_security_score is not None and (type(scoring.get("score")) is not int or scoring["score"] < policy.min_security_score)
    return {"outcome": "deny" if blocked or scoring_failed or below_minimum or (policy.require_complete and incomplete) else "allow",
            "reason": "Scoring unavailable" if scoring_failed else "Minimum security assurance not established" if below_minimum else "Severity threshold reached" if blocked else "Required analysis incomplete" if incomplete and policy.require_complete else "Configured checks met",
            "policy_version": report["identity"]["policy_version"], "certifies_safety": False}


def sarif(report):
    rules = {}
    results = []
    for finding in report["findings"]:
        key = finding["analyzer"] + "/" + finding["rule_id"]
        rules[key] = {"id": key, "shortDescription": {"text": finding["title"]}, "help": {"text": finding["remediation"]}}
        result = {"ruleId": key, "level": "error" if finding["severity"] in ("high", "critical") else "warning" if finding["severity"] == "medium" else "note",
                  "message": {"text": finding["evidence"]}, "properties": {"evidenceKind": finding["evidence_kind"], "confidence": finding["confidence"],
                  "artifactSha256": finding["artifact_sha256"], "policyVersion": finding["policy_version"]}}
        if not finding["file"].startswith("("):
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": quote(finding["file"].replace("\\", "/"), safe="/")}, "region": {"startLine": finding["line"]}}}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AgentGuard Core", "version": "0.2.0", "rules": list(rules.values())}},
        "invocations": [{"executionSuccessful": report["status"] == "completed"}], "results": results,
        "properties": {"identity": report["identity"], "coverage": report["coverage"], "scoring": report.get("scoring")}}]}


def cyclonedx(report):
    components = {}
    for item in report["inventory"]:
        if not item.get("name") or not item.get("version"):
            continue
        key = digest([item.get("ecosystem"), item["name"], item["version"]])
        component = {"type": "library", "bom-ref": key, "name": item["name"], "version": item["version"],
                     "properties": [{"name": "agentguard:evidence", "value": "lockfile inventory; installation and reachability unverified"}]}
        ecosystem = {"npm": "npm", "PyPI": "pypi"}.get(item.get("ecosystem"))
        if ecosystem:
            component["purl"] = f"pkg:{ecosystem}/{quote(item['name'], safe='/')}@{quote(item['version'], safe='')}"
        components[key] = component
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "serialNumber": "urn:uuid:" + report["scan_id"],
            "metadata": {"timestamp": report["identity"]["timestamp"], "component": {"type": "application", "name": "scanned-artifact",
                "hashes": [{"alg": "SHA-256", "content": report["identity"]["artifact_sha256"]}]},
                "properties": [{"name": "agentguard:coverage", "value": report["status"]}, {"name": "agentguard:scoring-methodology", "value": canonical((report.get("scoring") or {}).get("methodology"))}]},
            "components": list(components.values())}


def compare(before, after):
    def key(row):
        return digest({k: row[k] for k in ("analyzer", "rule_id", "file", "evidence", "evidence_kind")})
    old, new = {key(f): f for f in before["findings"]}, {key(f): f for f in after["findings"]}
    comparable = before["status"] == after["status"] == "completed" and all(before["identity"][name] == after["identity"][name] for name in ("analyzers", "policy_version", "options_sha256", "core_sha256"))
    old_score, new_score = before.get("scoring") or {}, after.get("scoring") or {}
    same_model = bool(old_score.get("methodology")) and old_score.get("methodology") == new_score.get("methodology")
    comparable = comparable and same_model
    return {"comparable": comparable, "added": [new[k] for k in new.keys() - old.keys()],
            "score_change": new_score["score"] - old_score["score"] if comparable and type(old_score.get("score")) is int and type(new_score.get("score")) is int else None,
            "no_longer_reported": [old[k] for k in old.keys() - new.keys()],
            "severity_changed": [{"before": old[k], "after": new[k]} for k in old.keys() & new.keys() if old[k]["severity"] != new[k]["severity"]],
            "limitations": ["Disappearance is not proof of remediation. Incomplete or differently configured scans are not directly comparable."]}
