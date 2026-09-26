"""Shared scoring bridge; only operator files can register attestation trust."""
import json
import os
from pathlib import Path
from .analyzers import AnalysisContext, bridge


def operator_evidence():
    paths = [os.environ.get(name) for name in ("AGENTGUARD_ASSURANCE_EVIDENCE", "AGENTGUARD_ASSURANCE_KEYS")]
    if not any(paths):
        return {"envelopes": [], "keys": {}}
    if not all(paths):
        raise ValueError("Both assurance files are required")
    values = []
    for filename in paths:
        path = Path(filename)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 256 * 1024:
            raise ValueError("Invalid operator assurance file")
        values.append(json.loads(path.read_text(encoding="utf-8")))
    return {**dict(zip(("envelopes", "keys"), values)), "deploymentHash": os.environ.get("AGENTGUARD_ASSURANCE_DEPLOYMENT")}


def score_report(report, artifact, settings):
    context = AnalysisContext(artifact, settings.storage, settings.repo_root, report["identity"]["policy_version"])
    payload = {key: report[key] for key in ("identity", "findings", "coverage", "status")}
    payload["scoring_context"] = {"languages": ["python"] if any(row["path"].lower().endswith(".py") for row in artifact.files) else []}
    return bridge(context, "score", report=payload, assurance=operator_evidence())
