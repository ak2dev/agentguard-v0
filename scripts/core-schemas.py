"""Regenerate public core contracts after editing the Pydantic models."""
import json
from pathlib import Path
from agentguard_core.contracts import ScanReport, Policy

root = Path(__file__).resolve().parents[1] / "schemas"
for name, model in (("core-report", ScanReport), ("core-policy", Policy)):
    body = {"$schema":"https://json-schema.org/draft/2020-12/schema", **model.model_json_schema()}
    (root / f"{name}.schema.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
