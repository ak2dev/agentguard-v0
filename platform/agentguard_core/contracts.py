from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(value if isinstance(value, bytes) else canonical(value).encode()).hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceKind(str, Enum):
    declared = "declared"
    inferred = "inferred"
    observed = "observed"
    enforced = "enforced"


class Status(str, Enum):
    completed = "completed"
    partial = "partial"
    failed = "failed"
    unsupported = "unsupported"


class Artifact(StrictModel):
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    kind: Literal["skill", "mcp_config", "repository", "mcp_catalog", "live_mcp", "archive"]
    files: list[dict[str, Any]]
    commit: str | None = None
    source: str
    visibility: str = "Supplied files only; dependencies are not installed."


class Finding(StrictModel):
    rule_id: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"] = "medium"
    title: str
    file: str = "(artifact)"
    line: int = Field(default=1, ge=1)
    event: str | None = None
    evidence: str
    remediation: str
    evidence_kind: EvidenceKind = EvidenceKind.inferred
    analyzer: str
    analyzer_version: str
    rule_version: str
    artifact_sha256: str
    policy_version: str
    risk_context: dict[str, Any] = Field(default_factory=dict)


class AnalyzerResult(StrictModel):
    analyzer: str
    version: str
    rule_version: str
    status: Status
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    inventory: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    graph: dict[str, Any] = Field(default_factory=lambda: {"nodes": [], "edges": []})
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanOptions(StrictModel):
    analyzers: list[Literal["agentguard", "threat-db", "gitleaks", "semgrep", "bandit", "trivy", "cisco-skill", "cisco-mcp", "snyk", "llm"]] = Field(default_factory=lambda: ["agentguard", "threat-db", "gitleaks", "semgrep", "bandit", "trivy"], max_length=10)
    threat_snapshot: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    cloud_data_sharing: bool = False
    advisory_llm: bool = False
    dynamic: bool = False
    entry: str | None = Field(default=None, max_length=512)
    mcp_probe: bool = False

    @model_validator(mode="after")
    def check_consents(self):
        if self.mcp_probe and not self.dynamic:
            raise ValueError("MCP startup discovery requires explicit dynamic execution")
        if self.advisory_llm and not self.cloud_data_sharing:
            raise ValueError("Advisory LLM review requires explicit data-sharing consent")
        if "llm" in self.analyzers and not (self.advisory_llm and self.cloud_data_sharing):
            raise ValueError("LLM review requires both advisory review and data-sharing consent")
        return self


class Principal(StrictModel):
    subject: str
    agent: str
    issuer: str
    audience: str
    scopes: list[str]
    # Constructed only by authentication code, never accepted in an API body.
    verified: bool = True


class Invocation(StrictModel):
    project_id: str
    tool: str = Field(min_length=1, max_length=200)
    definition_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    protocol_revision: Literal["2026-07-28", "2025-11-25", "2025-06-18"] = "2026-07-28"
    approval_id: str | None = None


class ToolGrant(StrictModel):
    definition: dict[str, Any]
    resource: str
    action: str
    subjects: list[str] = Field(min_length=1)
    agents: list[str] = Field(min_length=1)
    required_scopes: list[str] = Field(default_factory=list)
    outcome: Literal["allow", "deny", "require_approval"] = "deny"
    # Paths/destinations are extracted from arguments by configured JSON pointers.
    path_arguments: dict[str, list[str]] = Field(default_factory=dict)
    destination_arguments: dict[str, list[str]] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=15, ge=1, le=60)
    calls_per_minute: int = Field(default=10, ge=1, le=1000)
    cost_per_call: float = Field(default=0, ge=0, le=10000, allow_inf_nan=False)
    cost_per_minute: float = Field(default=10, ge=0, le=100000, allow_inf_nan=False)


class Policy(StrictModel):
    name: str = Field(min_length=1, max_length=120)
    tools: dict[str, ToolGrant] = Field(default_factory=dict)
    fail_severity: Literal["low", "medium", "high", "critical"] = "high"
    require_complete: bool = True
    min_security_score: int | None = Field(default=None, ge=0, le=100)
    allow_cloud: bool = False
    allow_dynamic: bool = False


class Decision(StrictModel):
    outcome: Literal["allow", "deny", "require_approval"]
    reason: str
    policy_version: str
    binding: str
    approval_id: str | None = None


class ScanIdentity(StrictModel):
    artifact_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    request_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    repository_commit: str | None
    policy_version: str = Field(pattern=r"^[a-f0-9]{64}$")
    timestamp: str
    core_version: str
    core_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    options_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    analyzers: list[dict[str, str]]
    scoring_methodology: dict[str, str] | None = None
    scan_identity_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class Coverage(StrictModel):
    analyzer: str
    status: Status
    limitations: list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanReport(StrictModel):
    schema_version: Literal["2.0"] = "2.0"
    scan_id: str
    project_id: str
    status: Status
    identity: ScanIdentity
    coverage: list[Coverage]
    visibility: str
    findings: list[Finding]
    evidence: list[dict[str, Any]]
    graph: dict[str, list[dict[str, Any]]]
    inventory: list[dict[str, Any]]
    limitations: list[str]
    ci_decision: dict[str, Any]
    scoring: dict[str, Any] | None = None
