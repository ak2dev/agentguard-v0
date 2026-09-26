from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlsplit
from .contracts import Artifact, Finding, AnalyzerResult, EvidenceKind, Status, canonical, digest
from .process import run_bounded
from .redaction import redact
from .catalog import metadata_graph


@dataclass(frozen=True)
class AnalysisContext:
    artifact: Artifact
    root: Path
    repo: Path
    policy_version: str


class Analyzer(Protocol):
    name: str
    def analyze(self, context: AnalysisContext) -> AnalyzerResult: ...


def bridge(context, mode, **values):
    node = shutil.which("node")
    if not node:
        raise FileNotFoundError("Node scanner runtime unavailable")
    code, stdout, _ = run_bounded([node, str(context.repo / "scripts/core-bridge.mjs")], cwd=context.repo,
                         input_bytes=canonical({"mode": mode, "root": str(context.root), **values}).encode(), timeout=480 if mode == "advisory" else 120)
    if code:
        raise ValueError("Scanner bridge failed")
    return json.loads(stdout)


def convert_findings(rows, context, name, version, rule_version, observed=False):
    findings = []
    for row in rows:
        findings.append(Finding(rule_id=row.get("provenance", {}).get("originalRuleId", row["ruleId"]), title=redact(row["title"]),
            category=row["category"], severity=row["severity"], confidence=row.get("confidence", "medium"),
            file=row.get("file", "(artifact)"), line=max(row.get("line", 1), 1), evidence=redact(row.get("evidence", "")),
            remediation=redact(row.get("recommendation", "Review the evidence and restrict access.")),
            evidence_kind=EvidenceKind.observed if observed else EvidenceKind.inferred,
            analyzer=name, analyzer_version=version, rule_version=rule_version,
            artifact_sha256=context.artifact.sha256, policy_version=context.policy_version,
            risk_context={"package": row.get("package"), "aliases": [row.get("advisoryId"), row.get("provenance", {}).get("originalRuleId")], "exposure": "unknown"}))
    return findings


class AgentGuardAnalyzer:
    name = "agentguard"

    def analyze(self, context):
        catalog, declarations = metadata_graph(context)
        report = bridge(context, "static")
        version = report["manifest"]["scanner"]["sourceSha256"]
        evidence = list(declarations)
        for permission in report["permissions"]:
            evidence.append({"kind": "declared", "detail": permission, "guarantee": False})
        for capability in report["capabilities"]:
            for item in capability.get("evidence", []):
                declared = str(item.get("file", "")).lower().endswith((".md", ".txt", ".rst"))
                evidence.append({"kind": "declared" if declared else "inferred", "capability": capability.get("name"), "detail": item, "guarantee": False})
        return AnalyzerResult(analyzer=self.name, version=version, rule_version=version,
            status=Status.completed if report["assessmentCoverage"]["complete"] else Status.partial,
            findings=convert_findings(report["findings"], context, self.name, version, version),
            evidence=redact(evidence), graph={"nodes": report["capabilityGraph"]["nodes"] + catalog["nodes"],
                "edges": report["capabilityGraph"]["edges"] + catalog["edges"]},
            inventory=report["dependencyReview"]["packages"], limitations=report["limitations"])


class SandboxAnalyzer:
    name = "sandbox"

    def __init__(self, entry, mcp_probe=False):
        self.entry, self.mcp_probe = entry, mcp_probe

    def analyze(self, context):
        if not self.entry:
            return unsupported(self.name, "An explicit relative entry point is required; nothing executed.")
        result = bridge(context, "dynamic", entry=self.entry, mcpProbe=self.mcp_probe)
        version = result.get("imageId") or "unavailable"
        status = Status.unsupported if result["status"] == "unavailable" else Status.completed if result["status"] == "completed" and result.get("analysisComplete", True) else Status.partial if result.get("observations") else Status.failed
        return AnalyzerResult(analyzer=self.name, version=version, rule_version="observer-v2", status=status,
            findings=convert_findings(result.get("findings", []), context, self.name, version, "observer-v2", observed=True),
            evidence=[{"kind": "observed", "detail": redact(item)} for item in result.get("observations", [])] + ([{
                "kind": "enforced", "detail": {"boundary": "disposable sandbox workload", "image_id": version,
                    "controls": ["gvisor", "network disabled", "non-root target", "capabilities dropped", "read-only sample", "resource limits", "synthetic data"]}}] if status == Status.completed else []),
            limitations=result.get("limitations", []) + [result.get("message", "Only exercised paths were observed.")])


def unsupported(name, reason):
    return AnalyzerResult(analyzer=name, version="unavailable", rule_version="unavailable", status=Status.unsupported, limitations=[reason])


class ExternalAnalyzer:
    """Installed adapters require an operator-owned executable/rule digest manifest.

    Target config is never used as scanner configuration. The host also denies
    scanner egress; an empty credential environment alone cannot deny networking.
    """
    def __init__(self, name, configuration=None):
        self.name, self.configuration = name, configuration

    def analyze(self, context):
        config = self.configuration
        if not config:
            return unsupported(self.name, "Scanner is not installed and pinned in the operator scanner manifest.")
        if self.name == "bandit" and not any(row["path"].endswith(".py") for row in context.artifact.files):
            return unsupported(self.name, "No Python .py files are present in this artifact; Bandit supplied no code coverage.")
        version = config["version"] + ":manifest-sha256:" + digest(config)
        executable = Path(config["executable"])
        rules = Path(config["rules"])
        if not executable.is_absolute() or not rules.is_absolute() or executable.is_symlink() or rules.is_symlink():
            raise ValueError("Scanner and rules must be trusted absolute regular paths")
        if digest(executable.read_bytes()) != config["sha256"] or digest(rules.read_bytes()) != config["rules_sha256"]:
            raise ValueError("Scanner or rules digest mismatch")
        for dependency in config.get("runtime_files", []):
            path = Path(dependency["path"])
            if not path.is_absolute() or path.is_symlink() or digest(path.read_bytes()) != dependency["sha256"]:
                raise ValueError("Scanner runtime dependency changed")
        root = str(context.root)
        commands = {
            "gitleaks": ["dir", root, "--config", str(rules), "--no-banner", "--redact", "--report-format", "json", "--report-path", "-"],
            "semgrep": ["scan", "--config", str(rules), "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", root],
            "bandit": ["-r", root, "-f", "json", "-c", str(rules), "--ignore-nosec"],
            "trivy": ["fs", "--config", str(rules), "--format", "json", "--skip-db-update", "--skip-check-update", "--offline-scan", "--scanners", "vuln,misconfig,secret", root],
            "cisco-skill": ["scan", root, "--policy", str(rules), "--format", "sarif"],
        }
        if self.name == "cisco-mcp":
            if context.artifact.kind != "mcp_catalog" or len(context.artifact.files) != 1:
                return unsupported(self.name, "Cisco MCP offline adapter requires one saved tool/prompt/resource catalog JSON file.")
            catalog_path = context.root / context.artifact.files[0]["path"]
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            arguments = ["--analyzers", "yara", "--format", "raw", "static"]
            for kind in ("tools", "prompts", "resources"):
                if catalog.get(kind):
                    arguments += ["--" + kind, str(catalog_path)]
            if len(arguments) == 5:
                return unsupported(self.name, "Catalog contains no tools, prompts or resources to analyze.")
            commands[self.name] = arguments
        if self.name not in commands:
            return unsupported(self.name, "Use a benchmarked offline adapter before enabling execution; report import remains available in the existing scanner.")
        code, stdout, _ = run_bounded([str(executable), *commands[self.name]], cwd=context.repo, max_output=4 * 1024 * 1024)
        if code not in (0, 1):
            return AnalyzerResult(analyzer=self.name, version=version, rule_version=config["rules_sha256"],
                status=Status.failed, limitations=["Scanner failed; stderr withheld because it may contain source secrets."])
        native = json.loads(stdout)
        if self.name == "semgrep" and isinstance(native, dict) and native.get("paths", {}).get("scanned") == []:
            return unsupported(self.name, "Semgrep scanned no files with the configured rules; no code coverage claimed.")
        imported = import_cisco_mcp(native) if self.name == "cisco-mcp" else bridge(context, "import", content=canonical(normalize_locations(native, context)))
        return AnalyzerResult(analyzer=self.name, version=version,
            rule_version=config["rules_sha256"], status=Status.completed if imported["coverage"]["complete"] else Status.partial,
            findings=convert_findings(imported["findings"], context, self.name, version, config["rules_sha256"]),
            limitations=imported["coverage"]["issues"] + ["Installed scanner binary and rule bytes verified; coverage is limited to its configured checks."])


def normalize_locations(data, context):
    """Only map known path fields to actual files in the verified snapshot."""
    filenames = {row["path"] for row in context.artifact.files}
    root = str(context.root).replace("\\", "/").rstrip("/") + "/"
    visited = 0
    def visit(value, depth=0, field=None):
        nonlocal visited
        visited += 1
        if visited > 100000 or depth > 32:
            raise ValueError("Native report structure limit")
        if isinstance(value, dict):
            return {key: visit(item, depth + 1, key) for key, item in value.items()}
        if isinstance(value, list):
            return [visit(item, depth + 1) for item in value]
        if field in ("filename", "File", "path", "Target", "uri") and isinstance(value, str):
            candidate = unquote(value).replace("\\", "/")
            if candidate.startswith("file://"):
                parsed = urlsplit(candidate)
                if parsed.netloc or parsed.query or parsed.fragment:
                    return value
                candidate = parsed.path
                if os.name == "nt" and candidate.startswith("/"):
                    candidate = candidate[1:]
            prefix, expected = (candidate.lower(), root.lower()) if os.name == "nt" else (candidate, root)
            if prefix.startswith(expected) and candidate[len(root):] in filenames:
                return candidate[len(root):]
        return value
    return visit(data)


def configured_analyzers(names, settings, options):
    manifest_path = os.getenv("AGENTGUARD_SCANNERS")
    configurations = json.loads(Path(manifest_path).read_text()) if manifest_path else {}
    result = []
    for name in dict.fromkeys(names):
        if name == "agentguard":
            result.append(AgentGuardAnalyzer())
        elif name == "threat-db":
            from .threat_analyzer import ThreatAnalyzer
            result.append(ThreatAnalyzer(settings.storage / "threat-db", options.threat_snapshot))
        elif name == "llm":
            result.append(AdvisoryAnalyzer(options.cloud_data_sharing and options.advisory_llm))
        elif name == "snyk":
            result.append(DisabledCloudAnalyzer(name, options.cloud_data_sharing))
        else:
            result.append(ExternalAnalyzer(name, configurations.get(name)))
    if options.advisory_llm and "llm" not in names:
        result.append(AdvisoryAnalyzer(options.cloud_data_sharing))
    if options.dynamic:
        result.append(SandboxAnalyzer(options.entry, options.mcp_probe))
    return result


class DisabledCloudAnalyzer:
    def __init__(self, name, consent):
        self.name, self.consent = name, consent

    def analyze(self, context):
        return unsupported(self.name, "External data sharing is disabled." if not self.consent else
            "Consent recorded, but no reviewed external processor adapter is configured. No data was sent. LLM results must be advisory and cannot modify policy.")


class AdvisoryAnalyzer:
    name = "llm"

    def __init__(self, consent):
        self.consent = consent

    def analyze(self, context):
        if not self.consent:
            return unsupported(self.name, "External advisory review requires explicit consent.")
        environment = {key: os.environ[key] for key in ("OPENAI_API_KEY", "OPENROUTER_API_KEY", "AGENTGUARD_OPENAI_MODEL", "AGENTGUARD_OPENROUTER_MODEL") if key in os.environ}
        if not any(environment.get(key) for key in ("OPENAI_API_KEY", "OPENROUTER_API_KEY")):
            return unsupported(self.name, "No dedicated analysis-provider credential configured. No data was sent.")
        result = bridge(context, "advisory", providerEnvironment=environment)
        ai = result["ai"]
        version = str(ai.get("model", "operator-selected-model"))
        rule_version = digest((context.repo / "src/ai-review.js").read_bytes())
        return AnalyzerResult(analyzer=self.name, version=version, rule_version=rule_version,
            status=Status.completed if ai["status"] == "completed" else Status.partial if ai.get("findings") else Status.failed,
            findings=convert_findings(ai.get("findings", []), context, self.name, version, rule_version),
            limitations=ai.get("limitations", []) + ["Advisory only; model has no tools, runtime credentials, or policy authority. Deterministic reproduction does not include model output."])


def import_cisco_mcp(data):
    """Cisco documented --format raw envelope. Rolled-up threats remain rolled up."""
    if not isinstance(data, dict) or not isinstance(data.get("scan_results"), list) or data.get("requested_analyzers") != ["yara"]:
        raise ValueError("Unsupported Cisco MCP offline output")
    findings, issues = [], []
    if len(data["scan_results"]) > 300:
        raise ValueError("Cisco result count limit")
    for result in data["scan_results"]:
        if not isinstance(result, dict) or not isinstance(result.get("findings"), dict) or not isinstance(result.get("is_safe"), bool):
            raise ValueError("Malformed Cisco result")
        if result.get("status") != "completed":
            issues.append("Cisco reported an incomplete item.")
        for analyzer, row in result["findings"].items():
            if analyzer != "yara_analyzer" or not isinstance(row.get("threat_names"), list) or type(row.get("total_findings")) is not int:
                raise ValueError("Unsupported Cisco analyzer output")
            if row["total_findings"] and not row["threat_names"]:
                issues.append("Cisco reported findings without threat identifiers.")
            for threat in row["threat_names"]:
                if not isinstance(threat, str) or len(threat) > 200:
                    raise ValueError("Invalid Cisco threat name")
                findings.append({"ruleId": "CISCO_MCP_" + digest(threat)[:16], "title": threat,
                    "category": "agent-threat", "severity": {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(row.get("severity"), "medium"),
                    "file": "(catalog)", "line": 1, "evidence": redact(str(row.get("threat_summary", "Offline catalog threat")))[:2000],
                    "recommendation": "Review the catalog definition and implementation before granting this tool access."})
                if len(findings) > 2000:
                    raise ValueError("Cisco finding count limit")
    return {"findings": findings, "coverage": {"complete": not issues, "issues": issues}}
