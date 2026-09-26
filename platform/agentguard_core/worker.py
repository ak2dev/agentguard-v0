"""Separate static and sandbox workers. Only immutable scan IDs cross the queue."""
from __future__ import annotations

import json
import logging
import re
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from opentelemetry import trace
from sqlalchemy import select, update
from .analyzers import AnalysisContext, configured_analyzers, SandboxAnalyzer
from .contracts import Artifact, ScanOptions, AnalyzerResult, Status, Policy, ScanReport, canonical, digest, utcnow
from .database import Store, scans, policies
from .ingestion import ArtifactStore, MAX_ARCHIVE
from .network import https_request
from .mcp import HTTPTransport
from .redaction import redact
from .reports import ci_decision
from .settings import Settings

tracer = trace.get_tracer("agentguard.worker", "0.2.0")


def resolve_source(artifact, storage, settings):
    root = storage.verify(artifact)
    if artifact.kind not in ("repository", "live_mcp") or artifact.source != "inspection-request":
        return artifact
    request = json.loads((root / "request.json").read_text())
    if artifact.kind == "repository":
        parsed = urlsplit(request["url"])
        commit = request["commit"]
        if parsed.scheme != "https" or parsed.netloc != "github.com" or parsed.query or parsed.fragment or not re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", parsed.path) or not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise ValueError("Repository inspection requires a public GitHub root and exact 40-character commit")
        owner, repository = parsed.path.strip("/").split("/")
        if owner in (".", "..") or repository in (".", ".."):
            raise ValueError("Invalid repository URL")
        content, _ = https_request(f"https://codeload.github.com/{owner}/{repository.removesuffix('.git')}/zip/{commit}", ("codeload.github.com",), max_bytes=MAX_ARCHIVE, timeout=60)
        return storage.archive(content, kind="repository", commit=commit, source=request["url"], strip_root=True)
    if request.get("enabled") is not True:
        raise PermissionError("Live inspection requires explicit enablement")
    transport = HTTPTransport(request["url"], settings.live_hosts, revision=request.get("revision", "2026-07-28"))
    catalog = transport.inspect()
    return storage.document(catalog, "mcp_catalog")


def source_hash(repo):
    files = [*sorted((repo / "platform/agentguard_core").glob("*.py")), repo / "pyproject.toml", repo / "scripts/core-bridge.mjs"]
    if (repo / "requirements.lock").exists():
        files.append(repo / "requirements.lock")
    return digest([{ "path": path.relative_to(repo).as_posix(), "sha256": digest(path.read_bytes()) } for path in files])


def analyze_isolated_snapshot(artifact, settings, options, policy_version, role="static"):
    storage = ArtifactStore(settings.storage)
    source = storage.verify(artifact)
    results = []
    with tempfile.TemporaryDirectory(prefix="agentguard-work-") as temporary:
        analyzers = [SandboxAnalyzer(options.entry, options.mcp_probe)] if role == "sandbox" else configured_analyzers(options.analyzers, settings, options.model_copy(update={"dynamic": False}))
        for index, analyzer in enumerate(analyzers):
            try:
                root = Path(temporary) / str(index) / "input"
                shutil.copytree(source, root)
                storage.verify(artifact, root=root)
                context = AnalysisContext(artifact, root, settings.repo_root, policy_version)
                with tracer.start_as_current_span("analyzer." + analyzer.name, record_exception=False, set_status_on_exception=False) as span:
                    result = analyzer.analyze(context)
                    storage.verify(artifact, root=root)
                    results.append(result)
                    span.set_attribute("agentguard.coverage", result.status.value)
            except FileNotFoundError:
                results.append(AnalyzerResult(analyzer=analyzer.name, version="unavailable", rule_version="unavailable", status=Status.unsupported, limitations=["Required scanner executable is unavailable."]))
            except Exception as exc:
                # Never persist raw parser errors or subprocess output from hostile source.
                results.append(AnalyzerResult(analyzer=analyzer.name, version="unknown", rule_version="unknown", status=Status.failed, limitations=["Analyzer failed (" + type(exc).__name__ + "); no successful coverage claimed."]))
    storage.verify(artifact)
    return results


def build_report(scan, artifact, results, settings, policy):
    statuses = [result.status for result in results]
    status = "completed" if statuses and all(s == Status.completed for s in statuses) else "unsupported" if not statuses or all(s == Status.unsupported for s in statuses) else "failed" if all(s == Status.failed for s in statuses) else "partial"
    nodes, edges, inventory, evidence, findings = {}, {}, {}, [], []
    for result in results:
        findings.extend(row.model_dump(mode="json") for row in result.findings)
        evidence.extend(result.evidence)
        for row in result.inventory:
            inventory[digest(row)] = row
        for node in result.graph.get("nodes", []):
            nodes[node["id"]] = node
        for edge in result.graph.get("edges", []):
            # Each edge's evidence class is explicit. A static relation never proves flow.
            edge = {**edge, "evidence_kind": edge.get("evidence_kind", "inferred"), "demonstrated_data_flow": False}
            edges[digest(edge)] = edge
    # Policy registrations connect verified agent subjects, resources and tool grants.
    for name, grant in policy.tools.items():
        tool_id = digest(["tool", name, grant.definition])
        nodes[tool_id] = {"id": tool_id, "kind": "tool", "label": name, "definition_sha256": digest(grant.definition)}
        resource_id = digest(["resource", grant.resource])
        nodes[resource_id] = {"id": resource_id, "kind": "resource", "label": grant.resource}
        for agent in grant.agents:
            agent_id = digest(["agent", agent])
            nodes[agent_id] = {"id": agent_id, "kind": "agent", "label": agent}
            edge = {"from": agent_id, "to": tool_id, "relation": "policy-grant", "evidence_kind": "declared", "demonstrated_data_flow": False}
            edges[digest(edge)] = edge
        edge = {"from": tool_id, "to": resource_id, "relation": grant.action, "evidence_kind": "declared", "demonstrated_data_flow": False}
        edges[digest(edge)] = edge
        for destinations in grant.destination_arguments.values():
            for destination in destinations:
                nid = digest(["destination", destination])
                nodes[nid] = {"id": nid, "kind": "destination", "label": destination}
                edge = {"from": tool_id, "to": nid, "relation": "configured-destination", "evidence_kind": "declared", "demonstrated_data_flow": False}
                edges[digest(edge)] = edge
    report = {"schema_version": "2.0", "scan_id": scan["id"], "project_id": scan["project_id"], "status": status,
        "identity": {"artifact_sha256": artifact.sha256, "request_sha256": scan["artifact_sha256"], "repository_commit": artifact.commit,
            "policy_version": scan["policy_version"], "timestamp": scan["created_at"], "core_version": "0.2.0", "core_sha256": source_hash(settings.repo_root),
            "options_sha256": digest(json.loads(scan["options"])),
            "analyzers": [{"name": r.analyzer, "version": r.version, "rule_version": r.rule_version} for r in results]},
        "coverage": [{"analyzer": r.analyzer, "status": r.status.value, "limitations": r.limitations, "metadata": r.metadata} for r in results],
        "visibility": artifact.visibility, "findings": findings, "evidence": evidence,
        "graph": {"nodes": list(nodes.values()), "edges": list(edges.values())}, "inventory": list(inventory.values()),
        "limitations": ["Descriptions and files are untrusted input, not instructions to AgentGuard.",
            "A completed scan means selected checks ran; it does not certify safety.",
            "Configured policy grants are declarations until a gateway or host enforcement event records them.",
            "Possible composition paths are not demonstrated data flows. Remote implementations may be invisible."]}
    from .scoring import score_report
    try:
        report["scoring"] = score_report(report, artifact, settings)
        report["identity"]["scoring_methodology"] = report["scoring"]["methodology"]
    except Exception as exc:
        report["scoring"] = {"status": "failed", "score": None, "reason": "Scoring unavailable (" + type(exc).__name__ + "); no assurance credit claimed."}
        report["limitations"].append("Security scoring failed; CI fails closed.")
    report["ci_decision"] = ci_decision(report, policy)
    report["identity"]["scan_identity_sha256"] = digest(report["identity"])
    return ScanReport.model_validate(redact(report)).model_dump(mode="json")


def process_scan(scan_id, *, settings=None, role="static"):
    from .telemetry import configure
    configure()
    settings = settings or Settings.load()
    if role not in ("static", "sandbox"):
        raise ValueError("Invalid worker role")
    store = Store(settings.database_url)
    scan = store.claim(scan_id, role)
    if not scan:
        return None
    try:
        options = ScanOptions.model_validate_json(scan["options"])
        storage = ArtifactStore(settings.storage)
        if role == "static":
            artifact = resolve_source(Artifact.model_validate_json(scan["artifact_body"]), storage, settings)
            results = analyze_isolated_snapshot(artifact, settings, options, scan["policy_version"])
            if options.dynamic:
                checkpoint = canonical({"artifact": artifact.model_dump(mode="json"), "results": [r.model_dump(mode="json") for r in results]})
                with store.engine.begin() as conn:
                    changed = conn.execute(update(scans).where(scans.c.id == scan_id, scans.c.status == "running")
                        .values(status="waiting_sandbox", static_result=checkpoint, lease_until=None, dispatched_at=None)).rowcount
                    if changed != 1:
                        raise RuntimeError("Scan lease lost")
                    store.append_audit(conn, scan["project_id"], "worker", "scan.sandbox_queued", {"scan_id": scan_id})
                return None
        else:
            checkpoint = json.loads(scan["static_result"])
            artifact = Artifact.model_validate(checkpoint["artifact"])
            results = [AnalyzerResult.model_validate(row) for row in checkpoint["results"]]
            results.extend(analyze_isolated_snapshot(artifact, settings, options, scan["policy_version"], role="sandbox"))
        with store.engine.connect() as conn:
            policy = Policy.model_validate_json(conn.execute(select(policies.c.body).where(policies.c.version == scan["policy_version"])).scalar_one())
        report = build_report(scan, artifact, results, settings, policy)
        store.finish(scan, report)
        logging.getLogger("agentguard").info(canonical({"event": "scan.finished", "scan_id": scan_id, "status": report["status"]}))
        return report
    except Exception as exc:
        store.fail(scan, "worker_" + type(exc).__name__)
        return None
