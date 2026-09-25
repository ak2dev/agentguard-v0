"""Inventory adapters for saved metadata; descriptions never establish permission."""
import json
import re
from .contracts import digest


def metadata_graph(context):
    nodes, edges, evidence = {}, [], []
    def node(kind, label, **detail):
        key = digest([kind, label, detail])
        nodes[key] = {"id": key, "kind": kind, "label": label, **detail}
        return key
    def edge(source, target, relation):
        edges.append({"from": source, "to": target, "relation": relation,
                      "evidence_kind": "declared", "demonstrated_data_flow": False})
    if context.artifact.kind not in ("mcp_config", "mcp_catalog"):
        return {"nodes": [], "edges": []}, []
    count = 0
    for entry in context.artifact.files:
        if not entry["path"].endswith(".json"):
            raise ValueError("MCP metadata adapter requires JSON documents")
        data = json.loads((context.root / entry["path"]).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("MCP metadata must be an object")
        origin = node("artifact", entry["path"], artifact_sha256=context.artifact.sha256)
        if context.artifact.kind == "mcp_catalog":
            if not any(key in data for key in ("tools", "prompts", "resources")):
                raise ValueError("Catalog must include tools, prompts or resources")
            for plural, kind in (("tools", "tool"), ("prompts", "prompt"), ("resources", "resource")):
                rows = data.get(plural, [])
                if not isinstance(rows, list) or len(rows) > 100:
                    raise ValueError("Catalog list or item budget invalid")
                seen = set()
                for row in rows:
                    if not isinstance(row, dict):
                        raise ValueError("Invalid catalog definition")
                    label = row.get("uri") if kind == "resource" else row.get("name")
                    if not isinstance(label, str) or not label or len(label) > 2048 or label in seen:
                        raise ValueError("Catalog names must be bounded and unique")
                    seen.add(label)
                    if kind == "tool" and not isinstance(row.get("inputSchema"), dict):
                        raise ValueError("Tool inputSchema must be an object")
                    target = node(kind, label, definition_sha256=digest(row))
                    edge(origin, target, "describes")
                    evidence.append({"kind": "declared", "file": entry["path"], "component": label,
                        "definition_sha256": digest(row), "guarantee": False,
                        "detail": "Description, schema and annotations supplied by an untrusted component."})
                    count += 1
        else:
            servers = data.get("mcpServers", data.get("servers"))
            if not isinstance(servers, dict) or len(servers) > 100:
                raise ValueError("Configuration requires a bounded mcpServers or servers object")
            for name, config in servers.items():
                if not isinstance(config, dict) or len(name) > 200:
                    raise ValueError("Invalid server configuration")
                server = node("server", name, definition_sha256=digest(config))
                edge(origin, server, "configures")
                # Record destinations, never connect or resolve server commands here.
                if isinstance(config.get("url"), str):
                    edge(server, node("destination", config["url"]), "configured-destination")
                environment = config.get("env", {})
                if not isinstance(environment, dict) or len(environment) > 100:
                    raise ValueError("Invalid environment declaration")
                for key in environment:
                    if re.search(r"TOKEN|SECRET|PASSWORD|CREDENTIAL|API_KEY", key, re.I):
                        edge(server, node("credential", key, values_recorded=False), "declared-environment-access")
                evidence.append({"kind": "declared", "file": entry["path"], "component": name,
                    "guarantee": False, "detail": "Server startup and dependency installation were not executed."})
                count += 1
        if count > 1000:
            raise ValueError("Metadata inventory budget exceeded")
    return {"nodes": list(nodes.values()), "edges": edges}, evidence
