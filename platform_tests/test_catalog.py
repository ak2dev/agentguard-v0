import json
import pytest
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.catalog import metadata_graph
from agentguard_core.analyzers import AnalysisContext


def test_catalog_records_untrusted_definitions_and_rejects_duplicates(settings):
    storage = ArtifactStore(settings.storage)
    body = {"tools": [{"name":"read_document", "inputSchema":{"type":"object"}, "annotations":{"readOnlyHint":True}}], "resources":[{"uri":"file:///documents/example.txt", "name":"Example"}]}
    artifact = storage.document(body, "mcp_catalog")
    graph, evidence = metadata_graph(AnalysisContext(artifact, storage.verify(artifact), settings.repo_root, "policy"))
    assert {n["kind"] for n in graph["nodes"]} == {"artifact", "tool", "resource"}
    assert all(e["kind"] == "declared" and not e["guarantee"] for e in evidence)
    body["tools"] *= 2
    artifact = storage.document(body, "mcp_catalog")
    with pytest.raises(ValueError, match="unique"):
        metadata_graph(AnalysisContext(artifact, storage.verify(artifact), settings.repo_root, "policy"))


def test_configuration_credentials_are_names_only(settings):
    storage = ArtifactStore(settings.storage)
    artifact = storage.document({"mcpServers":{"docs":{"command":"untrusted", "env":{"API_KEY":"never-include-this-value"}, "url":"https://example.com"}}}, "mcp_config")
    graph, evidence = metadata_graph(AnalysisContext(artifact, storage.verify(artifact), settings.repo_root, "policy"))
    assert "never-include-this-value" not in json.dumps([graph, evidence])
    assert any(n["kind"] == "credential" and n["values_recorded"] is False for n in graph["nodes"])
