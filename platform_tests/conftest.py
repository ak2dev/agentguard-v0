from pathlib import Path
import pytest
from agentguard_core.settings import Settings
from agentguard_core.database import Store
from agentguard_core.contracts import Principal, Policy, ToolGrant, Invocation, digest


@pytest.fixture
def settings(tmp_path):
    return Settings(f"sqlite:///{tmp_path / 'core.db'}", tmp_path / 'storage', Path(__file__).resolve().parents[1])


@pytest.fixture
def store(settings):
    store = Store(settings.database_url)
    store.initialize()
    return store


@pytest.fixture
def owner():
    return Principal(subject="alice", agent="document-agent", issuer="test", audience="gateway", scopes=["core", "invoke", "documents:read"])


@pytest.fixture
def project(store):
    return store.create_project("Documents", "alice")


@pytest.fixture
def grant():
    return ToolGrant(definition={"name": "read_document", "description": "Read a document", "inputSchema": {
        "type": "object", "properties": {"path": {"type": "string", "maxLength": 200}}, "required": ["path"], "additionalProperties": False}},
        resource="documents", action="read", subjects=["alice"], agents=["document-agent"],
        required_scopes=["documents:read"], outcome="require_approval", path_arguments={"/path": ["/documents"]})


@pytest.fixture
def published(store, project, grant):
    return store.set_policy(project, "alice", Policy(name="Documents", tools={"read_document": grant}))


@pytest.fixture
def invocation(project, grant, published):
    return Invocation(project_id=project, tool="read_document", definition_sha256=digest(grant.definition), arguments={"path": "/documents/a.txt"})


class TestOPA:
    def decide(self, payload):
        assert payload["identity"]["verified"]
        return payload["grant"]["outcome"], "Test policy evaluator"


@pytest.fixture
def opa():
    return TestOPA()
