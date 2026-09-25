import json
import time
from concurrent.futures import ThreadPoolExecutor
import pytest
from sqlalchemy import select, update
from agentguard_core.contracts import Policy, digest
from agentguard_core.database import approvals, audit, policies
from agentguard_core.policy import PolicyEngine, OPAClient, validate_schema, validate_arguments


def test_exact_single_use_approval(store, opa, invocation, owner, project):
    engine = PolicyEngine(store, opa)
    pending = engine.evaluate(invocation, owner)
    assert pending.outcome == "require_approval"
    engine.approve(project, pending.approval_id, "alice")
    approved = invocation.model_copy(update={"approval_id": pending.approval_id})
    changed = approved.model_copy(update={"arguments": {"path": "/documents/different.txt"}})
    assert engine.evaluate(changed, owner, consume=True).outcome == "deny"
    assert engine.evaluate(approved, owner, consume=True).outcome == "allow"
    assert engine.evaluate(approved, owner, consume=True).outcome == "deny"


def test_concurrent_approval_replay_is_atomic(store, opa, invocation, owner, project):
    engine = PolicyEngine(store, opa)
    pending = engine.evaluate(invocation, owner)
    engine.approve(project, pending.approval_id, "alice")
    request = invocation.model_copy(update={"approval_id": pending.approval_id})
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: engine.evaluate(request, owner, consume=True).outcome, range(2)))
    assert sorted(outcomes) == ["allow", "deny"]


@pytest.mark.parametrize("changes", [{"arguments": {"path": "/documents/../secret"}}, {"arguments": {"path": "/documents-other/a"}},
    {"arguments": {"path": "/documents/a", "extra": True}}, {"arguments": {"path": "/documents/%2e%2e/secret"}}, {"definition_sha256": "0"*64}])
def test_scope_schema_and_identity_changes_deny(store, opa, invocation, owner, changes):
    assert PolicyEngine(store, opa).evaluate(invocation.model_copy(update=changes), owner).outcome == "deny"


def test_unverified_identity_missing_scope_and_wrong_agent_deny(store, opa, invocation, owner):
    for updates in ({"verified": False}, {"scopes": []}, {"agent": "different"}):
        assert PolicyEngine(store, opa).evaluate(invocation, owner.model_copy(update=updates)).outcome == "deny"


def test_expiry_policy_change_and_rate_budget(store, opa, invocation, owner, project, grant):
    engine = PolicyEngine(store, opa)
    pending = engine.evaluate(invocation, owner)
    engine.approve(project, pending.approval_id, "alice")
    request = invocation.model_copy(update={"approval_id": pending.approval_id})
    with store.engine.begin() as conn:
        conn.execute(update(approvals).where(approvals.c.id == pending.approval_id).values(expires=time.time()-1))
    assert engine.evaluate(request, owner).outcome == "deny"
    grant = grant.model_copy(update={"outcome": "allow", "calls_per_minute": 1})
    store.set_policy(project, "alice", Policy(name="Rate limited", tools={"read_document": grant}))
    assert engine.evaluate(invocation, owner, consume=True).outcome == "allow"
    assert engine.evaluate(invocation, owner, consume=True).outcome == "deny"


def test_policy_version_invalidates_pending_approval(store, opa, invocation, owner, project, grant):
    engine = PolicyEngine(store, opa)
    pending = engine.evaluate(invocation, owner)
    engine.approve(project, pending.approval_id, "alice")
    store.set_policy(project, "alice", Policy(name="New policy", tools={"read_document": grant}))
    assert engine.evaluate(invocation.model_copy(update={"approval_id": pending.approval_id}), owner).outcome == "deny"


def test_opa_absence_is_deny():
    assert OPAClient(None).decide({})[0] == "deny"


@pytest.mark.parametrize("schema", [{"$ref": "https://attacker/schema"}, {"$ref": "#"}, {"pattern": "(a+)+$"}, {"oneOf": [{}, {}]}])
def test_schema_refs_and_excessive_composition_rejected(schema):
    with pytest.raises(ValueError):
        validate_schema(schema)


def test_audit_is_redacted_and_append_only(store, project):
    with store.engine.begin() as conn:
        store.append_audit(conn, project, "alice", "test", {"secret": "do-not-store", "note": "Bearer abcdef"})
    with store.engine.connect() as conn:
        rows = conn.execute(select(audit).order_by(audit.c.sequence)).mappings().all()
        assert "do-not-store" not in rows[-1]["body"] and "abcdef" not in rows[-1]["body"]
        assert rows[-1]["previous"] == rows[-2]["sha256"]
    with pytest.raises(Exception), store.engine.begin() as conn:
        conn.execute(update(audit).values(body="tampered"))
    with pytest.raises(Exception), store.engine.begin() as conn:
        conn.execute(update(policies).values(body="{}"))
