"""Opt-in integration check; use an actual OPA server with policies/runtime.rego."""
import os
import pytest
from agentguard_core.contracts import Policy
from agentguard_core.policy import PolicyEngine, OPAClient


@pytest.mark.skipif(not os.getenv("AGENTGUARD_TEST_OPA_URL"), reason="Real OPA integration endpoint not configured")
def test_real_opa_decision_and_exact_approval(store, project, grant, invocation, owner):
    engine = PolicyEngine(store, OPAClient(os.environ["AGENTGUARD_TEST_OPA_URL"]))
    decision = engine.evaluate(invocation, owner)
    assert decision.outcome == "require_approval"
    engine.approve(project, decision.approval_id, "alice")
    approved = invocation.model_copy(update={"approval_id":decision.approval_id})
    assert engine.evaluate(approved, owner, consume=True).outcome == "allow"
    assert engine.evaluate(approved, owner, consume=True).outcome == "deny"
    store.set_policy(project, "alice", Policy(name="Deny", tools={"read_document":grant.model_copy(update={"outcome":"deny"})}))
    assert engine.evaluate(invocation, owner).outcome == "deny"
