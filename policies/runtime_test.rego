package agentguard_test

import rego.v1
import data.agentguard.decision

fixture := {"eligible": true, "identity": {"verified": true, "subject": "u", "agent": "a", "scopes": ["read"]},
    "action": "read", "resource": "docs", "grant": {"subjects": ["u"], "agents": ["a"], "required_scopes": ["read"], "action": "read", "resource": "docs", "outcome": "require_approval"}}

test_approval if { result := decision with input as fixture; result.outcome == "require_approval" }
test_unknown_identity if { result := decision with input as object.union(fixture, {"identity": {"verified": true, "subject": "other", "agent": "a", "scopes": ["read"]}}); result.outcome == "deny" }
test_missing_scope if { result := decision with input as object.union(fixture, {"identity": {"verified": true, "subject": "u", "agent": "a", "scopes": []}}); result.outcome == "deny" }
test_default_deny if { result := decision with input as {}; result.outcome == "deny" }
