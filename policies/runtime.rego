package agentguard

import rego.v1

default decision := {"outcome": "deny", "reason": "No matching authorization"}

decision := {"outcome": input.grant.outcome, "reason": "Explicit resource grant"} if {
    input.eligible == true
    input.identity.verified == true
    input.identity.subject in input.grant.subjects
    input.identity.agent in input.grant.agents
    every scope in input.grant.required_scopes { scope in input.identity.scopes }
    input.action == input.grant.action
    input.resource == input.grant.resource
    input.grant.outcome in {"allow", "deny", "require_approval"}
}
