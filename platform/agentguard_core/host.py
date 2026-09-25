"""Replaceable ACS host boundary; this module itself is not an OS sandbox."""
from typing import Protocol
from .contracts import Invocation, Principal, Decision


class HostAdapter(Protocol):
    def before_action(self, event: dict, principal: Principal) -> Decision: ...


class ACSAdapter:
    specification_version = "0.1.0"
    supported_hooks = frozenset({"tool.before", "retrieval.before", "memory.read.before", "memory.write.before"})

    def __init__(self, policy_engine):
        self.engine = policy_engine

    def before_action(self, event, principal):
        if event.get("hook") not in self.supported_hooks:
            raise ValueError("Unsupported host hook; execution must remain blocked")
        # The integration translates its versioned wire event into this private contract.
        # Every hook is an explicit registered action; no event may assert its own identity.
        invocation = Invocation.model_validate(event["invocation"])
        return self.engine.evaluate(invocation, principal, consume=True)

    def enforce(self, event, principal, execute):
        decision = self.before_action(event, principal)
        if decision.outcome != "allow":
            return {"decision": decision, "result": None}
        return {"decision": decision, "result": execute(event["invocation"]["arguments"])}
