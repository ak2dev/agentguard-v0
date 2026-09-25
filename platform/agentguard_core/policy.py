"""OPA decides; callers enforce. Errors and undefined policy results deny execution."""
from __future__ import annotations

import json
import re
import time
from pathlib import PurePosixPath
from urllib.parse import urlsplit
import httpx
from jsonschema import Draft202012Validator
from sqlalchemy import select, insert, update
from .contracts import Policy, Invocation, Principal, Decision, canonical, digest
from .database import projects, policies, approvals, budgets, new_id, audit_state
from .redaction import redact


def validate_schema(schema):
    if not isinstance(schema, dict) or len(canonical(schema)) > 32768:
        raise ValueError("Tool schemas must be bounded JSON objects")
    if schema.get("$schema", "https://json-schema.org/draft/2020-12/schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError("Only JSON Schema 2020-12 is supported")
    total = 0
    headers = set()
    def visit(value, depth=0, annotation_allowed=False):
        nonlocal total
        total += 1
        if depth > 16 or total > 1000:
            raise ValueError("Schema complexity budget exceeded")
        if isinstance(value, dict):
            # Recursive references, regex and schema composition can consume unbounded CPU.
            if any(key in value for key in ("$ref", "$dynamicRef", "pattern", "patternProperties", "oneOf", "anyOf", "allOf", "not", "if", "then", "else", "dependentSchemas")):
                raise ValueError("Unsupported schema feature; simplify the schema before registering this tool")
            if "x-mcp-header" in value:
                name = value["x-mcp-header"]
                if not annotation_allowed or not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", name) or name.lower() in headers or value.get("type") not in ("string", "integer", "boolean"):
                    raise ValueError("Invalid MCP header annotation")
                headers.add(name.lower())
            for key, child in value.items():
                if key == "properties" and isinstance(child, dict):
                    for item in child.values():
                        visit(item, depth + 1, True)
                else:
                    visit(child, depth + 1)
        elif isinstance(value, list):
            for item in value:
                visit(item, depth + 1)
    visit(schema)
    Draft202012Validator.check_schema(schema)


def validate_policy(policy: Policy):
    if len(policy.tools) > 100 or len(canonical(policy.model_dump(mode="json"))) > 256 * 1024:
        raise ValueError("Policy size limit")
    for name, grant in policy.tools.items():
        if grant.definition.get("name") != name or len(canonical(grant.definition)) > 65536:
            raise ValueError("Tool definition name must match its policy key")
        validate_schema(grant.definition.get("inputSchema"))
        if not grant.action or not grant.resource:
            raise ValueError("A concrete action and resource are required")
        for pointer, roots in grant.path_arguments.items():
            pointer_value({}, pointer, required=False)
            for root in roots:
                restricted_path(root)
        for pointer, destinations in grant.destination_arguments.items():
            pointer_value({}, pointer, required=False)
            for destination in destinations:
                destination_origin(destination)


def pointer_value(arguments, pointer, required=True):
    if not pointer.startswith("/") or len(pointer) > 256 or re.search(r"~(?![01])", pointer):
        raise ValueError("Argument selectors must be bounded JSON pointers")
    current = arguments
    for key in pointer[1:].split("/"):
        key = key.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or key not in current:
            if required:
                raise ValueError("Required scoped argument is absent")
            return None
        current = current[key]
    return current


def restricted_path(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 1024 or "\\" in value or "%" in value or "\x00" in value or any(ord(c) < 32 for c in value):
        raise ValueError("Only absolute POSIX resource paths are supported")
    if any(part in (".", "..") for part in value.split("/")) or "//" in value:
        raise ValueError("Path normalization ambiguity")
    return str(PurePosixPath(value))


def destination_origin(value):
    if not isinstance(value, str) or any(ord(c) < 33 for c in value) or "\\" in value:
        raise ValueError("Invalid destination")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.port not in (None, 443):
        raise ValueError("Destinations must use HTTPS with no embedded credentials")
    return "https://" + parsed.hostname


def validate_arguments(grant, arguments):
    if len(canonical(arguments)) > 65536:
        raise ValueError("Argument budget exceeded")
    validate_schema(grant.definition["inputSchema"])
    if not Draft202012Validator(grant.definition["inputSchema"]).is_valid(arguments):
        raise ValueError("Arguments do not match the approved schema")
    for pointer, roots in grant.path_arguments.items():
        path = restricted_path(pointer_value(arguments, pointer))
        if not any(path == restricted_path(root) or path.startswith(restricted_path(root).rstrip("/") + "/") for root in roots):
            raise ValueError("Path is outside the approved resource scope")
    for pointer, destinations in grant.destination_arguments.items():
        target = pointer_value(arguments, pointer)
        origin = destination_origin(target)
        # Allowlist entries are exact origins. A path in a policy must match exactly.
        if not any(origin == destination_origin(item) and (urlsplit(item).path in ("", "/") or target == item) for item in destinations):
            raise ValueError("Destination is outside the approved scope")


class OPAClient:
    def __init__(self, url):
        self.url = url

    def decide(self, payload):
        if not self.url:
            return "deny", "OPA is not configured"
        try:
            with httpx.Client(timeout=3, trust_env=False, follow_redirects=False) as client:
                with client.stream("POST", self.url.rstrip("/") + "/v1/data/agentguard/decision", json={"input": payload}) as response:
                    response.raise_for_status()
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        data.extend(chunk)
                        if len(data) > 32768:
                            raise ValueError("OPA response limit")
            result = json.loads(data)["result"]
            if not isinstance(result, dict) or result.get("outcome") not in ("allow", "deny", "require_approval"):
                raise ValueError("Invalid OPA decision")
            return result["outcome"], str(result.get("reason", "Policy decision"))[:500]
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return "deny", "OPA unavailable or returned an invalid decision"


class PolicyEngine:
    def __init__(self, store, opa):
        self.store, self.opa = store, opa

    def evaluate(self, invocation: Invocation, principal: Principal, *, consume=False, expected_policy_version=None):
        with self.store.engine.begin() as conn:
            # Serializes approval consumption, budgets and project-policy reads for invocations.
            conn.execute(update(audit_state).where(audit_state.c.id == 1).values(sequence=audit_state.c.sequence))
            self.store.require_member(conn, invocation.project_id, principal.subject)
            version = conn.execute(select(projects.c.policy_version).where(projects.c.id == invocation.project_id)).scalar_one()
            if expected_policy_version is not None and version != expected_policy_version:
                raise PermissionError("Policy changed during inspection; retry authorization against the new policy")
            policy = Policy.model_validate_json(conn.execute(select(policies.c.body).where(policies.c.version == version)).scalar_one())
            grant = policy.tools.get(invocation.tool)
            identity = principal.model_dump(mode="json")
            identity["scopes"] = sorted(set(identity["scopes"]))
            binding = digest({"identity": identity, "invocation": invocation.model_dump(exclude={"approval_id"}),
                              "policy_version": version, "action": grant.action if grant else None,
                              "resource": grant.resource if grant else None})
            outcome, reason = "deny", "Unknown tool or changed definition"
            eligible = False
            if grant and digest(grant.definition) == invocation.definition_sha256 and principal.verified:
                try:
                    validate_arguments(grant, invocation.arguments)
                    eligible = (principal.subject in grant.subjects and principal.agent in grant.agents and
                                set(grant.required_scopes).issubset(principal.scopes))
                    if not eligible:
                        reason = "Verified identity or scopes are not authorized"
                    else:
                        outcome, reason = self.opa.decide({"identity": identity, "action": grant.action,
                            "resource": grant.resource, "arguments": invocation.arguments, "policy_version": version,
                            "tool": invocation.tool, "definition_sha256": invocation.definition_sha256,
                            "protocol_revision": invocation.protocol_revision, "grant": grant.model_dump(mode="json"), "eligible": True})
                except ValueError as exc:
                    reason = str(exc)
            approval_id = None
            if outcome == "require_approval":
                if invocation.approval_id:
                    row = conn.execute(select(approvals).where(approvals.c.id == invocation.approval_id,
                        approvals.c.project_id == invocation.project_id, approvals.c.binding == binding,
                        approvals.c.expires > time.time(), approvals.c.status == "approved")).mappings().first()
                    if row:
                        approval_id = row["id"]
                        outcome, reason = "allow", "Exact action approved"
                    else:
                        outcome, reason = "deny", "Approval expired, consumed or does not match this action"
                else:
                    approval_id = new_id()
                    conn.execute(insert(approvals).values(id=approval_id, project_id=invocation.project_id,
                        binding=binding, expires=time.time() + 300, status="pending",
                        summary=canonical(redact({"subject": principal.subject, "agent": principal.agent,
                            "tool": invocation.tool, "action": grant.action, "resource": grant.resource,
                            "arguments": invocation.arguments, "arguments_sha256": digest(invocation.arguments),
                            "policy_version": version, "definition_sha256": invocation.definition_sha256}))))
            if outcome == "allow" and consume:
                key = digest([invocation.project_id, principal.subject, principal.agent, invocation.tool])
                window = int(time.time() // 60)
                row = conn.execute(select(budgets).where(budgets.c.id == key)).mappings().first()
                calls = row["calls"] if row and row["window"] == window else 0
                cost = row["cost"] if row and row["window"] == window else 0
                if calls >= grant.calls_per_minute or cost + grant.cost_per_call > grant.cost_per_minute:
                    outcome, reason = "deny", "Rate or cost budget exceeded"
                else:
                    values = dict(window=window, calls=calls + 1, cost=cost + grant.cost_per_call)
                    conn.execute(update(budgets).where(budgets.c.id == key).values(**values) if row else insert(budgets).values(id=key, **values))
                    if approval_id:
                        updated = conn.execute(update(approvals).where(approvals.c.id == approval_id, approvals.c.status == "approved").values(status="consumed")).rowcount
                        if updated != 1:
                            raise PermissionError("Approval already consumed")
            decision = Decision(outcome=outcome, reason=reason, policy_version=version, binding=binding, approval_id=approval_id)
            self.store.append_audit(conn, invocation.project_id, principal.subject, "runtime.decision", decision.model_dump(mode="json"))
            return decision

    def approve(self, project_id, approval_id, reviewer, approved=True):
        with self.store.engine.begin() as conn:
            self.store.require_member(conn, project_id, reviewer, ("owner", "admin"))
            changed = conn.execute(update(approvals).where(approvals.c.id == approval_id,
                approvals.c.project_id == project_id, approvals.c.status == "pending", approvals.c.expires > time.time())
                .values(status="approved" if approved else "rejected", reviewer=reviewer)).rowcount
            if changed != 1:
                raise ValueError("Approval is absent, expired or already resolved")
            self.store.append_audit(conn, project_id, reviewer, "approval.resolved", {"approval_id": approval_id, "approved": approved})
