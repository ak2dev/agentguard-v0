"""Enforces before forwarding. Upstream credentials never come from callers."""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import select
from .api import RequestBudget
from .auth import authenticate
from .contracts import Invocation, Principal, Policy, digest
from .database import Store, projects, policies
from .mcp import HTTPTransport, MODERN, validate_request, request_headers
from .policy import OPAClient, PolicyEngine
from .redaction import redact
from .settings import Settings


class Gateway:
    def __init__(self, store, settings, *, upstreams=None, opa=None, transport_factory=HTTPTransport):
        self.store, self.settings = store, settings
        self.policy = PolicyEngine(store, opa or OPAClient(settings.opa_url))
        self.transports = transport_factory
        filename = os.getenv("AGENTGUARD_UPSTREAMS")
        self.upstreams = upstreams if upstreams is not None else json.loads(Path(filename).read_text()) if filename else {}

    def project_policy(self, project_id, principal):
        with self.store.engine.connect() as conn:
            self.store.require_member(conn, project_id, principal.subject)
            version = conn.execute(select(projects.c.policy_version).where(projects.c.id == project_id)).scalar_one()
            return Policy.model_validate_json(conn.execute(select(policies.c.body).where(policies.c.version == version)).scalar_one())

    def invoke(self, invocation, principal):
        # First authorize the proposed operation before contacting any upstream.
        preview = self.policy.evaluate(invocation, principal)
        if preview.outcome != "allow":
            return {"decision": preview.model_dump(mode="json")}
        grant = self.project_policy(invocation.project_id, principal).tools.get(invocation.tool)
        configured = self.upstreams.get(invocation.project_id + ":" + invocation.tool)
        if not configured or not grant or configured["resource"] != grant.resource:
            raise PermissionError("No trusted upstream is registered for this resource")
        if configured.get("protocol_revision", MODERN) != invocation.protocol_revision:
            raise PermissionError("Protocol revision does not match the registered upstream")
        # Operator-supplied upstream tokens are audience-specific, separate from the caller token.
        credential = os.getenv(configured["credential_env"]) if configured.get("credential_env") else None
        if configured.get("credential_env") and not credential:
            raise PermissionError("Upstream credential is unavailable")
        transport = self.transports(configured["endpoint"], self.settings.live_hosts,
            revision=invocation.protocol_revision, credential=credential, timeout=grant.timeout_seconds)
        transport.discover()
        catalog = transport.list_items("tools")
        current = next((tool for tool in catalog if tool["name"] == invocation.tool), None)
        if not current or digest(current) != invocation.definition_sha256:
            with self.store.engine.begin() as conn:
                self.store.append_audit(conn, invocation.project_id, principal.subject, "catalog.reassessment_required",
                    {"tool": invocation.tool, "expected_definition": invocation.definition_sha256,
                     "actual_definition": digest(current) if current else None})
            raise PermissionError("Tool definition changed; reassess and publish a new policy before invocation")
        # Re-evaluate current policy and atomically consume approval/budget immediately before execution.
        decision = self.policy.evaluate(invocation, principal, consume=True, expected_policy_version=preview.policy_version)
        if decision.outcome != "allow":
            return {"decision": decision.model_dump(mode="json")}
        with self.store.engine.begin() as conn:
            self.store.append_audit(conn, invocation.project_id, principal.subject, "runtime.enforced", {
                "binding": decision.binding, "evidence_kind": "enforced", "tool": invocation.tool,
                "controls": ["identity", "schema", "definition", "resource-scope", "approval", "rate", "cost", "timeout"],
                "boundary": "Gateway traffic only; remote filesystem symlinks and native host operations need host enforcement."})
        try:
            result = transport.rpc("tools/call", {"name": invocation.tool, "arguments": invocation.arguments}, definition=current)
        except Exception:
            with self.store.engine.begin() as conn:
                self.store.append_audit(conn, invocation.project_id, principal.subject, "runtime.upstream_failed", {"binding": decision.binding, "side_effects": "unknown; no automatic retry"})
            raise
        return {"decision": decision.model_dump(mode="json"), "result": redact(result),
                "coverage": "Only traffic through this gateway is enforced. Response filtering cannot reverse side effects."}


def create_app(settings=None):
    settings = settings or Settings.load()
    store = Store(settings.database_url)
    gateway = Gateway(store, settings)
    app = FastAPI(title="AgentGuard Runtime Gateway", version="0.2.0")
    app.add_middleware(RequestBudget, maximum=128 * 1024)
    security = HTTPBearer(auto_error=False)
    app.state.gateway = gateway

    @app.exception_handler(PermissionError)
    async def forbidden(_, exc):
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.exception_handler(ValueError)
    async def invalid(_, exc):
        return JSONResponse({"detail": str(exc)[:240]}, status_code=400)

    def challenge(error=None):
        audience = urlsplit(settings.jwt_audience or "")
        value = "Bearer"
        if audience.scheme == "https" and audience.netloc and not audience.username and not audience.password:
            value += ' resource_metadata="' + audience.scheme + '://' + audience.netloc + '/.well-known/oauth-protected-resource", scope="invoke"'
        if error:
            value += ', error="' + error + '"'
        return {"WWW-Authenticate": value}

    def identity(credentials, remote=False):
        if not credentials:
            raise HTTPException(401, "Authentication required", headers=challenge())
        try:
            principal = authenticate(credentials.credentials, settings, store, remote=remote)
        except PermissionError:
            raise HTTPException(401, "Invalid or expired access token", headers=challenge("invalid_token")) from None
        if "invoke" not in principal.scopes:
            raise HTTPException(403, "Invoke scope required", headers=challenge("insufficient_scope"))
        return principal

    @app.get("/health")
    def health():
        return {"status": "ok", "role": "gateway", "opa_configured": bool(settings.opa_url)}

    @app.post("/invoke")
    def invoke(body: Invocation, credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        return gateway.invoke(body, identity(credentials))

    @app.get("/.well-known/oauth-protected-resource")
    def resource_metadata():
        if not settings.jwt_audience or not settings.jwt_issuer:
            raise HTTPException(503, "Remote OAuth is not configured")
        return {"resource": settings.jwt_audience, "authorization_servers": [settings.jwt_issuer], "scopes_supported": ["invoke"], "bearer_methods_supported": ["header"]}

    @app.post("/mcp/{project_id}")
    async def mcp(project_id: str, request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        principal = identity(credentials, remote=True)
        message = await request.json()
        revision = validate_request(message, dict(request.headers))
        policy = gateway.project_policy(project_id, principal)
        method = message["method"]
        if method == "server/discover":
            result = {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": {"tools": {}},
                      "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "AgentGuard", "version": "0.2.0"}}}
        elif method == "tools/list":
            result = {"resultType": "complete", "tools": [grant.definition for grant in policy.tools.values()
                if principal.subject in grant.subjects and principal.agent in grant.agents and grant.outcome != "deny" and set(grant.required_scopes).issubset(principal.scopes)]}
        elif method == "tools/call":
            name = message["params"].get("name")
            if not isinstance(name, str) or not 1 <= len(name) <= 200 or not isinstance(message["params"].get("arguments", {}), dict):
                raise ValueError("Invalid tool name or arguments")
            grant = policy.tools.get(name)
            if not grant:
                raise PermissionError("Tool is not authorized")
            for key, expected in request_headers(message, definition=grant.definition).items():
                if request.headers.get(key) != expected:
                    raise ValueError("MCP annotated header/body mismatch")
            invocation = Invocation(project_id=project_id, tool=name, definition_sha256=digest(grant.definition),
                arguments=message["params"].get("arguments", {}), protocol_revision=revision,
                approval_id=message["params"].get("_meta", {}).get("com.agentguard/approvalId"))
            from starlette.concurrency import run_in_threadpool
            outcome = await run_in_threadpool(gateway.invoke, invocation, principal)
            if outcome["decision"]["outcome"] != "allow":
                return JSONResponse({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -33001, "message": "Authorization required", "data": outcome["decision"]}}, status_code=403)
            result = {**outcome["result"], "resultType": "complete"}
        else:
            return JSONResponse({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "Method not supported by this gateway profile"}}, status_code=404)
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}
    return app
