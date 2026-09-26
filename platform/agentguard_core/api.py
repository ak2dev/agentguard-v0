from __future__ import annotations

import asyncio
import base64
import json
import re
from collections import deque
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from sqlalchemy import select, insert, update
from .auth import authenticate
from .contracts import StrictModel, Principal, ScanOptions, Policy, Artifact, canonical, digest
from .database import Store, projects, members, scans, policies, reports, audit, approvals
from .ingestion import ArtifactStore
from .upload_limits import MAX_ARCHIVE, MAX_UPLOAD, MAX_FILE, MAX_FILES, MAX_REQUEST, UPLOAD_TIMEOUT, public_limits
from .policy import PolicyEngine, OPAClient
from .reports import sarif, cyclonedx, compare
from .settings import Settings


class RequestBudget:
    def __init__(self, app, maximum=None, authorize_upload=None):
        self.app, self.maximum = app, maximum
        self.authorize_upload = authorize_upload
        self.active_uploads = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        upload = scope.get("method") == "POST" and bool(re.fullmatch(r"/api/projects/[^/]+/scans(?:/archive)?", scope.get("path", "")))
        maximum = self.maximum if self.maximum is not None else (
            MAX_ARCHIVE if upload and scope["path"].endswith("/archive") else MAX_REQUEST if upload else 32 * 1024 * 1024)
        lengths = [value for key, value in scope.get("headers", []) if key.lower() == b"content-length"]
        if lengths and (len(lengths) != 1 or len(lengths[0]) > 12 or not lengths[0].isdigit() or int(lengths[0]) > maximum):
            return await JSONResponse({"detail": "Request body exceeds the upload limit"}, status_code=413)(scope, receive, send)
        if upload and self.active_uploads:
            return await JSONResponse({"detail": "Another upload is being processed; retry shortly"}, status_code=429, headers={"Retry-After": "5"})(scope, receive, send)
        if upload:
            self.active_uploads += 1
        try:
            if upload and self.authorize_upload:
                try:
                    await asyncio.to_thread(self.authorize_upload, scope)
                except HTTPException as exc:
                    return await JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)(scope, receive, send)
            await self.bounded_request(scope, receive, send, maximum, UPLOAD_TIMEOUT if upload else 20)
        finally:
            if upload:
                self.active_uploads -= 1

    async def bounded_request(self, scope, receive, send, maximum, timeout):
        chunks, size = deque(), 0
        async def read():
            nonlocal size
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    raise ConnectionError("Client disconnected")
                part = message.get("body", b"")
                size += len(part)
                if size > maximum:
                    raise OverflowError()
                chunks.append(part)
                if not message.get("more_body", False):
                    return
        try:
            await asyncio.wait_for(read(), timeout=timeout)
        except (OverflowError, TimeoutError, ConnectionError):
            return await JSONResponse({"detail": "Request body exceeded its size or time budget"}, status_code=413)(scope, receive, send)
        delivered = False
        async def replay():
            nonlocal delivered
            if not delivered:
                part = chunks.popleft() if chunks else b""
                delivered = not chunks
                return {"type": "http.request", "body": part, "more_body": not delivered}
            return await receive()
        await self.app(scope, replay, send)


class ProjectInput(StrictModel):
    name: str = Field(min_length=1, max_length=120)


class MemberInput(StrictModel):
    subject: str = Field(min_length=1, max_length=200)
    role: Literal["admin", "viewer"]


class FileInput(StrictModel):
    path: str = Field(max_length=512)
    content_base64: str = Field(max_length=((MAX_FILE + 2) // 3) * 4)


class ScanInput(StrictModel):
    kind: Literal["skill", "mcp_config", "mcp_catalog", "repository", "live_mcp"]
    files: list[FileInput] = Field(default_factory=list, max_length=MAX_FILES)
    document: dict | None = None
    url: str | None = Field(default=None, max_length=2048)
    commit: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")
    inspection_enabled: bool = False
    protocol_revision: Literal["2026-07-28", "2025-11-25", "2025-06-18"] = "2026-07-28"
    options: ScanOptions = Field(default_factory=ScanOptions)


class ApprovalInput(StrictModel):
    approved: bool


def create_app(settings=None):
    settings = settings or Settings.load()
    app = FastAPI(title="AgentGuard Core", version="0.2.0")
    store = Store(settings.database_url, threat_root=settings.storage / "threat-db")
    storage = ArtifactStore(settings.storage)
    app.state.store, app.state.settings = store, settings
    security = HTTPBearer(auto_error=False)

    def authorize_upload(scope):
        # Reject unauthenticated/nonmember bodies before allocating the larger budget.
        authorization = [value for key, value in scope.get("headers", []) if key.lower() == b"authorization"]
        if len(authorization) != 1:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        scheme, _, token = authorization[0].decode("latin-1").partition(" ")
        try:
            if scheme.lower() != "bearer" or not token:
                raise PermissionError()
            identity = authenticate(token, settings, store)
        except PermissionError:
            raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}) from None
        if "core" not in identity.scopes:
            raise HTTPException(403, "Core scope required")
        try:
            with store.engine.connect() as conn:
                store.require_member(conn, scope["path"].split("/")[3], identity.subject, ("owner", "admin"))
        except PermissionError:
            raise HTTPException(403, "Project owner or administrator access required") from None

    app.add_middleware(RequestBudget, authorize_upload=authorize_upload)

    @app.exception_handler(PermissionError)
    async def forbidden(_, exc):
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.exception_handler(ValueError)
    async def invalid(_, exc):
        return JSONResponse({"detail": "Invalid input: " + str(exc)[:240]}, status_code=400)

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    def principal(credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        if not credentials:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        try:
            identity = authenticate(credentials.credentials, settings, store)
        except PermissionError:
            raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}) from None
        if "core" not in identity.scopes:
            raise PermissionError("Core scope required")
        return identity

    def read_report(scan_id, identity):
        with store.engine.connect() as conn:
            row = conn.execute(select(scans.c.project_id).where(scans.c.id == scan_id)).first()
            if not row:
                raise HTTPException(404, "Scan not found")
            store.require_member(conn, row[0], identity.subject)
            report = conn.execute(select(reports.c.body).where(reports.c.scan_id == scan_id)).scalar_one_or_none()
            if report is None:
                raise HTTPException(409, "Report is not available yet")
            return json.loads(report)

    @app.get("/health")
    def health():
        return {"status": "ok", "role": "api", "version": "0.2.0"}

    @app.get("/api/me")
    def me(identity: Principal = Depends(principal)):
        return identity

    @app.get("/api/upload-limits")
    def upload_limits(identity: Principal = Depends(principal)):
        return public_limits()

    @app.get("/api/threat-database")
    def threat_database(identity: Principal = Depends(principal)):
        from .threat_db import database_status
        return database_status(settings.storage / "threat-db")

    @app.get("/api/projects")
    def list_projects(identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            return [dict(row) for row in conn.execute(select(projects, members.c.role).join(members).where(members.c.subject == identity.subject)).mappings()]

    @app.post("/api/projects", status_code=201)
    def create_project(body: ProjectInput, identity: Principal = Depends(principal)):
        return {"id": store.create_project(body.name, identity.subject)}

    @app.put("/api/projects/{project_id}/members")
    def set_member(project_id: str, body: MemberInput, identity: Principal = Depends(principal)):
        with store.engine.begin() as conn:
            store.require_member(conn, project_id, identity.subject, ("owner",))
            if conn.execute(select(projects.c.owner).where(projects.c.id == project_id)).scalar_one() == body.subject:
                raise ValueError("The owner cannot be reassigned through membership updates")
            row = conn.execute(select(members).where(members.c.project_id == project_id, members.c.subject == body.subject)).first()
            conn.execute(update(members).where(members.c.project_id == project_id, members.c.subject == body.subject).values(role=body.role) if row else insert(members).values(project_id=project_id, **body.model_dump()))
            store.append_audit(conn, project_id, identity.subject, "membership.changed", body.model_dump())
        return {"status": "updated"}

    @app.get("/api/projects/{project_id}/policy")
    def read_policy(project_id: str, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject)
            row = conn.execute(select(policies).join(projects, policies.c.version == projects.c.policy_version).where(projects.c.id == project_id)).mappings().one()
            return {"version": row["version"], "policy": json.loads(row["body"])}

    @app.post("/api/projects/{project_id}/policy")
    def write_policy(project_id: str, body: Policy, identity: Principal = Depends(principal)):
        return {"version": store.set_policy(project_id, identity.subject, body)}

    @app.post("/api/projects/{project_id}/scans", status_code=202)
    def submit_scan(project_id: str, body: ScanInput, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject, ("owner", "admin"))
        if body.kind in ("repository", "live_mcp"):
            if not body.url or (body.kind == "repository" and not body.commit) or (body.kind == "live_mcp" and not body.inspection_enabled):
                raise ValueError("Repository commit or explicit live-inspection enablement is required")
            descriptor = {"url": body.url, "commit": body.commit, "enabled": body.inspection_enabled, "revision": body.protocol_revision}
            artifact = storage.document(descriptor, body.kind, name="request.json").model_copy(update={"source": "inspection-request"})
        elif body.kind in ("mcp_config", "mcp_catalog") and body.document is not None:
            artifact = storage.document(body.document, body.kind, name="mcp.json" if body.kind == "mcp_config" else "catalog.json")
        else:
            artifact = storage.ingest(((file.path, base64.b64decode(file.content_base64, validate=True), False) for file in body.files), kind=body.kind, max_total=MAX_UPLOAD)
        return {"id": store.submit(project_id, identity.subject, artifact, body.options), "status": "queued", "artifact_sha256": artifact.sha256}

    @app.post("/api/projects/{project_id}/scans/archive", status_code=202)
    async def submit_archive(project_id: str, request: Request, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject, ("owner", "admin"))
        from starlette.concurrency import run_in_threadpool
        artifact = await run_in_threadpool(storage.archive, await request.body())
        return {"id": store.submit(project_id, identity.subject, artifact, ScanOptions()), "status": "queued", "artifact_sha256": artifact.sha256}

    @app.get("/api/projects/{project_id}/scans")
    def list_scans(project_id: str, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject)
            return [dict(row) for row in conn.execute(select(scans.c.id, scans.c.status, scans.c.created_at, scans.c.artifact_sha256, scans.c.policy_version, scans.c.error)
                .where(scans.c.project_id == project_id).order_by(scans.c.created_at.desc()).limit(200)).mappings()]

    @app.get("/api/scans/{scan_id}/report")
    def report(scan_id: str, format: Literal["json", "sarif", "cyclonedx"] = "json", identity: Principal = Depends(principal)):
        data = read_report(scan_id, identity)
        return sarif(data) if format == "sarif" else cyclonedx(data) if format == "cyclonedx" else data

    @app.get("/api/scans/{scan_id}/inventory")
    def inventory(scan_id: str, identity: Principal = Depends(principal)):
        report = read_report(scan_id, identity)
        return {"components": report["inventory"], "graph": report["graph"], "evidence": report["evidence"]}

    @app.get("/api/scans/{scan_id}/compare/{baseline_id}")
    def compare_scans(scan_id: str, baseline_id: str, identity: Principal = Depends(principal)):
        before, after = read_report(baseline_id, identity), read_report(scan_id, identity)
        if before["project_id"] != after["project_id"]:
            raise ValueError("Compare scans within one project")
        return compare(before, after)

    @app.get("/api/projects/{project_id}/audit")
    def audit_events(project_id: str, after: int = 0, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject, ("owner", "admin"))
            return [dict(row) for row in conn.execute(select(audit).where(audit.c.project_id == project_id, audit.c.sequence > after).order_by(audit.c.sequence).limit(200)).mappings()]

    @app.get("/api/projects/{project_id}/approvals")
    def pending_approvals(project_id: str, identity: Principal = Depends(principal)):
        with store.engine.connect() as conn:
            store.require_member(conn, project_id, identity.subject, ("owner", "admin"))
            return [dict(row) for row in conn.execute(select(approvals).where(approvals.c.project_id == project_id).order_by(approvals.c.expires.desc()).limit(100)).mappings()]

    @app.post("/api/projects/{project_id}/approvals/{approval_id}")
    def approve(project_id: str, approval_id: str, body: ApprovalInput, identity: Principal = Depends(principal)):
        PolicyEngine(store, OPAClient(settings.opa_url)).approve(project_id, approval_id, identity.subject, body.approved)
        return {"status": "approved" if body.approved else "rejected"}

    dashboard = settings.repo_root / "dashboard/dist"
    if dashboard.is_dir():
        app.mount("/", StaticFiles(directory=dashboard, html=True), name="dashboard")
    return app
