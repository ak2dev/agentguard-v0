"""Durable state shared by the API/worker. PostgreSQL is the deployment backend."""
from __future__ import annotations

import secrets
import time
import uuid
from pathlib import Path
from sqlalchemy import (create_engine, MetaData, Table, Column, String, Text, Integer,
                        Float, ForeignKey, select, update, insert, event, text)
from sqlalchemy.pool import StaticPool
from .contracts import canonical, digest, utcnow, Policy, Principal
from .redaction import redact

metadata = MetaData()
projects = Table("projects", metadata, Column("id", String(36), primary_key=True),
                 Column("name", String(120), nullable=False), Column("owner", String(200), nullable=False),
                 Column("policy_version", String(64)))
members = Table("members", metadata, Column("project_id", ForeignKey("projects.id"), primary_key=True),
                Column("subject", String(200), primary_key=True), Column("role", String(20), nullable=False))
tokens = Table("tokens", metadata, Column("sha256", String(64), primary_key=True),
               Column("subject", String(200), nullable=False), Column("agent", String(200), nullable=False),
               Column("expires", Float, nullable=False), Column("scopes", Text, nullable=False),
               Column("revoked", Integer, nullable=False, default=0))
policies = Table("policies", metadata, Column("version", String(64), primary_key=True),
                 Column("body", Text, nullable=False), Column("created_at", String(40), nullable=False))
artifacts = Table("artifacts", metadata, Column("sha256", String(64), primary_key=True),
                  Column("body", Text, nullable=False))
scans = Table("scans", metadata, Column("id", String(36), primary_key=True),
              Column("project_id", ForeignKey("projects.id"), nullable=False, index=True),
              Column("artifact_sha256", ForeignKey("artifacts.sha256"), nullable=False),
              Column("artifact_body", Text, nullable=False),
              Column("policy_version", ForeignKey("policies.version"), nullable=False),
              Column("options", Text, nullable=False), Column("created_at", String(40), nullable=False),
              Column("status", String(20), nullable=False), Column("lease_until", Float),
              Column("error", String(200)), Column("dispatched_at", Float), Column("static_result", Text))
reports = Table("reports", metadata, Column("scan_id", ForeignKey("scans.id"), primary_key=True),
                Column("sha256", String(64), nullable=False), Column("body", Text, nullable=False))
nodes = Table("inventory_nodes", metadata, Column("scan_id", ForeignKey("scans.id"), primary_key=True),
              Column("id", String(200), primary_key=True), Column("body", Text, nullable=False))
edges = Table("inventory_edges", metadata, Column("scan_id", ForeignKey("scans.id"), primary_key=True),
              Column("id", String(64), primary_key=True), Column("body", Text, nullable=False))
audit_state = Table("audit_state", metadata, Column("id", Integer, primary_key=True),
                    Column("sequence", Integer, nullable=False), Column("head", String(64), nullable=False))
audit = Table("audit", metadata, Column("sequence", Integer, primary_key=True),
              Column("project_id", String(36), index=True), Column("created_at", String(40), nullable=False),
              Column("body", Text, nullable=False), Column("previous", String(64), nullable=False),
              Column("sha256", String(64), nullable=False))
approvals = Table("approvals", metadata, Column("id", String(36), primary_key=True),
                  Column("project_id", ForeignKey("projects.id"), nullable=False),
                  Column("binding", String(64), nullable=False), Column("expires", Float, nullable=False),
                  Column("status", String(20), nullable=False), Column("reviewer", String(200)),
                  Column("summary", Text, nullable=False))
budgets = Table("budgets", metadata, Column("id", String(64), primary_key=True),
                Column("window", Integer, nullable=False), Column("calls", Integer, nullable=False),
                Column("cost", Float, nullable=False))


def new_id():
    return str(uuid.uuid4())


class Store:
    def __init__(self, url: str, *, threat_root=None):
        self.threat_root = threat_root
        if url.startswith("sqlite:///") and url != "sqlite:///:memory:":
            Path(url[10:]).parent.mkdir(parents=True, exist_ok=True)
        kwargs = {"connect_args": {"check_same_thread": False, "timeout": 30}} if url.startswith("sqlite") else {}
        if url == "sqlite:///:memory:":
            kwargs["poolclass"] = StaticPool
        self.engine = create_engine(url, **kwargs)
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def pragma(connection, _):
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=30000")

    def initialize(self):
        # Administrative command only. Serving processes never create schema.
        metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            if conn.execute(select(audit_state.c.id)).first() is None:
                conn.execute(insert(audit_state).values(id=1, sequence=0, head="0" * 64))
            if self.engine.dialect.name == "sqlite":
                for table in ["audit", "policies", "artifacts", "reports", "inventory_nodes", "inventory_edges"]:
                    for operation in ["UPDATE", "DELETE"]:
                        conn.execute(text(f"CREATE TRIGGER IF NOT EXISTS immutable_{table}_{operation} BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT, 'append-only table'); END"))
                conn.execute(text("CREATE TRIGGER IF NOT EXISTS immutable_scan_identity BEFORE UPDATE OF id, project_id, artifact_sha256, artifact_body, policy_version, options, created_at ON scans BEGIN SELECT RAISE(ABORT, 'immutable scan identity'); END"))
            elif self.engine.dialect.name == "postgresql":
                conn.execute(text("CREATE OR REPLACE FUNCTION agentguard_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only table'; END $$"))
                for table in ["audit", "policies", "artifacts", "reports", "inventory_nodes", "inventory_edges"]:
                    conn.execute(text(f"DROP TRIGGER IF EXISTS immutable_{table} ON {table}"))
                    conn.execute(text(f"CREATE TRIGGER immutable_{table} BEFORE UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION agentguard_immutable()"))
                conn.execute(text("DROP TRIGGER IF EXISTS immutable_scan_identity ON scans"))
                conn.execute(text("CREATE TRIGGER immutable_scan_identity BEFORE UPDATE OF id, project_id, artifact_sha256, artifact_body, policy_version, options, created_at ON scans FOR EACH ROW EXECUTE FUNCTION agentguard_immutable()"))

    def append_audit(self, conn, project_id, actor, action, detail):
        # A write locks this row, serializing append across PostgreSQL/SQLite writers.
        conn.execute(update(audit_state).where(audit_state.c.id == 1).values(sequence=audit_state.c.sequence + 1))
        state = conn.execute(select(audit_state).where(audit_state.c.id == 1)).mappings().one()
        timestamp = utcnow()
        body = canonical(redact({"actor": actor, "action": action, "detail": detail}))
        hashed = digest({"sequence": state["sequence"], "project_id": project_id, "at": timestamp,
                         "body": body, "previous": state["head"]})
        conn.execute(insert(audit).values(sequence=state["sequence"], project_id=project_id,
                     created_at=timestamp, body=body, previous=state["head"], sha256=hashed))
        conn.execute(update(audit_state).where(audit_state.c.id == 1).values(head=hashed))

    def issue_token(self, subject, agent="cli", scopes=None, ttl=3600):
        token = secrets.token_urlsafe(48)
        with self.engine.begin() as conn:
            conn.execute(insert(tokens).values(sha256=digest(token.encode()), subject=subject, agent=agent,
                         expires=time.time() + min(max(ttl, 60), 86400), scopes=canonical(scopes or ["core"])))
            self.append_audit(conn, None, subject, "identity.token_issued", {"agent": agent})
        return token

    def authenticate(self, token):
        import json
        with self.engine.connect() as conn:
            row = conn.execute(select(tokens).where(tokens.c.sha256 == digest(token.encode()),
                               tokens.c.revoked == 0, tokens.c.expires > time.time())).mappings().first()
        if not row:
            raise PermissionError("Invalid or expired credentials")
        return Principal(subject=row["subject"], agent=row["agent"], issuer="agentguard-local",
                         audience="agentguard", scopes=json.loads(row["scopes"]))

    def require_member(self, conn, project_id, subject, roles=("owner", "admin", "viewer")):
        row = conn.execute(select(members.c.role).where(members.c.project_id == project_id,
                           members.c.subject == subject)).first()
        if not row or row[0] not in roles:
            raise PermissionError("Project access denied")

    def create_project(self, name, subject):
        policy = Policy(name="Default deny").model_dump(mode="json")
        version, project_id = digest(policy), new_id()
        with self.engine.begin() as conn:
            conn.execute(update(audit_state).where(audit_state.c.id == 1).values(sequence=audit_state.c.sequence))
            if conn.execute(select(policies.c.version).where(policies.c.version == version)).first() is None:
                conn.execute(insert(policies).values(version=version, body=canonical(policy), created_at=utcnow()))
            conn.execute(insert(projects).values(id=project_id, name=name, owner=subject, policy_version=version))
            conn.execute(insert(members).values(project_id=project_id, subject=subject, role="owner"))
            self.append_audit(conn, project_id, subject, "project.created", {"policy_version": version})
        return project_id

    def set_policy(self, project_id, subject, policy: Policy):
        from .policy import validate_policy
        validate_policy(policy)
        body = policy.model_dump(mode="json")
        version = digest(body)
        with self.engine.begin() as conn:
            conn.execute(update(audit_state).where(audit_state.c.id == 1).values(sequence=audit_state.c.sequence))
            self.require_member(conn, project_id, subject, ("owner", "admin"))
            if conn.execute(select(policies.c.version).where(policies.c.version == version)).first() is None:
                conn.execute(insert(policies).values(version=version, body=canonical(body), created_at=utcnow()))
            conn.execute(update(projects).where(projects.c.id == project_id).values(policy_version=version))
            self.append_audit(conn, project_id, subject, "policy.published", {"policy_version": version})
        return version

    def submit(self, project_id, subject, artifact, options):
        import json
        if "threat-db" in options.analyzers and self.threat_root is not None:
            from .threat_db import current_snapshot, read_manifest
            snapshot = options.threat_snapshot or current_snapshot(self.threat_root)
            if snapshot:
                read_manifest(self.threat_root, snapshot)
            options = options.model_copy(update={"threat_snapshot":snapshot})
        scan_id = new_id()
        with self.engine.begin() as conn:
            conn.execute(update(audit_state).where(audit_state.c.id == 1).values(sequence=audit_state.c.sequence))
            self.require_member(conn, project_id, subject, ("owner", "admin"))
            version = conn.execute(select(projects.c.policy_version).where(projects.c.id == project_id)).scalar_one()
            policy = json.loads(conn.execute(select(policies.c.body).where(policies.c.version == version)).scalar_one())
            if options.dynamic and not policy["allow_dynamic"]:
                raise PermissionError("Dynamic inspection is disabled by project policy")
            if (options.cloud_data_sharing or options.advisory_llm) and not policy["allow_cloud"]:
                raise PermissionError("External processing is disabled by project policy")
            if conn.execute(select(artifacts.c.sha256).where(artifacts.c.sha256 == artifact.sha256)).first() is None:
                conn.execute(insert(artifacts).values(sha256=artifact.sha256, body=canonical({"files": artifact.files})))
            conn.execute(insert(scans).values(id=scan_id, project_id=project_id, artifact_sha256=artifact.sha256,
                         artifact_body=artifact.model_dump_json(), policy_version=version,
                         options=options.model_dump_json(), created_at=utcnow(), status="queued"))
            self.append_audit(conn, project_id, subject, "scan.requested", {"scan_id": scan_id, "artifact": artifact.sha256})
        return scan_id

    def claim(self, scan_id, role="static"):
        pending, running = ("queued", "running") if role == "static" else ("waiting_sandbox", "sandbox_running")
        with self.engine.begin() as conn:
            changed = conn.execute(update(scans).where(scans.c.id == scan_id, scans.c.status == pending)
                                   .values(status=running, lease_until=time.time() + 900)).rowcount
            if not changed:
                return None
            return dict(conn.execute(select(scans).where(scans.c.id == scan_id)).mappings().one())

    def finish(self, scan, report):
        with self.engine.begin() as conn:
            changed = conn.execute(update(scans).where(scans.c.id == scan["id"], scans.c.status.in_(["running", "sandbox_running"]))
                                   .values(status=report["status"], lease_until=None)).rowcount
            if not changed:
                raise RuntimeError("Job lease is no longer active")
            conn.execute(insert(reports).values(scan_id=scan["id"], body=canonical(report), sha256=digest(report)))
            for node in report["graph"]["nodes"]:
                conn.execute(insert(nodes).values(scan_id=scan["id"], id=node["id"], body=canonical(node)))
            for edge in report["graph"]["edges"]:
                conn.execute(insert(edges).values(scan_id=scan["id"], id=digest(edge), body=canonical(edge)))
            self.append_audit(conn, scan["project_id"], "worker", "scan.finished", {"scan_id": scan["id"], "report_sha256": digest(report), "status": report["status"]})

    def fail(self, scan, code="worker_failed"):
        with self.engine.begin() as conn:
            changed = conn.execute(update(scans).where(scans.c.id == scan["id"], scans.c.status.in_(["running", "sandbox_running"]))
                                   .values(status="failed", error=code, lease_until=None)).rowcount
            if changed:
                self.append_audit(conn, scan["project_id"], "worker", "scan.failed", {"scan_id": scan["id"], "reason": code})

    def expire_jobs(self):
        with self.engine.connect() as conn:
            expired = conn.execute(select(scans).where(scans.c.status.in_(["running", "sandbox_running"]), scans.c.lease_until < time.time())).mappings().all()
        for scan in expired:
            self.fail(scan, "worker_lease_expired")
        return len(expired)
