from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Annotated
import typer
from sqlalchemy import select
from .contracts import ScanOptions, Policy, canonical
from .database import Store, scans, reports
from .ingestion import ArtifactStore, MAX_ARCHIVE
from .reports import sarif, cyclonedx
from .settings import Settings
from .worker import process_scan

app = typer.Typer(help="AgentGuard shared scan and policy core. Local CLI is an operator interface.")


@app.command()
def init():
    """Create database schema (run once with migration/admin permissions)."""
    settings = Settings.load()
    Store(settings.database_url).initialize()
    typer.echo("Database initialized. Create a project and issue a short-lived token.")


@app.command()
def token(subject: str, agent: str = "local-cli", ttl: int = 3600, scopes: str = "core,invoke"):
    """Issue a local development token. Store only its hash; output it once."""
    typer.echo(Store(Settings.load().database_url).issue_token(subject, agent, scopes.split(","), ttl))


@app.command()
def project(name: str, subject: str = "local"):
    typer.echo(Store(Settings.load().database_url).create_project(name, subject))


@app.command()
def scan(path: Path, project: str, subject: str = "local", kind: str = "skill",
         analyzers: str = "agentguard,threat-db,gitleaks,semgrep,bandit,trivy", dynamic: bool = False,
         entry: str | None = None, mcp_probe: bool = False):
    """Snapshot local files and enqueue. No scanner or submitted program runs here."""
    settings = Settings.load()
    storage = ArtifactStore(settings.storage)
    if path.suffix.lower() == ".zip":
        with path.open("rb") as stream:
            artifact = storage.archive(stream.read(MAX_ARCHIVE + 1), kind=kind)
    else:
        artifact = storage.local(path, kind=kind)
    options = ScanOptions(analyzers=analyzers.split(","), dynamic=dynamic, entry=entry, mcp_probe=mcp_probe)
    typer.echo(Store(settings.database_url, threat_root=settings.storage / "threat-db").submit(project, subject, artifact, options))


@app.command()
def work(role: str = "static", once: bool = False):
    """Run a separate SQLite prototype worker; use Celery queues for deployment."""
    if role not in ("static", "sandbox"):
        raise typer.BadParameter("role must be static or sandbox")
    settings = Settings.load()
    store = Store(settings.database_url)
    while True:
        store.expire_jobs()
        with store.engine.connect() as conn:
            scan_id = conn.execute(select(scans.c.id).where(scans.c.status == ("queued" if role == "static" else "waiting_sandbox"))
                .order_by(scans.c.created_at).limit(1)).scalar_one_or_none()
        if scan_id:
            process_scan(scan_id, settings=settings, role=role)
            typer.echo(scan_id)
        if once:
            return
        if not scan_id:
            time.sleep(1)


@app.command()
def dispatch(once: bool = False):
    """Reliably publish queued SQL jobs to Redis; safe to restart."""
    from .jobs import dispatch_pending
    while True:
        try:
            typer.echo(f"Dispatched {dispatch_pending()} jobs")
        except Exception as exc:
            typer.echo("Broker dispatch failed: " + type(exc).__name__, err=True)
            if once:
                raise typer.Exit(2)
        if once:
            return
        time.sleep(5)


@app.command()
def history(project: str, subject: str = "local"):
    store = Store(Settings.load().database_url)
    with store.engine.connect() as conn:
        store.require_member(conn, project, subject)
        for row in conn.execute(select(scans.c.id, scans.c.status, scans.c.created_at).where(scans.c.project_id == project).order_by(scans.c.created_at.desc()).limit(200)).mappings():
            typer.echo(canonical(dict(row)))


@app.command()
def report(scan_id: str, subject: str = "local", format: str = "json", out: Path | None = None):
    store = Store(Settings.load().database_url)
    with store.engine.connect() as conn:
        project_id = conn.execute(select(scans.c.project_id).where(scans.c.id == scan_id)).scalar_one()
        store.require_member(conn, project_id, subject)
        raw = conn.execute(select(reports.c.body).where(reports.c.scan_id == scan_id)).scalar_one_or_none()
    if raw is None:
        raise typer.BadParameter("Report is unavailable; inspect job status")
    data = json.loads(raw)
    output = sarif(data) if format == "sarif" else cyclonedx(data) if format == "cyclonedx" else data if format == "json" else None
    if output is None:
        raise typer.BadParameter("format must be json, sarif or cyclonedx")
    rendered = json.dumps(output, indent=2)
    if out:
        out.write_text(rendered, encoding="utf-8")
    else:
        typer.echo(rendered)
    if data["ci_decision"]["outcome"] == "deny":
        raise typer.Exit(2)


@app.command()
def policy(project: str, file: Path, subject: str = "local"):
    body = Policy.model_validate_json(file.read_text(encoding="utf-8"))
    typer.echo(Store(Settings.load().database_url).set_policy(project, subject, body))


@app.command()
def serve(role: str = "api", port: int = 8000):
    import uvicorn
    if role not in ("api", "gateway"):
        raise typer.BadParameter("role must be api or gateway")
    uvicorn.run(f"agentguard_core.{role}:create_app", factory=True, host="127.0.0.1", port=port, access_log=False)


@app.command("benchmark")
def run_benchmark(manifest: Path, out: Path, analyzers: str = "agentguard,cisco-skill,cisco-mcp"):
    """Compare pinned offline adapters on explicit local, non-executed fixtures."""
    from .benchmark import benchmark
    result = benchmark(json.loads(manifest.read_text()), Settings.load(), analyzers.split(","))
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    typer.echo(str(out))


@app.command("threat-update")
def threat_update():
    """Download official OSV npm/PyPI and CISA KEV feeds; atomically publish a snapshot."""
    from .threat_db import update_database
    typer.echo(json.dumps(update_database(Settings.load().storage / "threat-db", progress=typer.echo), indent=2))


@app.command("threat-status")
def threat_status():
    """Show the active threat data identity, source revisions, counts and freshness."""
    from .threat_db import database_status
    typer.echo(json.dumps(database_status(Settings.load().storage / "threat-db"), indent=2))


if __name__ == "__main__":
    app()
