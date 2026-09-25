"""Local development preview with actual scanner output; synthetic account only."""
import json
import os
from pathlib import Path
from agentguard_core.settings import Settings
from agentguard_core.database import Store
from agentguard_core.ingestion import ArtifactStore
from agentguard_core.contracts import ScanOptions
from agentguard_core.worker import process_scan

root = Path(__file__).resolve().parents[1]
state = root / "work/core-preview"
state.mkdir(parents=True, exist_ok=True)
settings = Settings(f"sqlite:///{state / 'core.db'}", state / "storage", root)
store = Store(settings.database_url)
store.initialize()
session_file = state / "session.json"
if not session_file.exists():
    project = store.create_project("AgentGuard review", "preview-user")
    for name in ("benign-document-helper", "malicious-pattern-demo"):
        artifact = ArtifactStore(settings.storage).local(root / "examples" / name)
        scan_id = store.submit(project, "preview-user", artifact, ScanOptions())
        process_scan(scan_id, settings=settings)
    session_file.write_text(json.dumps({"project": project, "token": store.issue_token("preview-user", "preview-agent")}), encoding="utf-8")
    os.chmod(session_file, 0o600)
print("Local review data prepared; credentials saved in the ignored preview directory.")
if __name__ == "__main__":
    import uvicorn
    from agentguard_core.api import create_app
    uvicorn.run(create_app(settings), host="127.0.0.1", port=8010, access_log=False)
