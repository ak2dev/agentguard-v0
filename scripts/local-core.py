"""Local desktop process supervisor. No shell commands or submitted code execution."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".agentguard-core/launcher"
PORT = 8000


def prepare():
    from sqlalchemy import select
    from agentguard_core.settings import Settings
    from agentguard_core.database import Store, members
    settings = Settings.load()
    if not settings.database_url.startswith("sqlite:///") or settings.jwt_public_key:
        raise RuntimeError("Use the configured service login for a hosted deployment. This button starts the local SQLite application.")
    if not (ROOT / "dashboard/dist/index.html").is_file():
        raise RuntimeError("Build the dashboard first: npm --prefix dashboard run build")
    store = Store(settings.database_url)
    store.initialize()
    with store.engine.connect() as conn:
        project = conn.execute(select(members.c.project_id).where(members.c.subject == "local-desktop")).first()
    if not project:
        store.create_project("My AgentGuard workspace", "local-desktop")
    return store.issue_token("local-desktop", "desktop", scopes=["core"], ttl=3600)


def supervise():
    import msvcrt
    RUNTIME.mkdir(parents=True, exist_ok=True)
    with (RUNTIME / "instance.lock").open("a+b") as lock:
        lock.seek(0)
        if not lock.read(1):
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return  # An existing launcher owns the API and worker.
        stop = RUNTIME / "stop.request"
        stop.unlink(missing_ok=True)
        state = RUNTIME / "running.json"
        processes = []
        try:
            with (RUNTIME / "services.log").open("ab") as log:
                for arguments in (["serve", "--port", str(PORT)], ["work", "--role", "static"]):
                    processes.append(subprocess.Popen([sys.executable, "-m", "agentguard_core.cli", *arguments],
                        cwd=ROOT, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                        creationflags=subprocess.CREATE_NO_WINDOW))
                state.write_text(json.dumps({"supervisor":os.getpid(), "url":f"http://127.0.0.1:{PORT}"}))
                while not stop.exists() and all(process.poll() is None for process in processes):
                    time.sleep(0.25)
        finally:
            # These are child handles we created; never terminate a PID loaded from disk.
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            state.unlink(missing_ok=True)
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


if __name__ == "__main__":
    os.chdir(ROOT)
    try:
        if sys.argv[1:] == ["prepare"]:
            print(json.dumps({"token":prepare()}))
        elif sys.argv[1:] == ["serve"]:
            supervise()
        else:
            raise RuntimeError("Use the Start AgentGuard Core button.")
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
