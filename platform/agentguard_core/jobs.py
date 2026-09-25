"""Redis is a delivery mechanism; SQL owns status and the retryable outbox."""
import os
import time
from celery import Celery
from sqlalchemy import select, update, or_
from .database import Store, scans
from .settings import Settings
from .worker import process_scan

settings = Settings.load()
celery_app = Celery("agentguard", broker=settings.redis_url or "redis://127.0.0.1:6379/0")
celery_app.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json",
    task_ignore_result=True, task_acks_late=True, worker_prefetch_multiplier=1,
    task_soft_time_limit=780, task_time_limit=840, broker_connection_retry_on_startup=True,
    task_routes={"agentguard.static": {"queue": "static"}, "agentguard.sandbox": {"queue": "sandbox"}})


@celery_app.task(name="agentguard.static")
def static_job(scan_id):
    if os.getenv("AGENTGUARD_WORKER_ROLE") != "static":
        raise RuntimeError("Wrong worker role")
    process_scan(scan_id, role="static")


@celery_app.task(name="agentguard.sandbox")
def sandbox_job(scan_id):
    if os.getenv("AGENTGUARD_WORKER_ROLE") != "sandbox":
        raise RuntimeError("Wrong worker role")
    process_scan(scan_id, role="sandbox")


def dispatch_pending(settings=None):
    settings = settings or Settings.load()
    store = Store(settings.database_url)
    store.expire_jobs()
    with store.engine.connect() as conn:
        rows = conn.execute(select(scans.c.id, scans.c.status).where(scans.c.status.in_(["queued", "waiting_sandbox"]),
            or_(scans.c.dispatched_at.is_(None), scans.c.dispatched_at < time.time() - 60)).limit(100)).all()
    sent = 0
    for scan_id, status in rows:
        queue = "static" if status == "queued" else "sandbox"
        # Failed broker publication leaves a durable, redispatchable request.
        celery_app.send_task("agentguard." + queue, args=[scan_id], queue=queue)
        with store.engine.begin() as conn:
            conn.execute(update(scans).where(scans.c.id == scan_id, scans.c.status == status).values(dispatched_at=time.time()))
        sent += 1
    return sent
