from ..core.celery_app import celery_app
from ..core.database import SessionLocal
from ..services.scan_service import execute_scan_task


@celery_app.task(name="app.tasks.scanner_task.run_scan_task")
def run_scan_task(task_id: int):
    db = SessionLocal()
    try:
        execute_scan_task(db, task_id)
    finally:
        db.close()
