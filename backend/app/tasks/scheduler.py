import logging
from datetime import datetime

from croniter import croniter

from ..core.celery_app import celery_app
from ..core.database import SessionLocal
from ..models.scan import ScanTask

logger = logging.getLogger("scheduler")


@celery_app.task(name="app.tasks.scheduler.check_scheduled_scans")
def check_scheduled_scans():
    """每 30 秒轮询：匹配 cron 到点的定时扫描任务并触发执行。"""
    db = SessionLocal()
    try:
        tasks = db.query(ScanTask).filter(
            ScanTask.task_mode == "scheduled",
            ScanTask.status.in_(["pending", "success", "failed", "stopped"]),
        ).all()
        now = datetime.now()
        for task in tasks:
            schedule = task.schedule
            if not schedule:
                continue
            try:
                cron = croniter(schedule, now)
                prev = cron.get_prev(datetime)
                # 若上一次触发时间在 30 秒内，则视为到点
                if (now - prev).total_seconds() <= 30:
                    from ..services.scan_service import execute_scan_task
                    execute_scan_task(db, task.id)
            except Exception as e:
                logger.warning("定时任务 %s 调度失败: %s", task.id, e)
    finally:
        db.close()
