"""CVE 知识库同步任务（Celery）。"""

import logging

from ..core.celery_app import celery_app
from ..core.database import SessionLocal
from ..services.cve_sync_service import sync_delta, sync_full

logger = logging.getLogger("cve_task")


@celery_app.task(name="app.tasks.cve_task.sync_delta")
def sync_delta_task(days: int = 7):
    db = SessionLocal()
    try:
        result = sync_delta(db, days=days)
        logger.info("CVE 增量同步完成: %s", result)
        return result
    except Exception as e:
        logger.warning("CVE 增量同步失败: %s", e)
        return {"mode": "delta", "error": str(e)}
    finally:
        db.close()


@celery_app.task(name="app.tasks.cve_task.sync_full")
def sync_full_task(start_year: int = 2015):
    db = SessionLocal()
    try:
        result = sync_full(db, start_year=start_year)
        logger.info("CVE 全量同步完成: %s", result)
        return result
    finally:
        db.close()
