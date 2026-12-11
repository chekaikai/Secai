from celery import Celery

from .config import settings

celery_app = Celery(
    "secai",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.tasks.scanner_task",
        "app.tasks.compliance_task",
        "app.tasks.report_task",
        "app.tasks.scheduler",
        "app.tasks.cve_task",
    ],
)

celery_app.conf.update(
    task_default_queue="default",
    task_queue_max_priority=10,
    task_default_priority=5,
    task_queues={
        "default": {
            "exchange": "default", "routing_key": "default",
            "queue_arguments": {"x-max-priority": 10},
        },
        "report": {
            "exchange": "report", "routing_key": "report",
            "queue_arguments": {"x-max-priority": 10},
        },
    },
    task_routes={
        "app.tasks.report_task.generate_report": {"queue": "report"},
        "app.tasks.scheduler.check_scheduled_scans": {"queue": "default"},
    },
    timezone="Asia/Shanghai",
    enable_utc=True,
    beat_schedule={
        "check-scheduled-scans": {
            "task": "app.tasks.scheduler.check_scheduled_scans",
            "schedule": 30.0,
        },
        # CVE 知识库增量同步：每 2 小时
        "sync-cve-delta": {
            "task": "app.tasks.cve_task.sync_delta",
            "schedule": 7200.0,
            "kwargs": {"days": 7},
        },
    },
)
