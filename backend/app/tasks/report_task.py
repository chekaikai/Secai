from ..core.celery_app import celery_app
from ..core.database import SessionLocal
from ..models.system import Report
from ..services.report_service import generate_report_html


@celery_app.task(name="app.tasks.report_task.generate_report")
def generate_report(report_id: int):
    db = SessionLocal()
    try:
        report = db.query(Report).filter(Report.id == report_id).first()
        if not report:
            return
        try:
            generate_report_html(db, report)
        except Exception as e:
            report.status = "failed"
            report.error_msg = str(e)
            db.commit()
    finally:
        db.close()
