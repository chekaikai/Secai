import json
from datetime import datetime

from ..core.celery_app import celery_app
from ..core.database import SessionLocal
from ..core.utils import load_json
from ..models.asset import Asset
from ..models.compliance import ComplianceControl, ComplianceProject
from ..services.compliance_service import recalc_progress
from ..services.scan_service import _build_target


@celery_app.task(name="app.tasks.compliance_task.run_auto_check")
def run_auto_check(control_id: int):
    """等保自动检查：按检查项逐条执行检测规则，输出符合/不符合明细。"""
    from scanner.plugins.host.linux_compliance import check_control

    db = SessionLocal()
    try:
        control = db.query(ComplianceControl).filter(ComplianceControl.id == control_id).first()
        if not control:
            return
        project = db.query(ComplianceProject).filter(
            ComplianceProject.id == control.project_id).first()
        if not project:
            return

        asset_ids = load_json(project.target_assets) or []
        targets = []
        for aid in asset_ids:
            asset = db.query(Asset).filter(Asset.id == aid).first()
            if asset:
                target = _build_target(asset)
                # 仅有用户名、未登记密码时也带上用户名，便于给出准确的连接失败原因
                if asset.login_user and not target.get("ssh_user"):
                    target["ssh_user"] = asset.login_user
                targets.append(target)
        if not targets:
            targets = [{"asset_id": None, "name": "本机", "host": "127.0.0.1"}]

        report = check_control(control.control_code, targets)
        control.auto_result = json.dumps(report, ensure_ascii=False)
        control.status = report["status"]
        control.result_detail = report["summary"]
        control.evaluated_at = datetime.now()
        db.commit()
        recalc_progress(db, project)
    finally:
        db.close()
