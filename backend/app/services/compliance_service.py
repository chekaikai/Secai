from datetime import datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..core.config import settings
from ..core.minio_client import minio_client
from ..core.utils import dump_json, load_json
from ..models.compliance import (
    COMPLIANCE_CATEGORIES,
    ComplianceControl,
    ComplianceEvidence,
    ComplianceProject,
    ComplianceResult,
    ComplianceTemplate,
)
from .audit_service import record_audit

SCORE_MAP = {"符合": 100, "部分符合": 60, "不符合": 0, "不适用": None}
TERMINAL_STATUSES = ["符合", "部分符合", "不符合", "不适用"]


def create_project(db: Session, data, user):
    project = ComplianceProject(
        name=data.name,
        standard=data.standard,
        level=data.level,
        category=data.category,
        description=data.description,
        target_assets=dump_json(data.asset_ids),
        created_by=user.id if user else None,
    )
    db.add(project)
    db.flush()

    template = None
    if data.template_id:
        template = db.query(ComplianceTemplate).filter(ComplianceTemplate.id == data.template_id).first()
    # 复制模板检查项到项目
    from ..models.compliance import ComplianceControl as CC
    template_controls = []
    if template:
        template_controls = db.query(CC).filter(CC.template_id == template.id).all()
    for tc in template_controls:
        db.add(ComplianceControl(
            project_id=project.id,
            template_id=template.id,
            category=tc.category,
            control_code=tc.control_code,
            control_name=tc.control_name,
            requirement=tc.requirement,
            check_type=tc.check_type,
            check_method=tc.check_method,
            evidence_required=tc.evidence_required,
            status="未检查",
            risk_level=tc.risk_level,
        ))
    db.commit()
    db.refresh(project)
    record_audit(db, user, "compliance", "创建测评项目", "compliance_project", project.id, project.name)
    return project


def list_projects(db: Session, page=1, page_size=20, keyword=None, category=None):
    query = db.query(ComplianceProject)
    if keyword:
        query = query.filter(ComplianceProject.name.like(f"%{keyword}%"))
    if category:
        query = query.filter(ComplianceProject.category == category)
    total = query.count()
    items = query.order_by(ComplianceProject.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def get_project(db: Session, project_id: int) -> ComplianceProject:
    project = db.query(ComplianceProject).filter(ComplianceProject.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="测评项目不存在")
    return project


def recalc_progress(db: Session, project: ComplianceProject):
    controls = db.query(ComplianceControl).filter(ComplianceControl.project_id == project.id).all()
    if not controls:
        project.progress = 0
        project.overall_score = 0
        project.status = "进行中"
        db.commit()
        return
    checked = [c for c in controls if c.status in ("符合", "部分符合", "不符合", "不适用")]
    project.progress = round(len(checked) / len(controls) * 100, 1)
    total_score = 0
    scoreable = 0
    for c in checked:
        score = SCORE_MAP.get(c.status)
        if score is not None:
            total_score += score
            scoreable += 1
    project.overall_score = round(total_score / scoreable, 1) if scoreable else 0
    project.status = "已完成" if project.progress == 100 else "进行中"
    db.commit()


def list_controls(db: Session, project_id: int, category=None, status=None):
    project = get_project(db, project_id)
    query = db.query(ComplianceControl).filter(ComplianceControl.project_id == project_id)
    if category:
        query = query.filter(ComplianceControl.category == category)
    if status:
        query = query.filter(ComplianceControl.status == status)
    return project, query.all()


def update_control(db: Session, control_id: int, data, user):
    control = db.query(ComplianceControl).filter(ComplianceControl.id == control_id).first()
    if not control:
        raise HTTPException(status_code=404, detail="检查项不存在")
    if data.status not in TERMINAL_STATUSES:
        raise HTTPException(status_code=400, detail="人工测评只能判定为: 符合/部分符合/不符合/不适用")
    control.status = data.status
    control.result_detail = data.result_detail
    control.auto_result = None  # 人工测评后旧的自动检查明细不再作为当前结论
    if data.risk_level:
        control.risk_level = data.risk_level
    control.evaluator_id = user.id if user else None
    control.evaluated_at = datetime.now()
    db.add(ComplianceResult(
        project_id=control.project_id,
        control_id=control.id,
        result=data.status,
        score=SCORE_MAP.get(data.status),
        remark=data.remark,
        evaluator_id=user.id if user else None,
    ))
    db.commit()
    recalc_progress(db, get_project(db, control.project_id))
    record_audit(db, user, "compliance", "提交测评结果", "compliance_control", control.id, control.control_name)
    return control


def auto_check_control(db: Session, control_id: int):
    """对 auto 类型检查项执行自动检查（由 Celery 任务调用）。"""
    control = db.query(ComplianceControl).filter(ComplianceControl.id == control_id).first()
    if not control:
        return
    project = get_project(db, control.project_id)
    asset_ids = load_json(project.target_assets) or []
    control.status = "检查中"
    db.commit()
    auto_result = {"findings": [], "checked": []}
    # 自动检查由 linux 基线插件执行，这里仅触发任务并等待异步结果
    from ..tasks.compliance_task import run_auto_check
    run_auto_check.delay(control_id)
    return control


def upload_evidence(db: Session, project_id: int, control_id, file, user):
    project = get_project(db, project_id)
    control = db.query(ComplianceControl).filter(
        ComplianceControl.id == control_id,
        ComplianceControl.project_id == project_id,
    ).first()
    if not control:
        raise HTTPException(status_code=404, detail="检查项不存在")
    data = file.file.read()
    if len(data) > settings.UPLOAD_MAX_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=400, detail="文件超过大小限制")
    ext = (file.filename or "file").rsplit(".", 1)[-1].lower() if "." in file.filename else "bin"
    key = f"{project_id}/{control_id}/{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}"
    minio_client.ensure_bucket(settings.MINIO_BUCKET_EVIDENCE)
    minio_client.upload(settings.MINIO_BUCKET_EVIDENCE, key, data,
                        content_type=file.content_type)
    evidence = ComplianceEvidence(
        project_id=project_id,
        control_id=control_id,
        file_name=file.filename,
        file_type=ext,
        minio_key=key,
        size=len(data),
        uploader_id=user.id if user else None,
    )
    evidence.minio_url = minio_client.presigned_url(settings.MINIO_BUCKET_EVIDENCE, key)
    db.add(evidence)
    db.commit()
    db.refresh(evidence)
    record_audit(db, user, "compliance", "上传证据", "compliance_evidence", evidence.id, file.filename)
    return evidence


def delete_project(db: Session, project_id: int, user=None):
    """删除测评项目，同时清理检查项、测评结果与证据记录。"""
    project = get_project(db, project_id)
    name = project.name
    db.query(ComplianceEvidence).filter(ComplianceEvidence.project_id == project_id).delete()
    db.query(ComplianceResult).filter(ComplianceResult.project_id == project_id).delete()
    db.delete(project)
    db.commit()
    record_audit(db, user, "compliance", "删除测评项目", "compliance_project", project_id, name)
    return {"ok": True}


def delete_control(db: Session, control_id: int, user=None):
    """删除单个检查项（测评记录），并重算项目得分与进度。"""
    control = db.query(ComplianceControl).filter(ComplianceControl.id == control_id).first()
    if not control:
        raise HTTPException(status_code=404, detail="检查项不存在")
    project_id = control.project_id
    name = f"{control.control_code} {control.control_name}"
    db.query(ComplianceEvidence).filter(ComplianceEvidence.control_id == control_id).delete()
    db.query(ComplianceResult).filter(ComplianceResult.control_id == control_id).delete()
    db.delete(control)
    db.commit()
    if project_id:
        recalc_progress(db, get_project(db, project_id))
    record_audit(db, user, "compliance", "删除检查项", "compliance_control", control_id, name)
    return {"ok": True}


def gap_analysis(db: Session, project_id: int):
    """差距分析：分类符合率统计。"""
    project = get_project(db, project_id)
    controls = db.query(ComplianceControl).filter(ComplianceControl.project_id == project_id).all()
    categories = {}
    for c in controls:
        cat = categories.setdefault(c.category, {"total": 0, "符合": 0, "部分符合": 0, "不符合": 0, "未检查": 0, "不适用": 0})
        cat["total"] += 1
        cat[c.status] = cat.get(c.status, 0) + 1
    stats = []
    for cat, data in categories.items():
        evaluated = data["total"] - data["未检查"] - data["不适用"]
        compliant = data["符合"] + data["部分符合"]
        rate = round(compliant / evaluated * 100, 1) if evaluated else 0
        stats.append({
            "category": cat,
            **data,
            "compliance_rate": rate,
        })
    noncompliant = [c for c in controls if c.status in ("不符合", "部分符合")]
    return project, stats, noncompliant
