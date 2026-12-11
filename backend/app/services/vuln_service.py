from datetime import datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..core.utils import load_json
from ..models.asset import Asset
from ..models.scan import ScanResult
from ..models.vulnerability import RemediationTask, Vulnerability, VulnerabilityHistory
from .audit_service import record_audit

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def list_vulns(db: Session, page=1, page_size=20, keyword=None, severity=None,
               status=None, asset_id=None, cve_id=None, false_positive=None):
    query = db.query(Vulnerability)
    if keyword:
        query = query.filter(
            (Vulnerability.title.like(f"%{keyword}%"))
            | (Vulnerability.vuln_id.like(f"%{keyword}%"))
            | (Vulnerability.affected_component.like(f"%{keyword}%"))
        )
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if status:
        query = query.filter(Vulnerability.status == status)
    if asset_id:
        query = query.filter(Vulnerability.asset_id == asset_id)
    if cve_id:
        query = query.filter(Vulnerability.cve_id.like(f"%{cve_id}%"))
    if false_positive is not None:
        query = query.filter(Vulnerability.false_positive == false_positive)
    total = query.count()
    items = query.order_by(Vulnerability.severity.desc(), Vulnerability.id.desc())\
        .offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def get_vuln(db: Session, vuln_id: int) -> Vulnerability:
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="漏洞不存在")
    return vuln


def _add_history(db, vuln, change_type, from_status, to_status, user, remark=None):
    db.add(VulnerabilityHistory(
        vuln_id=vuln.id, change_type=change_type, from_status=from_status,
        to_status=to_status,
        operator_id=user.id if user else None,
        operator_name=user.username if user else "system",
        remark=remark,
    ))


def vuln_stats(db: Session) -> dict:
    severity_counts = {}
    status_counts = {}
    for v in db.query(Vulnerability).all():
        severity_counts[v.severity or "info"] = severity_counts.get(v.severity or "info", 0) + 1
        status_counts[v.status or "open"] = status_counts.get(v.status or "open", 0) + 1
    top_assets = db.query(Asset, Vulnerability).join(
        Vulnerability, Vulnerability.asset_id == Asset.id
    ).order_by(Vulnerability.severity.desc())
    return {"severity": severity_counts, "status": status_counts}


def analyze(db: Session, vuln_id: int, user, ai_result: dict):
    """保存 AI 分析结果并返回分析记录。"""
    vuln = get_vuln(db, vuln_id)
    analysis = ai_result.get("analysis")
    record_audit(db, user, "vulnerability", "AI 分析漏洞", "vulnerability", vuln.id, vuln.title)
    return analysis


def verify(db: Session, vuln_id: int, user, scan_task_id=None, remark=None):
    """人工复测：若提供复测扫描任务，则核验该任务结果中是否仍存在该漏洞。"""
    vuln = get_vuln(db, vuln_id)
    from_status = vuln.status
    if scan_task_id:
        results = db.query(ScanResult).filter(ScanResult.scan_task_id == scan_task_id).all()
        still_exists = False
        for r in results:
            normalized = load_json(r.normalized)
            for f in normalized.get("findings", []):
                if vuln.title == f.get("title") or (vuln.cve_id and vuln.cve_id == f.get("cve_id")):
                    still_exists = True
                    break
        if not still_exists:
            vuln.status = "fixed"
            vuln.verified_by = user.username if user else "system"
            vuln.verified_at = datetime.now()
            _add_history(db, vuln, "复测", from_status, "fixed", user, remark or "复测未发现该漏洞")
            if vuln.remediation:
                vuln.remediation.status = "closed"
                vuln.remediation.verified_at = datetime.now()
        else:
            _add_history(db, vuln, "复测", from_status, from_status, user, remark or "复测仍发现该漏洞")
    else:
        vuln.status = "verified"
        vuln.verified_by = user.username if user else "system"
        vuln.verified_at = datetime.now()
        _add_history(db, vuln, "复测", from_status, "verified", user, remark or "人工复测确认")
    db.commit()
    record_audit(db, user, "vulnerability", "漏洞复测", "vulnerability", vuln.id, vuln.title)
    return vuln


def close(db: Session, vuln_id: int, user, remark=None):
    vuln = get_vuln(db, vuln_id)
    from_status = vuln.status
    vuln.status = "closed"
    vuln.closed_by = user.username if user else "system"
    vuln.closed_at = datetime.now()
    _add_history(db, vuln, "关闭", from_status, "closed", user, remark)
    if vuln.remediation:
        vuln.remediation.status = "closed"
    db.commit()
    record_audit(db, user, "vulnerability", "关闭漏洞", "vulnerability", vuln.id, vuln.title)
    return vuln


def mark_false_positive(db: Session, vuln_id: int, user, is_fp: bool = True):
    vuln = get_vuln(db, vuln_id)
    from_status = vuln.status
    vuln.false_positive = is_fp
    if is_fp and vuln.status != "closed":
        vuln.status = "closed"
        vuln.closed_by = user.username if user else "system"
        vuln.closed_at = datetime.now()
    _add_history(db, vuln, "误报" if is_fp else "取消误报", from_status, vuln.status, user)
    db.commit()
    record_audit(db, user, "vulnerability", "标记误报" if is_fp else "取消误报", "vulnerability", vuln.id)
    return vuln


def create_remediation(db: Session, vuln_id: int, data, user):
    vuln = get_vuln(db, vuln_id)
    if vuln.remediation:
        raise HTTPException(status_code=400, detail="该漏洞已有整改任务")
    from_status = vuln.status
    vuln.status = "fixing"
    vuln.solution = data.solution or vuln.solution
    rem = RemediationTask(
        vuln_id=vuln.id,
        title=f"整改: {vuln.title}",
        solution=data.solution or vuln.solution,
        assignee_id=data.assignee_id,
        assignee_name=data.assignee_name,
        deadline=data.deadline,
        created_by=user.id if user else None,
    )
    db.add(rem)
    _add_history(db, vuln, "整改", from_status, "fixing", user, "创建整改任务")
    db.commit()
    db.refresh(rem)
    record_audit(db, user, "remediation", "创建整改任务", "remediation_task", rem.id, vuln.title)
    return rem


def update_remediation(db: Session, rem_id: int, data, user):
    rem = db.query(RemediationTask).filter(RemediationTask.id == rem_id).first()
    if not rem:
        raise HTTPException(status_code=404, detail="整改任务不存在")
    vuln = get_vuln(db, rem.vuln_id)
    from_status = vuln.status
    if data.status:
        rem.status = data.status
        if data.status == "closed":
            vuln.status = "fixed"
            rem.verified_at = datetime.now()
        elif data.status == "verifying":
            vuln.status = "verified"
        elif data.status == "in_progress":
            vuln.status = "fixing"
    db.commit()
    _add_history(db, vuln, "整改状态变更", from_status, vuln.status, user, data.remark)
    db.commit()
    record_audit(db, user, "remediation", "更新整改任务", "remediation_task", rem.id)
    return rem
