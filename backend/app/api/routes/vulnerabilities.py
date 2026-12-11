from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import model_to_dict
from ...models.asset import Asset
from ...models.user import User
from ...models.vulnerability import Vulnerability, VulnerabilityHistory
from ...schemas import (
    CloseRequest,
    RemediationCreate,
    RemediationUpdate,
    VerifyRequest,
    VulnUpdate,
)
from ...security.rbac import require_perm
from ...services.ai_client import call_ai
from ...services.audit_service import record_audit
from ...services.vuln_service import (
    analyze,
    close,
    create_remediation,
    get_vuln,
    list_vulns,
    mark_false_positive,
    update_remediation,
    verify,
    vuln_stats,
)
from ..deps import get_current_user

router = APIRouter(prefix="/vulnerabilities", tags=["漏洞管理"])


@router.get("/stats")
def stats_api(db: Session = Depends(get_db)):
    return vuln_stats(db)


@router.get("")
def list_api(
    page: int = 1,
    page_size: int = 20,
    keyword: str = None,
    severity: str = None,
    status: str = None,
    asset_id: int = None,
    cve_id: str = None,
    false_positive: bool = None,
    db: Session = Depends(get_db),
):
    items, total = list_vulns(db, page, page_size, keyword, severity, status,
                              asset_id, cve_id, false_positive)
    result = []
    for v in items:
        d = model_to_dict(v)
        asset = db.query(Asset).filter(Asset.id == v.asset_id).first()
        d["asset_name"] = asset.name if asset else ""
        d["asset_ip"] = asset.ip_address if asset else ""
        result.append(d)
    return {"items": result, "total": total}


@router.get("/{vuln_id}")
def detail_api(vuln_id: int, db: Session = Depends(get_db)):
    vuln = get_vuln(db, vuln_id)
    d = model_to_dict(vuln)
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    d["asset_name"] = asset.name if asset else ""
    d["history"] = [model_to_dict(h) for h in vuln.history]
    d["remediation"] = model_to_dict(vuln.remediation)
    # 最近 AI 分析记录
    from ...models.ai import AiAnalysis
    analysis = db.query(AiAnalysis).filter(
        AiAnalysis.target_type == "vulnerability",
        AiAnalysis.target_id == vuln.id,
    ).order_by(AiAnalysis.id.desc()).first()
    from ...core.utils import load_json
    d["ai_analysis"] = load_json(analysis.output) if analysis else None
    return d


@router.post("/{vuln_id}/analyze")
def analyze_api(
    vuln_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    vuln = get_vuln(db, vuln_id)
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    input_data = {
        "title": vuln.title,
        "cve_id": vuln.cve_id,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
        "description": vuln.description,
        "evidence": vuln.evidence,
        "affected_component": vuln.affected_component,
        "asset_name": asset.name if asset else "",
        "asset_ip": asset.ip_address if asset else "",
        # 扫描器产出的精确修复方案，规则引擎优先使用
        "solution": vuln.solution or "",
    }
    # RAG 关键词检索知识库
    from ...services.rag_service import retrieve_knowledge
    evidence = retrieve_knowledge(db, f"{vuln.title} {vuln.cve_id or ''} {vuln.affected_component or ''}")
    result = call_ai(db, "vulnerability", {
        "input": input_data, "evidence": evidence,
        "prompt": f"分析漏洞 {vuln.title}",
    }, target_type="vulnerability", target_id=vuln.id)
    analyze(db, vuln_id, user, result)
    return result


@router.post("/{vuln_id}/verify")
def verify_api(
    vuln_id: int,
    data: VerifyRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    vuln = verify(db, vuln_id, user, data.scan_task_id, data.remark)
    return model_to_dict(vuln)


@router.post("/{vuln_id}/close")
def close_api(
    vuln_id: int,
    data: CloseRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:close")),
):
    vuln = close(db, vuln_id, user, data.remark)
    return model_to_dict(vuln)


@router.post("/{vuln_id}/false-positive")
def false_positive_api(
    vuln_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:close")),
):
    vuln = mark_false_positive(db, vuln_id, user)
    return model_to_dict(vuln)


@router.put("/{vuln_id}")
def update_api(
    vuln_id: int,
    data: VulnUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    vuln = get_vuln(db, vuln_id)
    if data.status:
        vuln.status = data.status
    if data.severity:
        vuln.severity = data.severity
    if data.false_positive is not None:
        vuln.false_positive = data.false_positive
    if data.solution:
        vuln.solution = data.solution
    db.commit()
    db.refresh(vuln)
    return model_to_dict(vuln)


@router.get("/remediation/list")
def list_remediation_api(
    page: int = 1,
    page_size: int = 20,
    status: str = None,
    overdue: bool = None,
    keyword: str = None,
    db: Session = Depends(get_db),
):
    """整改任务列表：聚合关联漏洞与资产信息，支持按状态/逾期/关键字筛选。"""
    from datetime import datetime

    from ...models.vulnerability import RemediationTask

    query = db.query(RemediationTask, Vulnerability, Asset).join(
        Vulnerability, RemediationTask.vuln_id == Vulnerability.id
    ).join(Asset, Vulnerability.asset_id == Asset.id)
    if status:
        query = query.filter(RemediationTask.status == status)
    if overdue:
        now = datetime.now()
        query = query.filter(
            RemediationTask.status.in_(["pending", "in_progress"]),
            RemediationTask.deadline.isnot(None),
            RemediationTask.deadline < now,
        )
    if keyword:
        query = query.filter(
            (Vulnerability.title.like(f"%{keyword}%"))
            | (RemediationTask.assignee_name.like(f"%{keyword}%"))
        )
    total = query.count()
    rows = query.order_by(RemediationTask.deadline.asc(), RemediationTask.id.desc()) \
        .offset((page - 1) * page_size).limit(page_size).all()
    now = datetime.now()
    items = []
    for rem, vuln, asset in rows:
        d = model_to_dict(rem)
        d["vuln_db_id"] = vuln.id
        d["vuln_title"] = vuln.title
        d["vuln_id_code"] = vuln.vuln_id
        d["severity"] = vuln.severity
        d["cve_id"] = vuln.cve_id
        d["asset_name"] = asset.name
        d["asset_ip"] = asset.ip_address
        d["is_overdue"] = bool(
            rem.status in ("pending", "in_progress") and rem.deadline and rem.deadline < now
        )
        items.append(d)
    return {"items": items, "total": total}


@router.post("/{vuln_id}/risk-acceptance")
def apply_risk_acceptance_api(
    vuln_id: int,
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    """申请风险接受（提交接受理由，等待审批）。"""
    from datetime import datetime

    from ...models.p2 import RiskAcceptance

    vuln = get_vuln(db, vuln_id)
    existing = db.query(RiskAcceptance).filter(
        RiskAcceptance.vuln_id == vuln.id,
        RiskAcceptance.status == "pending",
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="该漏洞已有待审批的风险接受申请")
    ra = RiskAcceptance(
        vuln_id=vuln.id,
        reason=data.get("reason", ""),
        status="pending",
        requested_by=user.id,
        requested_by_name=user.username,
    )
    db.add(ra)
    db.commit()
    db.refresh(ra)
    record_audit(db, user, "vulnerability", "申请风险接受", "risk_acceptance", ra.id, vuln.title)
    return model_to_dict(ra)


@router.get("/risk-acceptance/list")
def list_risk_acceptance_api(
    status: str = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    """风险接受申请列表（含漏洞信息）。"""
    from ...models.p2 import RiskAcceptance

    query = db.query(RiskAcceptance, Vulnerability, Asset).join(
        Vulnerability, RiskAcceptance.vuln_id == Vulnerability.id
    ).join(Asset, Vulnerability.asset_id == Asset.id)
    if status:
        query = query.filter(RiskAcceptance.status == status)
    items = []
    for ra, vuln, asset in query.order_by(RiskAcceptance.id.desc()).all():
        d = model_to_dict(ra)
        d["vuln_db_id"] = vuln.id
        d["vuln_title"] = vuln.title
        d["vuln_id_code"] = vuln.vuln_id
        d["severity"] = vuln.severity
        d["asset_name"] = asset.name
        d["asset_ip"] = asset.ip_address
        items.append(d)
    return items


@router.post("/risk-acceptance/{ra_id}/approve")
def approve_risk_acceptance_api(
    ra_id: int,
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:close")),
):
    """审批：通过风险接受（漏洞标记为已接受）。"""
    from datetime import datetime

    from ...models.p2 import RiskAcceptance

    ra = db.query(RiskAcceptance).filter(RiskAcceptance.id == ra_id).first()
    if not ra:
        raise HTTPException(status_code=404, detail="申请不存在")
    ra.status = "approved"
    ra.justification = data.get("justification", "")
    ra.approved_by = user.id
    ra.approved_by_name = user.username
    ra.updated_at = datetime.now()
    # 漏洞进入 closed 状态并记录接受
    vuln = get_vuln(db, ra.vuln_id)
    from_status = vuln.status
    vuln.status = "closed"
    vuln.closed_by = user.username
    vuln.closed_at = datetime.now()
    db.add(VulnerabilityHistory(
        vuln_id=vuln.id, change_type="风险接受", from_status=from_status,
        to_status="closed", operator_id=user.id, operator_name=user.username,
        remark=f"风险接受审批通过：{ra.reason or ''}",
    ))
    db.commit()
    record_audit(db, user, "vulnerability", "通过风险接受", "risk_acceptance", ra.id, vuln.title)
    return model_to_dict(ra)


@router.post("/risk-acceptance/{ra_id}/reject")
def reject_risk_acceptance_api(
    ra_id: int,
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:close")),
):
    """审批：拒绝风险接受。"""
    from datetime import datetime

    from ...models.p2 import RiskAcceptance

    ra = db.query(RiskAcceptance).filter(RiskAcceptance.id == ra_id).first()
    if not ra:
        raise HTTPException(status_code=404, detail="申请不存在")
    ra.status = "rejected"
    ra.justification = data.get("justification", "")
    ra.approved_by = user.id
    ra.approved_by_name = user.username
    ra.updated_at = datetime.now()
    db.commit()
    vuln = get_vuln(db, ra.vuln_id)
    record_audit(db, user, "vulnerability", "拒绝风险接受", "risk_acceptance", ra.id, vuln.title)
    return model_to_dict(ra)


@router.post("/{vuln_id}/remediation")
def create_rem_api(
    vuln_id: int,
    data: RemediationCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    rem = create_remediation(db, vuln_id, data, user)
    return model_to_dict(rem)


@router.put("/remediation/{rem_id}")
def update_rem_api(
    rem_id: int,
    data: RemediationUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:verify")),
):
    rem = update_remediation(db, rem_id, data, user)
    return model_to_dict(rem)
