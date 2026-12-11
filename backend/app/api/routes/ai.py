from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...models.user import User
from ...security.rbac import require_perm
from ...services.ai_client import call_ai, chat
from ...services.rag_service import retrieve_knowledge
from ...services.system_service import list_ai_models
from ..deps import get_current_user


class AnalyzeRequest(BaseModel):
    input: dict


class ChatRequest(BaseModel):
    question: str
    model_id: int = None  # 指定 AI 模型；空则使用默认模型


class BaselineRequest(BaseModel):
    config_text: str


class ReportRequest(BaseModel):
    input: dict


router = APIRouter(prefix="/ai", tags=["AI 智能分析"])


@router.get("/models")
def models_api(db: Session = Depends(get_db)):
    return [{"id": m.id, "name": m.name, "model_type": m.model_type,
             "model_name": m.model_name, "enabled": m.enabled,
             "is_default": m.is_default, "base_url": m.base_url,
             "has_api_key": bool(m.api_key)}
            for m in list_ai_models(db)]


@router.post("/vulnerability/analyze")
def vuln_analyze_api(
    data: AnalyzeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    input_data = data.input
    query = f"{input_data.get('title', '')} {input_data.get('cve_id', '')} 漏洞修复"
    evidence = retrieve_knowledge(db, query)
    result = call_ai(db, "vulnerability", {
        "input": input_data, "evidence": evidence,
        "prompt": "分析漏洞详情并给出修复建议",
    }, target_type="vulnerability", target_id=input_data.get("id"))
    return result


@router.post("/baseline/analyze")
def baseline_analyze_api(
    data: BaselineRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    result = call_ai(db, "baseline", {
        "input": {"config_text": data.config_text},
        "evidence": retrieve_knowledge(db, "安全基线 SSH 配置加固"),
        "prompt": "分析安全配置风险",
    })
    return result


@router.post("/compliance/analyze")
def compliance_analyze_api(
    data: AnalyzeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    result = call_ai(db, "compliance", {
        "input": data.input,
        "evidence": retrieve_knowledge(db, "等级保护 等保测评 整改"),
        "prompt": "等保差距分析与整改建议",
    })
    return result


@router.post("/report/generate")
def report_generate_api(
    data: ReportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    result = call_ai(db, "report", {
        "input": data.input, "evidence": [],
        "prompt": "生成安全总结报告",
    })
    return result


@router.post("/correlation/analyze")
def correlation_analyze_api(
    data: AnalyzeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:analyze")),
):
    """AI 漏洞关联分析：对指定资产的漏洞进行关联风险分析。"""
    from ...models.asset import Asset
    from ...models.vulnerability import Vulnerability

    asset_id = data.input.get("asset_id")
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    vulns = db.query(Vulnerability).filter(
        Vulnerability.asset_id == asset.id
    ).order_by(Vulnerability.severity.asc()).limit(30).all()
    vuln_list = [
        {
            "id": v.id, "title": v.title, "severity": v.severity,
            "cve_id": v.cve_id, "affected_component": v.affected_component,
            "status": v.status,
        }
        for v in vulns
    ]
    result = call_ai(db, "correlation", {
        "input": {
            "asset_name": asset.name,
            "asset_ip": asset.ip_address,
            "vulnerabilities": vuln_list,
        },
        "evidence": retrieve_knowledge(db, "漏洞关联分析 攻击链 风险"),
        "prompt": f"分析资产 {asset.name} 的漏洞关联关系与处置优先级",
    }, target_type="asset", target_id=asset.id)
    return result


@router.post("/chat")
def chat_api(
    data: ChatRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("ai:chat")),
):
    evidence = retrieve_knowledge(db, data.question)
    try:
        result = chat(db, data.question, evidence, model_id=data.model_id)
    except ValueError as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))
    return result
