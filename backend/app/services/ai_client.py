import json
import logging

import httpx
from sqlalchemy.orm import Session

from ..core.config import settings
from ..core.utils import dump_json
from ..models.ai import AiAnalysis, AiModel
from ..security.sanitize import sanitize_text

logger = logging.getLogger("ai_client")


def _get_model_config(db: Session, model_id: int = None):
    """获取模型配置：优先指定 model_id（须启用），否则取默认启用模型。"""
    if model_id:
        model = db.query(AiModel).filter(AiModel.id == model_id).first()
        if not model:
            raise ValueError(f"模型 id={model_id} 不存在")
        if not model.enabled:
            raise ValueError(f"模型 {model.name} 已停用，请先启用")
        if model.model_type == "rule_engine":
            return None
        return {
            "name": model.name,
            "model_type": model.model_type,
            "base_url": model.base_url,
            "api_key": model.api_key,
            "model_name": model.model_name,
        }
    model = db.query(AiModel).filter(AiModel.is_default == True, AiModel.enabled == True).first()
    if not model or model.model_type == "rule_engine":
        return None
    return {
        "name": model.name,
        "model_type": model.model_type,
        "base_url": model.base_url,
        "api_key": model.api_key,
        "model_name": model.model_name,
    }


def call_ai(db: Session, analysis_type: str, payload: dict, target_type=None,
            target_id=None, model_id: int = None):
    """调用 ai-service 分析并持久化 ai_analysis 记录（保留输入/输出/依据）。

    外部模型调用失败时降级到规则引擎，返回值中 failed_over=True 并带 failure_reason，
    前端据此提示用户，避免误以为是大模型回答。
    """
    model_config = _get_model_config(db, model_id)
    request_body = {
        "type": analysis_type,
        "input": payload.get("input"),
        "evidence": payload.get("evidence", []),
        "model": model_config or {},
    }
    result = {"output": {}, "model_type": "rule_engine", "model_name": "内置规则引擎"}
    endpoints = {"chat": "/chat", "report": "/report/generate"}
    path = endpoints.get(analysis_type, f"/{analysis_type}/analyze")
    if model_config and (not model_config.get("api_key") and model_config.get("model_type") == "openai_compatible"):
        result["failed_over"] = True
        result["failure_reason"] = f"模型「{model_config['name']}」未配置 API Key，已降级为内置规则引擎回答"
        logger.warning(result["failure_reason"])
        model_config = None
        request_body["model"] = {}
    if model_config:
        try:
            with httpx.Client(timeout=120) as client:
                resp = client.post(
                    f"{settings.AI_SERVICE_URL}{path}", json=request_body
                )
                if resp.status_code == 200:
                    data = resp.json()
                    result["output"] = data.get("output", {})
                    result["model_type"] = data.get("model_type", "rule_engine")
                    result["model_name"] = data.get("model_name", "内置规则引擎")
                    if data.get("failed_over"):
                        result["failed_over"] = True
                        result["failure_reason"] = data.get("failure_reason", "外部模型调用失败，已降级为内置规则引擎")
                else:
                    result["failed_over"] = True
                    result["failure_reason"] = (
                        f"模型「{model_config['name']}」调用失败 HTTP {resp.status_code}，"
                        f"以下为内置规则引擎回答。详情：{resp.text[:200]}"
                    )
                    logger.warning("ai-service 返回 %s: %s", resp.status_code, resp.text[:200])
        except Exception as e:
            result["failed_over"] = True
            result["failure_reason"] = (
                f"模型「{model_config['name']}」连接失败（{e}），以下为内置规则引擎回答"
            )
            logger.warning("ai-service 调用失败: %s", e)
    else:
        try:
            with httpx.Client(timeout=120) as client:
                resp = client.post(f"{settings.AI_SERVICE_URL}{path}", json=request_body)
                if resp.status_code == 200:
                    data = resp.json()
                    result["output"] = data.get("output", {})
                    result["model_type"] = "rule_engine"
                    result["model_name"] = "内置规则引擎"
        except Exception as e:
            logger.warning("ai-service 调用失败: %s", e)

    record = AiAnalysis(
        analysis_type=analysis_type,
        target_type=target_type,
        target_id=target_id,
        input_data=sanitize_text(dump_json(payload.get("input"))),
        prompt=sanitize_text(payload.get("prompt", "")),
        output=dump_json(result["output"]),
        evidence_sources=dump_json(payload.get("evidence", [])),
        model_name=result["model_name"],
        model_type=result["model_type"],
        status="failed_over" if result.get("failed_over") else (
            "success" if result["output"] else "failed"),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    result["analysis_id"] = record.id
    return result


def chat(db: Session, question: str, evidence: list = None, model_id: int = None):
    """AI 智能问答。自动携带最近未修复漏洞作为上下文，外部模型失败自动降级并标注。"""
    context = _recent_vulns_context(db, limit=8)
    payload = {
        "input": {"question": question, "vuln_context": context},
        "evidence": evidence or [],
        "prompt": question,
    }
    result = call_ai(db, "chat", payload, target_type="chat", target_id=None,
                     model_id=model_id)
    return result


def _recent_vulns_context(db: Session, limit: int = 8):
    """汇总最近未修复漏洞，供 AI 助手作为回答上下文。"""
    from ..models.vulnerability import Vulnerability
    from ..models.asset import Asset
    vulns = db.query(Vulnerability).filter(
        Vulnerability.status.in_(["open", "verifying", "pending"])
    ).order_by(Vulnerability.last_seen.desc()).limit(limit).all()
    lines = []
    for v in vulns:
        asset = db.get(Asset, v.asset_id) if v.asset_id else None
        lines.append(
            f"- [{v.severity}] {v.title}（CVE: {v.cve_id or 'N/A'}，"
            f"资产: {asset.name if asset else v.asset_id}，组件: {v.affected_component or '未知'}，"
            f"修复建议: {v.solution or '暂无'}"
        )
    if not lines:
        return "当前无未修复漏洞。"
    return "平台最近发现的未修复漏洞如下：\n" + "\n".join(lines)
