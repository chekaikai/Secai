"""AI 分析服务：模型适配器 + 内置规则引擎兜底。"""

import json
import logging
import re

from fastapi import FastAPI
from pydantic import BaseModel

from adapters.base import ModelAdapterFactory
from adapters.rule_engine import (
    analyze_baseline,
    analyze_compliance,
    analyze_correlation,
    analyze_vulnerability,
    chat_answer,
    generate_report,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ai-service")

app = FastAPI(title="SecAI AI Service", version="1.0.0")


class AnalyzeRequest(BaseModel):
    type: str  # vulnerability / baseline / compliance / report / chat
    input: dict = {}
    evidence: list = []
    prompt: str = ""
    model: dict = None


CHAT_SYSTEM_PROMPT = (
    "你是 SecAI 网络安全平台的 AI 安全助手，面向安全运维人员。"
    "请用简体中文简明回答：先给结论，再给要点，控制在 400 字以内；"
    "涉及修复时给出具体命令或配置，命令单独成行。"
    "使用纯文本格式（编号或短横线列表），不要使用 Markdown 语法、表格、代码围栏，不要输出 JSON。"
    "只依据提供的平台数据和知识库回答，不要编造。"
)


def _strip_fence(text: str) -> str:
    """去掉模型返回的 Markdown 代码围栏。"""
    t = (text or "").strip()
    if not t.startswith("```"):
        return t
    t = re.sub(r"^```[a-zA-Z0-9_-]*[ \t]*\r?\n?", "", t)
    t = re.sub(r"\r?\n?```$", "", t)
    return t.strip()


def _loads_json(text: str):
    """兼容纯 JSON、```json 围栏、前后带说明文字三种模型返回格式。"""
    t = _strip_fence(text)
    candidates = [t]
    start, end = t.find("{"), t.rfind("}")
    if start != -1 and end > start:
        candidates.append(t[start:end + 1])
    for candidate in candidates:
        try:
            return json.loads(candidate)
        except Exception:
            continue
    return None


def _normalize_analysis(data: dict) -> dict:
    """处理模型把完整 JSON 塞进 summary 字段的情况，并清理各字段的代码围栏。"""
    if not isinstance(data, dict):
        return data
    summary = data.get("summary")
    if isinstance(summary, str):
        stripped = summary.strip()
        if stripped.startswith("{") or stripped.startswith("```"):
            inner = _loads_json(summary)
            if isinstance(inner, dict):
                inner = _normalize_analysis(inner)
                for key, value in inner.items():
                    data.setdefault(key, value)
                data["summary"] = inner.get("summary") or _strip_fence(summary)
    for key, value in list(data.items()):
        if isinstance(value, str):
            data[key] = _strip_fence(value)
    return data


def _parse_analysis(content: str) -> dict:
    """把模型输出解析为可读的结构化结果，避免前端直接展示原始 JSON。"""
    data = _loads_json(content)
    if not isinstance(data, dict):
        return {"summary": _strip_fence(content)}
    return _normalize_analysis(data)


def _chat_json_to_text(content: str) -> str:
    """模型偶发返回结构化 JSON 时转换为可读中文，避免前端展示原始 JSON。"""
    text = (content or "").strip()
    if not text.startswith("{") and not text.startswith("```"):
        return content
    data = _loads_json(text)
    if not isinstance(data, dict):
        return content
    data = _normalize_analysis(data)
    labels = [
        ("summary", ""), ("answer", ""), ("content", ""),
        ("risk_label", "风险等级"), ("priority", "优先级"),
        ("impact", "影响"), ("attack_analysis", "攻击路径"),
        ("solution", "修复建议"),
    ]
    parts = []
    for key, label in labels:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(f"{label}：{val}" if label else val)
    steps = data.get("fix_steps")
    if isinstance(steps, list) and steps:
        lines = []
        for i, s in enumerate(steps, 1):
            if isinstance(s, dict):
                t = "；".join(str(x) for x in (s.get("action"), s.get("command")) if x)
            else:
                t = str(s)
            if t.strip():
                lines.append(f"{i}. {t}")
        if lines:
            parts.append("修复步骤：\n" + "\n".join(lines))
    verify = data.get("verification_needed")
    if isinstance(verify, list) and verify:
        parts.append("验证建议：\n" + "\n".join(f"- {v}" for v in verify))
    elif isinstance(verify, str) and verify.strip():
        parts.append(f"验证建议：{verify}")
    return "\n\n".join(parts) if parts else content


def _try_llm_chat(request: AnalyzeRequest):
    """对话场景使用独立的对话 prompt，避免套用漏洞分析的 JSON 输出导致回答缓慢。"""
    adapter = ModelAdapterFactory.get(request.model)
    if not adapter:
        return None, None
    parts = [f"用户问题：{request.prompt or (request.input or {}).get('question', '')}"]
    vuln_ctx = (request.input or {}).get("vuln_context")
    if vuln_ctx:
        parts.append(f"平台当前漏洞上下文（可据此回答，不要整段照搬）：\n{vuln_ctx}")
    if request.evidence:
        parts.append("知识库依据：\n" + json.dumps(request.evidence, ensure_ascii=False))
    messages = [
        {"role": "system", "content": CHAT_SYSTEM_PROMPT},
        {"role": "user", "content": "\n\n".join(parts)},
    ]
    try:
        content = adapter.chat(messages)
        if not content:
            return None, "外部模型返回空内容"
        return content, None
    except Exception as e:
        logger.warning("LLM 对话调用失败，降级规则引擎: %s", e)
        return None, str(e)


def _try_llm(request: AnalyzeRequest):
    """尝试调用外部模型。成功返回 (content, None)，失败返回 (None, 错误原因)。"""
    adapter = ModelAdapterFactory.get(request.model)
    if not adapter:
        return None, None
    system_prompt = (
        "你是 SecAI 网络安全平台的智能分析助手。请基于提供的安全扫描数据进行分析，"
        "输出结构化的 JSON，必须包含以下字段：summary（风险摘要）、risk_label（风险等级中文）、"
        "priority（P0-P4）、impact（影响分析）、attack_analysis（攻击路径分析）、"
        "false_positive_likelihood（误报可能性）、verification_needed（验证建议）、"
        "solution（修复建议概述）、fix_steps（分步修复步骤数组，每步包含具体命令或配置示例）。"
        "必须基于证据，不得臆测；修复步骤要具体、可执行。"
    )
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"分析请求: {request.prompt}\n\n输入数据:\n{json.dumps(request.input, ensure_ascii=False)}\n\n知识库依据:\n{json.dumps(request.evidence, ensure_ascii=False)}"},
    ]
    try:
        content = adapter.chat(messages)
        if not content:
            return None, "外部模型返回空内容"
        return content, None
    except Exception as e:
        logger.warning("LLM 调用失败，降级规则引擎: %s", e)
        return None, str(e)


def _respond(request: AnalyzeRequest, output: dict, failed_over: bool, reason: str = None):
    resp = {
        "output": output,
        "model_type": _model_type(request, failed_over),
        "model_name": _model_name(request, failed_over),
    }
    if failed_over:
        name = (request.model or {}).get("name") or (request.model or {}).get("model_name") or "外部模型"
        resp["failed_over"] = True
        resp["failure_reason"] = f"模型「{name}」调用失败（{reason}），已自动降级为内置规则引擎回答"
    return resp


@app.post("/vulnerability/analyze")
def vulnerability_analyze(request: AnalyzeRequest):
    content, err = _try_llm(request)
    if content:
        output = _parse_analysis(content)
    else:
        output = analyze_vulnerability(request.input, request.evidence)
    return _respond(request, output, content is None, err)


@app.post("/baseline/analyze")
def baseline_analyze(request: AnalyzeRequest):
    content, err = _try_llm(request)
    if content:
        output = {"raw": content}
    else:
        output = analyze_baseline(request.input, request.evidence)
    return _respond(request, output, content is None, err)


@app.post("/compliance/analyze")
def compliance_analyze(request: AnalyzeRequest):
    content, err = _try_llm(request)
    if content:
        output = _parse_analysis(content)
    else:
        output = analyze_compliance(request.input, request.evidence)
    return _respond(request, output, content is None, err)


@app.post("/correlation/analyze")
def correlation_analyze(request: AnalyzeRequest):
    content, err = _try_llm(request)
    if content:
        output = _parse_analysis(content)
    else:
        output = analyze_correlation(request.input, request.evidence)
    return _respond(request, output, content is None, err)


@app.post("/report/generate")
def report_generate(request: AnalyzeRequest):
    content, err = _try_llm(request)
    if content:
        output = {"raw": content}
    else:
        output = generate_report(request.input, request.evidence)
    return _respond(request, output, content is None, err)


@app.post("/chat")
def chat(request: AnalyzeRequest):
    content, err = _try_llm_chat(request)
    if content:
        output = {"answer": _chat_json_to_text(content)}
    else:
        output = chat_answer(request.input.get("question", ""), request.evidence,
                             context=request.input)
    return _respond(request, output, content is None, err)


@app.get("/health")
def health():
    return {"status": "ok"}


def _model_type(request: AnalyzeRequest, failed_over: bool = False):
    if request.model and not failed_over:
        return request.model.get("model_type", "openai_compatible")
    return "rule_engine"


def _model_name(request: AnalyzeRequest, failed_over: bool = False):
    if request.model and not failed_over:
        return request.model.get("model_name") or request.model.get("name")
    return "内置规则引擎"
