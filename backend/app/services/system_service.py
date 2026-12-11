from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models.ai import AiModel
from ..models.user import Permission, Role, User
from .audit_service import record_audit

ALL_PERMISSIONS = [
    {"name": "查看安全大屏", "code": "dashboard:view"},
    {"name": "新增资产", "code": "asset:create"},
    {"name": "查看资产", "code": "asset:view"},
    {"name": "编辑资产", "code": "asset:update"},
    {"name": "删除资产", "code": "asset:delete"},
    {"name": "创建扫描任务", "code": "scan:create"},
    {"name": "启动扫描", "code": "scan:start"},
    {"name": "停止扫描", "code": "scan:stop"},
    {"name": "查看漏洞", "code": "vuln:view"},
    {"name": "漏洞复测", "code": "vuln:verify"},
    {"name": "漏洞关闭", "code": "vuln:close"},
    {"name": "AI 分析", "code": "ai:analyze"},
    {"name": "AI 问答", "code": "ai:chat"},
    {"name": "创建测评项目", "code": "compliance:create"},
    {"name": "提交测评结果", "code": "compliance:evaluate"},
    {"name": "上传证据", "code": "compliance:evidence"},
    {"name": "生成报告", "code": "report:create"},
    {"name": "下载报告", "code": "report:download"},
    {"name": "用户管理", "code": "system:user"},
    {"name": "角色管理", "code": "system:role"},
    {"name": "查看审计日志", "code": "system:audit"},
    {"name": "系统管理", "code": "system:admin"},
]


def list_roles(db: Session):
    return db.query(Role).order_by(Role.id).all()


def create_role(db: Session, data, operator=None):
    if db.query(Role).filter(Role.code == data.code).first():
        raise HTTPException(status_code=400, detail="角色编码已存在")
    role = Role(name=data.name, code=data.code, description=data.description)
    perms = db.query(Permission).filter(Permission.code.in_(data.permission_codes)).all()
    role.permissions = perms
    db.add(role)
    db.commit()
    db.refresh(role)
    record_audit(db, operator, "system", "创建角色", "sys_role", role.id, role.name)
    return role


def list_ai_models(db: Session):
    return db.query(AiModel).order_by(AiModel.id).all()


def create_ai_model(db: Session, data):
    payload = data.dict()
    if payload.get("is_default"):
        db.query(AiModel).update({AiModel.is_default: False})
    model = AiModel(**payload)
    if model.is_default:
        model.enabled = True
    db.add(model)
    db.commit()
    db.refresh(model)
    return model


def update_ai_model(db: Session, model_id: int, data):
    model = db.query(AiModel).filter(AiModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    payload = data.dict(exclude_unset=True)
    # api_key 语义：None/缺失=不修改；空串=清除；非空=更新
    if "api_key" in payload and payload["api_key"] is None:
        payload.pop("api_key")
    for k, v in payload.items():
        if k == "is_default" and v:
            db.query(AiModel).update({AiModel.is_default: False})
        setattr(model, k, v)
    if model.is_default:
        model.enabled = True
    db.commit()
    db.refresh(model)
    return model


def toggle_ai_model(db: Session, model_id: int, enabled: bool):
    """启停 AI 模型：停用默认模型时自动切换默认到其他启用中的模型。"""
    model = db.query(AiModel).filter(AiModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    if model.model_type == "rule_engine" and not enabled:
        raise HTTPException(status_code=400, detail="内置规则引擎为兜底模型，不允许停用")
    model.enabled = enabled
    if not enabled and model.is_default:
        model.is_default = False
        fallback = db.query(AiModel).filter(AiModel.enabled == True,
                                            AiModel.model_type == "rule_engine").first()
        if fallback:
            fallback.is_default = True
    if enabled and model.model_type != "rule_engine":
        # 手动启用外部模型不强制抢默认，保持规则引擎兜底；用户可在编辑中设默认
        pass
    db.commit()
    db.refresh(model)
    return model
