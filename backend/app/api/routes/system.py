from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import model_to_dict
from ...models.ai import AiModel
from ...models.p2 import Department, SysConfig
from ...models.user import Permission, User
from ...schemas import AiModelCreate, RoleCreate, UserCreate, UserUpdate
from ...security.auth import hash_password
from ...security.rbac import require_perm
from ...services.audit_service import list_audit_logs, record_audit
from ...services.auth_service import create_user, reset_password, update_user
from ...services.system_service import (
    ALL_PERMISSIONS,
    create_ai_model,
    create_role,
    list_ai_models,
    list_roles,
    toggle_ai_model,
    update_ai_model,
)

router = APIRouter(prefix="/system", tags=["系统管理"])


@router.get("/users")
def list_users(
    page: int = 1,
    page_size: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:user")),
):
    query = db.query(User)
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    result = []
    for u in items:
        d = model_to_dict(u)
        d.pop("password_hash", None)
        d["role_name"] = u.role.name if u.role else None
        result.append(d)
    return {"items": result, "total": total}


@router.post("/users")
def add_user(
    data: UserCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:user")),
):
    return model_to_dict(create_user(db, data, user))


@router.put("/users/{user_id}")
def edit_user(
    user_id: int,
    data: UserUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:user")),
):
    return model_to_dict(update_user(db, user_id, data, user))


@router.post("/users/{user_id}/reset-password")
def reset_pwd(
    user_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:user")),
):
    new_password = "Secai@123"
    reset_password(db, user_id, new_password, user)
    return {"message": f"密码已重置为 {new_password}"}


@router.get("/roles")
def roles_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    roles = list_roles(db)
    result = []
    for r in roles:
        d = model_to_dict(r)
        d["permission_codes"] = [p.code for p in r.permissions]
        result.append(d)
    return result


@router.post("/roles")
def add_role(
    data: RoleCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    return model_to_dict(create_role(db, data, user))


@router.get("/permissions")
def permissions_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    return ALL_PERMISSIONS


@router.get("/audit-logs")
def audit_api(
    page: int = 1,
    page_size: int = 20,
    module: str = None,
    keyword: str = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:audit")),
):
    items, total = list_audit_logs(db, page, page_size, module, keyword)
    return {"items": [model_to_dict(i) for i in items], "total": total}


@router.get("/ai-models")
def ai_models_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    result = []
    for m in list_ai_models(db):
        d = model_to_dict(m)
        d.pop("api_key", None)  # 不回传密钥
        d["has_api_key"] = bool(m.api_key)
        result.append(d)
    return result


@router.post("/ai-models")
def add_ai_model(
    data: AiModelCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    model = create_ai_model(db, data)
    record_audit(db, user, "system", "新增 AI 模型", "ai_model", model.id, model.name)
    d = model_to_dict(model)
    d.pop("api_key", None)
    d["has_api_key"] = bool(model.api_key)
    return d


@router.put("/ai-models/{model_id}")
def edit_ai_model(
    model_id: int,
    data: AiModelCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    model = update_ai_model(db, model_id, data)
    record_audit(db, user, "system", "更新 AI 模型", "ai_model", model.id, model.name)
    d = model_to_dict(model)
    d.pop("api_key", None)
    d["has_api_key"] = bool(model.api_key)
    return d


@router.put("/ai-models/{model_id}/toggle")
def toggle_ai_model_api(
    model_id: int,
    enabled: bool,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    model = toggle_ai_model(db, model_id, enabled)
    record_audit(db, user, "system",
                 "启用 AI 模型" if enabled else "停用 AI 模型", "ai_model", model.id, model.name)
    d = model_to_dict(model)
    d.pop("api_key", None)
    d["has_api_key"] = bool(model.api_key)
    return d


@router.post("/ai-models/{model_id}/test")
def test_ai_model_api(
    model_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    """连通性测试：调用外部模型做一次最小补全请求，返回是否成功与错误信息。"""
    import httpx
    model = db.query(AiModel).filter(AiModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="模型配置不存在")
    if model.model_type == "rule_engine":
        return {"success": True, "message": "内置规则引擎始终可用（离线）"}
    if not model.api_key:
        return {"success": False, "message": "未配置 API Key，请编辑模型填入密钥"}
    try:
        with httpx.Client(timeout=20) as client:
            resp = client.post(
                f"{model.base_url.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {model.api_key}"},
                json={"model": model.model_name, "messages": [{"role": "user", "content": "ping"}],
                      "max_tokens": 8},
            )
        if resp.status_code == 200:
            return {"success": True, "message": "连接成功，模型可用"}
        return {"success": False,
                "message": f"HTTP {resp.status_code}: {resp.text[:200]}"}
    except Exception as e:
        return {"success": False, "message": f"连接失败: {e}"}


# ---------- P2：部门管理 ----------

@router.get("/departments")
def list_departments_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    items = db.query(Department).order_by(Department.id).all()
    return [model_to_dict(d) for d in items]


@router.post("/departments")
def create_department_api(
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    name = (data.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="部门名称不能为空")
    exists = db.query(Department).filter(Department.name == name).first()
    if exists:
        raise HTTPException(status_code=400, detail="部门已存在")
    dep = Department(name=name, description=data.get("description", ""))
    db.add(dep)
    db.commit()
    db.refresh(dep)
    record_audit(db, user, "system", "新增部门", "sys_department", dep.id, dep.name)
    return model_to_dict(dep)


@router.delete("/departments/{dep_id}")
def delete_department_api(
    dep_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:role")),
):
    dep = db.query(Department).filter(Department.id == dep_id).first()
    if not dep:
        raise HTTPException(status_code=404, detail="部门不存在")
    db.delete(dep)
    db.commit()
    record_audit(db, user, "system", "删除部门", "sys_department", dep.id, dep.name)
    return {"ok": True}


# ---------- P2：系统参数管理 ----------

@router.get("/configs")
def list_configs_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    items = db.query(SysConfig).order_by(SysConfig.id).all()
    return [model_to_dict(c) for c in items]


@router.post("/configs")
def upsert_config_api(
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    key = (data.get("config_key") or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail="参数名不能为空")
    cfg = db.query(SysConfig).filter(SysConfig.config_key == key).first()
    if cfg:
        cfg.config_value = data.get("config_value", "")
        cfg.description = data.get("description", "")
    else:
        cfg = SysConfig(config_key=key, config_value=data.get("config_value", ""),
                        description=data.get("description", ""))
        db.add(cfg)
    db.commit()
    db.refresh(cfg)
    record_audit(db, user, "system", "保存系统参数", "sys_config", cfg.id, key)
    return model_to_dict(cfg)


@router.delete("/configs/{config_id}")
def delete_config_api(
    config_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    cfg = db.query(SysConfig).filter(SysConfig.id == config_id).first()
    if not cfg:
        raise HTTPException(status_code=404, detail="参数不存在")
    db.delete(cfg)
    db.commit()
    record_audit(db, user, "system", "删除系统参数", "sys_config", cfg.id, cfg.config_key)
    return {"ok": True}


# ---------- P2：插件 / 引擎管理 ----------

@router.get("/engines")
def list_engines_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.scan import ScanEngine
    return [model_to_dict(e) for e in db.query(ScanEngine).order_by(ScanEngine.id).all()]


@router.put("/engines/{engine_id}/toggle")
def toggle_engine_api(
    engine_id: int,
    enabled: bool,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.scan import ScanEngine
    engine = db.query(ScanEngine).filter(ScanEngine.id == engine_id).first()
    if not engine:
        raise HTTPException(status_code=404, detail="引擎不存在")
    engine.enabled = enabled
    db.commit()
    record_audit(db, user, "system", "启用引擎" if enabled else "停用引擎",
                 "scan_engine", engine.id, engine.name)
    return model_to_dict(engine)


@router.post("/engines/refresh")
def refresh_engines_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    """重新探测外部引擎（nmap/nuclei/trivy）。"""
    from ...scripts.sync_engines import sync_engines
    sync_engines()
    from ...models.scan import ScanEngine
    return [model_to_dict(e) for e in db.query(ScanEngine).order_by(ScanEngine.id).all()]


# ---------- P2：知识库管理 ----------

@router.get("/knowledge")
def list_knowledge_api(
    page: int = 1,
    page_size: int = 50,
    keyword: str = None,
    category: str = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.ai import KnowledgeDocument
    query = db.query(KnowledgeDocument)
    if keyword:
        query = query.filter(
            (KnowledgeDocument.title.like(f"%{keyword}%"))
            | (KnowledgeDocument.content.like(f"%{keyword}%"))
        )
    if category:
        query = query.filter(KnowledgeDocument.category == category)
    total = query.count()
    items = query.order_by(KnowledgeDocument.id.desc()) \
        .offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [model_to_dict(i) for i in items], "total": total}


@router.post("/knowledge")
def create_knowledge_api(
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.ai import KnowledgeDocument
    title = (data.get("title") or "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="标题不能为空")
    doc = KnowledgeDocument(
        title=title,
        category=data.get("category", ""),
        content=data.get("content", ""),
        keywords=data.get("keywords", ""),
        source=data.get("source", "manual"),
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    record_audit(db, user, "system", "新增知识库文档", "knowledge_document", doc.id, doc.title)
    return model_to_dict(doc)


@router.put("/knowledge/{doc_id}")
def update_knowledge_api(
    doc_id: int,
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.ai import KnowledgeDocument
    doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="文档不存在")
    if "title" in data:
        doc.title = data["title"]
    if "category" in data:
        doc.category = data["category"]
    if "content" in data:
        doc.content = data["content"]
    if "keywords" in data:
        doc.keywords = data["keywords"]
    db.commit()
    db.refresh(doc)
    record_audit(db, user, "system", "更新知识库文档", "knowledge_document", doc.id, doc.title)
    return model_to_dict(doc)


@router.delete("/knowledge/{doc_id}")
def delete_knowledge_api(
    doc_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...models.ai import KnowledgeDocument
    doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="文档不存在")
    db.delete(doc)
    db.commit()
    record_audit(db, user, "system", "删除知识库文档", "knowledge_document", doc.id, doc.title)
    return {"ok": True}


# ---------- P2：数据备份 / 恢复 ----------

@router.get("/backup")
def backup_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    """导出核心业务数据为 JSON（备份）。"""
    import json
    from datetime import datetime

    from ...models.asset import Asset, AssetService
    from ...models.scan import ScanPolicy, ScanTask
    from ...models.vulnerability import Vulnerability, RemediationTask
    from ...models.compliance import ComplianceControl, ComplianceProject, ComplianceTemplate
    from ...models.ai import AiModel, KnowledgeDocument

    tables = {
        "assets": Asset, "asset_services": AssetService,
        "scan_policies": ScanPolicy, "scan_tasks": ScanTask,
        "vulnerabilities": Vulnerability, "remediation_tasks": RemediationTask,
        "compliance_projects": ComplianceProject, "compliance_templates": ComplianceTemplate,
        "compliance_controls": ComplianceControl,
        "ai_models": AiModel, "knowledge_documents": KnowledgeDocument,
    }
    data = {name: [model_to_dict(r) for r in db.query(tbl).all()]
            for name, tbl in tables.items()}
    payload = {
        "app": "SecAI", "version": "1.0",
        "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "data": data,
    }
    record_audit(db, user, "system", "导出数据备份", "system", None, "数据备份")
    return payload


@router.post("/backup/restore")
def restore_api(
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    """从备份 JSON 恢复核心数据（覆盖式导入，仅当目标表为空时写入）。"""
    import json

    from ...models.asset import Asset
    from ...models.scan import ScanPolicy
    from ...models.vulnerability import Vulnerability
    from ...models.ai import KnowledgeDocument

    backup = data.get("data", {})
    restored = {}
    # 仅恢复空表，避免覆盖已有数据
    if db.query(Asset).count() == 0 and backup.get("assets"):
        for row in backup["assets"]:
            db.add(Asset(**{k: v for k, v in row.items() if k != "id"}))
        restored["assets"] = len(backup["assets"])
    if db.query(ScanPolicy).count() == 0 and backup.get("scan_policies"):
        for row in backup["scan_policies"]:
            db.add(ScanPolicy(**{k: v for k, v in row.items() if k != "id"}))
        restored["scan_policies"] = len(backup["scan_policies"])
    if db.query(Vulnerability).count() == 0 and backup.get("vulnerabilities"):
        for row in backup["vulnerabilities"]:
            db.add(Vulnerability(**{k: v for k, v in row.items() if k != "id"}))
        restored["vulnerabilities"] = len(backup["vulnerabilities"])
    if db.query(KnowledgeDocument).count() == 0 and backup.get("knowledge_documents"):
        for row in backup["knowledge_documents"]:
            db.add(KnowledgeDocument(**{k: v for k, v in row.items() if k != "id"}))
        restored["knowledge_documents"] = len(backup["knowledge_documents"])
    db.commit()
    record_audit(db, user, "system", "恢复数据备份", "system", None, str(restored))
    return {"restored": restored, "message": "恢复完成（仅空表写入，避免覆盖现有数据）"}
