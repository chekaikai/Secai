import json
import os

from backend.app.core.database import SessionLocal
from backend.app.models.compliance import ComplianceControl, ComplianceTemplate

_TEMPLATE_DIR = os.path.dirname(__file__)

# 等保 2.0 五个等级；同一份检查项库按等级过滤，选哪个等级就测哪个等级的适用项
LEVELS = [("一级", 1), ("二级", 2), ("三级", 3), ("四级", 4), ("五级", 5)]

# 内置模板定义：文件名 → 模板名模板（{level} 会替换为等级）、分类说明
BUILTIN_TEMPLATES = {
    "djcp_3_seed.json": {
        "name": "等保2.0{level}通用要求",
        "standard": "GB/T 22239-2019",
        "category": "全部",
        "description": "网络安全等级保护基本要求（{level}通用要求）内置检查项，含该等级及以下适用项",
    },
    "djcp_ext_cloud_seed.json": {
        "name": "等保2.0{level}云计算扩展要求",
        "standard": "GB/T 22239-2019",
        "category": "云计算安全扩展要求",
        "description": "云计算安全扩展要求（{level}）内置检查项，含该等级及以下适用项",
    },
    "djcp_ext_mobile_seed.json": {
        "name": "等保2.0{level}移动互联扩展要求",
        "standard": "GB/T 22239-2019",
        "category": "移动互联安全扩展要求",
        "description": "移动互联安全扩展要求（{level}）内置检查项，含该等级及以下适用项",
    },
    "djcp_ext_iot_seed.json": {
        "name": "等保2.0{level}物联网扩展要求",
        "standard": "GB/T 22239-2019",
        "category": "物联网安全扩展要求",
        "description": "物联网安全扩展要求（{level}）内置检查项，含该等级及以下适用项",
    },
    "djcp_ext_ics_seed.json": {
        "name": "等保2.0{level}工业控制扩展要求",
        "standard": "GB/T 22239-2019",
        "category": "工业控制系统安全扩展要求",
        "description": "工业控制系统安全扩展要求（{level}）内置检查项，含该等级及以下适用项",
    },
    "djcp_linux_seed.json": {
        "name": "Linux 服务器测评",
        "standard": "GB/T 22239-2019",
        "category": "Linux 服务器测评",
        "description": "Linux 服务器主机安全测评检查项（{level}，含该等级及以下适用项）",
    },
    "djcp_windows_seed.json": {
        "name": "Windows 服务器测评",
        "standard": "GB/T 22239-2019",
        "category": "Windows 服务器测评",
        "description": "Windows 服务器主机安全测评检查项（{level}，含该等级及以下适用项）",
    },
}

# 检查项最低适用等级：1 表示一级起适用，3 表示三级起适用
_GENERAL_BASIC = {
    "8.1.1.1", "8.1.1.2", "8.1.1.3", "8.1.1.4", "8.1.1.5", "8.1.1.6",
    "8.1.6.1", "8.1.8.1",
}
_GENERAL_ADVANCED = {
    "8.1.3.3", "8.1.4.4", "8.1.4.5", "8.1.5.1", "8.1.5.2", "8.1.5.3",
    "8.1.10.4", "8.1.10.6",
}
_LINUX_BASIC = {
    "L.1.1.1", "L.1.1.2", "L.1.2.1", "L.1.3.1", "L.1.3.3",
    "L.1.4.1", "L.1.4.2", "L.1.9.1",
}
_LINUX_ADVANCED = {
    "L.1.4.5", "L.1.5.1", "L.1.6.1", "L.1.7.2",
    "L.1.8.1", "L.1.8.2", "L.1.9.2", "L.1.9.3",
}
_WINDOWS_BASIC = {
    "W.1.1.1", "W.1.1.2", "W.1.2.1", "W.1.3.1",
    "W.1.4.1", "W.1.4.2", "W.1.9.1",
}
_WINDOWS_ADVANCED = {
    "W.1.3.3", "W.1.4.5", "W.1.5.1", "W.1.6.1", "W.1.7.2",
    "W.1.8.1", "W.1.8.2", "W.1.9.2", "W.1.9.3",
}


def _min_level(item):
    """返回检查项的最低适用等级。"""
    code = (item.get("control_code") or "").upper()
    if code.startswith("L."):
        if code in _LINUX_BASIC:
            return 1
        return 3 if code in _LINUX_ADVANCED else 2
    if code.startswith("W."):
        if code in _WINDOWS_BASIC:
            return 1
        return 3 if code in _WINDOWS_ADVANCED else 2
    if code.startswith("E."):
        return 2
    if code in _GENERAL_BASIC:
        return 1
    return 3 if code in _GENERAL_ADVANCED else 2


def load_template(db, template_id: int):
    """加载模板检查项。"""
    template = db.query(ComplianceTemplate).filter(ComplianceTemplate.id == template_id).first()
    if not template:
        return []
    return db.query(ComplianceControl).filter(
        ComplianceControl.template_id == template.id).all()


def seed_all_templates(db=None):
    """导入全部内置模板（按一至五级分别生成，幂等）。返回模板列表。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    try:
        result = []
        for filename, meta in BUILTIN_TEMPLATES.items():
            for level, level_value in LEVELS:
                template = _seed_one(db, filename, meta, level, level_value)
                if template:
                    result.append(template)
        return result
    finally:
        if own_session:
            db.close()


def _seed_one(db, filename, meta, level, level_value):
    name = meta["name"].format(level=level)
    template = db.query(ComplianceTemplate).filter(
        ComplianceTemplate.name == name,
        ComplianceTemplate.level == level,
    ).first()
    if template:
        return template
    path = os.path.join(_TEMPLATE_DIR, filename)
    with open(path, encoding="utf-8") as f:
        items = [item for item in json.load(f) if _min_level(item) <= level_value]
    if not items:
        return None
    template = ComplianceTemplate(
        name=name,
        standard=meta["standard"],
        level=level,
        category=meta["category"],
        version="1.0",
        description=meta["description"].format(level=level),
    )
    db.add(template)
    db.flush()
    for item in items:
        db.add(ComplianceControl(
            template_id=template.id,
            category=item["category"],
            control_code=item["control_code"],
            control_name=item["control_name"],
            requirement=item.get("requirement", ""),
            check_type=item.get("check_type", "manual"),
            check_method=item.get("check_method", ""),
            evidence_required=item.get("evidence_required", False),
            status="未检查",
            risk_level=item.get("risk_level", "低"),
        ))
    db.commit()
    return template


def seed_template(db=None):
    """兼容旧入口：仅导入三级通用要求。"""
    own_session = db is None
    if own_session:
        db = SessionLocal()
    try:
        return _seed_one(db, "djcp_3_seed.json", BUILTIN_TEMPLATES["djcp_3_seed.json"], "三级", 3)
    finally:
        if own_session:
            db.close()


if __name__ == "__main__":
    for t in seed_all_templates():
        print(f"模板就绪: {t.name} (id={t.id})")
