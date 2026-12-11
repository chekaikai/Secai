"""SecAI 初始化脚本：建表、管理员、角色权限、扫描策略、引擎、合规模板、知识库。"""

import os
import sys

# 确保可导入 monorepo 内包
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO_ROOT, os.path.join(_REPO_ROOT, "compliance")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from backend.app.core.database import Base, SessionLocal, engine
from backend.app.models import *  # noqa
from backend.app.models.ai import AiModel, KnowledgeDocument
from backend.app.models.scan import ScanPolicy
from backend.app.models.user import Permission, Role, User
from backend.app.security.auth import hash_password
from backend.app.services.system_service import ALL_PERMISSIONS
from backend.app.scripts.sync_engines import sync_engines
from compliance.templates.loader import seed_all_templates

KNOWLEDGE_DOCS = [
    {"title": "CVE-2021-23017 nginx DNS 解析器漏洞修复", "category": "漏洞修复",
     "keywords": "nginx CVE-2021-23017 DNS 越界写入",
     "content": "nginx 1.18.0 之前版本存在 DNS 解析器越界写入漏洞（CVE-2021-23017），可能导致内存损坏。建议升级至 1.21.0 及以上版本，或关闭受影响的功能模块。修复优先级建议为高。",
     "source": "内置知识库"},
    {"title": "CVE-2024-6387 OpenSSH regreSSHion 漏洞", "category": "漏洞修复",
     "keywords": "OpenSSH CVE-2024-6387 regreSSHion 远程代码执行",
     "content": "OpenSSH 8.5p1 至 9.7p1 版本在 glibc 环境下存在信号处理器竞争条件（CVE-2024-6387），可导致远程代码执行。建议升级至 9.8p1 及以上版本，同时限制 SSH 访问来源、配置 fail2ban 等缓解措施。",
     "source": "内置知识库"},
    {"title": "SSH 安全基线配置规范", "category": "安全基线",
     "keywords": "SSH 基线 PermitRootLogin PasswordAuthentication MaxAuthTries 加固",
     "content": "SSH 加固基线：1) PermitRootLogin 设为 no；2) PasswordAuthentication 设为 no 并启用密钥认证；3) MaxAuthTries 限制在 4 以内；4) 修改默认端口或启用 Fail2ban；5) 限制允许登录的用户和来源 IP。",
     "source": "内置知识库"},
    {"title": "Redis 未授权访问风险与加固", "category": "漏洞修复",
     "keywords": "Redis 未授权访问 加固 requirepass 绑定",
     "content": "Redis 默认无口令且绑定 127.0.0.1 时存在未授权访问风险。加固措施：1) 设置 requirepass 强口令；2) 绑定内网地址；3) 以低权限用户运行；4) 禁用危险命令 rename-command；5) 开启保护模式。",
     "source": "内置知识库"},
    {"title": "等级保护 2.0 三级测评概述", "category": "等保测评",
     "keywords": "等保 2.0 三级 GB/T22239 测评 通用要求",
     "content": "等保 2.0 三级安全要求包括安全物理环境、安全通信网络、安全区域边界、安全计算环境、安全管理中心、安全管理制度、安全管理机构、安全管理人员、安全建设管理、安全运维管理十大类。测评结论分为符合、部分符合、不符合、不适用。",
     "source": "内置知识库"},
    {"title": "Web 安全响应头配置规范", "category": "安全基线",
     "keywords": "HTTP 安全头 X-Frame-Options CSP HSTS X-Content-Type-Options",
     "content": "Web 应用应配置安全响应头：X-Frame-Options (DENY/SAMEORIGIN) 防点击劫持；Content-Security-Policy 防 XSS；Strict-Transport-Security (HSTS) 强制 HTTPS；X-Content-Type-Options: nosniff 防 MIME 嗅探；Referrer-Policy 限制 referrer 泄露。",
     "source": "内置知识库"},
    {"title": "Linux 口令策略基线", "category": "安全基线",
     "keywords": "Linux 口令策略 PASS_MIN_LEN 密码复杂度 账号锁定",
     "content": "Linux 口令策略基线：/etc/login.defs 中 PASS_MIN_LEN 不低于 8，密码复杂度要求包含大小写字母数字特殊字符；配置 pam_faillock 实现登录失败锁定；限制 root 远程登录；定期更换口令。",
     "source": "内置知识库"},
]

DEFAULT_POLICIES = [
    {"name": "快速网络扫描", "scan_type": "network", "engine": "builtin_port",
     "port_range": "top-100", "speed": "medium", "timeout": 300},
    {"name": "Web 应用检测", "scan_type": "web", "engine": "builtin_web",
     "port_range": "80,443", "speed": "medium", "timeout": 300},
    {"name": "Linux 基线检查", "scan_type": "host", "engine": "linux_baseline",
     "port_range": "22", "speed": "slow", "timeout": 600},
]


def seed():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # 1. 权限
        perm_map = {}
        for p in ALL_PERMISSIONS:
            perm = db.query(Permission).filter(Permission.code == p["code"]).first()
            if not perm:
                perm = Permission(name=p["name"], code=p["code"])
                db.add(perm)
                perm_map[p["code"]] = perm
            else:
                perm_map[p["code"]] = perm
        db.flush()

        # 2. 角色：管理员（全部权限）+ 安全审计员
        admin_role = db.query(Role).filter(Role.code == "admin").first()
        if not admin_role:
            admin_role = Role(name="系统管理员", code="admin", description="拥有全部权限")
            admin_role.permissions = list(perm_map.values())
            db.add(admin_role)
        auditor_role = db.query(Role).filter(Role.code == "auditor").first()
        if not auditor_role:
            auditor_role = Role(name="安全审计员", code="auditor", description="查看与测评权限")
            auditor_role.permissions = [
                perm_map["dashboard:view"], perm_map["asset:view"],
                perm_map["vuln:view"], perm_map["compliance:evaluate"],
                perm_map["compliance:evidence"], perm_map["ai:analyze"],
                perm_map["report:download"], perm_map["system:audit"],
            ]
            db.add(auditor_role)
        db.flush()

        # 3. 管理员账号
        admin = db.query(User).filter(User.username == "admin").first()
        if not admin:
            admin = User(
                username="admin",
                password_hash=hash_password("admin123"),
                real_name="系统管理员",
                role_id=admin_role.id,
                status="active",
            )
            db.add(admin)

        # 4. 默认扫描策略
        for p in DEFAULT_POLICIES:
            exists = db.query(ScanPolicy).filter(ScanPolicy.name == p["name"]).first()
            if not exists:
                db.add(ScanPolicy(**p))

        # 5. 扫描引擎
        db.commit()
        sync_engines()

        # 6. 合规模板（通用 + 云计算/移动互联/物联网/工控扩展要求）
        seed_all_templates(db)

        # 6.1 CVE 知识库内置示例（生产可改接 NVD 全量同步）
        from backend.scripts.seed_cve import seed_cve
        seed_cve()

        # 7. 知识库
        for doc in KNOWLEDGE_DOCS:
            exists = db.query(KnowledgeDocument).filter(KnowledgeDocument.title == doc["title"]).first()
            if not exists:
                db.add(KnowledgeDocument(**doc))

        # 8. AI 模型占位配置（默认内置规则引擎，无需 API Key）
        if not db.query(AiModel).first():
            db.add(AiModel(
                name="内置规则引擎", model_type="rule_engine",
                model_name="rule_engine", enabled=True, is_default=True,
            ))

        db.commit()
        print("初始化完成：")
        print(f"  管理员账号: admin / admin123")
        print(f"  权限数量: {len(ALL_PERMISSIONS)}")
        print(f"  角色: {admin_role.name} / {auditor_role.name}")
        print(f"  合规模板: 等保2.0三级通用要求")
        print(f"  知识文档: {len(KNOWLEDGE_DOCS)} 篇")
    finally:
        db.close()


if __name__ == "__main__":
    seed()
