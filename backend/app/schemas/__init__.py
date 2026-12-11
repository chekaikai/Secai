from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


# ---------- auth ----------
class LoginRequest(BaseModel):
    username: str
    password: str


# ---------- asset ----------
class AssetCreate(BaseModel):
    asset_type: str
    name: Optional[str] = None
    ip_address: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    os_info: Optional[str] = None
    description: Optional[str] = None
    owner: Optional[str] = None
    department: Optional[str] = None
    importance: str = "medium"
    authorized: bool = False
    login_user: Optional[str] = None
    login_password: Optional[str] = None  # 明文入参，入库前加密
    login_type: Optional[str] = None  # ssh / rdp / database / web / other


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    ip_address: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    os_info: Optional[str] = None
    description: Optional[str] = None
    owner: Optional[str] = None
    department: Optional[str] = None
    importance: Optional[str] = None
    authorized: Optional[bool] = None
    status: Optional[str] = None
    login_user: Optional[str] = None
    login_password: Optional[str] = None
    login_type: Optional[str] = None


class AssetImportRequest(BaseModel):
    targets: List[str] = Field(..., description="IP/域名/URL 列表，逐行或逗号分隔")
    owner: Optional[str] = None
    department: Optional[str] = None
    authorized: bool = True
    importance: str = "medium"


# ---------- scan ----------
class ScanPolicyCreate(BaseModel):
    name: str
    scan_type: str
    engine: str
    port_range: str = "top-100"
    speed: str = "medium"
    timeout: int = 300
    extra_config: dict = {}


class ScanTaskCreate(BaseModel):
    name: str
    scan_type: str = "network"
    engine: str = "builtin_port"
    priority: int = 5  # 1 最高，10 最低
    policy_id: Optional[int] = None
    asset_ids: List[int] = Field(default_factory=list, description="资产 id 列表")
    targets: List[str] = Field(default_factory=list, description="直接目标字符串")
    task_mode: str = "manual"
    schedule: Optional[str] = None  # cron，如 "0 2 * * *"
    port_range: Optional[str] = None


class ScanStartRequest(BaseModel):
    pass


# ---------- vulnerability ----------
class VulnUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    false_positive: Optional[bool] = None
    solution: Optional[str] = None


class CloseRequest(BaseModel):
    remark: Optional[str] = None


class VerifyRequest(BaseModel):
    """复测：可选择针对该漏洞重新发起扫描任务。"""
    scan_task_id: Optional[int] = None
    remark: Optional[str] = None


class RemediationCreate(BaseModel):
    assignee_id: Optional[int] = None
    assignee_name: Optional[str] = None
    solution: Optional[str] = None
    deadline: Optional[datetime] = None


class RemediationUpdate(BaseModel):
    status: Optional[str] = None
    remark: Optional[str] = None


# ---------- compliance ----------
class ComplianceProjectCreate(BaseModel):
    name: str
    standard: str = "GB/T 22239-2019"
    level: str = "三级"
    category: Optional[str] = "综合测评"
    description: Optional[str] = None
    template_id: Optional[int] = None
    asset_ids: List[int] = Field(default_factory=list)


class ComplianceProjectUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None


class ControlUpdate(BaseModel):
    status: str  # 符合/部分符合/不符合/不适用
    result_detail: Optional[str] = None
    risk_level: Optional[str] = None
    remark: Optional[str] = None


# ---------- report ----------
class ReportCreate(BaseModel):
    report_type: str  # vuln_scan / compliance_check / high_risk / baseline / compliance_gap
    name: Optional[str] = None
    scan_task_id: Optional[int] = None
    compliance_project_id: Optional[int] = None


# ---------- system ----------
class UserCreate(BaseModel):
    username: str
    password: str
    real_name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role_id: Optional[int] = None


class UserUpdate(BaseModel):
    real_name: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    role_id: Optional[int] = None
    status: Optional[str] = None


class RoleCreate(BaseModel):
    name: str
    code: str
    description: Optional[str] = None
    permission_codes: List[str] = Field(default_factory=list)


class AiModelCreate(BaseModel):
    name: str
    model_type: str = "openai_compatible"
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model_name: Optional[str] = None
    enabled: bool = False
    is_default: bool = False


class ChatRequest(BaseModel):
    question: str
    model_id: Optional[int] = None  # 指定使用的 AI 模型；空则用默认模型
