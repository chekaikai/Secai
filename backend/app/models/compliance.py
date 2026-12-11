from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from ..core.database import Base

COMPLIANCE_CATEGORIES = [
    "安全物理环境", "安全通信网络", "安全区域边界", "安全计算环境",
    "安全管理中心", "安全管理制度", "安全管理机构", "安全管理人员",
    "安全建设管理", "安全运维管理",
]
CONTROL_STATUSES = [
    "未检查", "检查中", "符合", "部分符合", "不符合", "不适用", "待人工确认",
]


class ComplianceProject(Base):
    __tablename__ = "compliance_project"

    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    standard = Column(String(50), default="GB/T 22239-2019")
    level = Column(String(20), default="三级")
    category = Column(String(50), default="综合测评")  # 测评分类：综合/技术类/管理类等
    description = Column(Text)
    status = Column(String(20), default="进行中")  # 进行中 / 已完成
    target_assets = Column(Text)  # JSON: 测评对象资产
    overall_score = Column(Float, default=0)
    progress = Column(Float, default=0)
    created_by = Column(Integer)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    controls = relationship(
        "ComplianceControl", back_populates="project", cascade="all, delete-orphan"
    )
    evidence = relationship("ComplianceEvidence", back_populates="project")


class ComplianceTemplate(Base):
    __tablename__ = "compliance_template"

    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    standard = Column(String(50), default="GB/T 22239-2019")
    level = Column(String(20), default="三级")
    category = Column(String(50))
    version = Column(String(20), default="1.0")
    description = Column(Text)
    created_at = Column(DateTime, default=datetime.now)


class ComplianceControl(Base):
    __tablename__ = "compliance_control"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("compliance_project.id"), nullable=True)
    template_id = Column(Integer, ForeignKey("compliance_template.id"))
    category = Column(String(50), nullable=False)
    control_code = Column(String(50), nullable=False)
    control_name = Column(String(200), nullable=False)
    requirement = Column(Text)
    check_type = Column(String(20), default="manual")  # auto / manual
    check_method = Column(Text)
    evidence_required = Column(Boolean, default=False)
    status = Column(String(20), default="未检查")
    result_detail = Column(Text)
    risk_level = Column(String(20), default="低")  # 高 / 中 / 低
    auto_result = Column(Text)  # JSON 自动检查输出
    evaluator_id = Column(Integer)
    evaluated_at = Column(DateTime)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    project = relationship("ComplianceProject", back_populates="controls")
    evidence = relationship("ComplianceEvidence", back_populates="control")


class ComplianceResult(Base):
    __tablename__ = "compliance_result"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("compliance_project.id"), nullable=False)
    control_id = Column(Integer, ForeignKey("compliance_control.id"))
    asset_id = Column(Integer)
    result = Column(String(20))
    score = Column(Float, default=0)
    remark = Column(Text)
    evaluator_id = Column(Integer)
    evaluated_at = Column(DateTime, default=datetime.now)


class ComplianceEvidence(Base):
    __tablename__ = "compliance_evidence"

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("compliance_project.id"), nullable=False)
    control_id = Column(Integer, ForeignKey("compliance_control.id"))
    file_name = Column(String(255))
    file_type = Column(String(50))
    minio_key = Column(String(500))
    minio_url = Column(String(500))
    size = Column(Integer)
    uploader_id = Column(Integer)
    uploaded_at = Column(DateTime, default=datetime.now)

    project = relationship("ComplianceProject", back_populates="evidence")
    control = relationship("ComplianceControl", back_populates="evidence")
