"""P2 新增模型：部门、系统参数、风险接受审批。"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text

from ..core.database import Base


class Department(Base):
    __tablename__ = "sys_department"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False, unique=True)
    description = Column(String(255))
    created_at = Column(DateTime, default=datetime.now)


class SysConfig(Base):
    __tablename__ = "sys_config"

    id = Column(Integer, primary_key=True)
    config_key = Column(String(100), nullable=False, unique=True)
    config_value = Column(Text)
    description = Column(String(255))
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptance"

    id = Column(Integer, primary_key=True)
    vuln_id = Column(Integer, nullable=False)
    reason = Column(Text)  # 接受理由
    justification = Column(Text)  # 审批意见
    status = Column(String(20), default="pending")  # pending / approved / rejected
    requested_by = Column(Integer)
    requested_by_name = Column(String(100))
    approved_by = Column(Integer)
    approved_by_name = Column(String(100))
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)
