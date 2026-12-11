from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text

from ..core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)
    username = Column(String(100))
    module = Column(String(50))
    action = Column(String(100))
    target_type = Column(String(50))
    target_id = Column(String(50))
    detail = Column(Text)
    ip_address = Column(String(50))
    result = Column(String(20), default="success")
    created_at = Column(DateTime, default=datetime.now)


class Report(Base):
    __tablename__ = "report"

    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    report_type = Column(String(50), nullable=False)  # vuln_scan / compliance_check
    scan_task_id = Column(Integer)
    compliance_project_id = Column(Integer)
    content_html = Column(Text)
    status = Column(String(20), default="generating")  # generating / done / failed
    error_msg = Column(Text)
    generated_by = Column(Integer)
    generated_at = Column(DateTime, default=datetime.now)
