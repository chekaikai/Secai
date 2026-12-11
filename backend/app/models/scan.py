from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from ..core.database import Base


class ScanEngine(Base):
    __tablename__ = "scan_engine"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    engine_type = Column(String(50), nullable=False)  # builtin_port / nmap / nuclei / trivy / ...
    version = Column(String(100))
    detected = Column(Boolean, default=False)
    enabled = Column(Boolean, default=True)
    last_detected_at = Column(DateTime)


class ScanPolicy(Base):
    __tablename__ = "scan_policy"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    scan_type = Column(String(50), nullable=False)  # network / web / image / host
    engine = Column(String(50), nullable=False)
    port_range = Column(String(255), default="top-100")
    speed = Column(String(20), default="medium")
    timeout = Column(Integer, default=300)
    extra_config = Column(Text)  # JSON
    created_at = Column(DateTime, default=datetime.now)


class ScanTask(Base):
    __tablename__ = "scan_task"

    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    scan_type = Column(String(50), nullable=False)
    task_mode = Column(String(20), default="manual")  # manual / scheduled
    engine = Column(String(50), nullable=False)
    priority = Column(Integer, default=5)  # 1 最高，10 最低；Celery worker 按优先级消费
    policy_id = Column(Integer, ForeignKey("scan_policy.id"))
    targets = Column(Text)  # JSON: 资产 id 列表或直接目标字符串列表
    schedule = Column(String(100))  # cron 表达式
    status = Column(String(20), default="pending")
    # pending / queued / running / success / failed / stopped
    progress = Column(Integer, default=0)
    result_summary = Column(Text)  # JSON
    started_at = Column(DateTime)
    finished_at = Column(DateTime)
    error_msg = Column(Text)
    created_by = Column(Integer, ForeignKey("sys_user.id"))
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    results = relationship("ScanResult", back_populates="task")


class ScanResult(Base):
    __tablename__ = "scan_result"

    id = Column(Integer, primary_key=True)
    scan_task_id = Column(Integer, ForeignKey("scan_task.id"), nullable=False)
    asset_id = Column(Integer, ForeignKey("asset.id"))
    engine = Column(String(50))
    engine_actual = Column(String(50))
    target = Column(String(255))
    result_type = Column(String(50))
    raw_output = Column(Text)
    normalized = Column(Text)  # JSON
    created_at = Column(DateTime, default=datetime.now)

    task = relationship("ScanTask", back_populates="results")
