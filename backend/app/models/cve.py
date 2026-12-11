"""CVE 知识库模型：CVE 主表、CPE 受影响范围、同步断点。"""

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, Column, DateTime, Integer, Numeric, String, Text

from ..core.database import Base


class Cve(Base):
    __tablename__ = "cve"

    id = Column(Integer, primary_key=True)
    cve_id = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(500))
    description = Column(Text)
    published_at = Column(DateTime)
    modified_at = Column(DateTime)
    cvss_v3_score = Column(Numeric(4, 1))
    cvss_v3_vector = Column(String(200))
    severity = Column(String(20), index=True)
    cwe_ids = Column(String(500))
    refs = Column(Text)  # JSON 数组
    source = Column(String(32), default="nvd")
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class CveCpe(Base):
    """CVE 受影响组件范围（只存纳管组件子集，避免全量 CPE 撑爆库）。"""

    __tablename__ = "cve_cpe"

    id = Column(BigInteger, primary_key=True)
    cve_id = Column(String(32), nullable=False, index=True)
    vendor = Column(String(200), index=True)
    product = Column(String(200), index=True)
    version_start = Column(String(100))
    version_end = Column(String(100))
    version_start_incl = Column(Boolean, default=True)
    version_end_incl = Column(Boolean, default=True)


class CveSyncState(Base):
    __tablename__ = "cve_sync_state"

    id = Column(Integer, primary_key=True)
    source = Column(String(32), unique=True)
    last_sync_at = Column(DateTime)
    last_modified = Column(DateTime)
    total_count = Column(Integer, default=0)


class CveSource(Base):
    """可配置的 CVE 同步源（NVD 官方 / 国内镜像 / 企业漏洞库接口）。"""

    __tablename__ = "cve_source"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    # nvd=兼容 NVD 2.0 接口；json=通用 JSON 列表接口
    source_type = Column(String(20), default="nvd")
    base_url = Column(String(500), nullable=False)
    api_key = Column(String(300))
    api_key_header = Column(String(50), default="apiKey")
    headers = Column(Text)  # 额外请求头 JSON
    # 通用 JSON 分页/增量参数名，留空使用默认值
    page_param = Column(String(50), default="page")
    size_param = Column(String(50), default="page_size")
    page_size = Column(Integer, default=2000)
    since_param = Column(String(50))  # 增量起始时间参数名，如 modified_since
    items_path = Column(String(200))  # 结果数组在 JSON 中的路径，如 data.list
    total_path = Column(String(200))  # 总数字段路径，如 data.total
    enabled = Column(Boolean, default=True)
    is_default = Column(Boolean, default=False)
    description = Column(String(255))
    last_sync_at = Column(DateTime)
    last_modified = Column(DateTime)
    total_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.now)
