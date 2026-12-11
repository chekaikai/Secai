"""CVE 知识库迁移：创建 cve / cve_cpe / cve_sync_state 三张表（幂等）。

用法：python backend/scripts/migrate_cve.py
"""

import os
import sys

sys.path[:0] = [os.path.join(os.path.dirname(__file__), "..", ".."),
                os.path.join(os.path.dirname(__file__), "..", "..", "compliance")]

from sqlalchemy import text

from backend.app.core.database import engine

DDL = """
CREATE TABLE IF NOT EXISTS cve (
    id SERIAL PRIMARY KEY,
    cve_id VARCHAR(32) NOT NULL UNIQUE,
    title VARCHAR(500),
    description TEXT,
    published_at TIMESTAMP,
    modified_at TIMESTAMP,
    cvss_v3_score NUMERIC(4,1),
    cvss_v3_vector VARCHAR(200),
    severity VARCHAR(20),
    cwe_ids VARCHAR(500),
    refs TEXT,
    source VARCHAR(32) DEFAULT 'nvd',
    updated_at TIMESTAMP DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cve_severity ON cve(severity);
CREATE INDEX IF NOT EXISTS idx_cve_published ON cve(published_at DESC);

CREATE TABLE IF NOT EXISTS cve_cpe (
    id BIGSERIAL PRIMARY KEY,
    cve_id VARCHAR(32) NOT NULL,
    vendor VARCHAR(200),
    product VARCHAR(200),
    version_start VARCHAR(100),
    version_end VARCHAR(100),
    version_start_incl BOOLEAN DEFAULT TRUE,
    version_end_incl BOOLEAN DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS idx_cve_cpe_cve ON cve_cpe(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_cpe_product ON cve_cpe(vendor, product);

CREATE TABLE IF NOT EXISTS cve_sync_state (
    id SERIAL PRIMARY KEY,
    source VARCHAR(32) UNIQUE,
    last_sync_at TIMESTAMP,
    last_modified TIMESTAMP,
    total_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cve_source (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    source_type VARCHAR(20) DEFAULT 'nvd',
    base_url VARCHAR(500) NOT NULL,
    api_key VARCHAR(300),
    api_key_header VARCHAR(50) DEFAULT 'apiKey',
    headers TEXT,
    page_param VARCHAR(50) DEFAULT 'page',
    size_param VARCHAR(50) DEFAULT 'page_size',
    page_size INTEGER DEFAULT 2000,
    since_param VARCHAR(50),
    items_path VARCHAR(200),
    total_path VARCHAR(200),
    enabled BOOLEAN DEFAULT TRUE,
    is_default BOOLEAN DEFAULT FALSE,
    description VARCHAR(255),
    last_sync_at TIMESTAMP,
    last_modified TIMESTAMP,
    total_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT NOW()
);
"""

# 默认同步源：NVD 官方；另留一个国内源占位（默认停用，填写地址后启用）
DEFAULT_SOURCES = [
    {
        "name": "NVD 官方",
        "source_type": "nvd",
        "base_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "enabled": True,
        "is_default": True,
        "description": "美国 NVD 官方接口，兼容 NVD 2.0 格式的镜像也可填这里",
    },
    {
        "name": "国内镜像 / 企业漏洞库",
        "source_type": "json",
        "base_url": "",
        "enabled": False,
        "is_default": False,
        "page_param": "page",
        "size_param": "page_size",
        "since_param": "modified_since",
        "items_path": "data.list",
        "total_path": "data.total",
        "description": "填写国内 CVE 接口地址后启用；支持通用 JSON 列表格式",
    },
]


def migrate():
    with engine.begin() as conn:
        for stmt in [s.strip() for s in DDL.split(";") if s.strip()]:
            conn.execute(text(stmt))
    _seed_sources()
    print("CVE 知识库迁移完成（cve / cve_cpe / cve_sync_state / cve_source）")


def _seed_sources():
    from backend.app.core.database import SessionLocal
    from backend.app.models.cve import CveSource

    db = SessionLocal()
    try:
        if db.query(CveSource).count() == 0:
            for item in DEFAULT_SOURCES:
                db.add(CveSource(**item))
            db.commit()
            print(f"已初始化 {len(DEFAULT_SOURCES)} 个 CVE 同步源")
    finally:
        db.close()


if __name__ == "__main__":
    migrate()
