"""P2 数据库迁移：新增 sys_department/sys_config/risk_acceptance 表，scan_task 增加 priority 列。

用法：python backend/scripts/migrate_p2.py
幂等：列/表已存在则跳过。
"""

import sys
import os

sys.path[:0] = [os.path.join(os.path.dirname(__file__), "..", ".."),
                os.path.join(os.path.dirname(__file__), "..", "..", "compliance")]

from sqlalchemy import text

from backend.app.core.database import engine, SessionLocal

# 新表由 create_all 自动创建，但为兼容旧库在此显式执行
TABLES = """
CREATE TABLE IF NOT EXISTS sys_department (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    description VARCHAR(255),
    created_at TIMESTAMP DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS sys_config (
    id SERIAL PRIMARY KEY,
    config_key VARCHAR(100) NOT NULL UNIQUE,
    config_value TEXT,
    description VARCHAR(255),
    updated_at TIMESTAMP DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS risk_acceptance (
    id SERIAL PRIMARY KEY,
    vuln_id INTEGER NOT NULL,
    reason TEXT,
    justification TEXT,
    status VARCHAR(20) DEFAULT 'pending',
    requested_by INTEGER,
    requested_by_name VARCHAR(100),
    approved_by INTEGER,
    approved_by_name VARCHAR(100),
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
);
"""


def column_exists(table: str, column: str) -> bool:
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name=:t AND column_name=:c"
        ), {"t": table, "c": column}).fetchall()
        return len(rows) > 0


def migrate():
    with engine.begin() as conn:
        conn.execute(text(TABLES))
    if not column_exists("scan_task", "priority"):
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE scan_task ADD COLUMN priority INTEGER DEFAULT 5"))
        print("已为 scan_task 增加 priority 列")
    else:
        print("scan_task.priority 列已存在")
    print("P2 迁移完成")


if __name__ == "__main__":
    migrate()
