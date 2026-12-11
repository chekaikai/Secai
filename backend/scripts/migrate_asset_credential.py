"""一次性迁移：asset 表新增登录凭据字段（login_user / login_password / login_type）。"""

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO_ROOT, os.path.join(_REPO_ROOT, "compliance")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sqlalchemy import text

from backend.app.core.database import engine


def main():
    cols = {
        "login_user": "VARCHAR(100)",
        "login_password": "VARCHAR(255)",
        "login_type": "VARCHAR(20)",
    }
    with engine.connect() as conn:
        existing = {r[0] for r in conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name='asset'"))}
        for col, ddl in cols.items():
            if col not in existing:
                conn.execute(text(f"ALTER TABLE asset ADD COLUMN {col} {ddl}"))
                print(f"asset.{col} 已添加")
        conn.commit()
        print("迁移完成")


if __name__ == "__main__":
    main()
