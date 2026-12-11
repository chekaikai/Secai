"""一次性迁移：compliance_project 表新增测评分类字段（category）。"""

import os
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO_ROOT, os.path.join(_REPO_ROOT, "compliance")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from sqlalchemy import text

from backend.app.core.database import engine


def main():
    with engine.connect() as conn:
        existing = {r[0] for r in conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name='compliance_project'"))}
        if "category" not in existing:
            conn.execute(text(
                "ALTER TABLE compliance_project ADD COLUMN category VARCHAR(50) DEFAULT '综合测评'"))
            print("compliance_project.category 已添加")
        else:
            print("category 字段已存在，跳过")
        conn.commit()
        print("迁移完成")


if __name__ == "__main__":
    main()
