import os
import sys

# 将 monorepo 根目录加入 sys.path，以便在 Celery worker 中导入 scanner 包
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
_SCANNER_DIR = os.path.join(_REPO_ROOT, "scanner")
for _p in (_SCANNER_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)
