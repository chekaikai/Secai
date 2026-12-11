import json
from datetime import datetime


def model_to_dict(obj):
    """ORM 对象转 dict，datetime 转为 iso 字符串。"""
    if obj is None:
        return None
    cols = obj.__table__.columns.keys()
    d = {}
    for c in cols:
        v = getattr(obj, c)
        if isinstance(v, datetime):
            d[c] = v.strftime("%Y-%m-%d %H:%M:%S")
        elif isinstance(v, bool):
            d[c] = v
        elif v is None:
            d[c] = None
        else:
            d[c] = v
    return d


def dump_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


def load_json(s) -> dict:
    if not s:
        return {}
    try:
        return json.loads(s)
    except Exception:
        return {}
