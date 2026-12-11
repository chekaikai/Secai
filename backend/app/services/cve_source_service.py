"""可配置 CVE 同步源引擎：支持 NVD 兼容接口与通用 JSON 列表接口。

source_type:
- nvd : 兼容 NVD 2.0（lastModStartDate/lastModEndDate + startIndex/resultsPerPage）
- json: 通用 JSON 列表（page/page_size + modified_since，字段路径可配）
"""

import json
import logging
import time
from datetime import datetime, timedelta

import httpx
from sqlalchemy.orm import Session

from ..models.cve import Cve, CveCpe, CveSource
from .cve_sync_service import _parse_dt, _severity_from_score, upsert_cves

logger = logging.getLogger("cve_source")

MAX_PAGES = 1000


def _dig(obj, path):
    """按 a.b.c 取嵌套字段。"""
    if not path:
        return None
    cur = obj
    for key in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list) and key.isdigit():
            cur = cur[int(key)]
        else:
            return None
        if cur is None:
            return None
    return cur


def _headers(source: CveSource) -> dict:
    headers = {"Accept": "application/json"}
    if source.headers:
        try:
            headers.update(json.loads(source.headers))
        except (ValueError, TypeError):
            pass
    if source.api_key:
        headers[source.api_key_header or "apiKey"] = source.api_key
    return headers


def _fmt_nvd(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _fmt_simple(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _norm_simple(item: dict, source_name: str) -> dict:
    """通用 JSON 条目标准化，兼容常见字段命名。"""
    cve_id = (item.get("cve_id") or item.get("cve") or item.get("id")
              or item.get("cveId") or item.get("name"))
    if not cve_id:
        return {}
    score = item.get("cvss_v3_score") or item.get("cvss") or item.get("score")
    severity = (item.get("severity") or item.get("level")
                or _severity_from_score(score))
    refs = item.get("refs") or item.get("references") or []
    if isinstance(refs, str):
        try:
            refs = json.loads(refs)
        except ValueError:
            refs = [refs]
    cwe = item.get("cwe_ids") or item.get("cwe") or ""
    if isinstance(cwe, list):
        cwe = ",".join(str(x) for x in cwe)
    return {
        "cve_id": str(cve_id),
        "title": item.get("title") or item.get("name")
                 or (item.get("description") or "")[:200] or str(cve_id),
        "description": item.get("description") or "",
        "published_at": _parse_dt(item.get("published_at") or item.get("published")),
        "modified_at": _parse_dt(item.get("modified_at") or item.get("modified")
                                 or item.get("updated_at")),
        "cvss_v3_score": score,
        "cvss_v3_vector": item.get("cvss_v3_vector") or item.get("vector"),
        "severity": str(severity).lower(),
        "cwe_ids": cwe[:500],
        "refs": json.dumps(refs[:20], ensure_ascii=False),
        "source": source_name[:32],
    }


def _extract_items(payload, source: CveSource):
    """返回 (items, total)。"""
    if isinstance(payload, list):
        return payload, len(payload)
    if source.source_type == "nvd":
        return payload.get("vulnerabilities") or [], payload.get("totalResults", 0)
    # 通用 JSON：优先配置路径，其次自动探测常见结构
    for path in [source.items_path, "data.list", "data.items", "data.records",
                 "list", "items", "records", "results"]:
        val = _dig(payload, path) if path else None
        if isinstance(val, list):
            total = _dig(payload, source.total_path) if source.total_path else None
            if total is None:
                total = _dig(payload, "data.total") or _dig(payload, "total") or len(val)
            return val, total
    return [], 0


def _build_params(source: CveSource, mode: str, page_index: int,
                  start: datetime, end: datetime) -> dict:
    size = source.page_size or 2000
    if source.source_type == "nvd":
        params = {"startIndex": page_index * size, "resultsPerPage": size}
        if start and end:
            params["lastModStartDate"] = _fmt_nvd(start)
            params["lastModEndDate"] = _fmt_nvd(end)
        return params
    params = {
        source.page_param or "page": page_index + 1,
        source.size_param or "page_size": size,
    }
    if mode == "delta" and source.since_param and start:
        params[source.since_param] = _fmt_simple(start)
    return params


def _fetch(source: CveSource, params: dict) -> dict:
    with httpx.Client(timeout=60) as client:
        resp = client.get(source.base_url, params=params, headers=_headers(source))
        resp.raise_for_status()
        return resp.json()


def _api_error(payload) -> str:
    """识别通用 JSON 接口的业务错误（success=false / code 非成功值）。"""
    if not isinstance(payload, dict):
        return ""
    if payload.get("success") is False or payload.get("ok") is False:
        msg = payload.get("message") or payload.get("msg") or payload.get("detail")
        return str(msg) if msg else "接口返回失败"
    code = payload.get("code")
    if isinstance(code, int) and code not in (0, 200):
        msg = payload.get("message") or payload.get("msg")
        return f"{msg}（code={code}）" if msg else f"接口返回错误 code={code}"
    return ""


def test_source(source: CveSource) -> dict:
    """连通性测试：只取 1 条。"""
    if not source.base_url:
        return {"ok": False, "message": "未配置同步地址"}
    params = _build_params(source, "full", 0, None, None)
    size_key = "resultsPerPage" if source.source_type == "nvd" else (
        source.size_param or "page_size")
    params[size_key] = 1
    params["startIndex"] = 0
    payload = _fetch(source, params)
    err = _api_error(payload)
    if err:
        return {"ok": False, "message": f"接口返回错误：{err}"}
    items, total = _extract_items(payload, source)
    sample = ""
    if items:
        first = items[0]
        sample = (first.get("cve", {}).get("id") if isinstance(first, dict)
                  and "cve" in first else
                  (first.get("cve_id") or first.get("cve") or first.get("id") or ""))
    return {"ok": True, "message": f"连接成功，total={total}", "total": total,
            "sample": sample}


def sync_source(db: Session, source: CveSource, mode: str = "delta",
                days: int = 7, start_year: int = 2015) -> dict:
    """按源同步。mode=delta 增量，full 全量。"""
    if not source.base_url:
        raise ValueError("同步源未配置地址")

    now = datetime.utcnow()
    windows = []
    if mode == "delta":
        start = now - timedelta(days=days)
        if source.last_modified and source.last_modified > start:
            start = source.last_modified - timedelta(minutes=10)
        windows.append((start, now))
    else:
        # 全量：NVD 按 120 天分窗；通用 JSON 直接从头翻页
        if source.source_type == "nvd":
            cursor = datetime(start_year, 1, 1)
            while cursor < now:
                end = min(cursor + timedelta(days=120), now)
                windows.append((cursor, end))
                cursor = end
        else:
            windows.append((None, None))

    interval = 0.6 if (source.source_type != "nvd" or source.api_key) else 6.0
    saved = 0
    for (w_start, w_end) in windows:
        page_index = 0
        while page_index < MAX_PAGES:
            params = _build_params(source, mode, page_index, w_start, w_end)
            payload = _fetch(source, params)
            err = _api_error(payload)
            if err:
                raise RuntimeError(f"同步源返回错误：{err}")
            items, total = _extract_items(payload, source)
            if not items:
                break
            saved += _store_items(db, items, source)
            page_index += 1
            if total and page_index * (source.page_size or 2000) >= total:
                break
            if len(items) < (source.page_size or 2000):
                break
            time.sleep(interval)

    source.last_sync_at = datetime.now()
    source.last_modified = now
    source.total_count = db.query(Cve).count()
    db.commit()
    return {"source": source.name, "mode": mode, "saved": saved,
            "total": source.total_count}


def _store_items(db: Session, items: list, source: CveSource) -> int:
    """NVD 结构走通用 upsert；通用 JSON 逐条标准化后入库。"""
    if source.source_type == "nvd":
        return upsert_cves(db, items)

    count = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        if "cve" in item:  # 镜像返回 NVD 结构
            count += upsert_cves(db, [item])
            continue
        data = _norm_simple(item, source.name)
        if not data:
            continue
        existing = db.query(Cve).filter(Cve.cve_id == data["cve_id"]).first()
        if existing:
            for k, v in data.items():
                setattr(existing, k, v)
        else:
            db.add(Cve(**data))
        cpes = item.get("cpes") or item.get("affected") or []
        if isinstance(cpes, list) and cpes:
            db.query(CveCpe).filter(CveCpe.cve_id == data["cve_id"]).delete()
            for c in cpes:
                if not isinstance(c, dict):
                    continue
                db.add(CveCpe(
                    cve_id=data["cve_id"],
                    vendor=c.get("vendor"),
                    product=c.get("product"),
                    version_start=c.get("version_start"),
                    version_end=c.get("version_end"),
                ))
        count += 1
        if count % 200 == 0:
            db.commit()
    db.commit()
    return count
