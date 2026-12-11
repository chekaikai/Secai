"""CVE 数据同步服务：支持 NVD API 增量/全量拉取，以及离线数据包导入。

设计要点：
- 幂等 upsert（按 cve_id），失败可重跑
- 记录 cve_sync_state.last_modified，支持增量断点续传
- 无 API Key 时严格限速（NVD 限制 5 次/30 秒），可通过环境变量配置
"""

import gzip
import json
import logging
import os
import time
from datetime import datetime, timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..models.cve import Cve, CveCpe, CveSyncState

logger = logging.getLogger("cve_sync")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()
PAGE_SIZE = 2000
# 无 Key：5 次/30 秒 → 间隔 6s；有 Key：50 次/30 秒 → 间隔 0.6s
REQUEST_INTERVAL = 0.6 if NVD_API_KEY else 6.0
MAX_WINDOW_DAYS = 120


def _severity_from_score(score) -> str:
    if score is None:
        return "medium"
    score = float(score)
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _parse_cpe_criteria(criteria: str):
    """cpe:2.3:a:openssh:openssh:*:*:*:*:*:*:*:* → (vendor, product)。"""
    parts = (criteria or "").split(":")
    if len(parts) < 5:
        return None, None
    vendor, product = parts[3], parts[4]
    if vendor in ("*", "-"):
        vendor = None
    if product in ("*", "-"):
        product = None
    return vendor, product


def _pick_metric(metrics: dict):
    """优先 CVSS v3.1，其次 v3.0，最后 v2。"""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if not items:
            continue
        data = items[0].get("cvssData") or {}
        score = data.get("baseScore")
        vector = data.get("vectorString")
        severity = (data.get("baseSeverity")
                    or items[0].get("baseSeverity")
                    or _severity_from_score(score))
        return score, vector, str(severity).lower()
    return None, None, None


def parse_nvd_item(item: dict) -> dict:
    """把 NVD 2.0 单条漏洞转为入库字段。"""
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return {}
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    if not desc and cve.get("descriptions"):
        desc = cve["descriptions"][0].get("value", "")

    score, vector, severity = _pick_metric(cve.get("metrics") or {})

    cwe_ids = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            if d.get("value", "").startswith("CWE-"):
                cwe_ids.append(d["value"])

    refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")]

    return {
        "cve_id": cve_id,
        "title": (desc[:200] if desc else cve_id),
        "description": desc,
        "published_at": _parse_dt(cve.get("published")),
        "modified_at": _parse_dt(cve.get("lastModified")),
        "cvss_v3_score": score,
        "cvss_v3_vector": vector,
        "severity": severity or _severity_from_score(score),
        "cwe_ids": ",".join(sorted(set(cwe_ids)))[:500],
        "refs": json.dumps(refs[:20], ensure_ascii=False),
        "source": "nvd",
    }


def parse_nvd_cpes(item: dict) -> list:
    """从 configurations 提取受影响组件范围。"""
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    rows, seen = [], set()
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable", True):
                    continue
                vendor, product = _parse_cpe_criteria(m.get("criteria", ""))
                if not product:
                    continue
                row = (
                    cve_id, vendor, product,
                    m.get("versionStartIncluding") or m.get("versionStartExcluding"),
                    m.get("versionEndIncluding") or m.get("versionEndExcluding"),
                    not bool(m.get("versionStartExcluding")),
                    not bool(m.get("versionEndExcluding")),
                )
                if row in seen:
                    continue
                seen.add(row)
                rows.append(row)
    return rows


def _parse_dt(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def upsert_cves(db: Session, items: list) -> int:
    """批量 upsert CVE 主表 + CPE 子表，返回写入条数。"""
    count = 0
    for item in items:
        data = parse_nvd_item(item)
        if not data:
            continue
        existing = db.query(Cve).filter(Cve.cve_id == data["cve_id"]).first()
        if existing:
            for k, v in data.items():
                setattr(existing, k, v)
        else:
            db.add(Cve(**data))
        # CPE：先删后插，保证与最新数据一致
        cpe_rows = parse_nvd_cpes(item)
        if cpe_rows:
            db.execute(text("DELETE FROM cve_cpe WHERE cve_id = :cid"),
                       {"cid": data["cve_id"]})
            db.execute(text(
                "INSERT INTO cve_cpe (cve_id, vendor, product, version_start, "
                "version_end, version_start_incl, version_end_incl) VALUES "
                "(:cid, :v, :p, :vs, :ve, :vsi, :vei)"
            ), [{"cid": r[0], "v": r[1], "p": r[2], "vs": r[3],
                 "ve": r[4], "vsi": r[5], "vei": r[6]} for r in cpe_rows])
        count += 1
        if count % 200 == 0:
            db.commit()
    db.commit()
    return count


def _fetch_page(start_index: int, params: dict) -> dict:
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    with httpx.Client(timeout=60) as client:
        resp = client.get(NVD_API, params={**params, "startIndex": start_index,
                                           "resultsPerPage": PAGE_SIZE},
                          headers=headers)
        resp.raise_for_status()
        return resp.json()


def sync_window(db: Session, start: datetime, end: datetime) -> int:
    """同步某个时间窗口（modified 时间）内的 CVE。"""
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
    }
    total_saved = 0
    start_index = 0
    while True:
        data = _fetch_page(start_index, params)
        items = data.get("vulnerabilities") or []
        total_saved += upsert_cves(db, items)
        total_results = data.get("totalResults", 0)
        start_index += PAGE_SIZE
        logger.info("窗口 %s~%s 已处理 %s/%s",
                    start.date(), end.date(), start_index, total_results)
        if start_index >= total_results:
            break
        time.sleep(REQUEST_INTERVAL)
    return total_saved


def sync_delta(db: Session, days: int = 7) -> dict:
    """增量同步：拉取最近 N 天的变更。"""
    state = db.query(CveSyncState).filter(CveSyncState.source == "nvd").first()
    end = datetime.utcnow()
    start = end - timedelta(days=days)
    if state and state.last_modified and state.last_modified > start:
        start = state.last_modified - timedelta(minutes=10)  # 重叠窗口防漏
    saved = sync_window(db, start, end)
    _update_state(db, end, saved)
    return {"mode": "delta", "saved": saved, "from": start.isoformat(),
            "to": end.isoformat()}


def sync_full(db: Session, start_year: int = 2015) -> dict:
    """全量校准：按 120 天窗口从起始年份拉到现在。"""
    end = datetime.utcnow()
    cursor = datetime(start_year, 1, 1)
    total = 0
    while cursor < end:
        window_end = min(cursor + timedelta(days=MAX_WINDOW_DAYS), end)
        total += sync_window(db, cursor, window_end)
        cursor = window_end
    _update_state(db, end, total)
    return {"mode": "full", "saved": total, "from_year": start_year}


def import_offline(db: Session, directory: str) -> dict:
    """离线导入：目录下所有 *.json / *.json.gz（NVD 2.0 格式或简化数组）。"""
    if not os.path.isdir(directory):
        return {"mode": "offline", "saved": 0,
                "error": f"目录不存在: {directory}"}
    total = 0
    files = 0
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if not (name.endswith(".json") or name.endswith(".json.gz")):
            continue
        files += 1
        try:
            if name.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8") as f:
                    payload = json.load(f)
            else:
                with open(path, encoding="utf-8") as f:
                    payload = json.load(f)
        except Exception as e:
            logger.warning("读取 %s 失败: %s", name, e)
            continue
        items = payload.get("vulnerabilities") if isinstance(payload, dict) else payload
        items = items or []
        normalized = []
        for it in items:
            if isinstance(it, dict) and "cve" in it:
                normalized.append(it)
            elif isinstance(it, dict) and it.get("cve_id"):
                # 简化格式：直接是入库字段
                normalized.append({"cve": {
                    "id": it["cve_id"],
                    "published": it.get("published_at"),
                    "lastModified": it.get("modified_at"),
                    "descriptions": [{"lang": "en",
                                      "value": it.get("description", "")}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {
                        "baseScore": it.get("cvss_v3_score"),
                        "vectorString": it.get("cvss_v3_vector"),
                        "baseSeverity": (it.get("severity") or "").upper(),
                    }}]},
                    "weaknesses": [{"description": [
                        {"value": c} for c in
                        (it.get("cwe_ids") or "").split(",") if c]}],
                    "references": [{"url": u} for u in
                                   json.loads(it.get("refs") or "[]")],
                }})
        total += upsert_cves(db, normalized)
    _update_state(db, datetime.utcnow(), total)
    return {"mode": "offline", "saved": total, "files": files}


def _update_state(db: Session, last_modified: datetime, saved: int):
    state = db.query(CveSyncState).filter(CveSyncState.source == "nvd").first()
    if not state:
        state = CveSyncState(source="nvd")
        db.add(state)
    state.last_sync_at = datetime.now()
    state.last_modified = last_modified
    state.total_count = db.query(Cve).count()
    db.commit()
