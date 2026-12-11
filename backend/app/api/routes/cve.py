"""CVE 知识库：检索、详情、统计与同步入口。"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...models.cve import Cve, CveCpe, CveSource, CveSyncState
from ...models.user import User
from ...security.rbac import require_perm
from ...services.audit_service import record_audit

router = APIRouter(prefix="/cve", tags=["CVE 知识库"])

LIST_FIELDS = ("cve_id", "title", "severity", "cvss_v3_score", "published_at",
               "modified_at", "cwe_ids", "source")


def _brief(c: Cve) -> dict:
    return {
        "cve_id": c.cve_id,
        "title": c.title,
        "severity": c.severity,
        "cvss_v3_score": float(c.cvss_v3_score) if c.cvss_v3_score is not None else None,
        "published_at": c.published_at.strftime("%Y-%m-%d") if c.published_at else None,
        "modified_at": c.modified_at.strftime("%Y-%m-%d") if c.modified_at else None,
        "cwe_ids": c.cwe_ids,
        "source": c.source,
    }


@router.get("")
def list_cve_api(
    page: int = 1,
    page_size: int = 20,
    keyword: str = None,
    severity: str = None,
    year: int = None,
    has_cpe: bool = False,
    sort: str = Query("published", description="published / cvss"),
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:view")),
):
    query = db.query(Cve)
    if keyword:
        like = f"%{keyword.strip()}%"
        query = query.filter(or_(Cve.cve_id.like(like), Cve.title.like(like),
                                 Cve.description.like(like)))
    if severity:
        query = query.filter(Cve.severity == severity)
    if year:
        query = query.filter(func.extract("year", Cve.published_at) == year)
    if has_cpe:
        sub = db.query(CveCpe.cve_id).distinct()
        query = query.filter(Cve.cve_id.in_(sub))
    total = query.count()
    if sort == "cvss":
        query = query.order_by(Cve.cvss_v3_score.desc().nullslast(), Cve.cve_id.desc())
    else:
        query = query.order_by(Cve.published_at.desc().nullslast(), Cve.cve_id.desc())
    rows = query.offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_brief(c) for c in rows], "total": total}


@router.get("/stats")
def cve_stats_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:view")),
):
    total = db.query(Cve).count()
    by_sev = dict(db.query(Cve.severity, func.count(Cve.id))
                  .group_by(Cve.severity).all())
    year_rows = db.query(func.extract("year", Cve.published_at).label("y"),
                         func.count(Cve.id)) \
        .filter(Cve.published_at.isnot(None)) \
        .group_by("y").order_by(func.extract("year", Cve.published_at).desc()) \
        .limit(10).all()
    state = db.query(CveSyncState).filter(CveSyncState.source == "nvd").first()
    src_last = db.query(func.max(CveSource.last_sync_at)).scalar()
    candidates = [x for x in [state.last_sync_at if state else None, src_last] if x]
    last_sync = max(candidates) if candidates else None
    return {
        "total": total,
        "with_cpe": db.query(CveCpe.cve_id).distinct().count(),
        "by_severity": {k or "unknown": v for k, v in by_sev.items()},
        "by_year": [{"year": int(y), "count": c} for y, c in year_rows if y],
        "last_sync": last_sync.strftime("%Y-%m-%d %H:%M:%S") if last_sync else None,
        "source_count": db.query(CveSource).count(),
    }


@router.post("/sync")
def sync_cve_api(
    mode: str = Query("delta", description="delta / full / offline"),
    days: int = 7,
    start_year: int = 2015,
    directory: str = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    """触发 CVE 同步。优先使用默认同步源；未配置时走 NVD 官方逻辑。

    mode: delta=增量，full=全量校准，offline=导入离线数据包
    """
    from ...services.cve_source_service import sync_source
    from ...services.cve_sync_service import import_offline, sync_delta, sync_full

    default_src = db.query(CveSource).filter(
        CveSource.is_default.is_(True), CveSource.enabled.is_(True)).first()
    try:
        if default_src and default_src.base_url and mode in ("delta", "full"):
            result = sync_source(db, default_src, mode=mode, days=days,
                                 start_year=start_year)
        elif mode == "delta":
            result = sync_delta(db, days=days)
        elif mode == "full":
            result = sync_full(db, start_year=start_year)
        elif mode == "offline":
            if not directory:
                raise HTTPException(status_code=400, detail="offline 模式需提供 directory")
            result = import_offline(db, directory)
        else:
            raise HTTPException(status_code=400, detail="mode 仅支持 delta/full/offline")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"同步失败: {e}")
    record_audit(db, user, "cve", "同步 CVE 数据", "cve", None, str(result)[:200])
    return result


@router.get("/sources")
def list_sources_api(
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:view")),
):
    rows = db.query(CveSource).order_by(CveSource.is_default.desc(), CveSource.id).all()
    return [_source_dict(s) for s in rows]


@router.post("/sources")
def create_source_api(
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    name = (data.get("name") or "").strip()
    base_url = (data.get("base_url") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="名称不能为空")
    if not base_url:
        raise HTTPException(status_code=400, detail="同步地址不能为空")
    src = CveSource(**_pick_source_fields(data))
    if src.is_default:
        db.query(CveSource).update({CveSource.is_default: False})
    db.add(src)
    db.commit()
    db.refresh(src)
    record_audit(db, user, "cve", "新增 CVE 同步源", "cve_source", src.id, src.name)
    return _source_dict(src)


@router.put("/sources/{sid}")
def update_source_api(
    sid: int,
    data: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    src = db.query(CveSource).filter(CveSource.id == sid).first()
    if not src:
        raise HTTPException(status_code=404, detail="同步源不存在")
    fields = _pick_source_fields(data)
    if fields.get("is_default"):
        db.query(CveSource).filter(CveSource.id != sid) \
            .update({CveSource.is_default: False})
    for k, v in fields.items():
        setattr(src, k, v)
    db.commit()
    db.refresh(src)
    record_audit(db, user, "cve", "修改 CVE 同步源", "cve_source", src.id, src.name)
    return _source_dict(src)


@router.delete("/sources/{sid}")
def delete_source_api(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    src = db.query(CveSource).filter(CveSource.id == sid).first()
    if not src:
        raise HTTPException(status_code=404, detail="同步源不存在")
    if src.is_default:
        raise HTTPException(status_code=400, detail="默认同步源不可删除，请先切换默认源")
    db.delete(src)
    db.commit()
    record_audit(db, user, "cve", "删除 CVE 同步源", "cve_source", sid, src.name)
    return {"ok": True}


@router.post("/sources/{sid}/test")
def test_source_api(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...services.cve_source_service import test_source

    src = db.query(CveSource).filter(CveSource.id == sid).first()
    if not src:
        raise HTTPException(status_code=404, detail="同步源不存在")
    try:
        return test_source(src)
    except Exception as e:
        return {"ok": False, "message": f"连接失败: {e}"}


@router.post("/sources/{sid}/sync")
def sync_source_api(
    sid: int,
    mode: str = Query("delta", description="delta / full"),
    days: int = 7,
    start_year: int = 2015,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("system:admin")),
):
    from ...services.cve_source_service import sync_source

    src = db.query(CveSource).filter(CveSource.id == sid).first()
    if not src:
        raise HTTPException(status_code=404, detail="同步源不存在")
    if not src.enabled:
        raise HTTPException(status_code=400, detail="该同步源已停用")
    try:
        result = sync_source(db, src, mode=mode, days=days, start_year=start_year)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"同步失败: {e}")
    record_audit(db, user, "cve", f"CVE {mode} 同步", "cve_source", src.id,
                 f"{src.name} saved={result.get('saved')}")
    return result


def _source_dict(s: CveSource) -> dict:
    return {
        "id": s.id, "name": s.name, "source_type": s.source_type,
        "base_url": s.base_url, "api_key_header": s.api_key_header,
        "api_key_set": bool(s.api_key), "headers": s.headers,
        "page_param": s.page_param, "size_param": s.size_param,
        "page_size": s.page_size, "since_param": s.since_param,
        "items_path": s.items_path, "total_path": s.total_path,
        "enabled": s.enabled, "is_default": s.is_default,
        "description": s.description,
        "last_sync_at": s.last_sync_at.strftime("%Y-%m-%d %H:%M:%S") if s.last_sync_at else None,
        "total_count": s.total_count,
    }


SOURCE_FIELDS = ("name", "source_type", "base_url", "api_key", "api_key_header",
                 "headers", "page_param", "size_param", "page_size", "since_param",
                 "items_path", "total_path", "enabled", "is_default", "description")


def _pick_source_fields(data: dict) -> dict:
    fields = {k: data[k] for k in SOURCE_FIELDS if k in data}
    # 未填入新 Key 时保留原值（更新场景由调用方处理）
    if "api_key" in fields and not fields["api_key"]:
        fields.pop("api_key")
    return fields


@router.get("/{cve_id}")
def cve_detail_api(
    cve_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("vuln:view")),
):
    from ...models.asset import Asset
    from ...models.vulnerability import Vulnerability

    cve = db.query(Cve).filter(Cve.cve_id == cve_id).first()
    if not cve:
        raise HTTPException(status_code=404, detail="CVE 不存在")
    cpes = db.query(CveCpe).filter(CveCpe.cve_id == cve_id).limit(200).all()
    vulns = db.query(Vulnerability).filter(Vulnerability.cve_id == cve_id).limit(200).all()
    asset_ids = {v.asset_id for v in vulns if v.asset_id}
    assets = {a.id: a.name for a in db.query(Asset).filter(Asset.id.in_(asset_ids)).all()} \
        if asset_ids else {}
    return {
        "cve_id": cve.cve_id,
        "title": cve.title,
        "description": cve.description,
        "severity": cve.severity,
        "cvss_v3_score": float(cve.cvss_v3_score) if cve.cvss_v3_score is not None else None,
        "cvss_v3_vector": cve.cvss_v3_vector,
        "cwe_ids": cve.cwe_ids,
        "published_at": cve.published_at.strftime("%Y-%m-%d") if cve.published_at else None,
        "modified_at": cve.modified_at.strftime("%Y-%m-%d") if cve.modified_at else None,
        "refs": _load_refs(cve.refs),
        "source": cve.source,
        "affected_cpes": [
            {"vendor": x.vendor, "product": x.product,
             "version_start": x.version_start, "version_end": x.version_end}
            for x in cpes
        ],
        "platform_vulns": [
            {"id": v.id, "vuln_id": v.vuln_id, "title": v.title,
             "severity": v.severity, "status": v.status,
             "asset_name": assets.get(v.asset_id), "asset_id": v.asset_id}
            for v in vulns
        ],
        "platform_vuln_count": len(vulns),
    }


def _load_refs(raw):
    import json
    try:
        return json.loads(raw or "[]")
    except (ValueError, TypeError):
        return []
