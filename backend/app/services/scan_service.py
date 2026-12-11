import json
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..core.utils import dump_json, load_json
from ..models.asset import Asset, AssetService
from ..models.scan import ScanPolicy, ScanResult, ScanTask
from ..models.vulnerability import Vulnerability, VulnerabilityHistory
from .asset_service import classify_target
from .audit_service import record_audit


def gen_vuln_id(db: Session) -> str:
    count = db.query(Vulnerability).count()
    return f"VULN-{datetime.now().strftime('%Y%m%d')}-{count + 1:05d}"


def create_task(db: Session, data, user) -> ScanTask:
    targets_payload = {"asset_ids": data.asset_ids or [], "targets": data.targets or []}
    task = ScanTask(
        name=data.name,
        scan_type=data.scan_type,
        engine=data.engine,
        priority=getattr(data, "priority", 5) or 5,
        policy_id=data.policy_id,
        targets=dump_json(targets_payload),
        task_mode=data.task_mode,
        schedule=data.schedule,
        created_by=user.id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    record_audit(db, user, "scan", "创建扫描任务", "scan_task", task.id, task.name)
    return task


def list_tasks(db: Session, page=1, page_size=20, keyword=None, status=None, scan_type=None):
    query = db.query(ScanTask)
    if keyword:
        query = query.filter(ScanTask.name.like(f"%{keyword}%"))
    if status:
        query = query.filter(ScanTask.status == status)
    if scan_type:
        query = query.filter(ScanTask.scan_type == scan_type)
    total = query.count()
    items = query.order_by(ScanTask.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def get_task(db: Session, task_id: int) -> ScanTask:
    task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="扫描任务不存在")
    return task


def _build_target(asset: Asset) -> dict:
    from ..security.crypto import decrypt_password

    target = {
        "asset_id": asset.id,
        "host": asset.ip_address,
        "domain": asset.domain,
        "url": asset.url,
        "target": asset.ip_address or asset.domain or asset.url or asset.name,
        "name": asset.name,
        "asset_type": asset.asset_type,
        "os_info": asset.os_info or "",
        # 已发现的服务指纹，供 OS/基线插件直接使用
        "services": [
            {"port": s.port, "service_name": s.service_name,
             "version": s.version or "", "banner": s.banner or ""}
            for s in (asset.services or [])
        ],
    }
    # SSH/RDP 等登录凭据（解密后仅用于本任务扫描，不外泄到响应）
    if asset.login_user and asset.login_password:
        target["ssh_user"] = asset.login_user
        target["ssh_password"] = decrypt_password(asset.login_password)
        target["ssh_port"] = 22
    return target


def resolve_targets(db: Session, task: ScanTask):
    """解析任务目标并执行扫描授权校验（必须为已登记且授权的资产，禁止超范围扫描）。"""
    payload = load_json(task.targets)
    asset_ids = payload.get("asset_ids", [])
    raw_targets = payload.get("targets", [])
    resolved = []

    for aid in asset_ids:
        asset = db.query(Asset).filter(Asset.id == aid).first()
        if not asset:
            raise HTTPException(status_code=400, detail=f"资产 id={aid} 不存在")
        if not asset.authorized:
            raise HTTPException(status_code=403, detail=f"资产 {asset.name} 未登记扫描授权，禁止扫描")
        resolved.append(_build_target(asset))

    for raw in raw_targets:
        asset_type, value = classify_target(raw)
        if not asset_type:
            continue
        asset = None
        if asset_type == "ip":
            asset = db.query(Asset).filter(Asset.ip_address == value).first()
        elif asset_type == "domain":
            asset = db.query(Asset).filter(Asset.domain == value).first()
        elif asset_type == "url":
            asset = db.query(Asset).filter(Asset.url == value).first()
        if not asset:
            raise HTTPException(status_code=403, detail=f"目标 {value} 未在资产库登记，禁止超范围扫描")
        if not asset.authorized:
            raise HTTPException(status_code=403, detail=f"资产 {asset.name} 未登记扫描授权，禁止扫描")
        resolved.append(_build_target(asset))

    if not resolved:
        raise HTTPException(status_code=400, detail="任务没有有效的扫描目标")
    return resolved


def start_task(db: Session, task_id: int, user=None):
    task = get_task(db, task_id)
    if task.status in ("running", "queued"):
        raise HTTPException(status_code=400, detail="任务正在运行中")
    # 前置校验目标与授权，失败立即拒绝
    resolve_targets(db, task)
    task.status = "queued"
    db.commit()
    from ..tasks.scanner_task import run_scan_task
    # 业务优先级 1(最高)~10(最低) → Celery 0(最高)~9(最低)
    celery_priority = max(0, min(9, 10 - (task.priority or 5)))
    run_scan_task.apply_async(args=[task_id], priority=celery_priority)
    record_audit(db, user, "scan", "启动扫描", "scan_task", task.id, task.name)
    return task


def stop_task(db: Session, task_id: int, user=None):
    task = get_task(db, task_id)
    if task.status not in ("running", "queued"):
        raise HTTPException(status_code=400, detail="任务未在运行")
    task.status = "stopped"
    task.finished_at = datetime.now()
    db.commit()
    record_audit(db, user, "scan", "停止扫描", "scan_task", task.id, task.name)
    return task


def delete_task(db: Session, task_id: int, user=None):
    """删除扫描任务及其扫描结果。运行中的任务需先停止。"""
    task = get_task(db, task_id)
    if task.status in ("running", "queued"):
        raise HTTPException(status_code=400, detail="任务运行中，请先停止后再删除")
    name = task.name
    db.query(ScanResult).filter(ScanResult.scan_task_id == task_id).delete()
    db.delete(task)
    db.commit()
    record_audit(db, user, "scan", "删除扫描任务", "scan_task", task_id, name)
    return {"ok": True}


def _plugin_config(task: ScanTask, db: Session) -> dict:
    config = {"timeout": 10}
    if task.policy_id:
        policy = db.query(ScanPolicy).filter(ScanPolicy.id == task.policy_id).first()
        if policy:
            config["ports"] = policy.port_range
            config["timeout"] = policy.timeout
    return config


def ingest_findings(db: Session, asset_id: int, scanner: str, findings: list):
    """漏洞归一化入库 + 去重：同一资产同一 scanner 同一漏洞仅保留一条。"""
    created, updated = [], []
    now = datetime.now()
    for f in findings:
        cve_id = f.get("cve_id")
        title = f.get("title")
        existing = db.query(Vulnerability).filter(
            Vulnerability.asset_id == asset_id,
            Vulnerability.scanner == scanner,
            or_(
                Vulnerability.cve_id == cve_id if cve_id else False,
                Vulnerability.title == title if title else False,
            ),
        ).first()
        if existing:
            existing.last_seen = now
            existing.evidence = f.get("evidence") or existing.evidence
            existing.solution = f.get("solution") or existing.solution
            existing.severity = f.get("severity") or existing.severity
            existing.cvss_score = f.get("cvss_score") if f.get("cvss_score") is not None else existing.cvss_score
            existing.affected_component = f.get("affected_component") or existing.affected_component
            updated.append(existing.vuln_id)
        else:
            vuln = Vulnerability(
                vuln_id=gen_vuln_id(db),
                asset_id=asset_id,
                scanner=scanner,
                cve_id=cve_id,
                title=title,
                severity=f.get("severity") or "low",
                cvss_score=f.get("cvss_score") or 0,
                description=f.get("description"),
                evidence=f.get("evidence"),
                solution=f.get("solution"),
                affected_component=f.get("affected_component"),
                first_seen=now,
                last_seen=now,
                status="open",
            )
            db.add(vuln)
            created.append(vuln.vuln_id)
            db.flush()
            db.add(VulnerabilityHistory(
                vuln_id=vuln.id, change_type="发现", from_status=None,
                to_status="open", remark=f"扫描引擎 {scanner} 首次发现",
            ))
    db.commit()
    return {"created": created, "updated": updated}


def _strip_nul(value):
    """递归清理 NUL(0x00) 字符，PostgreSQL text 字段不接受 NUL（常见于二进制 banner）。"""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {k: _strip_nul(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_strip_nul(v) for v in value]
    return value


def update_asset_services(db: Session, asset_id: int, services: list):
    for s in services:
        existing = db.query(AssetService).filter(
            AssetService.asset_id == asset_id,
            AssetService.port == s.get("port"),
            AssetService.service_name == s.get("service_name"),
        ).first()
        if existing:
            existing.version = s.get("version") or existing.version
            existing.banner = s.get("banner") or existing.banner
            existing.last_seen = datetime.now()
        else:
            db.add(AssetService(
                asset_id=asset_id,
                port=s.get("port"),
                protocol=s.get("protocol", "tcp"),
                service_name=s.get("service_name"),
                version=s.get("version"),
                banner=s.get("banner"),
            ))


def execute_scan_task(db: Session, task_id: int):
    """扫描任务编排：拆解目标 → 调用插件 → 归一化入库 → 更新进度。"""
    task = get_task(db, task_id)
    task.status = "running"
    task.started_at = datetime.now()
    db.commit()

    from scanner.core.registry import registry, load_plugins
    load_plugins()
    config = _plugin_config(task, db)
    try:
        targets = resolve_targets(db, task)
    except HTTPException as e:
        task.status = "failed"
        task.error_msg = e.detail
        task.finished_at = datetime.now()
        db.commit()
        return

    total = len(targets)
    done = 0
    summary = {"vulnerabilities_created": 0, "vulnerabilities_updated": 0, "services_found": 0}
    for t in targets:
        db.refresh(task)
        if task.status == "stopped":
            break
        plugin, engine_actual = registry.get_with_fallback(task.engine)
        if not plugin:
            task.status = "failed"
            task.error_msg = f"无可用插件: {task.engine}"
            break
        try:
            result = plugin.scan(t, config)
            result = _strip_nul(result)
            if result.get("error"):
                task.error_msg = f"目标 {t.get('target')} 扫描失败: {result['error']}"
                done += 1
                task.progress = int(done / total * 100)
                db.commit()
                continue
            db.add(ScanResult(
                scan_task_id=task.id,
                asset_id=t.get("asset_id"),
                engine=task.engine,
                engine_actual=engine_actual,
                target=t.get("target"),
                result_type=task.scan_type,
                raw_output=result.get("raw"),
                normalized=dump_json(result),
            ))
            if result.get("services"):
                update_asset_services(db, t["asset_id"], result["services"])
                summary["services_found"] += len(result["services"])
            asset = db.get(Asset, t["asset_id"]) if t.get("asset_id") else None
            if asset:
                asset.status = "online" if (result.get("host_up") or result.get("services")) else "offline"
                if result.get("os_info") and not asset.os_info:
                    asset.os_info = result["os_info"]
            if result.get("findings"):
                ingest_summary = ingest_findings(db, t["asset_id"], engine_actual, result["findings"])
                summary["vulnerabilities_created"] += len(ingest_summary["created"])
                summary["vulnerabilities_updated"] += len(ingest_summary["updated"])
        except Exception as e:
            db.rollback()
            task = get_task(db, task_id)
            task.error_msg = f"目标 {t.get('target')} 扫描失败: {e}"
        done += 1
        task.progress = int(done / total * 100)
        db.commit()

    if task.status != "stopped":
        task.status = "failed" if task.error_msg else "success"
    task.result_summary = dump_json(summary)
    task.finished_at = datetime.now()
    db.commit()
    return summary
