import ipaddress
import re
import socket
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models.asset import Asset, AssetGroup, AssetService
from ..models.scan import ScanResult
from ..security.crypto import encrypt_password
from .audit_service import record_audit

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_RE = re.compile(r"^https?://", re.I)
# 在线检测默认探测端口（命中任一即视为在线）
PROBE_PORTS = (22, 80, 443, 3389, 445)


def classify_target(raw: str):
    """将目标字符串归类为 ip / domain / url。"""
    raw = raw.strip()
    if not raw:
        return None, None
    if URL_RE.match(raw):
        return "url", raw
    if IP_RE.match(raw):
        return "ip", raw
    if ":" in raw and not IP_RE.match(raw.split(":")[0]):
        return "url", raw
    return "domain", raw


def list_assets(db: Session, page=1, page_size=20, keyword=None, asset_type=None,
                authorized=None, owner=None):
    query = db.query(Asset)
    if keyword:
        query = query.filter(
            (Asset.name.like(f"%{keyword}%"))
            | (Asset.ip_address.like(f"%{keyword}%"))
            | (Asset.domain.like(f"%{keyword}%"))
            | (Asset.url.like(f"%{keyword}%"))
        )
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if authorized is not None:
        query = query.filter(Asset.authorized == authorized)
    if owner:
        query = query.filter(Asset.owner == owner)
    total = query.count()
    items = query.order_by(Asset.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def get_asset(db: Session, asset_id: int):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    return asset


def create_asset(db: Session, data, operator=None):
    payload = data.dict()
    password = payload.pop("login_password", None)
    asset = Asset(**payload)
    if password:
        asset.login_password = encrypt_password(password)
    if not asset.name:
        asset.name = asset.ip_address or asset.domain or asset.url
    db.add(asset)
    db.commit()
    db.refresh(asset)
    record_audit(db, operator, "asset", "新增资产", "asset", asset.id, asset.name)
    return asset


def update_asset(db: Session, asset_id: int, data, operator=None):
    asset = get_asset(db, asset_id)
    payload = data.dict(exclude_unset=True)
    password = payload.pop("login_password", None)
    for k, v in payload.items():
        setattr(asset, k, v)
    # 密码字段语义："__KEEP__" 表示保持不变，空串/None 表示清除，其他为明文需加密
    if password == "__KEEP__":
        pass
    elif password:
        asset.login_password = encrypt_password(password)
    else:
        asset.login_password = None
    db.commit()
    db.refresh(asset)
    record_audit(db, operator, "asset", "更新资产", "asset", asset.id, asset.name)
    return asset


def delete_asset(db: Session, asset_id: int, operator=None):
    asset = get_asset(db, asset_id)
    db.delete(asset)
    db.commit()
    record_audit(db, operator, "asset", "删除资产", "asset", asset_id)


def batch_import(db: Session, targets: list, owner=None, department=None,
                 authorized=True, importance="medium", operator=None):
    imported, skipped = [], []
    for raw in targets:
        asset_type, value = classify_target(raw)
        if not asset_type:
            skipped.append(raw)
            continue
        exists = None
        if asset_type == "ip":
            exists = db.query(Asset).filter(Asset.ip_address == value).first()
        elif asset_type == "domain":
            exists = db.query(Asset).filter(Asset.domain == value).first()
        else:
            exists = db.query(Asset).filter(Asset.url == value).first()
        if exists:
            skipped.append(raw)
            continue
        asset = Asset(
            asset_type=asset_type,
            name=value,
            ip_address=value if asset_type == "ip" else None,
            domain=value if asset_type == "domain" else None,
            url=value if asset_type == "url" else None,
            owner=owner,
            department=department,
            importance=importance,
            authorized=authorized,
            authorized_by=operator.username if operator else None,
        )
        db.add(asset)
        imported.append(value)
    db.commit()
    record_audit(db, operator, "asset", "批量导入资产", "asset", None,
                 f"导入 {len(imported)} 条，跳过 {len(skipped)} 条")
    return {"imported": imported, "skipped": skipped}


def asset_detail(db: Session, asset_id: int):
    asset = get_asset(db, asset_id)
    services = db.query(AssetService).filter(AssetService.asset_id == asset_id).all()
    from ..models.vulnerability import Vulnerability
    vulns = db.query(Vulnerability).filter(Vulnerability.asset_id == asset_id).order_by(
        Vulnerability.severity.desc(), Vulnerability.id.desc()).limit(50).all()
    return asset, services, vulns


def _asset_probe_target(asset: Asset):
    """解析资产的探测目标：返回 (host, 指定端口或 None)。"""
    if asset.ip_address:
        return asset.ip_address, None
    if asset.domain:
        return asset.domain, None
    if asset.url:
        parsed = urlparse(asset.url)
        port = parsed.port
        if not port:
            port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
        return parsed.hostname, port
    return None, None


def _tcp_alive(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_asset_online(db: Session, asset_id: int, operator=None):
    """TCP 连通性探测，更新资产在线状态（online / offline / unknown）。"""
    asset = get_asset(db, asset_id)
    host, url_port = _asset_probe_target(asset)
    if not host:
        asset.status = "unknown"
    else:
        ports = [url_port] if url_port else list(PROBE_PORTS)
        asset.status = "online" if any(_tcp_alive(host, p) for p in ports) else "offline"
    db.commit()
    record_audit(db, operator, "asset", "资产在线检测", "asset", asset.id,
                 f"{asset.name} -> {asset.status}")
    return {"id": asset.id, "status": asset.status}
