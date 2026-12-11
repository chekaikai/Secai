from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import model_to_dict
from ...models.user import User
from ...schemas import AssetCreate, AssetImportRequest, AssetUpdate
from ...security.rbac import require_perm
from ...services.asset_service import (
    asset_detail,
    batch_import,
    check_asset_online,
    create_asset,
    delete_asset,
    list_assets,
    update_asset,
)
from ..deps import get_current_user

router = APIRouter(prefix="/assets", tags=["资产管理"])


@router.get("")
def list_assets_api(
    page: int = 1,
    page_size: int = 20,
    keyword: str = None,
    asset_type: str = None,
    authorized: bool = None,
    db: Session = Depends(get_db),
):
    items, total = list_assets(db, page, page_size, keyword, asset_type, authorized)
    result = []
    for a in items:
        d = model_to_dict(a)
        has_cred = bool(d.pop("login_password", None))
        d["has_credential"] = has_cred and bool(d.get("login_user"))
        result.append(d)
    return {"items": result, "total": total}


@router.post("")
def create_asset_api(
    data: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("asset:create")),
):
    asset = create_asset(db, data, user)
    d = model_to_dict(asset)
    d.pop("login_password", None)
    d["has_credential"] = bool(asset.login_password and asset.login_user)
    return d


@router.get("/{asset_id}")
def get_asset_api(asset_id: int, db: Session = Depends(get_db)):
    asset, services, vulns = asset_detail(db, asset_id)
    data = model_to_dict(asset)
    has_cred = bool(data.pop("login_password", None))
    data["has_credential"] = has_cred and bool(data.get("login_user"))
    data["services"] = [model_to_dict(s) for s in services]
    data["vulnerabilities"] = [model_to_dict(v) for v in vulns]
    return data


@router.put("/{asset_id}")
def update_asset_api(
    asset_id: int,
    data: AssetUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("asset:update")),
):
    asset = update_asset(db, asset_id, data, user)
    d = model_to_dict(asset)
    d.pop("login_password", None)
    d["has_credential"] = bool(asset.login_password and asset.login_user)
    return d


@router.delete("/{asset_id}")
def delete_asset_api(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("asset:delete")),
):
    delete_asset(db, asset_id, user)
    return {"message": "删除成功"}


@router.post("/batch-import")
def batch_import_api(
    data: AssetImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("asset:create")),
):
    return batch_import(db, data.targets, data.owner, data.department,
                        data.authorized, data.importance, user)


@router.post("/{asset_id}/check")
def check_asset_api(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("asset:view")),
):
    """对资产执行 TCP 连通性检测，刷新在线状态。"""
    return check_asset_online(db, asset_id, user)
