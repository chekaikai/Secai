from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import load_json, model_to_dict
from ...models.scan import ScanEngine, ScanPolicy, ScanTask
from ...models.user import User
from ...schemas import ScanPolicyCreate, ScanTaskCreate
from ...security.rbac import require_perm
from ...services.scan_service import (
    create_task,
    delete_task,
    get_task,
    list_tasks,
    resolve_targets,
    start_task,
    stop_task,
)
from ..deps import get_current_user

router = APIRouter(prefix="/scans", tags=["扫描管理"])


@router.get("")
def list_tasks_api(
    page: int = 1,
    page_size: int = 20,
    keyword: str = None,
    status: str = None,
    scan_type: str = None,
    db: Session = Depends(get_db),
):
    items, total = list_tasks(db, page, page_size, keyword, status, scan_type)
    return {"items": [model_to_dict(t) for t in items], "total": total}


@router.post("")
def create_task_api(
    data: ScanTaskCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("scan:create")),
):
    return model_to_dict(create_task(db, data, user))


@router.get("/engines/list")
def list_engines(db: Session = Depends(get_db)):
    engines = db.query(ScanEngine).order_by(ScanEngine.id).all()
    return [model_to_dict(e) for e in engines]


@router.get("/policies/list")
def list_policies(db: Session = Depends(get_db)):
    policies = db.query(ScanPolicy).order_by(ScanPolicy.id).all()
    return [model_to_dict(p) for p in policies]


@router.post("/policies")
def create_policy(
    data: ScanPolicyCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("scan:create")),
):
    policy = ScanPolicy(**data.dict())
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return model_to_dict(policy)


@router.get("/{task_id}")
def get_task_api(task_id: int, db: Session = Depends(get_db)):
    task = get_task(db, task_id)
    data = model_to_dict(task)
    data["targets"] = load_json(task.targets)
    data["result_summary"] = load_json(task.result_summary)
    return data


@router.post("/{task_id}/start")
def start_task_api(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("scan:start")),
):
    return model_to_dict(start_task(db, task_id, user))


@router.post("/{task_id}/stop")
def stop_task_api(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("scan:stop")),
):
    return model_to_dict(stop_task(db, task_id, user))


@router.delete("/{task_id}")
def delete_task_api(
    task_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("scan:create")),
):
    return delete_task(db, task_id, user)


@router.get("/{task_id}/progress")
def task_progress(task_id: int, db: Session = Depends(get_db)):
    task = get_task(db, task_id)
    return {"id": task.id, "status": task.status, "progress": task.progress}


@router.get("/{task_id}/results")
def task_results(task_id: int, db: Session = Depends(get_db)):
    task = get_task(db, task_id)
    from ...models.scan import ScanResult
    results = db.query(ScanResult).filter(ScanResult.scan_task_id == task.id).all()
    return [model_to_dict(r) for r in results]
