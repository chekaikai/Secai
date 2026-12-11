from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...core.utils import model_to_dict
from ...models.user import User
from ...schemas import ReportCreate
from ...security.rbac import require_perm
from ...services.report_service import create_report, get_report, list_reports

router = APIRouter(prefix="/reports", tags=["报告中心"])


@router.get("")
def list_api(
    page: int = 1,
    page_size: int = 20,
    report_type: str = None,
    db: Session = Depends(get_db),
):
    items, total = list_reports(db, page, page_size, report_type)
    return {"items": [model_to_dict(r) for r in items], "total": total}


@router.post("")
def create_api(
    data: ReportCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("report:create")),
):
    return model_to_dict(create_report(db, data, user))


@router.get("/{report_id}")
def detail_api(report_id: int, db: Session = Depends(get_db)):
    return model_to_dict(get_report(db, report_id))


@router.delete("/{report_id}")
def delete_api(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("report:create")),
):
    report = get_report(db, report_id)
    db.delete(report)
    db.commit()
    return {"ok": True}


@router.get("/{report_id}/download")
def download_api(
    report_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_perm("report:download")),
):
    report = get_report(db, report_id)
    if report.status != "done" or not report.content_html:
        raise HTTPException(status_code=400, detail="报告尚未生成完成")
    from urllib.parse import quote

    filename = quote(f"{report.name}.html")
    return HTMLResponse(
        content=report.content_html,
        headers={
            "Content-Disposition": f"attachment; filename=report-{report.id}.html; filename*=UTF-8''{filename}"
        },
    )
