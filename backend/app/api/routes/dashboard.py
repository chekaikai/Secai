from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ...core.database import get_db
from ...services.dashboard_service import dashboard_stats

router = APIRouter(prefix="/dashboard", tags=["安全大屏"])


@router.get("/stats")
def stats_api(db: Session = Depends(get_db)):
    return dashboard_stats(db)
