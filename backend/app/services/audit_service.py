from ..core.database import SessionLocal
from ..models.system import AuditLog


def record_audit(
    db,
    user=None,
    module="system",
    action="",
    target_type=None,
    target_id=None,
    detail=None,
    result="success",
):
    """显式记录审计日志。db 可为 None 时使用独立会话（用于中间件场景）。"""
    log = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else (None if user is not None else "anonymous"),
        module=module,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        detail=detail,
        result=result,
    )
    if db:
        db.add(log)
        db.commit()
    else:
        s = SessionLocal()
        try:
            s.add(log)
            s.commit()
        finally:
            s.close()


def list_audit_logs(db, page=1, page_size=20, module=None, keyword=None):
    query = db.query(AuditLog)
    if module:
        query = query.filter(AuditLog.module == module)
    if keyword:
        query = query.filter(
            (AuditLog.username.like(f"%{keyword}%")) | (AuditLog.action.like(f"%{keyword}%"))
        )
    total = query.count()
    items = query.order_by(AuditLog.id.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total
