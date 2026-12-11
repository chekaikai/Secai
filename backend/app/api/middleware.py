from fastapi import Request

from ..models.system import AuditLog
from ..security.auth import decode_token


def audit_middleware(request: Request):
    """记录所有非 GET 请求的通用审计信息。"""
    if request.method in ("GET", "OPTIONS", "HEAD") or not request.url.path.startswith("/api"):
        return
    user_id = None
    username = "anonymous"
    auth = request.headers.get("Authorization")
    if auth and auth.startswith("Bearer "):
        payload = decode_token(auth[7:])
        if payload:
            user_id = int(payload["sub"]) if str(payload["sub"]).isdigit() else None
            username = payload.get("name") or username

    async def after(response):
        try:
            log = AuditLog(
                user_id=user_id,
                username=username,
                module=request.url.path.split("/")[2] if len(request.url.path.split("/")) > 2 else "",
                action=f"{request.method} {request.url.path}",
                detail=None,
                ip_address=request.client.host if request.client else None,
                result="success" if response.status_code < 400 else "failed",
            )
            # 中间件中使用独立会话，避免请求会话已关闭
            from ..core.database import SessionLocal
            s = SessionLocal()
            try:
                s.add(log)
                s.commit()
            finally:
                s.close()
        except Exception:
            pass

    return after
