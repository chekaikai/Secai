from datetime import datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models.user import User
from ..security.auth import create_access_token, hash_password, verify_password
from .audit_service import record_audit


def authenticate(db: Session, username: str, password: str):
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    if user.status != "active":
        raise HTTPException(status_code=403, detail="账号已被禁用")
    user.last_login_at = datetime.now()
    db.commit()
    return user


def login_response(user: User):
    perms = user.permission_codes()
    token = create_access_token(user.id, perms)
    return {
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "real_name": user.real_name,
            "role": user.role.name if user.role else None,
            "permissions": perms,
        },
    }


def create_user(db: Session, data, operator=None):
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(status_code=400, detail="用户名已存在")
    user = User(
        username=data.username,
        password_hash=hash_password(data.password),
        real_name=data.real_name,
        email=data.email,
        phone=data.phone,
        role_id=data.role_id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, operator, "system", "创建用户", "sys_user", user.id, data.username)
    return user


def update_user(db: Session, user_id: int, data, operator=None):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    for field in ("real_name", "email", "phone", "role_id", "status"):
        val = getattr(data, field, None)
        if val is not None:
            setattr(user, field, val)
    db.commit()
    db.refresh(user)
    record_audit(db, operator, "system", "更新用户", "sys_user", user.id, user.username)
    return user


def reset_password(db: Session, user_id: int, new_password: str, operator=None):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="用户不存在")
    user.password_hash = hash_password(new_password)
    db.commit()
    record_audit(db, operator, "system", "重置密码", "sys_user", user.id, user.username)
    return user
