from fastapi import Depends, HTTPException

from ..api.deps import get_current_user
from ..models.user import User


def require_perm(perm_code: str):
    """权限校验装饰器，perm_code 如 asset:create / scan:start。"""

    def checker(user: User = Depends(get_current_user)):
        perms = user.permission_codes()
        if perm_code not in perms and "system:admin" not in perms:
            raise HTTPException(status_code=403, detail="无权限执行此操作")
        return user

    return checker
