"""字段加密工具：基于 Fernet 对称加密（密钥来自 settings.SECRET_KEY 派生）。"""

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from ..core.config import settings

_fernet = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        digest = hashlib.sha256(settings.SECRET_KEY.encode()).digest()
        _fernet = Fernet(base64.urlsafe_b64encode(digest))
    return _fernet


def encrypt_password(plain: str) -> str:
    """加密明文密码；空值原样返回。"""
    if not plain:
        return plain or ""
    return _get_fernet().encrypt(plain.encode()).decode()


def decrypt_password(cipher: str) -> str:
    """解密密码；非法密文或旧明文数据原样返回。"""
    if not cipher:
        return cipher or ""
    try:
        return _get_fernet().decrypt(cipher.encode()).decode()
    except (InvalidToken, Exception):
        return cipher
