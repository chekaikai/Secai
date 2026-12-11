from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import relationship

from ..core.database import Base

role_permission = Table(
    "role_permission",
    Base.metadata,
    Column("role_id", Integer, ForeignKey("sys_role.id"), primary_key=True),
    Column("permission_id", Integer, ForeignKey("sys_permission.id"), primary_key=True),
)


class Permission(Base):
    __tablename__ = "sys_permission"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    code = Column(String(100), unique=True, nullable=False)
    description = Column(String(255))
    roles = relationship(
        "Role", secondary=role_permission, back_populates="permissions"
    )


class Role(Base):
    __tablename__ = "sys_role"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    code = Column(String(100), unique=True, nullable=False)
    description = Column(String(255))
    permissions = relationship(
        "Permission", secondary=role_permission, back_populates="roles"
    )
    users = relationship("User", back_populates="role")


class User(Base):
    __tablename__ = "sys_user"

    id = Column(Integer, primary_key=True)
    username = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    real_name = Column(String(100))
    email = Column(String(255))
    phone = Column(String(50))
    role_id = Column(Integer, ForeignKey("sys_role.id"))
    status = Column(String(20), default="active")  # active / disabled
    last_login_at = Column(DateTime)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    role = relationship("Role", back_populates="users")

    def permission_codes(self):
        if not self.role:
            return []
        return [p.code for p in self.role.permissions]
