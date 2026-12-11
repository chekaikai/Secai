from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import relationship

from ..core.database import Base

asset_group_link = Table(
    "asset_group_link",
    Base.metadata,
    Column("asset_id", Integer, ForeignKey("asset.id"), primary_key=True),
    Column("group_id", Integer, ForeignKey("asset_group.id"), primary_key=True),
)


class Asset(Base):
    __tablename__ = "asset"

    id = Column(Integer, primary_key=True)
    asset_type = Column(String(20), nullable=False)  # ip / domain / url
    name = Column(String(255))
    ip_address = Column(String(100))
    domain = Column(String(255))
    url = Column(String(500))
    os_info = Column(String(255))
    description = Column(Text)
    login_user = Column(String(100))
    login_password = Column(String(255))  # Fernet 加密存储
    login_type = Column(String(20))  # ssh / rdp / database / web / other
    owner = Column(String(100))
    department = Column(String(100))
    importance = Column(String(20), default="medium")  # high / medium / low
    authorized = Column(Boolean, default=False)
    authorized_by = Column(String(100))
    authorized_at = Column(DateTime)
    status = Column(String(20), default="unknown")  # online / offline / unknown
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    services = relationship(
        "AssetService", back_populates="asset", cascade="all, delete-orphan"
    )
    groups = relationship(
        "AssetGroup", secondary=asset_group_link, back_populates="assets"
    )


class AssetGroup(Base):
    __tablename__ = "asset_group"

    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    description = Column(String(255))
    assets = relationship(
        "Asset", secondary=asset_group_link, back_populates="groups"
    )


class AssetService(Base):
    __tablename__ = "asset_service"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("asset.id"), nullable=False)
    port = Column(Integer)
    protocol = Column(String(20))
    service_name = Column(String(100))
    version = Column(String(100))
    banner = Column(Text)
    first_seen = Column(DateTime, default=datetime.now)
    last_seen = Column(DateTime, default=datetime.now)

    asset = relationship("Asset", back_populates="services")
