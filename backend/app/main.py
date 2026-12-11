from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from .core.database import Base, engine
from .core.minio_client import minio_client
from .core.config import settings

from .api.routes import (
    ai,
    assets,
    auth,
    compliance,
    cve,
    dashboard,
    reports,
    scans,
    system,
    vulnerabilities,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 启动时建表、初始化 MinIO bucket、探测扫描引擎
    Base.metadata.create_all(bind=engine)
    try:
        minio_client.ensure_bucket(settings.MINIO_BUCKET_EVIDENCE)
    except Exception:
        pass
    try:
        from .scripts.sync_engines import sync_engines
        sync_engines()
    except Exception:
        pass
    yield


app = FastAPI(
    title="SecAI 智能漏洞扫描与等保测评平台",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = "/api/v1"

app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(assets.router, prefix=API_PREFIX)
app.include_router(scans.router, prefix=API_PREFIX)
app.include_router(vulnerabilities.router, prefix=API_PREFIX)
app.include_router(compliance.router, prefix=API_PREFIX)
app.include_router(cve.router, prefix=API_PREFIX)
app.include_router(ai.router, prefix=API_PREFIX)
app.include_router(reports.router, prefix=API_PREFIX)
app.include_router(system.router, prefix=API_PREFIX)
app.include_router(dashboard.router, prefix=API_PREFIX)


@app.get(f"{API_PREFIX}/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME}


@app.get(f"{API_PREFIX}/storage/{{bucket}}/{{key:path}}")
def local_storage(bucket: str, key: str):
    """MinIO 不可用时的本地存储下载接口。"""
    from .core.minio_client import LOCAL_STORAGE_DIR

    path = (LOCAL_STORAGE_DIR / bucket / key).resolve()
    if not str(path).startswith(str(LOCAL_STORAGE_DIR.resolve())) or not path.exists():
        raise HTTPException(status_code=404, detail="文件不存在")
    return FileResponse(path)
