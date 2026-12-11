from pathlib import Path

import boto3
from botocore.client import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from .config import settings

LOCAL_STORAGE_DIR = Path(__file__).resolve().parents[2] / "storage"


class MinioClient:
    """对象存储客户端：优先使用 MinIO，不可用时自动降级为本地文件存储。"""

    def __init__(self):
        endpoint = (
            f"http{'s' if settings.MINIO_SECURE else ''}://{settings.MINIO_ENDPOINT}"
        )
        self.client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=settings.MINIO_ACCESS_KEY,
            aws_secret_access_key=settings.MINIO_SECRET_KEY,
            config=BotoConfig(
                signature_version="s3v4",
                connect_timeout=2,
                read_timeout=5,
                retries={"max_attempts": 0},
            ),
            region_name="us-east-1",
        )
        self.local_mode = False

    def _local_path(self, bucket: str, key: str) -> Path:
        p = (LOCAL_STORAGE_DIR / bucket / key).resolve()
        if not str(p).startswith(str(LOCAL_STORAGE_DIR.resolve())):
            raise ValueError("非法存储路径")
        return p

    def ensure_bucket(self, bucket: str):
        if self.local_mode:
            (LOCAL_STORAGE_DIR / bucket).mkdir(parents=True, exist_ok=True)
            return
        try:
            self.client.head_bucket(Bucket=bucket)
        except Exception:
            try:
                self.client.create_bucket(Bucket=bucket)
            except (BotoCoreError, ClientError):
                self.local_mode = True
                (LOCAL_STORAGE_DIR / bucket).mkdir(parents=True, exist_ok=True)

    def upload(self, bucket: str, key: str, data: bytes, content_type: str = None):
        if not self.local_mode:
            try:
                extra = {"ContentType": content_type} if content_type else {}
                self.client.put_object(Bucket=bucket, Key=key, Body=data, **extra)
                return
            except Exception:
                self.local_mode = True
        path = self._local_path(bucket, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def presigned_url(self, bucket: str, key: str, expires: int = 3600) -> str:
        if self.local_mode:
            return f"/api/v1/storage/{bucket}/{key}"
        try:
            return self.client.generate_presigned_url(
                "get_object",
                Params={"Bucket": bucket, "Key": key},
                ExpiresIn=expires,
            )
        except Exception:
            return f"/api/v1/storage/{bucket}/{key}"


minio_client = MinioClient()
