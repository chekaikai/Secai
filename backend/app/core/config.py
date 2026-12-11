from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "SecAI"
    DEBUG: bool = True
    SECRET_KEY: str = "secai-dev-secret-change-me"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720

    DATABASE_URL: str = "postgresql+psycopg2://secai:secai123@localhost:5432/secai"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "amqp://secai:secai123@localhost:5672//"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    MINIO_ENDPOINT: str = "localhost:9000"
    MINIO_ACCESS_KEY: str = "secaiadmin"
    MINIO_SECRET_KEY: str = "secaiadmin123"
    MINIO_SECURE: bool = False
    MINIO_BUCKET_EVIDENCE: str = "secai-evidence"

    AI_SERVICE_URL: str = "http://localhost:8002"
    UPLOAD_MAX_SIZE_MB: int = 50

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
