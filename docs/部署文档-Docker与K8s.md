# SecAI 生产部署文档（Docker / Kubernetes）

> 适用版本：SecAI v1.x（backend FastAPI + ai-service FastAPI + frontend Vue3）
> 最后更新：2026-12

## 0. 仓库内已附带的部署文件

| 路径 | 说明 |
|------|------|
| `deploy/docker/Dockerfile.backend` | backend + celery worker + beat 共用镜像 |
| `deploy/docker/Dockerfile.ai-service` | ai-service 镜像 |
| `deploy/docker/Dockerfile.frontend` | 前端构建 + nginx 运行镜像 |
| `deploy/nginx.conf` | 前端网关配置（SPA 回退、API 反代、180s 超时） |
| `deploy/docker-compose.prod.yml` | 生产 Compose |
| `deploy/.env.prod.example` | 生产环境变量模板，复制为 `.env.prod` 后修改 |
| `deploy/.gitignore` | 已忽略 `.env.prod`，防止密码提交到 Git |
| `deploy/build-images.sh` | 一键构建并推送三个业务镜像 |
| `deploy/k8s/*.yaml` | 16 份 K8s 清单，按编号顺序 apply |

> `.env.prod` 含明文密码，已被 `deploy/.gitignore` 与仓库根 `.gitignore`（`secai/deploy/.env.prod`）同时忽略，禁止提交到 Git。
> 首次部署先执行 `cp deploy/.env.prod.example deploy/.env.prod`，再填入真实密码。

---

## 1. 架构概览

### 1.1 服务拓扑

```
┌────────────────────────────────────────────────────────────────────┐
│                         客户端浏览器                                │
└───────────────────────────┬────────────────────────────────────────┘
                            │ HTTPS(:443 / :80)
                            ▼
                  ┌─────────────────┐
                  │   Nginx 网关     │  静态前端 / API 反向代理
                  │ (frontend 容器)  │  try_files $uri $uri/ /index.html
                  └──┬───────────┬──┘
                     │/api/v1/*  │
                     ▼           │
        ┌────────────────────┐   │
        │  Backend (FastAPI) │   │  :8000  API 业务层
        │  /api/v1/*         │   │  鉴权/资产/扫描调度/等保/报告
        └──┬──┬──┬──┬──┬─────┘   │
           │  │  │  │  │
           ▼  ▼  ▼  ▼  ▼
    ┌──────┐┌───┐┌────┐┌───────┐┌──────────┐
    │PG 16 ││Redis││MQ  ││MinIO  ││ai-service│
    │pgvec ││  7  ││3-mg ││minio  ││  :8002   │
    └──┬───┘└──┬──┘└──┬─┘└──┬──┘└──────────┘
       │       │       │     │
       └──┬────┴──┬────┴─────┘
          ▼       ▼
     ┌───────────────────────┐
     │  Celery Worker        │  -Q default,report
     │  Celery Beat (单副本)  │  每 30s 触发定时扫描
     └───────────────────────┘
```

### 1.2 端口与职责

| 服务 | 容器内端口 | 说明 | 健康检查 |
|------|-----------|------|----------|
| frontend (nginx) | 80 | 静态资源 + `/api` 反代 | `GET /` 返回 200 |
| backend | 8000 | API 主服务（`/api/v1/*`） | `GET /api/v1/health` |
| ai-service | 8002 | AI 分析 / 对话 | `GET /health` |
| celery worker | — | 异步任务（扫描、报告） | — |
| celery beat | — | 定时扫描触发器 | — |
| PostgreSQL | 5432 | 数据库（镜像用 pgvector/pgvector:pg16，代码未使用向量功能） | `pg_isready` |
| Redis | 6379 | Celery result backend / 缓存 | `PING` |
| RabbitMQ | 5672 | Celery broker（15672 管理台） | — |
| MinIO | 9000 | 证据对象存储（9001 控制台） | `/minio/health/live` |

### 1.3 持久化点（必须挂载卷 / PVC）

| 数据 | 位置 | 原因 | 丢失后果 |
|------|------|------|----------|
| PostgreSQL 数据 | `/var/lib/postgresql/data` | 全部业务数据（用户/会话/扫描/报告/漏洞） | **核心数据丢失** |
| MinIO 存储 | `/data` | 扫描证据文件 | 证据不可下载 |
| backend 本地降级存储 | `/app/backend/storage`（容器内） | MinIO 不可用时写本地，通过 `/api/v1/storage/{bucket}/{key}` 下载 | 证据不可下载 |

> 报告正文 HTML 存在数据库 `report.content_html` 字段，报告模板随镜像打包，无需额外持久化。
> frontend 是纯静态产物（`vite build` 后的 dist），不需要卷。

### 1.4 部署必须知道的 7 个要点

1. **backend 必须能 import `scanner` 和 `compliance`**。它们与 backend 平级，镜像里要一起拷贝，并设置 `PYTHONPATH=/app:/app/backend`。
2. **backend 工作目录必须是 `/app/backend`**。报告模板路径是相对路径 `app/services/report_templates`，工作目录不对会导致报告生成失败。
3. **scanner 通过 `shutil.which()` 探测 nmap / nuclei / masscan**。容器内未安装时自动降级为内置引擎（`builtin_port` / `builtin_web` / `linux_baseline`），端口扫描用纯 socket，**不需要特权**；nmap SYN 扫描才需要 `NET_RAW`（可选）。
4. **Celery 队列**：`app.tasks.report_task.generate_report` 路由到 `report` 队列，其余在 `default`。Worker 启动参数必须带 `-Q default,report`。
5. **Celery Beat 必须单副本**。定时任务硬编码在 `celery_app.conf.beat_schedule`，多副本会重复触发定时扫描。
6. **backend 启动会自动 `Base.metadata.create_all`**（仅建缺失的表，不会给已有表加列）。升级时需手动执行 `backend/scripts/migrate_*.py`。
7. **AI 对话 / 报告生成可能耗时 30–120 秒**，nginx 与 Ingress 的 `proxy_read_timeout` 必须调到 180s。

---

## 2. 前置条件

| 项 | 要求 |
|----|------|
| Docker | ≥ 20.10 |
| Docker Compose | v2（`docker compose`，非旧版 `docker-compose`） |
| Kubernetes | ≥ 1.24（建议 1.26+），集群需有可用 StorageClass |
| Ingress Controller | ingress-nginx / traefik（K8s 方式需要） |
| SSL 证书 | 正式环境建议 Let's Encrypt 或企业 CA，Ingress 统一 HTTPS |
| 镜像仓库 | 私有 Harbor / ACR / ECR（正式环境不建议直接用公网 Docker Hub） |

资源建议（最小可用）：

| 场景 | 配置 |
|------|------|
| 小规模（≤20 并发，单机 Compose） | 8C / 16G / 200G SSD |
| 中等规模（K8s 3 节点） | 每节点 4C / 8G 起，PG 单独 4C / 8G / 100G |

---

## 3. 生产环境变量

backend 通过 `pydantic-settings` 从环境变量或 `.env` 读取（`backend/app/core/config.py`，`env_file=".env"`）。K8s 走 Secret / ConfigMap；Docker Compose 用 `.env.prod`。

### 3.1 backend / celery / beat 共用

| 变量 | 默认值 | 生产建议 | 备注 |
|------|--------|----------|------|
| `APP_NAME` | SecAI | SecAI | |
| `DEBUG` | true | **false** | 必须关闭 |
| `SECRET_KEY` | secai-dev-secret-change-me | **≥64 位随机串** | JWT 签名密钥，泄露可伪造任意用户登录 |
| `ALGORITHM` | HS256 | HS256 | |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | 720 | 240–1440 | 按安全等级调整 |
| `DATABASE_URL` | postgresql+psycopg2://secai:secai123@localhost:5432/secai | 指向生产 PG | 必须与容器/实例地址一致 |
| `REDIS_URL` | redis://localhost:6379/0 | 独立 Redis | |
| `CELERY_BROKER_URL` | amqp://secai:secai123@localhost:5672// | 独立 RabbitMQ | 也可改用 Redis 作 broker |
| `CELERY_RESULT_BACKEND` | redis://localhost:6379/1 | 独立 Redis | |
| `MINIO_ENDPOINT` | localhost:9000 | minio:9000 或云对象存储网关 | **不要带 http(s):// 前缀** |
| `MINIO_ACCESS_KEY` | secaiadmin | 强随机 | |
| `MINIO_SECRET_KEY` | secaiadmin123 | 强随机 | |
| `MINIO_SECURE` | false | MinIO 开 TLS 时设 true | |
| `MINIO_BUCKET_EVIDENCE` | secai-evidence | secai-evidence | |
| `AI_SERVICE_URL` | http://localhost:8002 | http://ai-service:8002 | 容器内用 Service 名 |
| `UPLOAD_MAX_SIZE_MB` | 50 | 50–200 | 需同步调整 nginx `client_max_body_size` |

### 3.2 ai-service

ai-service 不读取 `.env`，使用内置规则引擎；如需接入外部大模型（OpenAI 兼容接口），在平台「系统管理 → AI 模型」页面配置，配置存数据库，不走环境变量。

### 3.3 安全必改清单

- [ ] `SECRET_KEY` 换成 `openssl rand -hex 32` 生成的随机串
- [ ] PG / Redis / RabbitMQ / MinIO 全部使用强密码，禁止沿用 `secai123`、`secaiadmin123`
- [ ] 首次登录后立即修改 `admin / admin123` 默认密码
- [ ] `DEBUG=false`
- [ ] 对外暴露时收紧 CORS：`backend/app/main.py` 中 `allow_origins=["*"]` 改为具体域名

---

## 4. 镜像构建

统一以仓库根目录 `secai/` 作为 build context，Dockerfile 放在 `deploy/docker/`。

### 4.1 backend + celery + beat（共用一个镜像）

`deploy/docker/Dockerfile.backend`：

```dockerfile
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

# curl 用于容器健康检查
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 可选：安装 nmap / nuclei / masscan 后会自动启用外部扫描引擎
# 不装则自动降级为内置 Python 引擎（端口扫描用 socket，无需特权）
# RUN apt-get install -y --no-install-recommends nmap

WORKDIR /app

# 先拷依赖文件，利用 Docker 层缓存
COPY backend/requirements.txt backend/requirements.txt
COPY scanner/requirements.txt scanner/requirements.txt
# scanner 额外依赖 httpx、paramiko；compliance 为纯 JSON 模板无额外依赖
RUN pip install -r backend/requirements.txt -r scanner/requirements.txt

# 拷贝 monorepo 源码（backend 需要 scanner/compliance 两个平级包）
COPY backend/     backend/
COPY scanner/     scanner/
COPY compliance/  compliance/

# 报告模板使用相对路径 app/services/report_templates，工作目录必须是 /app/backend
WORKDIR /app/backend
ENV PYTHONPATH=/app:/app/backend

EXPOSE 8000

# 单 worker：启动时 lifespan 会执行 create_all / sync_engines，多 worker 并发建表会冲突
# 横向扩展通过容器副本数实现；K8s 下 backend 默认单副本（RWO 存储），多副本需改用 RWX 卷
CMD ["uvicorn", "app.main:app", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "1"]
```

> Celery Worker / Beat 复用同一镜像，仅替换启动命令（见第 5、6 章）。

### 4.2 ai-service

`deploy/docker/Dockerfile.ai-service`：

```dockerfile
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

# curl 用于容器健康检查
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY ai-service/requirements.txt requirements.txt
RUN pip install -r requirements.txt

COPY ai-service/ .

EXPOSE 8002

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8002", "--workers", "2"]
```

### 4.3 frontend + nginx

`deploy/docker/Dockerfile.frontend`：

```dockerfile
# ---------- 构建阶段 ----------
FROM node:20-alpine AS build
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build
# 产物：/app/frontend/dist/

# ---------- 运行阶段 ----------
FROM nginx:1.27-alpine
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/frontend/dist/ /usr/share/nginx/html/
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
```

`deploy/nginx.conf`：

```nginx
server {
    listen 80;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    # 带 hash 的静态资源可长期缓存
    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
    }

    # 入口 HTML 不缓存，避免发版后用户仍加载旧版本
    location / {
        try_files $uri $uri/ /index.html;
        add_header Cache-Control "no-cache";
    }

    # API 反向代理（容器/Service 名为 backend）
    location /api/ {
        proxy_pass http://backend:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # AI 对话 / 报告生成为长请求
        proxy_connect_timeout 10s;
        proxy_read_timeout 180s;
        proxy_send_timeout 180s;
        client_max_body_size 200m;
    }

    # 健康检查
    location = /health {
        proxy_pass http://backend:8000/api/v1/health;
    }
}
```

### 4.4 一键构建并推送

`deploy/build-images.sh`：

```bash
#!/usr/bin/env bash
set -euo pipefail

REGISTRY="${REGISTRY:-harbor.example.com/secai}"
TAG="${TAG:-$(date +%Y%m%d)-$(git rev-parse --short HEAD)}"

build_push() {
  local name=$1 dockerfile=$2
  echo "==> building ${name}:${TAG}"
  docker build -f "${dockerfile}" \
    -t "${REGISTRY}/${name}:${TAG}" \
    -t "${REGISTRY}/${name}:latest" .
  docker push "${REGISTRY}/${name}:${TAG}"
  docker push "${REGISTRY}/${name}:latest"
}

cd "$(dirname "$0")/.."   # 仓库根目录作为 build context
build_push backend     deploy/docker/Dockerfile.backend
build_push ai-service  deploy/docker/Dockerfile.ai-service
build_push frontend    deploy/docker/Dockerfile.frontend
echo "==> 完成：${REGISTRY}:${TAG}"
```

```bash
chmod +x deploy/build-images.sh
docker login harbor.example.com          # 私有仓库需先登录
REGISTRY=harbor.example.com/secai TAG=v1.2.0 ./deploy/build-images.sh
```

---

## 5. Docker Compose 生产部署

适用于单机 / 小规模。生产文件：`deploy/docker-compose.prod.yml`。

```yaml
# backend / celery 共用的应用环境变量
# URL 由基础服务变量拼接，只需在 .env.prod 维护一份密码
x-backend-env: &backend-env
  DATABASE_URL: postgresql+psycopg2://${PG_USER}:${PG_PASSWORD}@postgres:5432/${PG_DB}
  REDIS_URL: redis://:${REDIS_PASSWORD}@redis:6379/0
  CELERY_BROKER_URL: amqp://${MQ_USER}:${MQ_PASSWORD}@rabbitmq:5672//
  CELERY_RESULT_BACKEND: redis://:${REDIS_PASSWORD}@redis:6379/1
  MINIO_ENDPOINT: ${MINIO_ENDPOINT:-minio:9000}
  MINIO_ACCESS_KEY: ${MINIO_USER}
  MINIO_SECRET_KEY: ${MINIO_PASSWORD}
  MINIO_SECURE: ${MINIO_SECURE:-false}
  MINIO_BUCKET_EVIDENCE: secai-evidence
  AI_SERVICE_URL: ${AI_SERVICE_URL:-http://ai-service:8002}
  SECRET_KEY: ${SECRET_KEY}
  DEBUG: ${DEBUG:-false}
  ACCESS_TOKEN_EXPIRE_MINUTES: ${ACCESS_TOKEN_EXPIRE_MINUTES:-720}

services:
  # ================= 基础服务（已有托管版可整段删除） =================
  postgres:
    image: pgvector/pgvector:pg16
    container_name: secai-postgres
    restart: always
    environment:
      POSTGRES_USER: ${PG_USER}
      POSTGRES_PASSWORD: ${PG_PASSWORD}
      POSTGRES_DB: ${PG_DB}
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${PG_USER} -d ${PG_DB}"]
      interval: 5s
      timeout: 5s
      retries: 15

  redis:
    image: redis:7-alpine
    container_name: secai-redis
    restart: always
    command: ["redis-server", "--requirepass", "${REDIS_PASSWORD}"]
    volumes:
      - redisdata:/data
    healthcheck:
      test: ["CMD", "redis-cli", "-a", "${REDIS_PASSWORD}", "PING"]
      interval: 5s
      timeout: 5s
      retries: 10

  rabbitmq:
    image: rabbitmq:3-management
    container_name: secai-rabbitmq
    restart: always
    environment:
      RABBITMQ_DEFAULT_USER: ${MQ_USER}
      RABBITMQ_DEFAULT_PASS: ${MQ_PASSWORD}
    volumes:
      - mqdata:/var/lib/rabbitmq

  minio:
    image: minio/minio:latest
    container_name: secai-minio
    restart: always
    command: server /data --console-address ":9001"
    environment:
      MINIO_ROOT_USER: ${MINIO_USER}
      MINIO_ROOT_PASSWORD: ${MINIO_PASSWORD}
    volumes:
      - miniodata:/data
    healthcheck:
      test: ["CMD", "mc", "ready", "local"]
      interval: 10s
      timeout: 5s
      retries: 10

  # ================= 业务服务 =================
  ai-service:
    image: ${REGISTRY}/ai-service:${TAG}
    container_name: secai-ai-service
    restart: always
    expose: ["8002"]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8002/health"]
      interval: 15s
      timeout: 5s
      retries: 5

  backend:
    image: ${REGISTRY}/backend:${TAG}
    container_name: secai-backend
    restart: always
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
      minio:
        condition: service_healthy
      ai-service:
        condition: service_healthy
    environment: *backend-env
    volumes:
      # MinIO 不可用时降级到本地，必须持久化
      - secai-storage:/app/backend/storage
    expose: ["8000"]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/api/v1/health"]
      interval: 15s
      timeout: 5s
      retries: 5

  celery-worker:
    image: ${REGISTRY}/backend:${TAG}
    container_name: secai-celery-worker
    restart: always
    depends_on: [backend, redis, rabbitmq]
    environment: *backend-env
    volumes:
      - secai-storage:/app/backend/storage
    command: >
      celery -A app.core.celery_app worker
      -Q default,report
      --pool=prefork --concurrency=4
      -n worker@%h -l INFO

  celery-beat:
    image: ${REGISTRY}/backend:${TAG}
    container_name: secai-celery-beat
    restart: always
    depends_on: [backend, redis, rabbitmq]
    environment: *backend-env
    # 必须单副本，多副本会重复触发定时扫描
    command: celery -A app.core.celery_app beat -l INFO

  frontend:
    image: ${REGISTRY}/frontend:${TAG}
    container_name: secai-frontend
    restart: always
    depends_on: [backend]
    ports:
      - "80:80"
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost/health"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  pgdata:
  redisdata:
  mqdata:
  miniodata:
  secai-storage:
```

`deploy/.env.prod`（**勿提交 Git**）：

```bash
# 复制为 .env.prod 后修改所有 CHANGE_ME / REPLACE_WITH 值
# 用法：docker compose --env-file .env.prod -f docker-compose.prod.yml up -d
# 注意：.env.prod 含明文密码，禁止提交到 Git
# DATABASE_URL / REDIS_URL / CELERY_* 由 docker-compose.prod.yml 自动拼接，
# 这里只需维护一份账号密码，不要重复配置。

# ---- 镜像 ----
REGISTRY=harbor.example.com/secai
TAG=v1.2.0

# ---- 基础服务 ----
PG_USER=secai
PG_PASSWORD=CHANGE_ME_STRONG
PG_DB=secai
REDIS_PASSWORD=CHANGE_ME_STRONG
MQ_USER=secai
MQ_PASSWORD=CHANGE_ME_STRONG
MINIO_USER=secaiadmin
MINIO_PASSWORD=CHANGE_ME_STRONG

# ---- 对象存储（MinIO 在 Compose 内时保持默认）----
MINIO_ENDPOINT=minio:9000
MINIO_SECURE=false

# ---- 应用 ----
AI_SERVICE_URL=http://ai-service:8002
SECRET_KEY=REPLACE_WITH_OPENSSL_RAND_HEX_32
DEBUG=false
ACCESS_TOKEN_EXPIRE_MINUTES=720
```

启动：

```bash
cd secai/deploy
cp .env.prod.example .env.prod     # 然后修改所有 CHANGE_ME / REPLACE_WITH
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d
docker compose --env-file .env.prod -f docker-compose.prod.yml ps
docker compose --env-file .env.prod -f docker-compose.prod.yml logs -f backend
```

> Compose 的变量插值默认只读取 `.env`，因此必须显式加 `--env-file .env.prod`。

### 5.1 首次初始化（seed）

backend 启动时 lifespan 会自动建表，但管理员账号、角色权限、扫描策略、引擎、合规模板、知识库需要 `seed.py`：

```bash
cd secai/deploy
# 环境变量（DATABASE_URL 等）由 compose 的 x-backend-env 自动注入，无需重复传 -e
docker compose --env-file .env.prod -f docker-compose.prod.yml run --rm \
  backend python /app/backend/scripts/seed.py
```

脚本输出 `admin / admin123`，**登录后立刻改密码**。

### 5.2 升级

```bash
# 在 secai/ 根目录执行
# 1. 构建并推送新 tag 镜像
REGISTRY=harbor.example.com/secai TAG=v1.3.0 ./deploy/build-images.sh

# 2. 若有 DB 迁移脚本，先执行（当前仓库内：migrate_asset_credential.py、migrate_compliance_category.py）
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml run --rm \
  backend sh -c "python /app/backend/scripts/migrate_asset_credential.py && python /app/backend/scripts/migrate_compliance_category.py"

# 3. 更新 TAG 后滚动重启业务服务
export TAG=v1.3.0
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml pull backend ai-service frontend
docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --no-deps \
  backend ai-service celery-worker celery-beat frontend
```

---

## 6. Kubernetes 部署

YAML 清单位于 `deploy/k8s/`，建议按编号顺序 apply。

### 6.1 目录结构

```
deploy/k8s/
├── 00-namespace.yaml
├── 01-secrets.yaml
├── 02-configmap.yaml
├── 03-storage.yaml
├── 04-base-postgres.yaml
├── 05-base-redis.yaml
├── 06-base-rabbitmq.yaml
├── 07-base-minio.yaml
├── 10-ai-service.yaml
├── 11-backend.yaml
├── 12-celery-worker.yaml
├── 13-celery-beat.yaml
├── 14-frontend.yaml
├── 15-ingress.yaml
├── 20-init-seed-job.yaml
└── 21-hpa.yaml
```

> 正式环境推荐把 PG / Redis / RabbitMQ / MinIO 换成云托管服务，只把业务服务跑在 K8s；第 4–7 份基础服务 YAML 可跳过。

### 6.2 Namespace 与 Secret

`00-namespace.yaml`：

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: secai
```

生成随机值：

```bash
openssl rand -hex 32                    # SECRET_KEY
openssl rand -base64 24 | tr -d '\n'    # 各类密码
```

`01-secrets.yaml`（使用 `stringData` 直接写明文，apply 后由 K8s 编码；**文件本身不要提交 Git**）：

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: secai-secrets
  namespace: secai
type: Opaque
stringData:
  pg-user: secai
  pg-password: "CHANGE_ME_STRONG"
  pg-db: secai
  redis-password: "CHANGE_ME_STRONG"
  mq-user: secai
  mq-password: "CHANGE_ME_STRONG"
  minio-user: secaiadmin
  minio-password: "CHANGE_ME_STRONG"

  database-url: "postgresql+psycopg2://secai:CHANGE_ME_STRONG@postgres.secai.svc.cluster.local:5432/secai"
  redis-url: "redis://:CHANGE_ME_STRONG@redis.secai.svc.cluster.local:6379/0"
  celery-broker-url: "amqp://secai:CHANGE_ME_STRONG@rabbitmq.secai.svc.cluster.local:5672//"
  celery-result-backend: "redis://:CHANGE_ME_STRONG@redis.secai.svc.cluster.local:6379/1"
  secret-key: "REPLACE_WITH_OPENSSL_RAND_HEX_32"

  minio-endpoint: "minio.secai.svc.cluster.local:9000"
  minio-access-key: "secaiadmin"
  minio-secret-key: "CHANGE_ME_STRONG"

  ai-service-url: "http://ai-service.secai.svc.cluster.local:8002"
```

若使用私有镜像仓库，还需创建拉取凭证（各 Deployment 已引用 `harbor-cred`）：

```bash
kubectl -n secai create secret docker-registry harbor-cred \
  --docker-server=harbor.example.com \
  --docker-username=<用户名> \
  --docker-password=<密码或机器人令牌>
```

### 6.3 ConfigMap

`02-configmap.yaml`：

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: secai-config
  namespace: secai
data:
  APP_NAME: "SecAI"
  DEBUG: "false"
  ALGORITHM: "HS256"
  ACCESS_TOKEN_EXPIRE_MINUTES: "720"
  UPLOAD_MAX_SIZE_MB: "50"
  MINIO_SECURE: "false"
  MINIO_BUCKET_EVIDENCE: "secai-evidence"

  nginx.conf: |
    server {
      listen 80;
      server_name _;
      root /usr/share/nginx/html;
      index index.html;
      location /assets/ { add_header Cache-Control "public, max-age=31536000, immutable"; }
      location / { try_files $uri $uri/ /index.html; add_header Cache-Control "no-cache"; }
      location /api/ {
        proxy_pass http://backend:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 10s;
        proxy_read_timeout 180s;
        proxy_send_timeout 180s;
        client_max_body_size 200m;
      }
      location = /health {
        proxy_pass http://backend:8000/api/v1/health;
      }
    }
```

### 6.4 PVC

`03-storage.yaml`（默认 StorageClass；如无，请指定 `storageClassName`）：

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: pg-data
  namespace: secai
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 50Gi
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: minio-data
  namespace: secai
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 100Gi
---
# Redis 保存 Celery 任务结果，建议持久化
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: redis-data
  namespace: secai
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 10Gi
---
# RabbitMQ 保存未消费的任务消息，建议持久化
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: rabbitmq-data
  namespace: secai
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 10Gi
---
# backend 本地降级存储（MinIO 不可用时落盘）
# 默认单副本 + RWO，兼容绝大多数 StorageClass（云盘/本地盘）。
# 若集群支持 ReadWriteMany 且需要 backend 多副本：
#   1) 此处改为 ["ReadWriteMany"]
#   2) 11-backend.yaml 的 replicas 改为 2
#   3) 按需恢复 21-hpa.yaml 中的 backend-hpa
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: backend-storage
  namespace: secai
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 20Gi
```

### 6.5 基础服务（以 PostgreSQL 为例）

`04-base-postgres.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
  namespace: secai
spec:
  replicas: 1
  strategy:
    type: Recreate          # 有状态单副本，避免多副本同时写盘
  selector:
    matchLabels: { app: postgres }
  template:
    metadata:
      labels: { app: postgres }
    spec:
      containers:
        - name: postgres
          image: pgvector/pgvector:pg16
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 5432
          env:
            - name: POSTGRES_USER
              valueFrom: { secretKeyRef: { name: secai-secrets, key: pg-user } }
            - name: POSTGRES_PASSWORD
              valueFrom: { secretKeyRef: { name: secai-secrets, key: pg-password } }
            - name: POSTGRES_DB
              valueFrom: { secretKeyRef: { name: secai-secrets, key: pg-db } }
          resources:
            requests: { cpu: 500m, memory: 1Gi }
            limits: { cpu: "2", memory: 4Gi }
          volumeMounts:
            - name: data
              mountPath: /var/lib/postgresql/data
          readinessProbe:
            exec:
              # 用容器内的 POSTGRES_USER/POSTGRES_DB 变量，改 Secret 不用同步改探针
              command: ["sh", "-c", "pg_isready -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\""]
            initialDelaySeconds: 8
            periodSeconds: 5
            timeoutSeconds: 3
          livenessProbe:
            exec:
              command: ["sh", "-c", "pg_isready -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\""]
            initialDelaySeconds: 30
            periodSeconds: 10
            timeoutSeconds: 3
      volumes:
        - name: data
          persistentVolumeClaim: { claimName: pg-data }
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
  namespace: secai
spec:
  selector: { app: postgres }
  ports:
    - port: 5432
      targetPort: 5432
```

Redis / RabbitMQ / MinIO 写法类似：

- Redis：`redis:7-alpine`，启动参数加 `--requirepass $(REDIS_PASSWORD)`，数据卷挂 `redis-data` → `/data`。
- RabbitMQ：`rabbitmq:3-management`，`RABBITMQ_DEFAULT_USER/PASS` 来自 Secret，数据卷挂 `rabbitmq-data` → `/var/lib/rabbitmq`。
- MinIO：`minio/minio:latest`，`command: server /data --console-address ":9001"`，数据卷挂 `minio-data` → `/data`。

### 6.6 ai-service

`10-ai-service.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ai-service
  namespace: secai
spec:
  replicas: 2
  selector:
    matchLabels: { app: ai-service }
  template:
    metadata:
      labels: { app: ai-service }
    spec:
      containers:
        - name: ai-service
          image: harbor.example.com/secai/ai-service:v1.2.0
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 8002
          resources:
            requests: { cpu: 250m, memory: 512Mi }
            limits: { cpu: "1", memory: 2Gi }
          readinessProbe:
            httpGet: { path: /health, port: 8002 }
            initialDelaySeconds: 5
            periodSeconds: 5
            timeoutSeconds: 2
          livenessProbe:
            httpGet: { path: /health, port: 8002 }
            initialDelaySeconds: 20
            periodSeconds: 10
            timeoutSeconds: 3
---
apiVersion: v1
kind: Service
metadata:
  name: ai-service
  namespace: secai
spec:
  selector: { app: ai-service }
  ports:
    - port: 8002
      targetPort: 8002
```

### 6.7 backend

`11-backend.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: backend
  namespace: secai
spec:
  # 单副本：backend-storage 默认 RWO，多副本需改用 RWX（见 03-storage.yaml）
  replicas: 1
  # RWO 卷滚动更新可能触发 Multi-Attach，单副本直接重建更稳
  strategy:
    type: Recreate
  selector:
    matchLabels: { app: backend }
  template:
    metadata:
      labels: { app: backend }
    spec:
      containers:
        - name: backend
          image: harbor.example.com/secai/backend:v1.2.0
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 8000
          envFrom:
            - configMapRef: { name: secai-config }
          env:
            - name: DATABASE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: database-url } }
            - name: REDIS_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: redis-url } }
            - name: CELERY_BROKER_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-broker-url } }
            - name: CELERY_RESULT_BACKEND
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-result-backend } }
            - name: SECRET_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: secret-key } }
            - name: MINIO_ENDPOINT
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-endpoint } }
            - name: MINIO_ACCESS_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-access-key } }
            - name: MINIO_SECRET_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-secret-key } }
            - name: AI_SERVICE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: ai-service-url } }
          resources:
            requests: { cpu: 500m, memory: 1Gi }
            limits: { cpu: "2", memory: 4Gi }
          volumeMounts:
            - name: storage
              mountPath: /app/backend/storage
          readinessProbe:
            httpGet: { path: /api/v1/health, port: 8000 }
            initialDelaySeconds: 10
            periodSeconds: 5
            timeoutSeconds: 3
          livenessProbe:
            httpGet: { path: /api/v1/health, port: 8000 }
            initialDelaySeconds: 30
            periodSeconds: 10
            timeoutSeconds: 3
      volumes:
        - name: storage
          persistentVolumeClaim: { claimName: backend-storage }
---
apiVersion: v1
kind: Service
metadata:
  name: backend
  namespace: secai
spec:
  selector: { app: backend }
  ports:
    - port: 8000
      targetPort: 8000
```

### 6.8 Celery Worker

`12-celery-worker.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: celery-worker
  namespace: secai
spec:
  replicas: 2
  selector:
    matchLabels: { app: celery-worker }
  template:
    metadata:
      labels: { app: celery-worker }
    spec:
      containers:
        - name: worker
          image: harbor.example.com/secai/backend:v1.2.0
          imagePullPolicy: IfNotPresent
          command: ["celery", "-A", "app.core.celery_app", "worker"]
          args:
            - "-Q"
            - "default,report"
            - "--pool=prefork"
            - "--concurrency=4"
            - "-n"
            - "worker@%h"
            - "-l"
            - "INFO"
          envFrom:
            - configMapRef: { name: secai-config }
          env:
            - name: DATABASE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: database-url } }
            - name: REDIS_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: redis-url } }
            - name: CELERY_BROKER_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-broker-url } }
            - name: CELERY_RESULT_BACKEND
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-result-backend } }
            - name: MINIO_ENDPOINT
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-endpoint } }
            - name: MINIO_ACCESS_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-access-key } }
            - name: MINIO_SECRET_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-secret-key } }
          resources:
            requests: { cpu: 500m, memory: 1Gi }
            limits: { cpu: "2", memory: 4Gi }
          volumeMounts:
            - name: storage
              mountPath: /app/backend/storage
      volumes:
        - name: storage
          persistentVolumeClaim: { claimName: backend-storage }
```

### 6.9 Celery Beat（单副本）

`13-celery-beat.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: celery-beat
  namespace: secai
spec:
  replicas: 1          # 只能 1 个，多副本会重复触发定时扫描
  selector:
    matchLabels: { app: celery-beat }
  template:
    metadata:
      labels: { app: celery-beat }
    spec:
      containers:
        - name: beat
          image: harbor.example.com/secai/backend:v1.2.0
          imagePullPolicy: IfNotPresent
          command: ["celery", "-A", "app.core.celery_app", "beat", "-l", "INFO"]
          envFrom:
            - configMapRef: { name: secai-config }
          env:
            - name: DATABASE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: database-url } }
            - name: REDIS_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: redis-url } }
            - name: CELERY_BROKER_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-broker-url } }
            - name: CELERY_RESULT_BACKEND
              valueFrom: { secretKeyRef: { name: secai-secrets, key: celery-result-backend } }
          resources:
            requests: { cpu: 100m, memory: 256Mi }
            limits: { cpu: 500m, memory: 1Gi }
```

### 6.10 Frontend + Ingress

`14-frontend.yaml`：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend
  namespace: secai
spec:
  replicas: 2
  selector:
    matchLabels: { app: frontend }
  template:
    metadata:
      labels: { app: frontend }
    spec:
      containers:
        - name: frontend
          image: harbor.example.com/secai/frontend:v1.2.0
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 80
          resources:
            requests: { cpu: 50m, memory: 64Mi }
            limits: { cpu: 500m, memory: 256Mi }
          volumeMounts:
            - name: nginx-conf
              mountPath: /etc/nginx/conf.d/default.conf
              subPath: nginx.conf
          readinessProbe:
            httpGet: { path: /, port: 80 }
            initialDelaySeconds: 3
            periodSeconds: 5
            timeoutSeconds: 2
      volumes:
        - name: nginx-conf
          configMap:
            name: secai-config
            items:
              - key: nginx.conf
                path: nginx.conf
---
apiVersion: v1
kind: Service
metadata:
  name: frontend
  namespace: secai
spec:
  selector: { app: frontend }
  ports:
    - port: 80
      targetPort: 80
```

`15-ingress.yaml`：

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secai-ingress
  namespace: secai
  annotations:
    nginx.ingress.kubernetes.io/proxy-read-timeout: "180"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "180"
    nginx.ingress.kubernetes.io/proxy-body-size: "200m"
    # cert-manager.io/cluster-issuer: letsencrypt-prod
spec:
  ingressClassName: nginx
  tls:
    - hosts: ["secai.example.com"]
      secretName: secai-tls-secret
  rules:
    - host: secai.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: frontend
                port:
                  number: 80
```

### 6.11 初始化 Job（seed）

`20-init-seed-job.yaml`：

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: secai-init-seed
  namespace: secai
spec:
  backoffLimit: 5
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: seed
          image: harbor.example.com/secai/backend:v1.2.0
          imagePullPolicy: IfNotPresent
          command: ["python", "/app/backend/scripts/seed.py"]
          env:
            - name: PYTHONPATH
              value: "/app:/app/backend"
            - name: DATABASE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: database-url } }
            - name: SECRET_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: secret-key } }
            - name: MINIO_ENDPOINT
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-endpoint } }
            - name: MINIO_ACCESS_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-access-key } }
            - name: MINIO_SECRET_KEY
              valueFrom: { secretKeyRef: { name: secai-secrets, key: minio-secret-key } }
            - name: AI_SERVICE_URL
              valueFrom: { secretKeyRef: { name: secai-secrets, key: ai-service-url } }
```

### 6.12 HPA（可选）

`21-hpa.yaml`：

```yaml
# 默认只给 ai-service 配置 HPA。
# backend 默认为单副本 + RWO 存储卷，无法安全横向扩展；
# 若 03-storage.yaml 改为 ReadWriteMany 且 11-backend.yaml 扩到多副本，
# 可参照下面 ai-service 的写法补充 backend HPA（minReplicas ≥ 2）。
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: ai-service-hpa
  namespace: secai
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: ai-service
  minReplicas: 1
  maxReplicas: 4
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
```

> backend 采用 RWO 存储卷时不要启用 HPA：扩容出的第二个 Pod 若调度到其他节点，会因卷无法多节点挂载而 `Pending`（`Multi-Attach error`）。
> 如果之前已 apply 过旧的 `backend-hpa`，执行 `kubectl -n secai delete hpa backend-hpa` 删除。

### 6.13 部署与升级

```bash
NS=secai
IMG=harbor.example.com/secai
TAG=v1.2.0
cd deploy/k8s

# 1. 命名空间 / 密钥 / 配置 / 存储
kubectl apply -f 00-namespace.yaml
kubectl apply -f 01-secrets.yaml        # 先修改里面的密码
kubectl apply -f 02-configmap.yaml
kubectl apply -f 03-storage.yaml

# 2. 基础服务（已有托管版跳过）
kubectl apply -f 04-base-postgres.yaml
kubectl apply -f 05-base-redis.yaml
kubectl apply -f 06-base-rabbitmq.yaml
kubectl apply -f 07-base-minio.yaml
kubectl -n $NS get pods -w

# 3. 业务服务
kubectl apply -f 10-ai-service.yaml
kubectl apply -f 11-backend.yaml
kubectl apply -f 12-celery-worker.yaml
kubectl apply -f 13-celery-beat.yaml
kubectl apply -f 14-frontend.yaml
kubectl apply -f 15-ingress.yaml

# 4. 初始化数据（建表、管理员、权限、模板、知识库）
kubectl apply -f 20-init-seed-job.yaml
kubectl -n $NS wait --for=condition=complete job/secai-init-seed --timeout=180s

# 5. 验收
kubectl -n $NS get pods
kubectl -n $NS port-forward svc/frontend 8080:80
curl -sf http://127.0.0.1:8080/api/v1/health
```

升级：

```bash
kubectl -n $NS set image deployment/backend        backend=$IMG/backend:$TAG
kubectl -n $NS set image deployment/ai-service     ai-service=$IMG/ai-service:$TAG
kubectl -n $NS set image deployment/frontend       frontend=$IMG/frontend:$TAG
kubectl -n $NS set image deployment/celery-worker  worker=$IMG/backend:$TAG
kubectl -n $NS set image deployment/celery-beat    beat=$IMG/backend:$TAG
kubectl -n $NS rollout status deployment/backend

# 如有 DB 迁移（当前仓库内：migrate_asset_credential.py、migrate_compliance_category.py）
kubectl -n $NS run db-migrate --rm -it --restart=Never \
  --image=$IMG/backend:$TAG \
  --env=PYTHONPATH=/app:/app/backend \
  --env=DATABASE_URL="postgresql+psycopg2://secai:PASS@postgres:5432/secai" \
  --command -- sh -c "python /app/backend/scripts/migrate_asset_credential.py && python /app/backend/scripts/migrate_compliance_category.py"
```

---

## 7. 备份与恢复

### 7.1 PostgreSQL

```bash
# 备份（建议每日 cron）
kubectl -n secai exec deploy/postgres -- \
  pg_dump -U secai -d secai --no-owner --no-privileges -Fc \
  | gzip > secai_$(date +%F).dump.gz

# 恢复
gunzip -c secai_2026-12-05.dump.gz | \
  kubectl -n secai exec -i deploy/postgres -- \
  pg_restore -U secai -d secai --no-owner --no-privileges
```

### 7.2 MinIO 证据

```bash
mc alias set secai http://minio.secai.svc.cluster.local:9000 "$MINIO_ACCESS_KEY" "$MINIO_SECRET_KEY"
mc mirror secai/secai-evidence ./secai-evidence-backup
```

MinIO 不可用时证据会降级写入 `backend/storage`，恢复后需把该目录内容同步回 MinIO。

### 7.3 配置

```bash
kubectl -n secai get secret secai-secrets -o yaml > secai-secrets.backup.yaml
kubectl -n secai get configmap secai-config -o yaml > secai-config.backup.yaml
```

---

## 8. 常见问题

| 现象 | 原因 | 解决 |
|------|------|------|
| `ModuleNotFoundError: No module named 'scanner'` | PYTHONPATH 未包含 `/app`，或镜像未拷贝 scanner 目录 | 按 4.1 构建；设置 `PYTHONPATH=/app:/app/backend` |
| 生成报告报模板找不到 | 工作目录不是 `/app/backend` | Dockerfile 末尾 `WORKDIR /app/backend`，启动命令在其中执行 |
| 新增字段缺失 | `create_all` 不会给已有表加列 | 按需执行 `backend/scripts/migrate_*.py`（当前为 `migrate_asset_credential.py`、`migrate_compliance_category.py`） |
| 扫描任务一直 Pending | Worker 未消费队列 | 确认启动参数含 `-Q default,report`，查看 worker 日志 |
| 定时扫描重复触发 | Beat 多副本 | 设 `replicas: 1` |
| 证据下载 404 | MinIO 异常且本地降级目录未挂载 | 挂载 `/app/backend/storage`，恢复 MinIO 后同步回数据 |
| AI 对话显示原始 JSON | ai-service 镜像版本过旧 | 使用包含 JSON→文本转换逻辑的版本并重启 |
| 登录后立即掉线 | 更换了 `SECRET_KEY`，旧 token 失效 | 清除浏览器 localStorage 后重新登录 |
| AI 对话/报告超时 | nginx 或 Ingress 默认 60s | 调 `proxy_read_timeout 180s` |
| 端口扫描无结果 | 目标不可达 / 未授权 | 确认资产 `authorized=true` 且网络可达；nmap SYN 扫描需 `NET_RAW` |
| PVC 一直 Pending | 无可用 StorageClass | 创建 StorageClass 或显式指定 `storageClassName` |
| backend Pod 起不来 / `Multi-Attach error` | 多副本共用了 RWO 卷 | 按 6.4、6.7 改为单副本 + RWO；或用支持 RWX 的 StorageClass |
| Pod `ImagePullBackOff` | 私有仓库未认证 | 创建 `harbor-cred` Secret 并确认 Deployment 的 `imagePullSecrets` |
| 发版后页面仍是旧版本 | index.html 被缓存 | 入口 HTML 使用 `Cache-Control: no-cache`，`/assets/` 才长期缓存 |
| 多副本 backend 启动时报建表冲突 | 每个进程都执行 `create_all` | 镜像内 uvicorn 固定 `--workers 1`；需要多副本时改用 RWX 存储再扩容 |

---

## 9. 安全加固清单

- [ ] `SECRET_KEY` 使用 64 位随机串，`DEBUG=false`
- [ ] 所有中间件使用独立强密码，禁止沿用开发默认值
- [ ] seed 后立即修改 `admin / admin123`
- [ ] 收紧 CORS（`backend/app/main.py`）
- [ ] 使用 Sealed Secrets / External Secrets / Vault 管理 K8s Secret
- [ ] Ingress 统一入口，启用 TLS，关闭不必要的 NodePort / hostNetwork
- [ ] 容器以非 root 用户运行（Dockerfile 末尾加 `USER`）
- [ ] 镜像漏洞扫描（Trivy / Clair）与签名（Cosign）
- [ ] NetworkPolicy：backend 仅允许访问 PG / Redis / MQ / MinIO / ai-service
- [ ] 备份策略（PG 每日、MinIO 定期、配置入版本库）
- [ ] 监控告警：Pod 状态、接口 5xx、Celery 队列积压、磁盘使用率
- [ ] 扫描功能仅允许授权资产（代码已校验，勿绕过）

---

## 10. 验收清单

```bash
# 前端 + 后端健康
curl -sf http://<HOST>/health
curl -sf http://<HOST>/api/v1/health

# ai-service 健康
curl -sf http://ai-service:8002/health

# 登录
curl -s -X POST http://<HOST>/api/v1/auth/login \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'username=admin&password=admin123'

# 异步任务日志
kubectl -n secai logs -f deploy/celery-worker | grep -E "run_scan_task|report"
```

Web 端完整走一遍以下流程即验收通过：

1. 登录并修改默认密码
2. 资产管理 → 新增授权资产 → 发起扫描 → 漏洞入库
3. 漏洞详情 → 生成修复建议
4. AI 安全助手对话正常返回中文可读内容
5. 报告中心 → 生成并下载报告
6. 等保测评 → 新建项目 → 模板与分类正常
