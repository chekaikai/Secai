# SecAI 智能漏洞扫描与等保测评平台

SecAI 是一个面向企业安全运营的 MVP 平台，集**资产管理、插件化漏洞扫描、漏洞闭环处置、AI 辅助分析、等级保护 2.0 测评、报告中心、安全大屏与 RBAC 权限审计**于一体。

## 技术架构

| 模块 | 技术栈 | 端口 |
| --- | --- | --- |
| 前端 `frontend` | Vue 3 + Vite + Element Plus + Pinia + Vue Router + ECharts | 5173 |
| 后端 `backend` | FastAPI + SQLAlchemy 2 + Pydantic v2 + Celery | 8000（`/api/v1`） |
| 扫描引擎 `scanner` | 插件化框架 + 内置 TCP 端口/指纹/漏洞匹配引擎 | - |
| AI 服务 `ai-service` | FastAPI 适配器 + 内置规则引擎（可离线运行） | 8002 |
| 等保知识 `compliance` | 等保 2.0 三级通用要求模板与控制项 | - |
| 基础服务 `deploy` | PostgreSQL 16 / Redis 7 / RabbitMQ 3 | 5432 / 6379 / 5672 |

- **扫描授权**：仅允许扫描资产库中已登记且 `authorized=true` 的目标，禁止超范围扫描。
- **插件化引擎**：外部扫描工具不可用时自动降级为内置引擎（内置引擎始终可用）。
- **AI 兜底**：未配置大模型时使用内置规则引擎，漏洞分析、等保差距分析、报告摘要与问答均可离线运行。
- **对象存储降级**：MinIO 不可用时自动降级为后端本地文件存储（`backend/storage`）。

## 目录结构

```
secai/
├── frontend/          # Vue3 前端
├── backend/           # FastAPI 后端（API、模型、服务、Celery 任务）
│   ├── app/
│   └── scripts/seed.py
├── scanner/           # 扫描引擎插件（network / web / host / image）
├── ai-service/        # AI 适配器、分析器、规则引擎、知识库、RAG
├── compliance/        # 等保 2.0 模板与加载器
├── deploy/            # docker-compose.yml
├── start.sh           # 一键启动
└── stop.sh            # 停止应用进程
```

## 快速开始

### 1. 环境要求

- Docker / Docker Compose
- Python 3.11（依赖已安装在 conda 环境 `secai`，可用 `PYTHON` 环境变量覆盖解释器路径）
- Node.js 18+（前端依赖 `npm install` 已安装）

### 2. 一键启动

```bash
cd secai
./start.sh
```

脚本会：启动 PostgreSQL/Redis/RabbitMQ 容器 → 首次运行时执行 `backend/scripts/seed.py` 初始化数据 → 依次启动 AI 服务、后端、Celery Worker/Beat、前端。日志写入 `secai/.run/`。

### 3. 手动启动

```bash
# 基础服务
cd secai/deploy && docker compose up -d postgres redis rabbitmq

# 初始化数据（仅首次）
cd secai && /opt/anaconda3/envs/secai/bin/python backend/scripts/seed.py

# AI 服务
cd secai/ai-service && /opt/anaconda3/envs/secai/bin/python -m uvicorn main:app --port 8002

# 后端
cd secai/backend && /opt/anaconda3/envs/secai/bin/python -m uvicorn app.main:app --port 8000

# Celery Worker / Beat
cd secai/backend && /opt/anaconda3/envs/secai/bin/python -m celery -A app.core.celery_app worker -Q default,report -l info --pool=solo
cd secai/backend && /opt/anaconda3/envs/secai/bin/python -m celery -A app.core.celery_app beat -l info

# 前端
cd secai/frontend && npm run dev
```

### 4. 访问

- 前端：<http://localhost:5173>
- API 文档：<http://localhost:8000/docs>
- 默认账号：`admin / admin123`（系统管理员，拥有全部权限）
- 内置审计员：`auditor`（只读与测评权限）

### 5. 停止

```bash
./stop.sh
# 如需同时停止基础服务容器
cd deploy && docker compose down
```

## 核心功能

| 模块 | 能力 |
| --- | --- |
| 安全大屏 | 资产/漏洞/任务统计、30 天漏洞趋势、等级/状态/类型分布、等保符合率、最近任务 |
| 资产管理 | IP/域名/URL 资产 CRUD、批量导入、扫描授权、服务与漏洞关联 |
| 漏洞扫描 | 手工/定时任务、引擎与策略选择、进度轮询、停止、结果与汇总 |
| 漏洞管理 | 严重等级筛选、AI 分析、整改建议、复测、误报标记、关闭、变更历史 |
| 等保测评 | 项目 CRUD、控制项状态机、自动检查、证据上传（MinIO/本地）、差距分析、AI 分析 |
| AI 助手 | 基于内置知识库与规则引擎的安全问答，离线可用 |
| 报告中心 | 漏洞扫描报告 / 等保测评报告生成（Celery 异步）、在线预览、HTML 下载 |
| 系统管理 | 用户、角色权限、AI 模型配置、审计日志 |

## 权限模型

RBAC 权限码示例：`asset:view/create`、`scan:create`、`vuln:view`、`compliance:create`、`ai:chat`、`report:create/download`、`dashboard:view`、`system:user`、`system:admin`（超级权限）。

## 主要 API

所有接口以 `/api/v1` 为前缀，认证方式为 `Authorization: Bearer <token>`。

- `POST /auth/login`、`GET /auth/me`
- `GET/POST /assets`、`PUT/DELETE /assets/{id}`、`POST /assets/batch-import`
- `GET/POST /scans`、`POST /scans/{id}/start|stop`、`GET /scans/{id}/progress|results`、`GET /scans/engines/list`
- `GET /vulnerabilities`、`GET /vulnerabilities/stats`、`POST /vulnerabilities/{id}/analyze|verify|close|false-positive`
- `GET /compliance/templates|projects`、`GET/PUT /compliance/{project_id}/controls`、`POST /compliance/controls/{id}/auto-check`、`GET /compliance/projects/{id}/gap-analysis`
- `GET/POST /reports`、`GET /reports/{id}`、`GET /reports/{id}/download`
- `GET /dashboard/stats`
- `GET/POST /system/users|roles|ai-models`、`GET /system/audit-logs`

## 常见问题

- **MinIO 镜像无法拉取**：平台已自动降级为本地文件存储，无需 MinIO 也可上传证据。
- **没有外部扫描器**：`builtin_port` 内置引擎对目标做 TCP 端口扫描、服务指纹识别与基础漏洞知识匹配。
- **没有大模型 API Key**：默认使用「内置规则引擎」，AI 分析与问答离线可用；可在「系统管理 → AI 模型」配置兼容 OpenAI 协议的服务。
- **定时扫描**：Celery Beat 每 30 秒轮询 cron 表达式，命中即投递扫描任务。
