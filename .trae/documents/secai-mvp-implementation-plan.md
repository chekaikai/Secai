# SecAI 智能漏洞扫描与等保测评平台 — MVP 实施方案

## Context（背景）

用户提供了《SecAI 智能漏洞扫描与等保测评平台》产品需求与技术架构设计文档 V1.0，要求按其开发。工作目录 `/Users/chekaikai/Desktop/ai` 为空，属全新项目。

已确认的决策：
- **建设范围**：MVP（文档第十四章）：资产管理、扫描任务、漏洞管理、Linux 基线、等保测评、AI 分析、报告中心、用户权限、安全大屏。
- **基础服务**：Docker Compose 启动 PostgreSQL / Redis / MinIO / RabbitMQ。
- **扫描引擎**：插件化架构 + 内置简化引擎（Python 端口扫描/服务指纹/HTTP 检测）；检测到 nmap/nuclei/trivy 时优先调用真实引擎，否则自动降级到内置引擎。
- **AI 接入**：模型适配器架构（支持 OpenAI-compatible API：DeepSeek/Qwen 等）；未配置模型时用内置规则引擎兜底，平台可离线运行。

环境约束（已核实）：macOS，Python 3.13（anaconda）、Node、Docker 可用；nmap/nuclei/trivy/ollama/postgres/redis 均未安装。**后端用 conda 建 Python 3.11 环境**保证 celery/sqlalchemy 兼容。

## 目录结构（Monorepo）

```
secai/
├── frontend/          # Vue 3 + Vite + Element Plus + Pinia + Vue Router + ECharts
├── backend/           # FastAPI 模块化单体（app: api/core/models/schemas/services/repositories/tasks/security）
├── scanner/           # 插件化扫描引擎（core + plugins: network/web/host/image）
├── ai-service/        # AI 服务（adapters/prompts/analyzers/rag/knowledge），端口 8002
├── compliance/        # 等保模板数据与检查项（standards/templates/controls/collectors/evaluators）
├── deploy/            # docker-compose.yml + Dockerfile
├── docs/
└── README.md
```

端口规划：后端 8000、ai-service 8002、前端 5173、PostgreSQL 5432、Redis 6379、RabbitMQ 5672/15672、MinIO 9000/9001。

## 一、后端 backend/（FastAPI）

分层：`api/routes`（路由）+ `services`（业务）+ `repositories`（数据访问）+ `models`（SQLAlchemy）+ `schemas`（Pydantic）+ `tasks`（Celery）+ `security`（JWT/RBAC/审计/脱敏）+ `core`（config/database/celery/minio）。

**核心表**（对应文档第七章）：sys_user、sys_role、sys_permission、asset（含 authorized 授权字段）、asset_group、asset_service、scan_policy、scan_task（含 schedule cron、status 状态机）、scan_engine、scan_result（raw+normalized）、vulnerability（vuln_id、severity、cvss_score、status 状态机、false_positive）、vulnerability_history、remediation_task、compliance_project/template/control/result/evidence、ai_analysis（input/prompt/output/evidence_sources 留档）、ai_model、knowledge_document、audit_log、report。

**API 路由**（统一前缀 `/api/v1`，对齐文档第八章）：
- auth：login/logout/me
- assets：CRUD + `/batch-import`
- scans：CRUD + `/scans/{id}/start|stop|progress|results` + scan-policies + scan-engines
- vulnerabilities：列表（分页/筛选）+ 详情 + `/analyze`（AI）+ `/verify`（复测）+ `/close` + `/false-positive` + `/stats`
- compliance：projects CRUD + `/controls`（人工测评）+ `/auto-check` + evidence 上传（MinIO）+ `/{id}/analyze`（差距分析）+ `/{id}/report`
- ai：`/ai/vulnerability/analyze`、`/ai/baseline/analyze`、`/ai/compliance/analyze`、`/ai/report/generate`、`/ai/chat`（P1）、`/ai/models`
- reports：列表/生成/详情/下载（HTML）
- system：users/roles/permissions/audit-logs、dashboard stats

**Celery 任务**：
- `run_scan_task(task_id)`：校验授权 → 拆解目标 → 调 scanner 插件 → 归一化 → 漏洞去重入库 → 更新进度
- `run_auto_check(control_id, asset)`：基线自动检查
- `generate_report(report_id)`
- **定时扫描**：beat 每 30s 轮询 `check_scheduled_scans`，匹配 scan_task 中 cron 到点任务并触发（不用动态 beat entry，避免踩坑）

**扫描授权**：目标资产必须在 asset 表中且 `authorized=True`，未登记/未授权直接拒绝并写审计。
**操作审计**：中间件记录所有非 GET 请求 + 关键动作（扫描启动/停止、漏洞关闭等）在 service 内显式写 audit_log。

## 二、前端 frontend/（Vue 3）

页面清单：
- Login
- Dashboard（安全大屏：资产数、漏洞等级分布、趋势、任务状态、等保进度，ECharts，60s 轮询）
- AssetList / AssetDetail / AssetImport
- ScanList / ScanCreate / ScanDetail（进度条实时刷新）/ ScanPolicy
- VulnList / VulnDetail（含 AI 分析结果卡片）/ RemediationList
- ComplianceProjectList / ProjectDetail / ControlEdit（人工测评+证据上传）/ GapAnalysis
- ReportList / ReportView（iframe）
- System：UserManage / RoleManage / AuditLog / EngineManage / AiModelConfig
- AiChat（P1）

axios 封装：`api/request.js` 带 Bearer token、401 跳登录；按模块拆分 api 文件；路由守卫按 perm_code 控制。

## 三、扫描引擎 scanner/（插件化）

- `core/base.py`：`ScannerPlugin` 抽象基类（name/scan_type/detect()/scan()）
- `core/registry.py`：插件注册表；`core/engine_detector.py`：shutil.which 探测 nmap/nuclei/trivy 写入 scan_engine 表
- **内置引擎**（MVP 核心，保证无外部工具也可运行）：
  - builtin_port_scanner：asyncio TCP connect，top-100 端口
  - builtin_service_fingerprint：banner 正则 + 端口默认服务映射
  - builtin_http_scanner：httpx 采集状态码/title/安全响应头缺失/敏感路径
- **真实引擎封装**：nmap（`-oX` XML 解析）、nuclei（JSONL 解析）；detect 失败自动降级内置引擎并标记 `engine_actual`
- **归一化**：`ScanResult` dataclass → 统一 JSON（services + findings：title/severity/cvss/cve_id/affected_component/evidence/solution）
- **去重**：唯一键 `(scanner, cve_id or title_hash, asset_id)`，存在则更新 last_seen，不重复新增

## 四、AI 服务 ai-service/（FastAPI，端口 8002）

- `adapters/base.py`：`ModelAdapter`（chat/embed）
- `adapters/openai_compatible.py`（DeepSeek/Qwen/GLM）、`ollama.py`（P1）
- `adapters/rule_engine.py`：**默认兜底**——漏洞解释模板（severity/cvss 映射话术）、整改建议规则表（nginx/ssh/redis/默认口令/敏感路径关键词匹配）、风险等级评估
- `analyzers/`：vuln/compliance/report analyzer；`prompts/`：提示词模板
- `rag/`：knowledge_document 关键词检索（ILIKE），pgvector 为扩展点
- 分析结果由后端写 `ai_analysis` 表留档（input/prompt/output/evidence_sources/model_type），满足可追溯要求

## 五、等保测评 compliance/

- `templates/djcp_3_seed.json`：内置等保 2.0 三级通用要求检查项样例（10 大分类各 4-6 条，约 40-60 条），`check_type` 区分 auto（系统配置）/manual（制度管理，evidence_required=true）
- 状态机：未检查/检查中/符合/部分符合/不符合/不适用/待人工确认；人工测评只能落终态五选一
- 证据上传：MinIO `secai-evidence/{project_id}/...`，预签名 URL 下载
- 自动检查：linux_baseline_collector（paramiko SSH 或本地采集）映射检查项判定
- 差距分析：分类符合率统计 + rule 评分 + 调 ai-service 生成结论

## 六、报告中心

Jinja2 + 内联 CSS（离线可用，不引外部 JS）：`vuln_report.html`（任务/资产/等级汇总/漏洞明细/整改进度）、`compliance_report.html`（10 大分类符合率/逐项结果/差距分析）。生成走 Celery，下载返回 HTML。

## 七、部署与开发启动

- `deploy/docker-compose.yml`：postgres（pgvector:pg16）、redis、rabbitmq:3-management、minio；开发阶段只启这 4 个，应用本地跑
- 启动流程：docker compose up 基础设施 → conda 建 python3.11 环境 → `alembic upgrade head` → `scripts/seed.py`（admin 用户、角色权限、引擎探测、合规模板、MinIO bucket）→ uvicorn 后端 8000 → celery worker + beat → ai-service 8002 → `npm run dev` 前端 5173（proxy /api → 8000）

## 八、实施顺序

| 阶段 | 内容 | 验证 |
|---|---|---|
| P0 骨架 | monorepo、docker-compose、backend/frontend 骨架、alembic | 4 服务 healthy；`/api/v1/health` 200；seed 跑通 |
| P1 认证 | 用户/角色/权限、JWT 登录、require_perm、审计 | 登录拿 token；401 拦截；审计落库 |
| P2 资产 | asset CRUD、批量导入、授权字段、前端页面 | 页面增删改查、导入资产标记授权 |
| P3 扫描管线 | 插件基类/注册表/探测、3 个内置引擎、nmap/nuclei 封装、任务编排、归一化、去重、授权校验 | 扫描本机资产见进度/服务/漏洞入库；重复扫描不重复 |
| P4 漏洞闭环 | 漏洞列表/详情/状态机、整改工单、复测、关闭、误报、history | 发现→确认→整改→复测→关闭全流程 |
| P5 AI | adapter+rule_engine、漏洞分析、ai_analysis 留档、前端 AI 卡片 | 无 Key 时漏洞详情展示解释+建议+依据 |
| P6 等保 | 模板 seed、项目 CRUD、状态机、证据上传、auto-check、差距分析 | 建项目→自动检查→人工判定→传证据→差距分析 |
| P7 报告 | Jinja2 模板、生成任务、下载 | 生成漏洞/等保 HTML 报告并下载 |
| P8 大屏与定时 | dashboard stats+ECharts、beat 定时扫描、审计/引擎/模型配置页 | 大屏数据正确；cron 任务到点自动执行 |
| P9 收尾 | README、种子知识文档、AI 问答、trivy（P1 可选） | 全流程回归 |

依赖：P0→P1→P2 线性；P3 依赖 P2；P4 依赖 P3；P5 可并行 P3；P6 依赖 P3+P5；P7 依赖 P4+P6；P8 依赖 P3+P4。

## 关键风险与对策
- 无外部扫描工具 → 三个内置引擎必须保证质量（MVP 验收核心）
- Python 3.13 兼容性 → 锁 conda 3.11 环境
- MinIO/RabbitMQ 首次启动 → seed 脚本预建 bucket，compose 显式端口映射
