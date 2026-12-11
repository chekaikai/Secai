#!/usr/bin/env bash
# SecAI 一键启动脚本：基础服务 → 初始化数据 → 后端/AI/Worker/Beat/前端
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
RUN_DIR="$ROOT/.run"
mkdir -p "$RUN_DIR"

PYTHON="${PYTHON:-/opt/anaconda3/envs/secai/bin/python}"
[ -x "$PYTHON" ] || PYTHON=python3

echo "[1/4] 启动基础服务（PostgreSQL / Redis / RabbitMQ）..."
(cd "$ROOT/deploy" && docker compose up -d postgres redis rabbitmq)

echo "      等待 PostgreSQL 就绪..."
for _ in $(seq 1 30); do
  docker exec secai-postgres pg_isready -U secai >/dev/null 2>&1 && break
  sleep 1
done
for _ in $(seq 1 30); do
  docker exec secai-rabbitmq rabbitmq-diagnostics -q ping >/dev/null 2>&1 && break
  sleep 1
done

echo "[2/4] 初始化数据库（仅当无用户数据时执行）..."
cd "$ROOT"
if ! "$PYTHON" - <<'PY' 2>/dev/null
import sys
sys.path[:0] = [".", "./compliance"]
from backend.app.core.database import SessionLocal
from backend.app.models.user import User
db = SessionLocal()
sys.exit(0 if db.query(User).count() else 1)
PY
then
  "$PYTHON" backend/scripts/seed.py
fi

echo "[3/4] 启动后端服务..."
# AI 服务（离线规则引擎兜底）
(cd "$ROOT/ai-service" && nohup "$PYTHON" -m uvicorn main:app --host 0.0.0.0 --port 8002 \
  > "$RUN_DIR/ai-service.log" 2>&1 & echo $! > "$RUN_DIR/ai-service.pid")

(cd "$ROOT/backend" && nohup "$PYTHON" -m uvicorn app.main:app --host 0.0.0.0 --port 8000 \
  > "$RUN_DIR/backend.log" 2>&1 & echo $! > "$RUN_DIR/backend.pid")

(cd "$ROOT/backend" && nohup "$PYTHON" -m celery -A app.core.celery_app worker \
  -Q default,report -l info --pool=solo > "$RUN_DIR/worker.log" 2>&1 & echo $! > "$RUN_DIR/worker.pid")

(cd "$ROOT/backend" && nohup "$PYTHON" -m celery -A app.core.celery_app beat -l info \
  > "$RUN_DIR/beat.log" 2>&1 & echo $! > "$RUN_DIR/beat.pid")

echo "[4/4] 启动前端..."
(cd "$ROOT/frontend" && nohup npm run dev -- --host 0.0.0.0 \
  > "$RUN_DIR/frontend.log" 2>&1 & echo $! > "$RUN_DIR/frontend.pid")

sleep 3
echo ""
echo "SecAI 已启动："
echo "  前端:      http://localhost:5173"
echo "  后端 API:  http://localhost:8000/api/v1/health"
echo "  AI 服务:   http://localhost:8002/health"
echo "  账号:      admin / admin123"
echo "  日志目录:  $RUN_DIR"
