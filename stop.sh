#!/usr/bin/env bash
# 停止由 start.sh 启动的应用进程（基础服务容器保留，可手动 docker compose down）
ROOT="$(cd "$(dirname "$0")" && pwd)"
RUN_DIR="$ROOT/.run"

for name in frontend beat worker backend ai-service; do
  pid_file="$RUN_DIR/$name.pid"
  if [ -f "$pid_file" ]; then
    pid="$(cat "$pid_file")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "停止 $name (pid $pid)"
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pid_file"
  fi
done

# 兜底清理残留端口占用
lsof -ti tcp:8000 tcp:8002 tcp:5173 2>/dev/null | xargs -r kill -9 2>/dev/null || true
pkill -f "app.core.celery_app" 2>/dev/null || true
echo "已停止 SecAI 应用进程。"
