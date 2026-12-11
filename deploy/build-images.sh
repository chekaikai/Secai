#!/usr/bin/env bash
# 构建并推送 SecAI 三个业务镜像
# 用法：REGISTRY=harbor.example.com/secai TAG=v1.2.0 ./deploy/build-images.sh
set -euo pipefail

REGISTRY="${REGISTRY:-harbor.example.com/secai}"
TAG="${TAG:-$(date +%Y%m%d)-$(git rev-parse --short HEAD 2>/dev/null || echo manual)}"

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
