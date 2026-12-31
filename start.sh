#!/usr/bin/env bash
# 本地一键启动脚本（Linux / macOS / WSL / Git Bash）
# 用法：bash start.sh              # 创建 .venv、安装依赖、启动服务
#       SKIP_INSTALL=1 bash start.sh  # 已安装依赖时跳过 pip install
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV_DIR="${VENV_DIR:-.venv}"

if [ ! -x "$VENV_DIR/bin/python" ]; then
  echo "[start] 创建虚拟环境 $VENV_DIR ..."
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
PY="$VENV_DIR/bin/python"

if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  echo "[start] 安装运行依赖 ..."
  "$PY" -m pip install --upgrade pip >/dev/null
  "$PY" -m pip install -r requirements.txt
fi

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[start] 已生成 .env（请修改 ADMIN_TOKEN / HASH_SALT；未启动 Redis 时会自动降级为进程内存储）"
fi

echo "[start] 启动 Risk Engine：http://127.0.0.1:${PORT:-8080}  （管理后台 /admin，申诉页 /appeal）"
exec "$PY" -m app
