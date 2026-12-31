# syntax=docker/dockerfile:1
# 反爬虫行为风险引擎（Risk Engine）生产镜像
# 默认仅依赖 CPU；不包含训练依赖（onnx 仅开发期使用）。
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data \
    DB_PATH=/data/risk_engine.db \
    EVIDENCE_DIR=/data/evidence \
    POLICY_PATH=/app/policies/rules.json \
    MODEL_DIR=/app/models

WORKDIR /app

# 以非 root 用户运行；/data 与 /app/policies 需要可写（策略热更新、SQLite、证据）
RUN groupadd --system --gid 10001 risk \
    && useradd --system --uid 10001 --gid risk --home-dir /app --shell /usr/sbin/nologin risk \
    && mkdir -p /data /app/policies /app/models \
    && chown -R risk:risk /data /app/policies /app/models

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY policies ./policies
COPY models ./models
COPY scripts ./scripts

RUN chown -R risk:risk /app/app /app/policies /app/models /app/scripts

USER risk

EXPOSE 8080

# 健康检查：即使 Redis 降级、模型缺失，/healthz 也返回 200；SQLite 不可用才 503。
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"]

# 入口：python -m app 读取 HOST/PORT；Uvicorn 默认 access 日志关闭（由应用输出脱敏日志）。
CMD ["python", "-m", "app"]
