"""FastAPI 应用入口：装配路由、中间件、静态页面与可观测性接口。"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .admin import router as admin_router
from .appeal import router as appeal_router
from .config import ConfigError, Settings
from .context import AppContext
from .errors import AppError, get_request_id, register_exception_handlers
from .metrics import RequestMetricsMiddleware
from .maintenance import MaintenanceMiddleware, maintenance_page_html, read_state
from .middleware import BodyLimitMiddleware, RequestContextMiddleware
from .risk import router as risk_router

logger = logging.getLogger("risk.main")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def configure_logging(level: str = "INFO") -> None:
    """配置日志，并关闭 Uvicorn 默认访问日志（可能记录查询串）。

    访问日志由 RequestContextMiddleware 统一输出：不含查询串、UA、Cookie、请求体。
    """
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=getattr(logging, level.upper(), logging.INFO),
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    else:
        root.setLevel(getattr(logging, level.upper(), logging.INFO))
    # 确保 uvicorn 默认 access 日志不输出原始 URL（含 query）
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("uvicorn.access").propagate = False


def _safe_metrics_snapshot(ctx: AppContext) -> tuple[dict[str, float], dict[str, str], dict[str, Any]]:
    """为 /metrics 构造动态 gauge 与版本标签；任何组件异常都不影响指标输出。"""
    extra: dict[str, float] = {}
    info: dict[str, str] = {"version": ctx.settings.service_version}
    status: dict[str, Any] = {}
    try:
        snap = ctx.health_snapshot()
        status = snap
        redis = snap.get("redis", {})
        model = snap.get("model", {})
        policy = snap.get("policy", {})
        extra["redis_up"] = 1.0 if redis.get("status") == "ok" else 0.0
        extra["redis_degraded"] = 1.0 if redis.get("status") == "degraded" else 0.0
        extra["model_loaded"] = 1.0 if model.get("loaded") else 0.0
        extra["model_degraded"] = 1.0 if model.get("status") == "degraded" else 0.0
        info["policy_version"] = str(policy.get("version", "unknown"))
        info["model_version"] = str(model.get("version", "rules-fallback"))
        try:
            counts = ctx.storage.overview_counts()
            extra["appeals_pending"] = float(counts.get("appeals_pending", 0))
        except Exception:  # pragma: no cover
            pass
        try:
            extra["active_allowlist"] = float(ctx.storage.count_active_allowlist())
        except Exception:  # pragma: no cover
            pass
    except Exception:  # pragma: no cover - 指标接口降级为纯进程内指标
        logger.warning("构造 /metrics 动态指标失败，仅输出进程内指标。")
    return extra, info, status


def create_app(settings: Settings | None = None) -> FastAPI:
    """应用工厂。测试可传入自定义 Settings（临时目录/策略/Redis）。"""
    if settings is None:
        settings = Settings.from_env()
    configure_logging(settings.log_level)
    ctx = AppContext(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "服务启动 service=%s version=%s host=%s port=%s env=%s",
            settings.app_name, settings.service_version, settings.host, settings.port, settings.app_env,
        )
        yield
        ctx.close()

    docs_enabled = bool(settings.enable_docs)
    app = FastAPI(
        title="反爬虫行为风险引擎",
        description="独立 Risk Engine 微服务：规则 + 轻量序列模型 + 可解释动作。",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.ctx = ctx

    register_exception_handlers(app)

    # 中间件顺序（后添加的在外层）：RequestContext → Metrics → BodyLimit → 路由/异常处理
    app.add_middleware(BodyLimitMiddleware, settings=settings)
    app.add_middleware(RequestMetricsMiddleware, metrics=ctx.metrics)
    app.add_middleware(MaintenanceMiddleware, settings=settings)
    app.add_middleware(RequestContextMiddleware)

    # ---- 基础页面 ----
    @app.get("/", include_in_schema=False)
    def index() -> RedirectResponse:
        """根路径引导至申诉页面（面向被拦截用户；管理端在 /admin）。"""
        return RedirectResponse(url="/appeal", status_code=307)

    @app.get("/appeal", include_in_schema=False)
    def appeal_page() -> FileResponse:
        page = STATIC_DIR / "appeal.html"
        if not page.is_file():
            raise AppError("NOT_FOUND")
        return FileResponse(page, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})

    @app.get("/maintenance", include_in_schema=False)
    def maintenance_page() -> HTMLResponse:
        """维护窗口页面：紧急关停期间业务请求会跳转到这里；始终可访问。"""
        state = read_state(settings.data_dir)
        return HTMLResponse(
            maintenance_page_html(state),
            headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"},
        )

    # ---- 健康检查 ----
    @app.get("/healthz")
    def healthz(request: Request) -> JSONResponse:
        """健康检查：服务、Redis、模型、数据库与策略状态；Redis/模型降级时 HTTP 仍为 200。"""
        snapshot = ctx.health_snapshot()
        snapshot["maintenance"] = read_state(settings.data_dir)
        snapshot["request_id"] = get_request_id(request)
        return JSONResponse(content=snapshot, headers={"Cache-Control": "no-store"})

    # ---- Prometheus 指标 ----
    @app.get("/metrics")
    def metrics(request: Request) -> Response:
        extra, info, _status = _safe_metrics_snapshot(ctx)
        body = ctx.metrics.render(extra_gauges=extra, info_labels=info)
        return Response(
            content=body,
            media_type="text/plain; version=0.0.4; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    # ---- 业务路由 ----
    app.include_router(risk_router)
    app.include_router(appeal_router)
    app.include_router(admin_router)

    # ---- 静态资源（无外链、纯原生前端） ----
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    else:  # pragma: no cover - 仓库始终包含静态目录
        logger.warning("未找到静态资源目录 %s，/admin 与 /appeal 页面将不可用。", STATIC_DIR)

    return app


def _load_app() -> FastAPI:
    try:
        return create_app()
    except ConfigError as exc:
        logging.basicConfig(level=logging.ERROR)
        logging.getLogger("risk.main").error("配置错误，服务无法启动：%s", exc)
        raise


app = _load_app()

__all__ = ["app", "create_app", "configure_logging"]
