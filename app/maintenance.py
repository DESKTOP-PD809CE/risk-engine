"""紧急关停 / 维护模式：状态文件、业务拦截中间件与维护页文案。

维护模式开启时，业务入口（/v1、/appeal 等）全部停止对外服务：
- 浏览器/页面请求 -> 302 跳转到 /maintenance；
- API 请求 -> 503 + 结构化 MAINTENANCE 错误（含 maintenance_url）；
管理入口（/admin*）、维护页（/maintenance）、静态资源、/healthz、/metrics 保持可用，
供管理员查看与恢复。状态持久化在数据目录的 maintenance.json。
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from .errors import get_request_id

logger = logging.getLogger("risk.maintenance")

_LOCK = threading.RLock()
_DEFAULT_MESSAGE = "系统正在维护升级，业务暂时不可用，请稍后重试。"


def maintenance_file(data_dir: Path) -> Path:
    return Path(data_dir) / "maintenance.json"


def read_state(data_dir: Path) -> dict[str, Any]:
    path = maintenance_file(data_dir)
    try:
        if not path.is_file():
            return {"enabled": False, "message": "", "updated_at": None, "updated_by": None}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"enabled": False, "message": "", "updated_at": None, "updated_by": None}
        return {
            "enabled": bool(data.get("enabled", False)),
            "message": str(data.get("message") or ""),
            "updated_at": data.get("updated_at"),
            "updated_by": data.get("updated_by"),
        }
    except Exception:
        logger.warning("读取维护状态失败，按未开启处理。")
        return {"enabled": False, "message": "", "updated_at": None, "updated_by": None}


def write_state(
    data_dir: Path,
    *,
    enabled: bool,
    message: str | None = None,
    updated_by: str = "admin",
) -> dict[str, Any]:
    path = maintenance_file(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    current = read_state(data_dir)
    state = {
        "enabled": bool(enabled),
        "message": (message if message is not None else current.get("message") or "")[:300],
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "updated_by": updated_by,
    }
    with _LOCK:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return state


def _is_exempt(path: str) -> bool:
    if path in ("/maintenance", "/healthz", "/metrics"):
        return True
    if path == "/admin" or path.startswith("/admin/"):
        return True
    if path.startswith("/static/"):
        return True
    return False


class MaintenanceMiddleware(BaseHTTPMiddleware):
    """维护模式业务拦截。放在 RequestContext 之内，保留 request_id 与访问日志。"""

    def __init__(self, app: Any, *, settings: Any) -> None:
        super().__init__(app)
        self.settings = settings

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        state = read_state(self.settings.data_dir)
        if not state["enabled"] or _is_exempt(request.url.path):
            return await call_next(request)
        message = state["message"] or _DEFAULT_MESSAGE
        accept = (request.headers.get("accept") or "").lower()
        wants_html = request.method in ("GET", "HEAD") and "text/html" in accept
        if wants_html and not request.url.path.startswith("/v1/"):
            response = RedirectResponse(url="/maintenance", status_code=302)
            response.headers["Cache-Control"] = "no-store"
            return response
        payload = {
            "request_id": get_request_id(request),
            "error": {
                "code": "MAINTENANCE",
                "message": message,
                "user_action": "系统维护中，请稍后重试；页面请求会自动跳转维护页。",
                "retry_after": 60,
                "appeal_url": None,
            },
            "maintenance": True,
            "maintenance_url": "/maintenance",
        }
        response = JSONResponse(content=payload, status_code=503)
        response.headers["Retry-After"] = "60"
        response.headers["Cache-Control"] = "no-store"
        return response


def maintenance_page_html(state: dict[str, Any], *, footer: str = "观澜 · 反爬虫行为风险引擎 · 维护窗口") -> str:
    import html

    enabled = bool(state.get("enabled"))
    message = state.get("message") or _DEFAULT_MESSAGE
    title = "系统维护中" if enabled else "系统运行正常"
    body = (
        f'<p class="msg">{html.escape(message)}</p><p class="sub">维护完成后页面会自动恢复，无需手动操作。</p>'
        if enabled
        else '<p class="msg">当前未处于维护模式。</p>'
    )
    refresh = '<meta http-equiv="refresh" content="30">' if enabled else ""
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">{refresh}<title>{title}</title>
<style>
:root{{color-scheme:dark}}*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:radial-gradient(800px 460px at 50% -10%,#14253b 0%,#0b1018 62%);color:#e8eef7;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}}
.card{{width:min(520px,100%);background:#131b27;border:1px solid #263548;border-radius:18px;padding:36px 32px;box-shadow:0 28px 90px rgba(0,0,0,.5);text-align:center}}
.logo{{width:54px;height:54px;border-radius:14px;margin:0 auto 18px;background:linear-gradient(135deg,#2563eb,#0ea5e9);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:22px}}
h1{{font-size:24px;margin:0 0 14px}}.msg{{font-size:15px;line-height:1.8;color:#d7e2f0;margin:0 0 10px}}.sub{{font-size:13px;color:#8ea2ba;line-height:1.7;margin:0}}
.line{{height:1px;background:linear-gradient(90deg,transparent,#2b3e57,transparent);margin:24px 0 16px}}
.foot{{font-size:12px;color:#71839a}}
</style></head><body><main class="card"><div class="logo">R</div><h1>{title}</h1>{body}<div class="line"></div><div class="foot">{html.escape(footer)}</div></main></body></html>"""
