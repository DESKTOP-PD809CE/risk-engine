"""纯 ASGI 中间件：请求上下文（追踪号/安全头/访问日志）与请求体大小限制。"""

from __future__ import annotations

import logging
import time
from typing import Any

from starlette.datastructures import MutableHeaders

from .errors import (
    apply_security_headers,
    generate_request_id,
    make_error_response,
    no_store_for_path,
)
from .privacy import mask_ip

logger = logging.getLogger("risk.access")


def _safe_path(raw: Any) -> str:
    path = str(raw or "/")
    path = path.split("?", 1)[0].split("#", 1)[0]
    return path[:160]


class RequestContextMiddleware:
    """为每个请求生成 request_id、注入安全响应头、输出脱敏访问日志。

    不记录查询串、请求体、UA、Cookie、Referer；客户端 IP 仅记录脱敏值。
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        request_id = generate_request_id()
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        method = str(scope.get("method", "GET"))
        path = _safe_path(scope.get("path", "/"))
        start = time.perf_counter()
        status_holder = {"status": 500}

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                apply_security_headers(headers)
                if no_store_for_path(path):
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            status = int(status_holder["status"])
            client = scope.get("client") or ("", 0)
            host = client[0] if client else ""
            # 静态资源不打访问日志，避免噪音；其余仅记录脱敏信息。
            if not path.startswith("/static/"):
                logger.info(
                    "request_id=%s method=%s path=%s status=%s duration_ms=%.1f ip=%s",
                    request_id, method, path, status, elapsed_ms, mask_ip(host) if host else "-",
                )


class BodyLimitMiddleware:
    """按路径限制请求体大小：普通 API 256KB，申诉（含附件）16MB。

    提前检查 Content-Length，并在流式读取时累计实际字节数，防止 chunked 绕过。
    超限返回统一 413 友好 JSON（带 request_id），不进入路由。
    """

    def __init__(self, app: Any, settings: Any) -> None:
        self.app = app
        self.settings = settings

    def _limit_for(self, scope: dict[str, Any]) -> tuple[int, bool]:
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        if method == "POST" and path in {"/v1/appeal", "/v1/appeal/"}:
            return int(self.settings.max_appeal_body_bytes), True
        return int(self.settings.max_body_bytes), False

    async def _reject(self, scope: dict[str, Any], send: Any, *, limit: int, is_appeal: bool) -> None:
        state = scope.get("state") or {}
        request_id = state.get("request_id") or generate_request_id()
        path = _safe_path(scope.get("path", "/"))
        if is_appeal:
            mb = max(1, int(self.settings.max_evidence_file_bytes) // (1024 * 1024))
            count = int(self.settings.max_evidence_files)
            total_mb = max(1, int(self.settings.max_appeal_body_bytes) // (1024 * 1024))
            user_action = f"请减少附件数量或压缩后重试（最多 {count} 个附件、单个不超过 {mb}MB、总大小不超过 {total_mb}MB）。"
        else:
            user_action = "请精简请求内容后重试；如为申诉附件，请前往申诉页面提交。"
        response = make_error_response(
            request_id,
            "PAYLOAD_TOO_LARGE",
            path,
            user_action=user_action,
            extra_headers={"Connection": "close"},
        )
        await response(scope, _empty_receive, send)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        limit, is_appeal = self._limit_for(scope)
        headers: dict[bytes, bytes] = {k.lower(): v for k, v in (scope.get("headers") or [])}
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                declared = int(raw_length.decode("ascii", errors="ignore").strip() or "0")
            except ValueError:
                declared = 0
            if declared > limit:
                await self._reject(scope, send, limit=limit, is_appeal=is_appeal)
                return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            chunk = message.get("body", b"") or b""
            total += len(chunk)
            if total > limit:
                await self._reject(scope, send, limit=limit, is_appeal=is_appeal)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        sent = {"done": False}

        async def replay_receive() -> dict[str, Any]:
            if not sent["done"]:
                sent["done"] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)


async def _empty_receive() -> dict[str, Any]:
    return {"type": "http.disconnect"}
