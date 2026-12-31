"""统一错误模型、错误文案与 FastAPI 异常处理。

安全约定：
- 响应中绝不包含堆栈、异常原文、内部路径、Redis/SQLite 错误详情、模型路径；
- 所有错误均为统一 JSON，并带 request_id 与可操作的 user_action；
- 服务端日志只记录脱敏后的请求信息与异常类型/堆栈，不记录请求体、UA、Cookie。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException

from .privacy import new_opaque_id

logger = logging.getLogger("risk.errors")

# 响应安全头；CSP 兼容纯静态前端（无内联脚本/样式/外链）。
SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; connect-src 'self'; object-src 'none'"
    ),
}


def apply_security_headers(headers: MutableHeaders) -> None:
    """写入安全响应头（已存在时不重复覆盖）。"""
    for key, value in SECURITY_HEADERS.items():
        if key not in headers:
            headers[key] = value


def no_store_for_path(path: str) -> bool:
    """动态接口与页面禁止缓存；静态资源允许浏览器缓存。"""
    return not path.startswith("/static/")


def generate_request_id() -> str:
    return new_opaque_id("req", 12)  # req- + 24 hex


@dataclass(frozen=True)
class ErrorSpec:
    code: str
    status_code: int
    message: str
    user_action: str
    retry_after: int | None = None


# 错误目录：code -> 默认 HTTP 状态与中文文案。
ERROR_CATALOG: dict[str, ErrorSpec] = {
    "INVALID_REQUEST": ErrorSpec(
        "INVALID_REQUEST", 400,
        "请求参数有误，请检查后重试。",
        "请确认必填字段完整、格式正确（如时间戳、路径、行为摘要），修改后重试。",
    ),
    "INVALID_JSON": ErrorSpec(
        "INVALID_JSON", 400,
        "请求内容不是有效的 JSON。",
        "请检查请求体格式，确保为合法 JSON 后重试。",
    ),
    "INVALID_TICKET": ErrorSpec(
        "INVALID_TICKET", 400,
        "工单号格式不正确。",
        "工单号应以 AP- 开头，例如 AP-20261230-7KQ2MX；请检查后重试。",
    ),
    "REQUEST_NOT_FOUND": ErrorSpec(
        "REQUEST_NOT_FOUND", 400,
        "未找到对应的访问记录。",
        "请从拦截提示页复制完整的请求编号（req- 开头）后重试。",
    ),
    "INVALID_EVIDENCE": ErrorSpec(
        "INVALID_EVIDENCE", 400,
        "附件不符合要求。",
        "仅支持 PNG/JPG/WebP/GIF/PDF 图片或文档，单个文件不超过 5MB，最多 3 个；请调整后重新上传。",
    ),
    "HUMAN_CHECK_REQUIRED": ErrorSpec(
        "HUMAN_CHECK_REQUIRED", 400,
        "请先完成人机校验。",
        "请刷新页面，完成题目验证后重新提交。",
    ),
    "HUMAN_CHECK_FAILED": ErrorSpec(
        "HUMAN_CHECK_FAILED", 400,
        "人机校验未通过。",
        "请重新填写题目答案后再试；若多次失败，请刷新页面获取新题目。",
    ),
    "INVALID_REVIEW_ACTION": ErrorSpec(
        "INVALID_REVIEW_ACTION", 400,
        "审核操作无效。",
        "请选择放行、维持原判或升级人工后再提交。",
    ),
    "INVALID_POLICY": ErrorSpec(
        "INVALID_POLICY", 400,
        "策略配置校验未通过，原策略保持生效。",
        "请检查阈值、动作 TTL、失败策略与权重取值后重试。",
    ),
    "ADMIN_ACCESS_DENIED": ErrorSpec(
        "ADMIN_ACCESS_DENIED", 403,
        "管理后台仅允许本机访问。",
        "请在服务器本机通过 127.0.0.1 访问；如需远程管理，请由运维配置 ADMIN_BIND、ADMIN_TOKEN 并限制网络访问。",
    ),
    "ADMIN_AUTH_REQUIRED": ErrorSpec(
        "ADMIN_AUTH_REQUIRED", 401,
        "需要登录后才能访问管理后台。",
        "请输入管理员 Token 登录后重试。",
    ),
    "INVALID_ADMIN_TOKEN": ErrorSpec(
        "INVALID_ADMIN_TOKEN", 401,
        "管理员凭证不正确。",
        "请检查输入的 Token 是否正确；如遗忘请联系运维确认 ADMIN_TOKEN。",
    ),
    "FORBIDDEN": ErrorSpec(
        "FORBIDDEN", 403,
        "无权访问该资源。",
        "请确认访问权限；管理操作请先登录管理后台。",
    ),
    "APPEAL_NOT_FOUND": ErrorSpec(
        "APPEAL_NOT_FOUND", 404,
        "未找到该申诉工单。",
        "请检查工单号是否正确（形如 AP-20261230-XXXXXX），或确认是否提交成功。",
    ),
    "DECISION_NOT_FOUND": ErrorSpec(
        "DECISION_NOT_FOUND", 404,
        "未找到对应的判定记录。",
        "请刷新判定列表后重试。",
    ),
    "EVIDENCE_NOT_FOUND": ErrorSpec(
        "EVIDENCE_NOT_FOUND", 404,
        "未找到该证据文件。",
        "请刷新工单详情后重试；如文件已失效，请联系提交人重新申诉。",
    ),
    "NOT_FOUND": ErrorSpec(
        "NOT_FOUND", 404,
        "未找到请求的资源。",
        "请检查访问地址是否正确；如需申诉，请前往申诉页面。",
    ),
    "METHOD_NOT_ALLOWED": ErrorSpec(
        "METHOD_NOT_ALLOWED", 405,
        "该接口不支持此请求方法。",
        "请使用接口规定的方法重试（例如 GET 或 POST）。",
    ),
    "APPEAL_ALREADY_REVIEWED": ErrorSpec(
        "APPEAL_ALREADY_REVIEWED", 409,
        "该申诉已完成审核，不能重复处理。",
        "请刷新工单查看最新状态；如确需重新处理，请联系管理员。",
    ),
    "PAYLOAD_TOO_LARGE": ErrorSpec(
        "PAYLOAD_TOO_LARGE", 413,
        "提交内容过大，无法处理。",
        "请压缩或减少附件后重试（单个附件不超过 5MB，最多 3 个）；普通接口请求体不超过 256KB。",
    ),
    "UNSUPPORTED_MEDIA_TYPE": ErrorSpec(
        "UNSUPPORTED_MEDIA_TYPE", 415,
        "不支持的内容类型。",
        "请使用 application/json 或 multipart/form-data 提交。",
    ),
    "RATE_LIMITED": ErrorSpec(
        "RATE_LIMITED", 429,
        "请求过于频繁，请稍后再试。",
        "请稍等片刻后重试；如为申诉提交，请等待冷却时间结束后再试。",
    ),
    "SERVICE_UNAVAILABLE": ErrorSpec(
        "SERVICE_UNAVAILABLE", 503,
        "服务暂时不可用，请稍后重试。",
        "请等待几秒后重试；如问题持续，请记录 request_id 并稍后再试。",
        retry_after=5,
    ),
    "RISK_ENGINE_UNAVAILABLE": ErrorSpec(
        "RISK_ENGINE_UNAVAILABLE", 503,
        "安全校验服务暂时不可用。",
        "为保障账号与交易安全，请稍后重试；如急需操作，请等待片刻后再次尝试。",
        retry_after=5,
    ),
    "INTERNAL_ERROR": ErrorSpec(
        "INTERNAL_ERROR", 500,
        "服务开小差了，请稍后重试。",
        "请稍后重试；如问题持续，请记录 request_id 并联系管理员。",
    ),
}


class AppError(Exception):
    """业务错误：由统一处理器转换为友好 JSON。"""

    def __init__(
        self,
        code: str,
        *,
        message: str | None = None,
        user_action: str | None = None,
        status_code: int | None = None,
        retry_after: int | None = None,
        appeal_url: str | None = None,
        headers: dict[str, str] | None = None,
        log_detail: str | None = None,
    ) -> None:
        spec = ERROR_CATALOG.get(code) or ERROR_CATALOG["INTERNAL_ERROR"]
        self.code = spec.code if code in ERROR_CATALOG else "INTERNAL_ERROR"
        self.status_code = status_code or spec.status_code
        self.message = message or spec.message
        self.retry_after = retry_after if retry_after is not None else spec.retry_after
        if user_action is not None:
            self.user_action = user_action
        elif self.retry_after is not None and self.code == "RATE_LIMITED":
            self.user_action = f"等待 {self.retry_after} 秒后重试，或稍后再提交申诉。"
        else:
            self.user_action = spec.user_action
        self.appeal_url = appeal_url
        self.headers = headers or {}
        self.log_detail = log_detail
        super().__init__(self.message)


def get_request_id(request: Request | None) -> str:
    """读取中间件注入的 request_id；极端情况下兜底生成。"""
    if request is not None:
        rid = getattr(request.state, "request_id", None)
        if rid:
            return str(rid)
    return generate_request_id()


def _safe_path(path: str) -> str:
    clean = (path or "").split("?", 1)[0].split("#", 1)[0]
    return clean[:160]


def _appeal_url_for(request_id: str, path: str) -> str | None:
    clean = _safe_path(path)
    if clean.startswith("/admin"):
        return None
    if clean.startswith("/v1/appeal"):
        # 申诉相关错误不把本次追踪号当作“被拦截请求号”预填，避免误导。
        return "/appeal"
    return f"/appeal?request_id={request_id}"


def build_error_response(
    *,
    request_id: str,
    error: AppError,
    path: str,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    """构造统一错误响应；包含错误体、重试头与安全头。"""
    appeal_url = error.appeal_url
    if appeal_url is None:
        appeal_url = _appeal_url_for(request_id, path)
    payload: dict[str, Any] = {
        "request_id": request_id,
        "error": {
            "code": error.code,
            "message": error.message,
            "user_action": error.user_action,
            "retry_after": error.retry_after,
            "appeal_url": appeal_url,
        },
    }
    headers: dict[str, str] = {}
    if error.retry_after is not None and error.status_code in {429, 503}:
        headers["Retry-After"] = str(int(error.retry_after))
    headers.update(error.headers)
    if extra_headers:
        headers.update(extra_headers)
    headers["X-Request-ID"] = request_id
    headers.setdefault("Cache-Control", "no-store")
    for key, value in SECURITY_HEADERS.items():
        headers.setdefault(key, value)
    return JSONResponse(status_code=error.status_code, content=payload, headers=headers)


def make_error_response(
    request_id: str,
    code: str,
    path: str,
    *,
    retry_after: int | None = None,
    message: str | None = None,
    user_action: str | None = None,
    appeal_url: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    """不通过异常对象直接构造错误响应（用于中间件/限流等）。"""
    error = AppError(
        code,
        message=message,
        user_action=user_action,
        retry_after=retry_after,
        appeal_url=appeal_url,
    )
    return build_error_response(request_id=request_id, error=error, path=path, extra_headers=extra_headers)


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    """业务 AppError 处理器。"""
    request_id = get_request_id(request)
    path = _safe_path(request.url.path)
    if exc.status_code >= 500:
        logger.error("business_error request_id=%s code=%s path=%s", request_id, exc.code, path)
    else:
        logger.info(
            "business_error request_id=%s code=%s path=%s detail=%s",
            request_id, exc.code, path, (exc.log_detail or "")[:200],
        )
    return build_error_response(request_id=request_id, error=exc, path=path)


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """请求校验失败：统一返回 400 INVALID_REQUEST，不暴露 Pydantic 堆栈与输入值。"""
    request_id = get_request_id(request)
    path = _safe_path(request.url.path)
    # 仅记录字段位置与错误类型，不记录输入内容（可能含联系方式等敏感信息）。
    safe_errors: list[str] = []
    try:
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", [])[:6])
            safe_errors.append(f"{loc}:{err.get('type', 'invalid')}")
    except Exception:  # pragma: no cover - 防御
        safe_errors = ["unknown"]
    logger.info("validation_error request_id=%s path=%s fields=%s", request_id, path, ",".join(safe_errors)[:400])
    error = AppError("INVALID_REQUEST")
    return build_error_response(request_id=request_id, error=error, path=path)


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """框架 HTTP 异常（404/405 等）统一映射为友好 JSON。"""
    request_id = get_request_id(request)
    path = _safe_path(request.url.path)
    status = int(getattr(exc, "status_code", 500) or 500)
    code_map = {
        400: "INVALID_REQUEST",
        401: "ADMIN_AUTH_REQUIRED" if path.startswith("/admin") else "FORBIDDEN",
        403: "ADMIN_ACCESS_DENIED" if path.startswith("/admin") else "FORBIDDEN",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        409: "APPEAL_ALREADY_REVIEWED" if path.startswith("/admin") else "INVALID_REQUEST",
        413: "PAYLOAD_TOO_LARGE",
        415: "UNSUPPORTED_MEDIA_TYPE",
        422: "INVALID_REQUEST",
        429: "RATE_LIMITED",
        503: "SERVICE_UNAVAILABLE",
    }
    code = code_map.get(status)
    if code is None:
        code = "INTERNAL_ERROR" if status >= 500 else "INVALID_REQUEST"
    error = AppError(code)
    if status >= 500:
        logger.error("http_error request_id=%s status=%s path=%s", request_id, status, path)
    else:
        logger.info("http_error request_id=%s status=%s path=%s", request_id, status, path)
    # 405 时补充 Allow 头（若框架提供）
    extra: dict[str, str] = {}
    allow = getattr(exc, "headers", None) or {}
    if "allow" in {str(k).lower() for k in allow}:
        for key, value in allow.items():
            if str(key).lower() == "allow":
                extra["Allow"] = str(value)
    return build_error_response(request_id=request_id, error=error, path=path, extra_headers=extra)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """兜底异常：日志记录堆栈（仅服务端），响应不泄露任何内部细节。"""
    request_id = get_request_id(request)
    path = _safe_path(request.url.path)
    logger.exception("unhandled_error request_id=%s path=%s", request_id, path)
    error = AppError("INTERNAL_ERROR")
    return build_error_response(request_id=request_id, error=error, path=path)


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, unhandled_exception_handler)
