"""管理后台：页面、登录、概览、判定、申诉审核、手动放行、策略与审计。

访问控制（默认本地优先）：
1. 回环/测试来源（127.0.0.1、::1、testclient）默认可访问管理页面与登录；
2. 非回环来源：仅当 ADMIN_BIND 为非回环地址（如 0.0.0.0）且已配置 ADMIN_TOKEN
   时才允许，并且必须通过 Token 登录；否则返回 403 ADMIN_ACCESS_DENIED；
3. ADMIN_TOKEN 未设置时：仅回环来源可访问，无需登录（启动日志会告警）；
4. Cookie 采用 HMAC 签名（HttpOnly + SameSite=Strict），写操作额外校验
   Origin / Sec-Fetch-Site，降低 CSRF 风险；同时支持 Bearer / X-Admin-Token 供 curl 使用。
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import re
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse

from .constants import (
    ACTIONS,
    ACTION_LABELS,
    APPEAL_STATUSES,
    APPEAL_STATUS_META,
    TICKET_RE,
)
from .errors import AppError, get_request_id
from .host_emergency import apply_host_emergency
from .maintenance import read_state, write_state
from .privacy import hash_ip, mask_ip, safe_origin_matches
from .schemas import (
    AdminLoginInput,
    EdrFileScanInput,
    EdrPortActionInput,
    EmergencyInput,
    ManualReleaseInput,
    ShieldInput,
    PolicyUpdateInput,
    ReviewInput,
)
from .storage import (
    AppealConflictError,
    AppealNotFoundError,
    DecisionNotFoundError,
    iso_now,
)

logger = logging.getLogger("risk.admin")

router = APIRouter(tags=["admin"])

COOKIE_NAME = "risk_admin_session"
STATIC_DIR = Path(__file__).resolve().parent / "static"

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{3,79}$")

# 审核动作别名：标准 release/uphold/escalate，同时兼容常见英文与中文写法。
_REVIEW_ALIASES: dict[str, str] = {
    "release": "release",
    "approve": "release",
    "approved": "release",
    "allow": "release",
    "pass": "release",
    "accept": "release",
    "放行": "release",
    "uphold": "uphold",
    "reject": "uphold",
    "rejected": "uphold",
    "maintain": "uphold",
    "keep": "uphold",
    "deny": "uphold",
    "维持": "uphold",
    "维持原判": "uphold",
    "escalate": "escalate",
    "escalated": "escalate",
    "manual": "escalate",
    "review": "escalate",
    "升级": "escalate",
    "升级人工": "escalate",
}


# ---------------------------------------------------------------------------
# 访问控制辅助
# ---------------------------------------------------------------------------
def _ctx(request: Request) -> Any:
    return request.app.state.ctx


def _socket_host(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return ""


def _is_local_host(host: str) -> bool:
    value = (host or "").strip().lower()
    if value in {"testclient", "localhost"}:
        return True
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return False


def _guard_admin_ip(request: Request) -> None:
    """管理面来源校验：默认仅回环；远程需要 ADMIN_BIND 非回环 + ADMIN_TOKEN。"""
    ctx = _ctx(request)
    host = _socket_host(request)
    if _is_local_host(host):
        return
    if ctx.settings.admin_local_only or not ctx.settings.admin_token:
        logger.warning("admin_access_denied request_id=%s ip=%s", get_request_id(request), mask_ip(host))
        raise AppError("ADMIN_ACCESS_DENIED")


def _session_secret(ctx: Any) -> bytes:
    token = ctx.settings.admin_token or ""
    raw = f"risk-admin-session:{token}:{ctx.settings.hash_salt}".encode("utf-8")
    return hashlib.sha256(raw).digest()


def _make_session_cookie(ctx: Any) -> tuple[str, int]:
    ttl = int(ctx.settings.admin_session_ttl_seconds)
    expires = int(time.time()) + ttl
    message = f"v1.{expires}"
    signature = hmac.new(_session_secret(ctx), message.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{message}.{signature}", ttl


def _verify_session_cookie(ctx: Any, value: str | None) -> bool:
    if not value or not ctx.settings.admin_token:
        return False
    parts = value.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        return False
    try:
        expires = int(parts[1])
    except ValueError:
        return False
    if expires <= int(time.time()):
        return False
    expected = hmac.new(
        _session_secret(ctx), f"v1.{expires}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, parts[2])


def _cookie_header(ctx: Any, value: str, *, max_age: int) -> str:
    parts = [f"{COOKIE_NAME}={value}", f"Max-Age={max_age}", "Path=/admin", "HttpOnly", "SameSite=Strict"]
    if ctx.settings.admin_cookie_secure:
        parts.append("Secure")
    return "; ".join(parts)


def _extract_auth(request: Request, ctx: Any) -> tuple[bool, bool]:
    """返回 (是否已认证, 是否通过 Cookie 认证)。"""
    if not ctx.settings.admin_token:
        # 免密模式：仅本地来源可走到这里（已通过 IP 校验）
        return _is_local_host(_socket_host(request)), False
    configured = ctx.settings.admin_token
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
        if supplied and hmac.compare_digest(supplied, configured):
            return True, False
    header_token = request.headers.get("x-admin-token")
    if header_token and hmac.compare_digest(header_token.strip(), configured):
        return True, False
    if _verify_session_cookie(ctx, request.cookies.get(COOKIE_NAME)):
        return True, True
    return False, False


def _require_admin(request: Request) -> tuple[Any, str]:
    """校验管理面来源 + 登录态，返回 (ctx, actor)。"""
    _guard_admin_ip(request)
    ctx = _ctx(request)
    authenticated, via_cookie = _extract_auth(request, ctx)
    if not authenticated:
        raise AppError("ADMIN_AUTH_REQUIRED")
    if via_cookie and request.method.upper() not in _SAFE_METHODS:
        # Cookie 认证的写操作额外做 CSRF 校验（SameSite=Strict 之外的第二道防线）
        sec_fetch_site = request.headers.get("sec-fetch-site", "").lower()
        if sec_fetch_site == "cross-site":
            raise AppError(
                "FORBIDDEN",
                message="跨站请求已被拒绝。",
                user_action="请从管理后台页面内执行操作。",
            )
        origin = request.headers.get("origin")
        if origin and not safe_origin_matches(origin, request.headers.get("host", "")):
            raise AppError(
                "FORBIDDEN",
                message="请求来源校验失败。",
                user_action="请从管理后台页面内执行操作，或使用 Bearer Token 调用管理 API。",
            )
    return ctx, ctx.settings.admin_name


def _audit(
    ctx: Any,
    *,
    actor: str,
    action: str,
    target_type: str | None,
    target_id: str | None,
    detail: dict[str, Any],
    request_id: str,
) -> None:
    ctx.storage.add_audit(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        detail=detail,
        request_id=request_id,
    )
    ctx.metrics.inc("admin_actions_total", action=action)


def _rate_limit_admin_login(request: Request, ctx: Any) -> None:
    """后台登录限流：始终按真实 socket IP 计数，避免 X-Forwarded-For 绕过。"""
    bucket = f"rl:admin_login:{hash_ip(_socket_host(request), ctx.settings.hash_salt)}"
    count = ctx.session_store.hit_rate(
        bucket, ctx.settings.admin_login_rate_window_seconds, time.time()
    )
    if count > ctx.settings.admin_login_rate_limit:
        ctx.metrics.inc("rate_limited_total", scope="admin_login")
        raise AppError(
            "RATE_LIMITED",
            retry_after=ctx.settings.admin_login_rate_window_seconds,
            user_action=f"登录尝试过于频繁，请等待 {ctx.settings.admin_login_rate_window_seconds} 秒后再试。",
        )


def _parse_pagination(request: Request, *, default_size: int = 20) -> tuple[int, int]:
    raw_page = request.query_params.get("page", "1")
    raw_size = request.query_params.get("page_size", str(default_size))
    try:
        page = int(str(raw_page))
        page_size = int(str(raw_size))
    except (TypeError, ValueError):
        raise AppError(
            "INVALID_REQUEST",
            message="分页参数不合法。",
            user_action="page 需为不小于 1 的整数，page_size 需为 1–100 的整数。",
        ) from None
    if page < 1 or page_size < 1 or page_size > 100:
        raise AppError(
            "INVALID_REQUEST",
            message="分页参数超出范围。",
            user_action="page 需为不小于 1 的整数，page_size 需在 1–100 之间。",
        )
    return page, page_size


def _normalize_ticket(raw: str) -> str:
    return (raw or "").strip().upper()


def _policy_view(ctx: Any) -> dict[str, Any]:
    policy = ctx.policy_manager.current
    model_status = ctx.model_manager.status()
    return {
        "policy": {
            "version": policy["version"],
            "rule_version": policy["version"],
            "model_version": model_status["version"],
            "thresholds": dict(policy["thresholds"]),
            "action_ttl_seconds": dict(policy["action_ttl_seconds"]),
            "fail_mode": dict(policy["fail_mode"]),
            "weights": dict(policy["weights"]),
            "model_weight": policy["model"]["weight"],
            "degraded_fallback": dict(policy["degraded_fallback"]),
        },
        "model": model_status,
        "model_candidates": ctx.model_manager.candidates(),
        "source": ctx.policy_manager.source,
        "last_loaded_at": ctx.policy_manager.last_loaded_at,
    }


def _public_service_status(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": snapshot["status"],
        "version": snapshot["version"],
        "redis": snapshot["redis"],
        "model": snapshot["model"],
        "database": snapshot["database"],
        "policy": snapshot["policy"],
    }


# ---------------------------------------------------------------------------
# 页面与登录
# ---------------------------------------------------------------------------
@router.get("/admin", include_in_schema=False)
def admin_page(request: Request) -> FileResponse:
    """管理控制台页面。页面本身不含数据，登录与权限由 JS + 管理 API 控制。"""
    _guard_admin_ip(request)
    page = STATIC_DIR / "admin.html"
    if not page.is_file():
        raise AppError("NOT_FOUND")
    return FileResponse(
        page,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/edr", include_in_schema=False)
def admin_edr_page(request: Request) -> FileResponse:
    """EDR 主机安全视图（只读）。入口在控制台顶部「转到 EDR 视图」。"""
    _guard_admin_ip(request)
    page = STATIC_DIR / "edr.html"
    if not page.is_file():
        raise AppError("NOT_FOUND")
    return FileResponse(
        page,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/login")
def admin_login(payload: AdminLoginInput, request: Request) -> JSONResponse:
    """管理员 Token 登录；成功后写入 HttpOnly 签名 Cookie。"""
    _guard_admin_ip(request)
    ctx = _ctx(request)
    request_id = get_request_id(request)
    _rate_limit_admin_login(request, ctx)
    ip_masked = mask_ip(_socket_host(request))

    if not ctx.settings.admin_token:
        # 未设置 Token：本机免密模式（已通过来源校验）
        return JSONResponse(
            content={
                "request_id": request_id,
                "ok": True,
                "actor": ctx.settings.admin_name,
                "message": "未设置 ADMIN_TOKEN，已按本机免密模式进入。",
            },
            headers={"Cache-Control": "no-store"},
        )

    if not hmac.compare_digest(payload.token, ctx.settings.admin_token):
        try:
            _audit(
                ctx,
                actor="unknown",
                action="admin.login_failed",
                target_type="admin",
                target_id="console",
                detail={"ip": ip_masked, "reason": "bad_token"},
                request_id=request_id,
            )
        except Exception:
            logger.warning("记录登录失败审计时出错 request_id=%s", request_id)
        logger.warning("admin_login_failed request_id=%s ip=%s", request_id, ip_masked)
        raise AppError("INVALID_ADMIN_TOKEN")

    cookie_value, ttl = _make_session_cookie(ctx)
    _audit(
        ctx,
        actor=ctx.settings.admin_name,
        action="admin.login",
        target_type="admin",
        target_id="console",
        detail={"ip": ip_masked},
        request_id=request_id,
    )
    response = JSONResponse(
        content={
            "request_id": request_id,
            "ok": True,
            "actor": ctx.settings.admin_name,
            "message": "登录成功",
        },
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("Set-Cookie", _cookie_header(ctx, cookie_value, max_age=ttl))
    return response


@router.post("/admin/logout")
def admin_logout(request: Request) -> JSONResponse:
    """退出登录；清理 Cookie，并在已认证时写审计。"""
    _guard_admin_ip(request)
    ctx = _ctx(request)
    request_id = get_request_id(request)
    authenticated, _ = _extract_auth(request, ctx)
    if authenticated and ctx.settings.admin_token:
        try:
            _audit(
                ctx,
                actor=ctx.settings.admin_name,
                action="admin.logout",
                target_type="admin",
                target_id="console",
                detail={"ip": mask_ip(_socket_host(request))},
                request_id=request_id,
            )
        except Exception:
            logger.warning("记录退出审计时出错 request_id=%s", request_id)
    response = JSONResponse(
        content={"request_id": request_id, "ok": True, "message": "已退出登录"},
        headers={"Cache-Control": "no-store"},
    )
    response.headers.append("Set-Cookie", _cookie_header(ctx, "", max_age=0))
    return response


@router.get("/admin/api/session")
def admin_session(request: Request) -> JSONResponse:
    """返回当前登录态（供页面决定是否显示登录遮罩）。"""
    _guard_admin_ip(request)
    ctx = _ctx(request)
    authenticated, _ = _extract_auth(request, ctx)
    login_required = bool(ctx.settings.admin_token)
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "authenticated": authenticated,
            "login_required": login_required,
            "actor": ctx.settings.admin_name if authenticated else None,
            "admin_local_only": ctx.settings.admin_local_only,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 紧急关停 / 维护模式
# ---------------------------------------------------------------------------
@router.get("/admin/api/emergency")
def admin_emergency_get(request: Request) -> JSONResponse:
    """查询紧急关停（维护模式）状态。"""
    _require_admin(request)
    ctx = _ctx(request)
    state = read_state(ctx.settings.data_dir)
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "ok": True,
            **state,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/emergency")
def admin_emergency_set(payload: EmergencyInput, request: Request) -> JSONResponse:
    """开启/关闭紧急关停（维护模式）。

    开启后：/v1/* 等业务入口全部返回 503 MAINTENANCE；页面请求 302 到 /maintenance；
    /admin*、/maintenance、/healthz、/metrics 保持可用，供管理员恢复与监控。
    """
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    message = payload.message
    if message is not None:
        message = " ".join(message.replace("\r", " ").replace("\n", " ").split())[:300]
    current = read_state(ctx.settings.data_dir)
    effective_message = message if message is not None else current.get("message", "")
    host_result: dict[str, Any] = {}
    host_ok = False
    if payload.enabled:
        # 先写维护状态，确保 Risk Engine / 网关立刻停止业务，再切换主机层 Caddy。
        state = write_state(
            ctx.settings.data_dir,
            enabled=True,
            message=message,
            updated_by=actor,
        )
        host_result = apply_host_emergency(
            ctx.settings.data_dir, enabled=True, message=state.get("message", ""),
        )
        host_ok = bool(host_result.get("applied")) or host_result.get("reason") == "HOST_EMERGENCY_ENABLED=false"
        notice = (
            "已进入紧急维护模式：Risk Engine、隐藏网关及全部站点已停止业务。"
            if host_ok
            else f"已进入紧急维护模式，但站点维护页切换失败：{host_result.get('warning') or host_result.get('error') or '未知错误'}"
        )
    else:
        # 先恢复主机层（Caddy 重新加载 Caddyfile）；失败则保持维护状态，避免半开半关。
        host_result = apply_host_emergency(
            ctx.settings.data_dir, enabled=False, message=effective_message,
        )
        host_ok = bool(host_result.get("applied")) or host_result.get("reason") == "HOST_EMERGENCY_ENABLED=false"
        if host_ok:
            state = write_state(
                ctx.settings.data_dir,
                enabled=False,
                message=message,
                updated_by=actor,
            )
            notice = "已恢复业务运行。"
            if ctx.shield_manager.is_enabled():
                # 紧急关停恢复时会从 Caddyfile 重新加载并丢掉运行时坚盾规则；
                # 若坚盾仍处于开启状态，需重新应用边缘规则。
                try:
                    shield_state = ctx.shield_manager.reapply_host(emergency_active=False)
                    if shield_state.get("host_ok") is False:
                        notice = "已恢复业务运行，但坚盾边缘规则重新应用失败，请检查坚盾状态。"
                except Exception:
                    logger.exception("shield_reapply_after_emergency_failed")
        else:
            state = current
            notice = f"站点恢复失败，仍保持维护模式：{host_result.get('warning') or host_result.get('error') or '未知错误'}"
    try:
        _audit(
            ctx,
            actor=actor,
            action="emergency.enable" if payload.enabled else "emergency.disable",
            target_type="service",
            target_id="maintenance",
            detail={
                "enabled": payload.enabled,
                "message": state.get("message", ""),
                "host_ok": host_ok,
                "host": {
                    "applied": host_result.get("applied"),
                    "method": host_result.get("method"),
                    "warning": host_result.get("warning") or host_result.get("error") or "",
                },
            },
            request_id=request_id,
        )
    except Exception:
        logger.exception("emergency_audit_failed request_id=%s", request_id)
    logger.warning(
        "emergency_mode_changed request_id=%s actor=%s enabled=%s host_ok=%s",
        request_id, actor, payload.enabled, host_ok,
    )
    return JSONResponse(
        content={
            "request_id": request_id,
            "ok": True,
            **state,
            "host_ok": host_ok,
            "host": host_result,
            "notice": notice,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 坚盾守护模式（Shield Mode）
# ---------------------------------------------------------------------------
@router.get("/admin/api/shield")
def admin_shield_get(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    state = ctx.shield_manager.status()
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "ok": True,
            **state,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/shield")
def admin_shield_set(payload: ShieldInput, request: Request) -> JSONResponse:
    """手动开启/退出坚盾守护模式。自动触发由评分链路的 ShieldManager.observe 完成。"""
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    message = payload.message
    if message is not None:
        message = " ".join(message.replace("\r", " ").replace("\n", " ").split())[:300]
    if payload.enabled:
        state = ctx.shield_manager.enable(
            activated_by="admin",
            reason="manual_enable",
            message=message,
            trigger={"policy": "manual_enable", "request_id": request_id},
            operator=actor,
        )
        notice = (
            "已开启坚盾守护模式：可疑流量全部拒绝，爆破阈值已降级，边缘只读并强制 HTTPS。"
            if state.get("host_ok")
            else f"已开启坚盾守护模式（规则评分生效），但边缘规则下发失败：{(state.get('host') or {}).get('warning') or (state.get('host') or {}).get('error') or '未知错误'}"
        )
    else:
        state = ctx.shield_manager.disable(operator=actor)
        if state.get("enabled"):
            notice = f"退出坚盾失败，仍保持开启：{state.get('disable_error') or '边缘规则还原失败'}"
        else:
            notice = "已退出坚盾守护模式，业务运行恢复正常。"
    try:
        _audit(
            ctx,
            actor=actor,
            action="shield.enable" if payload.enabled else "shield.disable",
            target_type="service",
            target_id="shield",
            detail={
                "enabled": bool(state.get("enabled")),
                "activated_by": state.get("activated_by"),
                "reason": state.get("reason"),
                "host_ok": state.get("host_ok"),
                "host": {
                    "applied": (state.get("host") or {}).get("applied"),
                    "method": (state.get("host") or {}).get("method"),
                    "warning": (state.get("host") or {}).get("warning") or (state.get("host") or {}).get("error") or "",
                },
                "notice": notice,
            },
            request_id=request_id,
        )
    except Exception:
        logger.exception("shield_audit_failed request_id=%s", request_id)
    logger.warning("shield_mode_changed request_id=%s actor=%s enabled=%s", request_id, actor, state.get("enabled"))
    return JSONResponse(
        content={
            "request_id": request_id,
            "ok": True,
            **state,
            "notice": notice,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 概览与列表
# ---------------------------------------------------------------------------
@router.get("/admin/api/edr/overview")
def admin_edr_overview(request: Request) -> JSONResponse:
    """只读 EDR 总览：内存/负载、端口、防火墙、Top 进程、登录失败、行为采样、特征码状态。"""
    ctx, _actor = _require_admin(request)
    data = ctx.edr.snapshot()
    data["weak"] = ctx.edr.scan_weak_settings()
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "ok": True,
            **data,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/edr/weak-settings")
def admin_edr_weak_settings(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    return JSONResponse(
        content={"request_id": get_request_id(request), "ok": True, **ctx.edr.scan_weak_settings()},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/edr/scan-signatures")
def admin_edr_scan_signatures(request: Request) -> JSONResponse:
    """AC 特征码扫描：进程命令行 + 近 24h SSH 日志（命中需人工复核）。"""
    ctx, _actor = _require_admin(request)
    return JSONResponse(
        content={"request_id": get_request_id(request), "ok": True, **ctx.edr.scan_signatures()},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/edr/ports/action")
def admin_edr_port_action(payload: EdrPortActionInput, request: Request) -> JSONResponse:
    """开启/关闭白名单业务服务的端口（通过 systemctl start/stop；管理/入口服务受保护）。"""
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    result = ctx.edr.set_controlled_service(payload.unit, payload.action)
    try:
        _audit(
            ctx, actor=actor, action=f"edr.port.{payload.action}",
            target_type="service", target_id=payload.unit,
            detail={"ok": bool(result.get("ok")), "state": result.get("state"), "detail": result.get("detail") or result.get("error", "")},
            request_id=request_id,
        )
    except Exception:
        logger.exception("edr_port_audit_failed request_id=%s", request_id)
    logger.warning("edr_port_action request_id=%s actor=%s unit=%s action=%s ok=%s", request_id, actor, payload.unit, payload.action, result.get("ok"))
    notice = (
        f"已{'开启' if payload.action == 'start' else '关闭'} {payload.unit}（状态：{result.get('state', '—')}）"
        if result.get("ok") else f"操作未成功：{result.get('error') or result.get('detail') or '未知错误'}"
    )
    return JSONResponse(
        content={"request_id": request_id, "notice": notice, **result},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/edr/scan-files")
def admin_edr_scan_files(payload: EdrFileScanInput, request: Request) -> JSONResponse:
    """只读文件查杀：YARA + MalwareBazaar hash IOC + AC 文本特征；不删除/不隔离。"""
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    result = ctx.edr.scan_files(payload.paths, max_files=payload.max_files)
    try:
        _audit(
            ctx, actor=actor, action="edr.file_scan", target_type="service", target_id="files",
            detail={
                "paths": payload.paths, "scanned_files": result.get("scanned_files"),
                "findings": len(result.get("findings") or []),
                "available": result.get("available"),
            },
            request_id=request_id,
        )
    except Exception:
        logger.exception("edr_scan_files_audit_failed request_id=%s", request_id)
    return JSONResponse(
        content={"request_id": request_id, "ok": bool(result.get("available")), **result},
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/overview")
def admin_overview(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    snapshot = ctx.health_snapshot()
    counts = ctx.storage.overview_counts()
    recent_decisions_raw, _ = ctx.storage.list_decisions(page=1, page_size=5)
    recent_appeals_raw, _ = ctx.storage.list_appeals(page=1, page_size=5)
    action_distribution = [
        {"action": action, "label": ACTION_LABELS[action], "count": counts.get(action, 0)}
        for action in ACTIONS
    ]
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "generated_at": iso_now(),
            "service": _public_service_status(snapshot),
            "counts": counts,
            "action_distribution": action_distribution,
            "recent_decisions": [ctx.storage.serialize_decision_admin(d) for d in recent_decisions_raw],
            "recent_appeals": [ctx.storage.serialize_appeal_admin(a) for a in recent_appeals_raw],
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/decisions")
def admin_decisions(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    page, page_size = _parse_pagination(request)
    params = request.query_params
    action = (params.get("action") or "").strip().lower() or None
    if action is not None and action not in ACTIONS:
        raise AppError(
            "INVALID_REQUEST",
            message="动作筛选参数不合法。",
            user_action="action 仅支持 allow、challenge、throttle、block。",
        )
    query = (params.get("q") or "").strip()
    if len(query) > 64:
        raise AppError(
            "INVALID_REQUEST",
            message="搜索关键词过长。",
            user_action="搜索关键词请控制在 64 个字符以内。",
        )
    items, total = ctx.storage.list_decisions(page=page, page_size=page_size, action=action, query=query or None)
    total_pages = (total + page_size - 1) // page_size if total else 0
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "items": [ctx.storage.serialize_decision_admin(item) for item in items],
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/appeals")
def admin_appeals(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    page, page_size = _parse_pagination(request)
    status = (request.query_params.get("status") or "").strip().lower() or None
    if status is not None and status not in APPEAL_STATUSES:
        raise AppError(
            "INVALID_REQUEST",
            message="状态筛选参数不合法。",
            user_action="status 仅支持 pending、released、upheld、escalated。",
        )
    items, total = ctx.storage.list_appeals(page=page, page_size=page_size, status=status)
    total_pages = (total + page_size - 1) // page_size if total else 0
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "items": [ctx.storage.serialize_appeal_admin(item) for item in items],
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/appeals/{ticket_id}")
def admin_appeal_detail(ticket_id: str, request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    ticket = _normalize_ticket(ticket_id)
    appeal = ctx.storage.get_appeal_admin(ticket) if TICKET_RE.fullmatch(ticket) else None
    if appeal is None:
        raise AppError("APPEAL_NOT_FOUND")
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "appeal": ctx.storage.serialize_appeal_admin(appeal),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/appeals/{ticket_id}/evidence/{evidence_id}")
def admin_evidence_download(ticket_id: str, evidence_id: str, request: Request) -> FileResponse:
    """下载申诉证据（仅管理端，强制附件下载 + nosniff）。"""
    ctx, _actor = _require_admin(request)
    ticket = _normalize_ticket(ticket_id)
    appeal = ctx.storage.get_appeal(ticket) if TICKET_RE.fullmatch(ticket) else None
    if appeal is None:
        raise AppError("APPEAL_NOT_FOUND")
    target = next((item for item in appeal.get("evidence", []) if item.get("id") == evidence_id), None)
    if not target:
        raise AppError("EVIDENCE_NOT_FOUND")
    stored_name = Path(str(target.get("stored_name") or "")).name
    evidence_root = Path(ctx.settings.evidence_dir).resolve()
    path = (evidence_root / ticket / stored_name).resolve()
    try:
        within = path.is_relative_to(evidence_root)
    except AttributeError:  # pragma: no cover - Python 3.8 兼容
        within = str(path).startswith(str(evidence_root))
    if not stored_name or not within or not path.is_file():
        raise AppError("EVIDENCE_NOT_FOUND")
    return FileResponse(
        path,
        media_type=str(target.get("content_type") or "application/octet-stream"),
        filename=str(target.get("filename") or "evidence"),
        headers={"Cache-Control": "no-store"},
    )


@router.get("/admin/api/audit")
def admin_audit(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    page, page_size = _parse_pagination(request)
    items, total = ctx.storage.list_audit(page=page, page_size=page_size)
    total_pages = (total + page_size - 1) // page_size if total else 0
    return JSONResponse(
        content={
            "request_id": get_request_id(request),
            "items": items,
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 申诉审核 / 手动放行
# ---------------------------------------------------------------------------
@router.post("/admin/review/{ticket_id}")
def admin_review(ticket_id: str, payload: ReviewInput, request: Request) -> JSONResponse:
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    ticket = _normalize_ticket(ticket_id)
    if not TICKET_RE.fullmatch(ticket):
        raise AppError(
            "INVALID_TICKET",
            message="工单号格式不正确。",
            user_action="工单号应形如 AP-20261230-7KQ2MX，请检查后重试。",
        )
    raw_action = payload.action or payload.decision or payload.result
    if raw_action is None:
        raise AppError("INVALID_REVIEW_ACTION")
    action = _REVIEW_ALIASES.get(raw_action.strip().lower(), raw_action.strip().lower())
    if action not in {"release", "uphold", "escalate"}:
        raise AppError("INVALID_REVIEW_ACTION")
    note = payload.note
    try:
        appeal, allowlist = ctx.storage.review_appeal(
            ticket_id=ticket,
            action=action,
            note=note,
            reviewer=actor,
            ttl_seconds=int(ctx.settings.manual_release_ttl_seconds),
            audit_request_id=request_id,
        )
    except AppealNotFoundError:
        raise AppError("APPEAL_NOT_FOUND") from None
    except AppealConflictError:
        raise AppError("APPEAL_ALREADY_REVIEWED") from None
    except ValueError:
        raise AppError("INVALID_REVIEW_ACTION") from None

    ctx.metrics.inc("appeals_reviewed_total", action=action)
    ctx.metrics.inc("admin_actions_total", action="appeal.review")
    status = appeal["status"]
    status_label = APPEAL_STATUS_META.get(status, {}).get("label", status)
    if action == "release":
        if allowlist and allowlist.get("scopes"):
            message = "已放行，关联会话/指纹在有效期内将直接通过。"
        else:
            message = "已放行；未找到关联判定记录，未写入人工白名单。"
    elif action == "uphold":
        message = "已维持原判，工单已关闭。"
    else:
        message = "已升级人工复核，请后续跟进。"
    return JSONResponse(
        content={
            "request_id": request_id,
            "ok": True,
            "ticket_id": ticket,
            "status": status,
            "status_label": status_label,
            "appeal": ctx.storage.serialize_appeal_admin(appeal),
            "allowlist": allowlist,
            "message": message,
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/admin/api/decisions/{request_id}/release")
def admin_manual_release(request_id: str, request: Request, payload: ManualReleaseInput | None = None) -> JSONResponse:
    """对指定判定手动放行：写入 session/fingerprint 白名单并记审计。"""
    ctx, actor = _require_admin(request)
    trace_id = get_request_id(request)
    target = request_id.strip()
    if not _REQUEST_ID_RE.fullmatch(target):
        raise AppError("DECISION_NOT_FOUND")
    body = payload or ManualReleaseInput()
    ttl_value = body.ttl_seconds if body.ttl_seconds is not None else body.ttl
    ttl_seconds = int(ttl_value if ttl_value is not None else ctx.settings.manual_release_ttl_seconds)
    try:
        _decision, allowlist = ctx.storage.manual_release_decision(
            request_id=target,
            ttl_seconds=ttl_seconds,
            note=body.note,
            actor=actor,
            audit_request_id=trace_id,
        )
    except DecisionNotFoundError:
        raise AppError("DECISION_NOT_FOUND") from None
    ctx.metrics.inc("admin_actions_total", action="decision.manual_release")
    return JSONResponse(
        content={
            "request_id": trace_id,
            "ok": True,
            "target_request_id": target,
            "allowlist": allowlist,
            "message": "已手动放行，关联会话/指纹在有效期内将直接通过。",
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# 策略与模型
# ---------------------------------------------------------------------------
@router.get("/admin/api/policy")
def admin_policy_get(request: Request) -> JSONResponse:
    ctx, _actor = _require_admin(request)
    data = _policy_view(ctx)
    data["request_id"] = get_request_id(request)
    return JSONResponse(content=data, headers={"Cache-Control": "no-store"})


@router.put("/admin/api/policy")
def admin_policy_update(payload: PolicyUpdateInput, request: Request) -> JSONResponse:
    """局部更新策略（阈值 / TTL / 失败策略 / 权重），校验通过后原子写盘并热切换。"""
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    patch_raw = payload.model_dump(exclude_none=True, exclude={"note"})
    if not patch_raw:
        raise AppError(
            "INVALID_POLICY",
            message="未提供需要更新的策略字段。",
            user_action="请至少修改阈值、动作 TTL、失败策略或权重中的一项后保存。",
        )
    old_policy = ctx.policy_manager.current
    old_version = old_policy["version"]
    note = (payload.note or "").strip()
    with ctx.policy_lock:
        try:
            new_policy = ctx.policy_manager.update(patch_raw)
        except AppError:
            raise
        except Exception as exc:
            from .policy import PolicyError, PolicyWriteError

            if isinstance(exc, PolicyWriteError):
                logger.error("policy_update_write_failed request_id=%s error=%s", request_id, type(exc).__name__)
                raise AppError(
                    "SERVICE_UNAVAILABLE",
                    message="策略保存失败，原策略保持生效。",
                    user_action="请稍后重试；如持续失败，请检查策略文件写入权限。",
                ) from None
            if isinstance(exc, PolicyError):
                logger.info("policy_update_invalid request_id=%s message=%s", request_id, exc.message)
                raise AppError(
                    "INVALID_POLICY",
                    message=exc.message,
                    user_action=exc.user_action,
                    log_detail=exc.message,
                ) from None
            raise
        # 策略更新不改变模型文件；仍重载一次以保持一致状态（成本很低）。
        ctx.scorer.reload_model()
        changes: dict[str, Any] = {}
        for key in ("thresholds", "action_ttl_seconds", "fail_mode", "weights"):
            if key in patch_raw:
                changes[key] = {"old": old_policy.get(key), "new": new_policy.get(key)}
        try:
            _audit(
                ctx,
                actor=actor,
                action="policy.update",
                target_type="policy",
                target_id=new_policy["version"],
                detail={
                    "old_version": old_version,
                    "new_version": new_policy["version"],
                    "changed": sorted(changes.keys()),
                    "changes": changes,
                    "note": note[:300],
                },
                request_id=request_id,
            )
        except Exception:
            logger.exception("policy_update_audit_failed request_id=%s", request_id)
            raise AppError("SERVICE_UNAVAILABLE", message="策略已生效，但审计记录写入失败，请检查数据库。") from None
    data = _policy_view(ctx)
    data.update(
        {
            "request_id": request_id,
            "updated": True,
            "message": "策略已更新并生效",
        }
    )
    return JSONResponse(content=data, headers={"Cache-Control": "no-store"})


@router.post("/admin/policy/reload")
def admin_policy_reload(request: Request) -> JSONResponse:
    """从策略文件重载规则与模型配置；校验失败时旧策略保持生效。"""
    ctx, actor = _require_admin(request)
    request_id = get_request_id(request)
    with ctx.policy_lock:
        old_version = ctx.policy_manager.current["version"]
        try:
            new_policy = ctx.policy_manager.reload()
        except Exception as exc:
            from .policy import PolicyError

            if isinstance(exc, PolicyError):
                logger.info("policy_reload_invalid request_id=%s message=%s", request_id, exc.message)
                raise AppError(
                    "INVALID_POLICY",
                    message=exc.message,
                    user_action=exc.user_action,
                    log_detail=exc.message,
                ) from None
            raise
        ctx.scorer.reload_model()
        model_status = ctx.model_manager.status()
        try:
            _audit(
                ctx,
                actor=actor,
                action="policy.reload",
                target_type="policy",
                target_id=new_policy["version"],
                detail={
                    "old_version": old_version,
                    "new_version": new_policy["version"],
                    "model": {
                        "status": model_status.get("status"),
                        "name": model_status.get("name"),
                        "version": model_status.get("version"),
                    },
                },
                request_id=request_id,
            )
        except Exception:
            logger.exception("policy_reload_audit_failed request_id=%s", request_id)
            raise AppError("SERVICE_UNAVAILABLE", message="策略已重载，但审计记录写入失败，请检查数据库。") from None
    return JSONResponse(
        content={
            "request_id": request_id,
            "ok": True,
            "policy_version": new_policy["version"],
            "rule_version": new_policy["version"],
            "model_version": model_status["version"],
            "model": model_status,
            "reloaded_at": iso_now(),
            "message": "策略与模型已重新加载",
        },
        headers={"Cache-Control": "no-store"},
    )
