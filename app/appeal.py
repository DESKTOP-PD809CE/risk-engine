"""申诉接口：提交申诉、查询进度、人机校验占位。

安全与防滥用：
- 提交按客户端 IP 限流（默认 5 次 / 10 分钟），查询与 challenge 另有限流；
- 可选人机校验（APPEAL_CHALLENGE_REQUIRED=true 时强制），challenge 一次性消费；
- 蜜罐字段 website 必须为空；
- 附件最多 3 个、单个 ≤5MB、按魔数识别 PNG/JPEG/WebP/GIF/PDF，拒绝可执行/脚本；
- 只落库联系方式、说明与证据元数据；证据文件使用服务端随机文件名；
- 错误统一为友好 JSON，不泄露内部路径与异常。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import secrets
import shutil
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as StarletteUploadFile

from .constants import APPEAL_STATUS_META, TICKET_RE
from .errors import AppError, get_request_id
from .privacy import hash_ip, mask_ip, sanitize_filename, safe_slug
from .schemas import AppealPayload
from .storage import generate_ticket_id

logger = logging.getLogger("risk.appeal")

router = APIRouter(tags=["appeal"])

_ALLOWED_MAGIC: tuple[tuple[bytes, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png", ".png"),
    (b"\xff\xd8\xff", "image/jpeg", ".jpg"),
    (b"GIF87a", "image/gif", ".gif"),
    (b"GIF89a", "image/gif", ".gif"),
    (b"%PDF-", "application/pdf", ".pdf"),
)


# ---------------------------------------------------------------------------
# 公共辅助
# ---------------------------------------------------------------------------
def _ctx(request: Request) -> Any:
    return request.app.state.ctx


def _client_ip(request: Request, *, trust_proxy: bool) -> str:
    """获取用于限流的客户端 IP。仅当显式信任代理时才读取 X-Forwarded-For。"""
    host = ""
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            host = forwarded.split(",", 1)[0].strip()
    if not host:
        host = request.client.host if request.client else "0.0.0.0"
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return "0.0.0.0"


def _public_client_ip(request: Request) -> str:
    """对外限流使用的客户端 IP（受 TRUST_PROXY_HEADERS 控制）。"""
    ctx = _ctx(request)
    return _client_ip(request, trust_proxy=ctx.settings.trust_proxy_headers)


def enforce_rate_limit(
    request: Request,
    *,
    scope: str,
    limit: int,
    window_seconds: int,
    appeal_url: str = "/appeal",
) -> None:
    """滑动窗口限流；Redis 不可用时自动走内存降级计数。超限抛 429。"""
    ctx = _ctx(request)
    ip = _public_client_ip(request)
    bucket = f"rl:{scope}:{hash_ip(ip, ctx.settings.hash_salt)}"
    count = ctx.session_store.hit_rate(bucket, window_seconds, time.time())
    if count > limit:
        ctx.metrics.inc("rate_limited_total", scope=scope)
        raise AppError(
            "RATE_LIMITED",
            retry_after=max(1, int(window_seconds)),
            appeal_url=appeal_url,
            user_action=f"操作过于频繁，请等待 {max(1, int(window_seconds))} 秒后再试。",
        )


def _sniff_file(data: bytes) -> tuple[str, str] | None:
    """根据魔数识别允许的证据类型，返回 (content_type, extension)。"""
    for magic, content_type, ext in _ALLOWED_MAGIC:
        if data.startswith(magic):
            return content_type, ext
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", ".webp"
    return None


def _evidence_error(message: str | None = None) -> AppError:
    spec = AppError("INVALID_EVIDENCE")
    if message:
        spec.message = message
    return spec


def _human_size(num_bytes: int) -> str:
    size = int(num_bytes)
    if size >= 1024 * 1024:
        return f"{size // (1024 * 1024)}MB"
    if size >= 1024:
        return f"{max(1, size // 1024)}KB"
    return f"{size}B"


def _validate_and_prepare_evidence(
    raw_files: list[tuple[str, str, bytes]], settings: Any
) -> list[dict[str, Any]]:
    """校验已读入内存的附件，返回可直接写盘的条目。"""
    max_files = int(settings.max_evidence_files)
    max_file = int(settings.max_evidence_file_bytes)
    max_total = int(settings.max_appeal_body_bytes)
    if len(raw_files) > max_files:
        raise _evidence_error(f"最多上传 {max_files} 个附件。")
    prepared: list[dict[str, Any]] = []
    total = 0
    for original_name, declared_type, data in raw_files:
        if len(data) == 0:
            raise _evidence_error("附件内容为空，请重新选择文件。")
        if len(data) > max_file:
            raise AppError(
                "PAYLOAD_TOO_LARGE",
                message="附件过大，无法上传。",
                user_action=f"单个附件不能超过 {_human_size(max_file)}，请压缩后重试。",
                appeal_url="/appeal",
            )
        total += len(data)
        if total > max_total:
            raise AppError(
                "PAYLOAD_TOO_LARGE",
                message="附件总大小超出限制。",
                user_action="请减少附件数量或压缩后重试（单个不超过 5MB，最多 3 个）。",
                appeal_url="/appeal",
            )
        sniffed = _sniff_file(data)
        if sniffed is None:
            raise _evidence_error("附件格式不受支持，仅支持 PNG/JPG/WebP/GIF/PDF。")
        content_type, ext = sniffed
        evidence_id = "ev-" + secrets.token_hex(8)
        stored_name = f"{evidence_id}{ext}"
        prepared.append(
            {
                "meta": {
                    "id": evidence_id,
                    "filename": sanitize_filename(original_name),
                    "content_type": content_type,
                    "size": len(data),
                    "stored_name": stored_name,
                    "sha256": hashlib.sha256(data).hexdigest(),
                },
                "data": data,
            }
        )
    return prepared


def _write_evidence_files(ticket_dir: Path, prepared: list[dict[str, Any]]) -> None:
    if not prepared:
        return
    ticket_dir.mkdir(parents=True, exist_ok=True)
    for item in prepared:
        stored_name = item["meta"]["stored_name"]
        # 存储名由服务端生成（ev-xxxx.ext），天然无路径穿越。
        target = ticket_dir / stored_name
        with open(target, "xb") as handle:
            handle.write(item["data"])


def _cleanup_dir(path: Path) -> None:
    try:
        shutil.rmtree(path, ignore_errors=True)
    except Exception:  # pragma: no cover
        pass


def _form_text(form: Any, key: str) -> str | None:
    value = form.get(key)
    if value is None:
        return None
    if isinstance(value, StarletteUploadFile):
        return None
    return str(value)


async def _parse_multipart(request: Request, settings: Any) -> tuple[dict[str, Any], list[tuple[str, str, bytes]]]:
    """解析 multipart 表单与附件（总大小已由 BodyLimit 中间件限制）。"""
    try:
        form = await request.form(max_files=20, max_fields=40)
    except Exception:
        raise AppError(
            "INVALID_REQUEST",
            message="表单内容无法解析，请刷新页面后重试。",
            user_action="请刷新页面重新填写并提交；如附件过大，请压缩后重试。",
            appeal_url="/appeal",
        ) from None
    try:
        raw: dict[str, Any] = {
            # 标准字段名优先；同时兼容常见别名，方便不同网关/表单接入。
            "request_id": _form_text(form, "request_id") or _form_text(form, "requestId") or _form_text(form, "rid"),
            "contact": (
                _form_text(form, "contact")
                or _form_text(form, "email")
                or _form_text(form, "phone")
                or _form_text(form, "contact_info")
            ),
            "description": _form_text(form, "description") or _form_text(form, "reason") or _form_text(form, "detail"),
            "website": _form_text(form, "website") or _form_text(form, "homepage") or "",
            "challenge_id": _form_text(form, "challenge_id"),
            "challenge_answer": _form_text(form, "challenge_answer"),
        }
        raw_files: list[tuple[str, str, bytes]] = []
        values: list[Any] = []
        for field in ("evidence", "files", "file", "screenshot", "attachments", "attachment"):
            values.extend(form.getlist(field))
        for value in values:
            if isinstance(value, StarletteUploadFile):
                data = await value.read(int(settings.max_evidence_file_bytes) + 1)
                raw_files.append((value.filename or "evidence", value.content_type or "", data))
                try:
                    await value.close()
                except Exception:
                    pass
            elif isinstance(value, str):
                if value.strip():
                    raise _evidence_error("附件字段格式不正确，请重新选择文件。")
        return raw, raw_files
    finally:
        try:
            await form.close()
        except Exception:
            pass


async def _parse_json_body(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except (json.JSONDecodeError, ValueError):
        raise AppError("INVALID_JSON", appeal_url="/appeal") from None
    except Exception:
        raise AppError(
            "INVALID_REQUEST",
            message="请求内容无法解析，请检查后重试。",
            user_action="请确认请求体为合法 JSON 后重试。",
            appeal_url="/appeal",
        ) from None
    if not isinstance(data, dict):
        raise AppError(
            "INVALID_REQUEST",
            message="申诉信息格式不正确。",
            user_action="请以 JSON 对象提交请求编号、联系方式与申诉说明。",
            appeal_url="/appeal",
        )
    # 标准字段优先；兼容 email/phone、reason/detail、requestId 等别名。
    normalized = dict(data)
    if not normalized.get("request_id"):
        normalized["request_id"] = normalized.get("requestId") or normalized.get("rid")
    if not normalized.get("contact"):
        normalized["contact"] = (
            normalized.get("email") or normalized.get("phone") or normalized.get("contact_info")
        )
    if not normalized.get("description"):
        normalized["description"] = normalized.get("reason") or normalized.get("detail")
    if not normalized.get("website"):
        normalized["website"] = normalized.get("homepage") or ""
    return normalized


def _as_public_appeal(appeal: dict[str, Any], request_id: str, expected_hours: int) -> dict[str, Any]:
    meta = APPEAL_STATUS_META.get(appeal["status"], {"label": appeal["status"], "message": ""})
    return {
        "request_id": request_id,
        "ticket_id": appeal["ticket_id"],
        "appealed_request_id": appeal["appealed_request_id"],
        "status": appeal["status"],
        "status_label": meta["label"],
        "message": meta["message"],
        "created_at": appeal["created_at"],
        "updated_at": appeal["updated_at"],
        "expected_response_hours": int(expected_hours),
    }


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@router.get("/v1/appeal/challenge")
def get_challenge(request: Request) -> JSONResponse:
    """获取轻量人机校验题目（一次性、默认 5 分钟有效）。"""
    ctx = _ctx(request)
    request_id = get_request_id(request)
    enforce_rate_limit(
        request,
        scope="appeal_challenge",
        limit=ctx.settings.challenge_rate_limit,
        window_seconds=ctx.settings.challenge_rate_window_seconds,
    )
    challenge = ctx.challenge_manager.issue()
    return JSONResponse(
        content={"request_id": request_id, **challenge},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/v1/appeal")
async def submit_appeal(request: Request) -> JSONResponse:
    """提交申诉：支持 application/json 与 multipart/form-data（含证据文件）。"""
    ctx = _ctx(request)
    settings = ctx.settings
    request_id = get_request_id(request)

    # 先限流再解析，避免恶意大表单消耗解析资源（请求体大小已由中间件限制）。
    enforce_rate_limit(
        request,
        scope="appeal_submit",
        limit=settings.appeal_rate_limit,
        window_seconds=settings.appeal_rate_window_seconds,
    )

    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    raw_files: list[tuple[str, str, bytes]] = []
    if media_type == "application/json" or media_type.endswith("+json"):
        raw = await _parse_json_body(request)
    elif media_type == "multipart/form-data":
        raw, raw_files = await _parse_multipart(request, settings)
    else:
        raise AppError(
            "UNSUPPORTED_MEDIA_TYPE",
            message="不支持的内容类型。",
            user_action="请使用页面表单提交，或以 application/json 提交申诉信息。",
            appeal_url="/appeal",
        )

    # 字段校验
    try:
        payload = AppealPayload.model_validate(raw)
    except ValidationError as exc:
        fields = sorted({str(err.get("loc", ["?"])[0]) for err in exc.errors()})
        logger.info("appeal_validation_failed request_id=%s fields=%s", request_id, ",".join(fields)[:200])
        raise AppError(
            "INVALID_REQUEST",
            message="申诉信息填写不完整或格式有误。",
            user_action="请填写有效的请求编号、联系方式（3–128 字符）与申诉说明（5–2000 字符）后重试。",
            appeal_url="/appeal",
        ) from None

    # 蜜罐：正常用户不会填写隐藏字段
    if payload.website.strip():
        logger.warning(
            "appeal_honeypot_triggered request_id=%s ip=%s",
            request_id,
            mask_ip(_public_client_ip(request)),
        )
        raise AppError(
            "INVALID_REQUEST",
            message="提交未通过安全校验，请刷新页面后重试。",
            user_action="请刷新页面，重新填写并提交。",
            appeal_url="/appeal",
        )

    # 人机校验：强制开关开启时必须提供；提供了就校验（一次性消费）。
    challenge_provided = bool(payload.challenge_id or payload.challenge_answer)
    if settings.appeal_challenge_required and not challenge_provided:
        raise AppError("HUMAN_CHECK_REQUIRED", appeal_url="/appeal")
    if challenge_provided and not ctx.challenge_manager.verify(payload.challenge_id, payload.challenge_answer):
        raise AppError("HUMAN_CHECK_FAILED", appeal_url="/appeal")

    # 附件校验（类型/大小/数量）；文件此时已在内存中，校验失败不会留盘。
    prepared = _validate_and_prepare_evidence(raw_files, settings)
    evidence_meta = [item["meta"] for item in prepared]

    client_ip = _public_client_ip(request)
    ip_hash = hash_ip(client_ip, settings.hash_salt)
    evidence_dir = Path(settings.evidence_dir)

    created: dict[str, Any] | None = None
    last_error: Exception | None = None
    for _ in range(3):
        ticket = generate_ticket_id()
        ticket_dir = evidence_dir / safe_slug(ticket)
        try:
            await run_in_threadpool(_write_evidence_files, ticket_dir, prepared)
            created = await run_in_threadpool(
                ctx.storage.create_appeal,
                ticket_id=ticket,
                appealed_request_id=payload.request_id,
                contact=payload.contact,
                description=payload.description,
                evidence=evidence_meta,
                client_ip_hash=ip_hash,
                audit_request_id=request_id,
            )
            break
        except Exception as exc:
            _cleanup_dir(ticket_dir)
            last_error = exc
            # 仅工单号冲突时重试；其他错误直接中断。
            if exc.__class__.__name__ == "IntegrityError" and "ticket_id" in str(exc).lower():
                logger.warning("申诉工单号冲突，正在重试。request_id=%s", request_id)
                continue
            break

    if created is None:
        logger.error(
            "appeal_create_failed request_id=%s error=%s",
            request_id,
            type(last_error).__name__ if last_error else "unknown",
        )
        raise AppError("SERVICE_UNAVAILABLE", appeal_url="/appeal")

    ctx.metrics.inc("appeals_submitted_total")
    meta = APPEAL_STATUS_META["pending"]
    response = {
        "request_id": request_id,
        "ticket_id": created["ticket_id"],
        "appealed_request_id": created["appealed_request_id"],
        "status": "pending",
        "status_label": meta["label"],
        "message": "申诉已提交，我们会在 1–2 个工作日内完成审核。",
        "query_url": f"/v1/appeal/{created['ticket_id']}",
        "appeal_page_url": f"/appeal?ticket={created['ticket_id']}",
        "created_at": created["created_at"],
        "expected_response_hours": int(settings.appeal_expected_response_hours),
    }
    return JSONResponse(
        status_code=201,
        content=response,
        headers={
            "Location": f"/v1/appeal/{created['ticket_id']}",
            "Cache-Control": "no-store",
        },
    )


@router.get("/v1/appeal/{ticket_id}")
def get_appeal_status(ticket_id: str, request: Request) -> JSONResponse:
    """按工单号查询申诉进度（仅返回状态与时间，不暴露联系方式/内部备注）。"""
    ctx = _ctx(request)
    settings = ctx.settings
    request_id = get_request_id(request)
    enforce_rate_limit(
        request,
        scope="appeal_query",
        limit=settings.appeal_query_rate_limit,
        window_seconds=settings.appeal_query_rate_window_seconds,
    )
    normalized = (ticket_id or "").strip().upper()
    if not TICKET_RE.fullmatch(normalized):
        raise AppError("INVALID_TICKET", appeal_url="/appeal")
    appeal = ctx.storage.get_appeal(normalized)
    if appeal is None:
        raise AppError("APPEAL_NOT_FOUND", appeal_url="/appeal")
    return JSONResponse(
        content=_as_public_appeal(appeal, request_id, settings.appeal_expected_response_hours),
        headers={"Cache-Control": "no-store"},
    )
