"""在线风险评分服务与 POST /v1/risk/score 路由。

流程：
校验输入（Pydantic）→ 解析场景 → 命中人工白名单检查 → 记录 IP/UA 滑动窗口计数 →
读取会话历史 → 计算有效请求间隔 → 规则层打分 → ONNX 模型（可用时）融合 →
阈值映射动作 → 落库（脱敏）→ 追加会话历史 → 返回。

失败策略：
- 评分链路发生非预期异常时，按策略 fail_mode：
  - browse：fail_open（返回 allow + 降级标记 + 建议限流参数）；
  - login / payment：fail_closed（返回 503 统一错误，不泄露内部细节）。
"""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .errors import AppError, get_request_id
from .features import build_event
from .metrics import Metrics
from .privacy import (
    automation_ua_score,
    hash_ip,
    hash_ua,
    mask_ip,
    mask_ua_family,
    resolve_scene,
)
from .schemas import RiskScoreInput
from .scorer import RiskScorer
from .storage import SQLiteStore, iso_now
from .redis_store import RedisSessionStore

logger = logging.getLogger("risk.service")

router = APIRouter(tags=["risk"])

_FALLBACK_REASON = "degraded_allow"


def _public_appeal_url(request_id: str) -> str:
    return f"/appeal?request_id={quote(request_id)}"


class RiskService:
    """单次风险评分的业务编排。"""

    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self.settings = ctx.settings
        self.storage: SQLiteStore = ctx.storage
        self.session_store: RedisSessionStore = ctx.session_store
        self.scorer: RiskScorer = ctx.scorer
        self.metrics: Metrics = ctx.metrics
        self.policy_manager = ctx.policy_manager
        self.shield_manager = ctx.shield_manager

    # -- 辅助 ---------------------------------------------------------------
    def _effective_interval(self, payload: RiskScoreInput, history: list[dict[str, Any]]) -> int | None:
        """优先采用“服务端观测间隔”和“客户端上报间隔”中更短者，降低伪造间隔绕过。"""
        candidates: list[int] = []
        reported = payload.behavior_summary.request_interval_ms
        if reported is not None:
            candidates.append(max(0, int(reported)))
        if history:
            last_ts = history[-1].get("ts")
            if isinstance(last_ts, (int, float)) and not isinstance(last_ts, bool):
                observed = max(0, int((payload.timestamp - float(last_ts)) * 1000))
                candidates.append(observed)
        if not candidates:
            return None
        return min(candidates)

    def _hit_counts(self, *, ip_hash: str, ua_hash: str, policy: dict[str, Any]) -> dict[str, int]:
        rate_cfg = policy["rate"]
        now = time.time()
        return {
            "ip_burst": self.session_store.hit_rate(
                f"ip:burst:{ip_hash}", int(rate_cfg["ip_burst_window_seconds"]), now
            ),
            "ip_rate": self.session_store.hit_rate(
                f"ip:rate:{ip_hash}", int(rate_cfg["ip_rate_window_seconds"]), now
            ),
            "ua_burst": self.session_store.hit_rate(
                f"ua:burst:{ua_hash}", int(rate_cfg["ua_burst_window_seconds"]), now
            ),
            "ua_rate": self.session_store.hit_rate(
                f"ua:rate:{ua_hash}", int(rate_cfg["ua_rate_window_seconds"]), now
            ),
        }

    def _current_event(
        self,
        payload: RiskScoreInput,
        *,
        effective_interval_ms: int | None,
        ua_hash: str,
        automation_flag: bool,
    ) -> dict[str, Any]:
        bs = payload.behavior_summary
        return build_event(
            ts=payload.timestamp,
            path=payload.path,
            method=payload.method,
            fingerprint_hash=payload.fingerprint_hash,
            ua_hash=ua_hash,
            status_code=payload.status_code,
            interval_ms=effective_interval_ms,
            mouse_points=bs.mouse_points,
            avg_speed=bs.avg_speed,
            click_count=bs.click_count,
            scroll_events=bs.scroll_events,
            automation=automation_flag,
        )

    def _append_history(self, session_id: str, event: dict[str, Any]) -> None:
        try:
            self.session_store.append_session(
                session_id,
                event,
                ttl_seconds=self.settings.session_ttl_seconds,
                max_entries=self.settings.session_max_entries,
            )
        except Exception as exc:  # pragma: no cover - 存储层已降级，这里只作最后防线
            logger.warning("追加会话历史失败（%s），不影响本次判定。", type(exc).__name__)

    def _degraded_flag(self) -> bool:
        try:
            model_status = self.scorer.model_manager.status().get("status")
        except Exception:
            model_status = None
        return bool(self.session_store.is_degraded() or model_status == "degraded")

    def _build_response(
        self,
        *,
        request_id: str,
        score: float,
        action: str,
        reasons: list[str],
        ttl_seconds: int,
        scene: str,
        rule_version: str,
        model_version: str,
        policy_version: str,
        model_used: bool,
        allowlisted: bool,
        degraded: bool,
        fallback: dict[str, Any] | None = None,
        shield: bool = False,
        shield_triggered: bool = False,
    ) -> dict[str, Any]:
        data: dict[str, Any] = {
            "request_id": request_id,
            "score": score,
            "action": action,
            "reasons": reasons,
            "ttl_seconds": ttl_seconds,
            "appeal_url": _public_appeal_url(request_id),
            "scene": scene,
            "rule_version": rule_version,
            "model_version": model_version,
            "policy_version": policy_version,
            "model_used": model_used,
            "allowlisted": allowlisted,
            "degraded": degraded,
            "shield": bool(shield),
            "shield_triggered": bool(shield_triggered),
        }
        if fallback is not None:
            data["fallback"] = fallback
        return data

    # -- 主评分 -------------------------------------------------------------
    def evaluate(self, payload: RiskScoreInput, request_id: str, scene: str) -> dict[str, Any]:
        started = time.perf_counter()
        policy = self.policy_manager.current
        settings = self.settings

        ip_hash = hash_ip(payload.ip, settings.hash_salt)
        ua_hash = hash_ua(payload.ua, settings.hash_salt)
        ua_score, ua_flag = automation_ua_score(payload.ua)
        automation_flag = bool(
            ua_flag
            or payload.behavior_summary.webdriver
            or payload.behavior_summary.headless
            or ua_score >= 0.9
        )

        counts = self._hit_counts(ip_hash=ip_hash, ua_hash=ua_hash, policy=policy)

        history = self.session_store.get_session(payload.session_id)
        history = [item for item in history if isinstance(item, dict)][-int(settings.session_max_entries):]
        effective_interval = self._effective_interval(payload, history)

        allowlist = self.storage.find_active_allowlist(
            session_id=payload.session_id,
            fingerprint_hash=payload.fingerprint_hash,
        )

        current_event = self._current_event(
            payload,
            effective_interval_ms=effective_interval,
            ua_hash=ua_hash,
            automation_flag=automation_flag,
        )

        shield_active = self.shield_manager.is_enabled()
        shield_triggered = False
        decision = self.scorer.evaluate(
            payload,
            history=history,
            counts=counts,
            effective_interval_ms=effective_interval,
            ua_hash=ua_hash,
            current_event=current_event,
            scene=scene,
            shield=shield_active,
        )
        # 观察本次信号；若命中复杂多向量条件则自动开启坚盾模式，并按坚盾策略重新判定本次请求。
        if not shield_active:
            try:
                observed = self.shield_manager.observe(decision, request_id=request_id)
            except Exception:
                logger.exception("shield_observe_failed request_id=%s", request_id)
                observed = None
            if observed and observed.get("triggered"):
                shield_active = True
                shield_triggered = True
                try:
                    shield_state = observed.get("shield") or {}
                    self.ctx.storage.add_audit(
                        actor="system",
                        action="shield.enable",
                        target_type="service",
                        target_id="shield",
                        detail={
                            "enabled": True,
                            "activated_by": "auto",
                            "reason": "complex_multi_vector_attack",
                            "trigger": shield_state.get("trigger"),
                            "host_ok": shield_state.get("host_ok"),
                        },
                        request_id=request_id,
                    )
                    self.metrics.inc("admin_actions_total", action="shield.enable")
                except Exception:
                    logger.exception("shield_auto_audit_failed request_id=%s", request_id)
                decision = self.scorer.evaluate(
                    payload,
                    history=history,
                    counts=counts,
                    effective_interval_ms=effective_interval,
                    ua_hash=ua_hash,
                    current_event=current_event,
                    scene=scene,
                    shield=True,
                )

        allowlisted = allowlist is not None
        action = decision.action
        ttl_seconds = decision.ttl_seconds
        reasons = list(decision.reasons)
        if allowlisted:
            # 人工放行优先于自动判定：保留原分与原因便于审计，动作强制为 allow。
            action = "allow"
            ttl_seconds = 0
            reasons = ["manual_allow"] + [r for r in reasons if r != "manual_allow"]
            self.metrics.inc("allowlist_hits_total")
            self.metrics.inc("decisions_total", action="allow")
        else:
            self.metrics.inc("decisions_total", action=action)

        degraded = self._degraded_flag()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        created_at = iso_now()

        self.storage.insert_decision(
            {
                "request_id": request_id,
                "created_at": created_at,
                "ts": payload.timestamp,
                "session_id": payload.session_id,
                "ip_masked": mask_ip(payload.ip),
                "ip_hash": ip_hash,
                "ua_hash": ua_hash,
                "ua_family": mask_ua_family(payload.ua),
                "method": payload.method,
                "path": payload.path,
                "fingerprint_hash": payload.fingerprint_hash,
                "score": decision.score,
                "action": action,
                "reasons": reasons,
                "rule_version": decision.rule_version,
                "model_version": decision.model_version,
                "policy_version": decision.policy_version,
                "scene": scene,
                "degraded": degraded,
                "allowlisted": allowlisted,
                "latency_ms": latency_ms,
                "behavior_summary": payload.behavior_summary.model_dump(mode="json"),
                "signals": decision.signals,
            }
        )
        self._append_history(payload.session_id, current_event)

        return self._build_response(
            request_id=request_id,
            score=decision.score,
            action=action,
            reasons=reasons,
            ttl_seconds=ttl_seconds,
            scene=scene,
            rule_version=decision.rule_version,
            model_version=decision.model_version,
            policy_version=decision.policy_version,
            model_used=decision.model_used,
            allowlisted=allowlisted,
            degraded=degraded,
            shield=shield_active,
            shield_triggered=shield_triggered,
        )

    # -- 失败策略：浏览场景 fail-open ---------------------------------------
    def degraded_allow(self, payload: RiskScoreInput, request_id: str, scene: str) -> dict[str, Any]:
        """评分链路异常时的安全降级：默认放行，并在引擎侧执行兜底限流。

        返回给网关的 fallback.rate_limit 用于网关二次兜底；引擎自身也按 IP 统计
        降级期间的请求量，超过阈值后动作升级为 throttle（reason=degraded_throttle），
        避免评分故障期间被无限刷量。
        """
        policy = self.policy_manager.current
        fallback_cfg = policy.get("degraded_fallback", {}).get("rate_limit", {"max_requests": 60, "window_seconds": 60})
        max_requests = max(1, int(fallback_cfg.get("max_requests", 60)))
        window_seconds = max(1, int(fallback_cfg.get("window_seconds", 60)))
        settings = self.settings
        ip_hash = hash_ip(payload.ip, settings.hash_salt)
        ua_hash = hash_ua(payload.ua, settings.hash_salt)

        limited = False
        try:
            count = self.session_store.hit_rate(
                f"fallback:browse:{ip_hash}", window_seconds, time.time()
            )
            limited = count > max_requests
        except Exception:
            # 限流计数本身异常时保持 fail-open，不让降级路径再次失败。
            limited = False

        action = "throttle" if limited else "allow"
        reasons = ["degraded_throttle"] if limited else [_FALLBACK_REASON]
        ttl_seconds = int(policy.get("action_ttl_seconds", {}).get("throttle", 30)) if limited else 0
        self.metrics.inc("decisions_total", action=action)
        self.metrics.inc("fallback_decisions_total", mode="fail_open")
        if limited:
            self.metrics.inc("rate_limited_total", scope="degraded_browse")
        try:
            self.storage.insert_decision(
                {
                    "request_id": request_id,
                    "created_at": iso_now(),
                    "ts": payload.timestamp,
                    "session_id": payload.session_id,
                    "ip_masked": mask_ip(payload.ip),
                    "ip_hash": ip_hash,
                    "ua_hash": ua_hash,
                    "ua_family": mask_ua_family(payload.ua),
                    "method": payload.method,
                    "path": payload.path,
                    "fingerprint_hash": payload.fingerprint_hash,
                    "score": 0.0,
                    "action": action,
                    "reasons": reasons,
                    "rule_version": policy.get("version", "unknown"),
                    "model_version": "rules-fallback",
                    "policy_version": policy.get("version", "unknown"),
                    "scene": scene,
                    "degraded": True,
                    "allowlisted": False,
                    "latency_ms": 0.0,
                    "behavior_summary": payload.behavior_summary.model_dump(mode="json"),
                    "signals": {},
                }
            )
        except Exception as exc:  # 数据库也可能不可用；fail-open 仍应尽量放行
            logger.error("fail-open 判定落库失败（%s），仍返回降级放行。", type(exc).__name__)
        return self._build_response(
            request_id=request_id,
            score=0.0,
            action=action,
            reasons=reasons,
            ttl_seconds=ttl_seconds,
            scene=scene,
            rule_version=str(policy.get("version", "unknown")),
            model_version="rules-fallback",
            policy_version=str(policy.get("version", "unknown")),
            model_used=False,
            allowlisted=False,
            degraded=True,
            fallback={
                "mode": "fail_open",
                "limited": limited,
                "rate_limit": {
                    "max_requests": max_requests,
                    "window_seconds": window_seconds,
                },
                "note": (
                    "风险评分暂时异常，降级期间请求超过兜底限流阈值，已返回 throttle；请网关同步执行限流。"
                    if limited
                    else "风险评分暂时异常，已按 fail_open 策略降级放行；请网关按 rate_limit 做兜底限流。"
                ),
            },
        )


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@router.post("/v1/risk/score")
def score_risk(payload: RiskScoreInput, request: Request) -> JSONResponse:
    """在线风险判定接口。

    评分成功（无论动作是 allow 还是 block）返回 HTTP 200；只有内部异常且场景为
    fail-closed 时才返回 503。
    """
    ctx = request.app.state.ctx
    request_id = get_request_id(request)
    scene = resolve_scene(payload.path, payload.scene)
    metrics: Metrics = ctx.metrics
    started = time.perf_counter()
    try:
        data = ctx.risk_service.evaluate(payload, request_id, scene)
    except AppError:
        raise
    except Exception:
        # 完整堆栈只进服务端日志；响应绝不包含异常原文/路径。
        logger.exception("risk_evaluate_failed request_id=%s scene=%s", request_id, scene)
        metrics.inc("errors_total", code="scoring_failed")
        fail_mode = str(ctx.policy_manager.current.get("fail_mode", {}).get(scene, "fail_closed"))
        if fail_mode == "fail_open":
            data = ctx.risk_service.degraded_allow(payload, request_id, scene)
            metrics.observe("score_duration_seconds", time.perf_counter() - started)
            return JSONResponse(content=data, headers={"Cache-Control": "no-store"})
        metrics.inc("fallback_decisions_total", mode="fail_closed")
        raise AppError("RISK_ENGINE_UNAVAILABLE") from None
    metrics.observe("score_duration_seconds", time.perf_counter() - started)
    return JSONResponse(content=data, headers={"Cache-Control": "no-store"})
