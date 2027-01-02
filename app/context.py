"""应用上下文：组件装配、启动告警、健康快照与生命周期。"""

from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
from typing import Any

from .config import Settings, _is_loopback_bind
from .errors import AppError
from .edr import EdrService
from .metrics import Metrics
from .policy import PolicyManager
from .redis_store import RedisSessionStore
from .risk import RiskService
from .rules import RuleEngine
from .scorer import ModelManager, RiskScorer
from .shield import ShieldManager
from .signatures import SignatureScanner
from .yara_engine import YaraEngine
from .storage import SQLiteStore, iso_now

logger = logging.getLogger("risk.context")


class ChallengeManager:
    """轻量人机校验占位（算术题 + 一次性随机 challenge）。

    说明：状态保存在进程内，单实例有效；多副本/生产环境请替换为
    真实验证码或 WAF 人机校验（保持 GET /v1/appeal/challenge 与提交字段约定即可）。
    """

    def __init__(self, *, ttl_seconds: int = 300, max_entries: int = 5000) -> None:
        self._ttl = max(30, int(ttl_seconds))
        self._max_entries = max(100, int(max_entries))
        self._lock = threading.RLock()
        self._items: dict[str, dict[str, Any]] = {}

    def _prune(self, now: float) -> None:
        # 先清理过期项；数量超限时再按插入顺序淘汰最旧项。
        expired = [key for key, item in self._items.items() if item["expires_at"] <= now]
        for key in expired:
            self._items.pop(key, None)
        while len(self._items) > self._max_entries:
            oldest = next(iter(self._items))
            self._items.pop(oldest, None)

    def issue(self) -> dict[str, Any]:
        a = secrets.randbelow(8) + 2  # 2–9
        b = secrets.randbelow(8) + 2
        answer = str(a + b)
        challenge_id = "ch-" + secrets.token_hex(12)
        now = time.time()
        with self._lock:
            self._prune(now)
            self._items[challenge_id] = {"answer": answer, "expires_at": now + self._ttl}
        return {
            "challenge_id": challenge_id,
            "question": f"请计算：{a} + {b} = ?",
            "expires_in": self._ttl,
        }

    def verify(self, challenge_id: str | None, answer: str | None) -> bool:
        """一次性校验：无论对错都会消费该 challenge，防止暴力尝试。"""
        if not challenge_id or not answer:
            return False
        now = time.time()
        with self._lock:
            self._prune(now)
            item = self._items.pop(str(challenge_id), None)
        if item is None:
            return False
        if item["expires_at"] <= now:
            return False
        cleaned = str(answer).strip()
        return hmac.compare_digest(cleaned, item["answer"])


class AppContext:
    """所有运行时依赖的容器，挂载在 app.state.ctx。"""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.started_at = time.time()
        self.policy_lock = threading.RLock()
        self.metrics = Metrics()

        settings.data_dir.mkdir(parents=True, exist_ok=True)
        settings.evidence_dir.mkdir(parents=True, exist_ok=True)

        self.storage = SQLiteStore(settings.db_path)
        self.session_store = RedisSessionStore(settings, self.metrics)
        self.session_store.startup()
        self.policy_manager = PolicyManager(settings.policy_path)
        self.rule_engine = RuleEngine(self.policy_manager)
        self.model_manager = ModelManager(settings.model_dir, self.metrics)
        self.shield_manager = ShieldManager(settings.data_dir, self.metrics)
        self.signature_scanner = SignatureScanner(settings.base_dir)
        self.yara_engine = YaraEngine([settings.base_dir / "signatures" / "yara", settings.data_dir / "yara-rules"])
        self.edr = EdrService(settings, self.signature_scanner, self.yara_engine)
        self.scorer = RiskScorer(self.policy_manager, self.rule_engine, self.model_manager, self.metrics)
        self.scorer.reload_model()
        self.risk_service = RiskService(self)
        self.challenge_manager = ChallengeManager(ttl_seconds=settings.challenge_ttl_seconds)
        self._log_startup_notes()

    def _log_startup_notes(self) -> None:
        s = self.settings
        if not s.admin_token:
            logger.warning(
                "ADMIN_TOKEN 未设置：管理后台仅允许本机访问（免密模式）。生产环境请设置强随机 ADMIN_TOKEN。"
            )
        elif not s.admin_local_only:
            logger.warning(
                "ADMIN_BIND=%s 允许远程访问管理后台；已启用 Token 登录，请确保仅通过本机端口映射或可信内网暴露。",
                s.admin_bind,
            )
        if not _is_loopback_bind(s.host) and not s.admin_token:
            logger.warning("服务将监听非回环地址 %s，但未设置 ADMIN_TOKEN；管理后台仍仅接受本机访问。", s.host)
        if self.policy_manager.source != "file":
            logger.warning("策略文件未成功加载，当前使用内置基线策略（version=%s）。", self.policy_manager.current["version"])
        model_status = self.model_manager.status()
        if model_status["status"] == "rules_only":
            logger.info("模型状态：%s，规则评分可用。", model_status["status"])
        if s.redis_url and self.session_store.health()["status"] == "degraded":
            logger.warning("服务以降级模式启动：Redis 不可用，会话/频控使用进程内存储。")

    # -- 健康 ---------------------------------------------------------------
    def health_snapshot(self) -> dict[str, Any]:
        """返回健康快照；SQLite 不可用时抛 503 AppError。"""
        if not self.storage.ping():
            raise AppError("SERVICE_UNAVAILABLE", log_detail="sqlite ping failed")
        redis_health = self.session_store.health(probe=True)
        model_status = self.model_manager.status()
        policy = self.policy_manager.current
        policy_degraded = self.policy_manager.source != "file"
        policy_info: dict[str, Any] = {
            "version": policy["version"],
            "rule_version": policy["version"],
            "model_version": model_status["version"],
            "source": self.policy_manager.source,
        }
        if policy_degraded:
            policy_info["warning"] = "策略文件加载失败，当前使用内置基线策略。"
        degraded = bool(
            redis_health["status"] == "degraded"
            or model_status["status"] == "degraded"
            or policy_degraded
        )
        return {
            "status": "degraded" if degraded else "ok",
            "service": self.settings.app_name,
            "version": self.settings.service_version,
            "time": iso_now(),
            "uptime_seconds": round(time.time() - self.started_at, 1),
            "redis": redis_health,
            "model": model_status,
            "database": {"status": "ok"},
            "policy": policy_info,
            "shield": self.shield_manager.status(),
            "degraded": degraded,
        }

    def close(self) -> None:
        try:
            self.session_store.close()
        finally:
            try:
                self.storage.close()
            except Exception:  # pragma: no cover
                pass


def build_context(settings: Settings) -> AppContext:
    return AppContext(settings)
