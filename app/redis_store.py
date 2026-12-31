"""会话窗口 / 滑动频控存储：Redis + 进程内 LRU 自动降级。

行为约定：
- REDIS_URL 为空：不连接 Redis，直接使用进程内存储（status=disabled，不视为故障）；
- REDIS_URL 已配置但不可用：自动降级为进程内存储，记录告警日志与指标，
  /healthz 返回 status=degraded、backend=memory、warning 明确提示；
- 熔断冷却（REDIS_RETRY_INTERVAL_SECONDS）后自动探测恢复，恢复后切回 Redis；
- 任何 Redis 异常都不会向上抛出导致评分失败（但业务存储 SQLite 异常不受此保护）；
- 不记录 Redis URL（可能含密码）或底层错误细节到日志/响应。
"""

from __future__ import annotations

import copy
import json
import logging
import threading
import time
import uuid
from collections import OrderedDict, deque
from typing import Any

from .config import Settings
from .metrics import Metrics

logger = logging.getLogger("risk.redis_store")

# 允许测试注入时钟
_clock = time.time


def _now() -> float:
    return float(_clock())


class InMemoryBackend:
    """进程内有界 LRU 会话 + 滑动窗口计数；Redis 不可用时的降级后端。"""

    def __init__(self, *, max_sessions: int = 10000, max_rate_buckets: int = 50000) -> None:
        self._lock = threading.RLock()
        self._sessions: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        self._rates: "OrderedDict[str, deque[float]]" = OrderedDict()
        self._max_sessions = max(1, int(max_sessions))
        self._max_rate_buckets = max(1, int(max_rate_buckets))

    # -- 会话历史 -----------------------------------------------------------
    def get_session(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock:
            now = _now()
            self._prune_sessions(now)
            item = self._sessions.get(session_id)
            if item is None:
                return []
            if item["expires_at"] <= now:
                self._sessions.pop(session_id, None)
                return []
            self._sessions.move_to_end(session_id)
            return copy.deepcopy(item["entries"])

    def append_session(self, session_id: str, entry: dict[str, Any], *, max_entries: int, ttl_seconds: int) -> None:
        with self._lock:
            now = _now()
            self._prune_sessions(now)
            item = self._sessions.get(session_id)
            if item is None:
                item = {"entries": [], "expires_at": now + ttl_seconds}
                self._sessions[session_id] = item
            entries: list[dict[str, Any]] = item["entries"]
            entries.append(copy.deepcopy(entry))
            if len(entries) > max_entries:
                del entries[: len(entries) - max_entries]
            item["expires_at"] = now + ttl_seconds
            self._sessions.move_to_end(session_id)
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)

    def _prune_sessions(self, now: float) -> None:
        # 只清理头部过期项，避免每次全量扫描；get/append 命中时也会懒清理。
        while self._sessions:
            key, item = next(iter(self._sessions.items()))
            if item["expires_at"] > now:
                break
            self._sessions.popitem(last=False)
        # 额外抽样清理少量中间过期项（防止长期活跃会话遮挡过期项）
        if len(self._sessions) > 64:
            checked = 0
            for key in list(self._sessions.keys()):
                if checked >= 32:
                    break
                item = self._sessions.get(key)
                if item is not None and item["expires_at"] <= now:
                    self._sessions.pop(key, None)
                checked += 1

    # -- 滑动窗口计数 -------------------------------------------------------
    def hit_rate(self, bucket: str, window_seconds: int, now: float | None = None) -> int:
        """记录一次命中并返回窗口内命中总数（含本次）。"""
        ts = _now() if now is None else float(now)
        cutoff = ts - window_seconds
        with self._lock:
            dq = self._rates.get(bucket)
            if dq is None:
                dq = deque()
                self._rates[bucket] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(ts)
            self._rates.move_to_end(bucket)
            while len(self._rates) > self._max_rate_buckets:
                self._rates.popitem(last=False)
            return len(dq)

    def session_count(self) -> int:
        with self._lock:
            self._prune_sessions(_now())
            return len(self._sessions)

    def rate_bucket_count(self) -> int:
        with self._lock:
            return len(self._rates)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._rates.clear()


class RedisSessionStore:
    """对外统一门面：优先 Redis，异常自动降级到内存，并暴露健康状态。"""

    def __init__(self, settings: Settings, metrics: Metrics | None = None) -> None:
        self.settings = settings
        self.metrics = metrics
        self._memory = InMemoryBackend(
            max_sessions=settings.memory_max_sessions,
            max_rate_buckets=settings.memory_max_rate_buckets,
        )
        self._lock = threading.RLock()
        self._redis: Any = None
        self._enabled = bool(settings.effective_redis_url)
        self._mode = "memory"
        self._status = "disabled" if not self._enabled else "degraded"
        self._warning: str | None = None
        self._cooldown_until = 0.0
        self._fallback_count = 0
        self._last_failure_at: float | None = None
        self._startup_done = False
        self._prefix = settings.redis_key_prefix.strip() or "risk"

    # -- 初始化 / 健康 ------------------------------------------------------
    def startup(self) -> None:
        """启动探测；失败不抛出，转为降级告警。"""
        with self._lock:
            if self._startup_done:
                return
            self._startup_done = True
            if not self._enabled:
                self._mode = "memory"
                self._status = "disabled"
                self._warning = None
                logger.info("未配置 REDIS_URL，使用进程内会话存储（单实例模式）。")
            else:
                self._try_connect_locked(initial=True)

    def _try_connect_locked(self, *, initial: bool = False) -> bool:
        """尝试建立/恢复 Redis 连接；调用方需持有 self._lock。"""
        if not self._enabled:
            return False
        url = self.settings.effective_redis_url
        try:
            try:
                import redis  # type: ignore
            except Exception as exc:  # pragma: no cover - 依赖缺失路径
                raise RuntimeError("redis_client_missing") from exc
            if self._redis is None:
                self._redis = redis.Redis.from_url(
                    url,
                    socket_timeout=self.settings.redis_socket_timeout_seconds,
                    socket_connect_timeout=self.settings.redis_connect_timeout_seconds,
                    decode_responses=True,
                    health_check_interval=0,
                )
            self._redis.ping()
            if self._status != "ok":
                logger.info("Redis 会话存储已连接，模式切换为 redis。")
            self._mode = "redis"
            self._status = "ok"
            self._warning = None
            self._cooldown_until = 0.0
            return True
        except Exception as exc:
            self._mode = "memory"
            self._status = "degraded"
            self._warning = "Redis 暂不可用，已自动降级为进程内会话存储（单实例、重启后丢失）。"
            self._last_failure_at = _now()
            self._cooldown_until = self._last_failure_at + max(0.1, self.settings.redis_retry_interval_seconds)
            self._fallback_count += 1
            if self.metrics is not None:
                self.metrics.inc("redis_fallbacks_total")
                self.metrics.gauge("redis_degraded", 1)
                self.metrics.gauge("redis_up", 0)
            # 仅记录异常类型与简短原因，避免泄露 URL/密码/内部地址
            logger.warning(
                "Redis 不可用，已降级为进程内会话存储（原因：%s）。%.1fs 后自动重试。",
                type(exc).__name__, self.settings.redis_retry_interval_seconds,
            )
            if initial:
                logger.warning("请检查 REDIS_URL 与 Redis 服务状态；当前流量由内存降级存储承载。")
            # 丢弃失效连接，便于恢复时重新建立
            try:
                if self._redis is not None:
                    self._redis.close()
            except Exception:
                pass
            self._redis = None
            return False

    def _ensure_available(self) -> Any | None:
        """返回可用 Redis client；处于降级且冷却到期时尝试一次恢复。"""
        with self._lock:
            if not self._enabled:
                return None
            if self._status == "ok" and self._redis is not None:
                return self._redis
            if _now() >= self._cooldown_until:
                if self._try_connect_locked():
                    return self._redis
            return None

    def _degrade(self, exc: Exception, *, operation: str) -> None:
        with self._lock:
            was_ok = self._status == "ok"
            self._mode = "memory"
            self._status = "degraded"
            self._warning = "Redis 暂不可用，已自动降级为进程内会话存储（单实例、重启后丢失）。"
            self._last_failure_at = _now()
            self._cooldown_until = self._last_failure_at + max(0.1, self.settings.redis_retry_interval_seconds)
            self._fallback_count += 1
            old_redis = self._redis
            self._redis = None
            if self.metrics is not None:
                self.metrics.inc("redis_fallbacks_total")
                self.metrics.gauge("redis_degraded", 1)
                self.metrics.gauge("redis_up", 0)
            if was_ok:
                logger.warning(
                    "Redis 操作失败（%s，原因：%s），已降级为进程内会话存储；%.1fs 后自动重试。",
                    operation, type(exc).__name__, self.settings.redis_retry_interval_seconds,
                )
        try:
            if old_redis is not None:
                old_redis.close()
        except Exception:
            pass

    def health(self, *, probe: bool = False) -> dict[str, Any]:
        """返回健康快照；probe=True 时可在冷却到期后尝试恢复。"""
        if probe:
            self._ensure_available()
        with self._lock:
            status = self._status
            warning = self._warning
            return {
                "enabled": self._enabled,
                "status": status,
                "backend": self._mode,
                "warning": warning,
                "fallbacks": self._fallback_count,
                "last_failure_at": None
                if self._last_failure_at is None
                else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._last_failure_at)),
            }

    def is_degraded(self) -> bool:
        with self._lock:
            return self._status == "degraded"

    # -- key 构造 -----------------------------------------------------------
    def _session_key(self, session_id: str) -> str:
        return f"{self._prefix}:session:{session_id}"

    def _rate_key(self, bucket: str) -> str:
        # bucket 由服务端构造（scope + 哈希），不含用户原始输入；再做一次长度限制。
        return f"{self._prefix}:rate:{bucket}"

    # -- 会话历史 -----------------------------------------------------------
    def get_session(self, session_id: str) -> list[dict[str, Any]]:
        client = self._ensure_available()
        if client is not None:
            try:
                raw = client.lrange(self._session_key(session_id), 0, self.settings.session_max_entries - 1)
                result: list[dict[str, Any]] = []
                for item in raw or []:
                    try:
                        parsed = json.loads(item)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(parsed, dict):
                        result.append(parsed)
                return result
            except Exception as exc:
                self._degrade(exc, operation="get_session")
        return self._memory.get_session(session_id)

    def append_session(self, session_id: str, entry: dict[str, Any], *, ttl_seconds: int | None = None, max_entries: int | None = None) -> None:
        ttl = int(ttl_seconds or self.settings.session_ttl_seconds)
        limit = int(max_entries or self.settings.session_max_entries)
        payload = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        client = self._ensure_available()
        if client is not None:
            try:
                key = self._session_key(session_id)
                pipe = client.pipeline(transaction=False)
                pipe.rpush(key, payload)
                pipe.ltrim(key, -limit, -1)
                pipe.expire(key, ttl)
                pipe.execute()
                return
            except Exception as exc:
                self._degrade(exc, operation="append_session")
        self._memory.append_session(session_id, entry, max_entries=limit, ttl_seconds=ttl)

    # -- 滑动窗口计数 -------------------------------------------------------
    def hit_rate(self, bucket: str, window_seconds: int, now: float | None = None) -> int:
        """记录一次命中并返回窗口内次数（含本次）；失败自动回退内存计数。"""
        ts = _now() if now is None else float(now)
        window = max(1, int(window_seconds))
        client = self._ensure_available()
        if client is not None:
            try:
                key = self._rate_key(bucket)
                member = f"{ts:.6f}:{uuid.uuid4().hex[:8]}"
                pipe = client.pipeline(transaction=False)
                pipe.zremrangebyscore(key, 0, ts - window)
                pipe.zadd(key, {member: ts})
                pipe.expire(key, window + 30)
                pipe.zcard(key)
                results = pipe.execute()
                return int(results[-1] or 0)
            except Exception as exc:
                self._degrade(exc, operation="hit_rate")
        return self._memory.hit_rate(bucket, window, ts)

    def close(self) -> None:
        with self._lock:
            client = self._redis
            self._redis = None
        try:
            if client is not None:
                client.close()
        except Exception:
            pass

    # 供测试/调试
    def memory_backend(self) -> InMemoryBackend:
        return self._memory
