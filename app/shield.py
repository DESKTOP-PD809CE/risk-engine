"""坚盾守护模式（Shield Mode）：高风险攻击环境下的业务加固状态与联动。

与「紧急关停」不同：坚盾模式保持站点/管理台可访问，但执行强安全策略：
- Risk Engine 评分：更严格阈值、更低爆破/攻击阈值；任何可疑证据直接 block；追加 shield_mode；
- 边缘（Caddy，可选 HOST_SHIELD_ENABLED）：强制 HTTPS(308) + HSTS，拒绝脚本/扫描器 UA、探测路径、
  高危管理/签发路径；所有站点只读（拒绝 POST/PUT/PATCH/DELETE），从而暂停账户/许可签发与业务写入；
- 自动触发：短窗口内出现多类攻击证据（DoS/CC/NPING 多向量，或攻击向量叠加自动化/代理/失败/探测等）
  时自动进入，activated_by=auto；管理台可随时手动开启/退出。

状态持久化在 DATA_DIR/shield.json；管理 API：GET/POST /admin/api/shield。
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

logger = logging.getLogger("risk.shield")

SHIELD_FILE = "shield.json"
DEFAULT_MESSAGE = (
    "坚盾守护模式已开启：可疑流量全部拒绝，爆破与攻击阈值已收紧，"
    "业务站点只读（暂停账户/许可签发与写入），并强制 HTTPS。"
)

# 与基线相比的收紧比例/阈值（集中定义，便于审计与后续调参）。
SHIELD_THRESHOLDS = {"challenge": 0.15, "throttle": 0.30, "block": 0.45}
SHIELD_RATE_SCALE = 0.5
SHIELD_ATTACK_SCALE = 0.6
SHIELD_MODEL_REASON_THRESHOLD = 0.5
SHIELD_SUSPICION_SIGNAL = 0.25
SHIELD_MODEL_SUSPICION = 0.5
SHIELD_WINDOW_SECONDS = 60.0

_ATTACK_CATS = ("dos_flood", "cc_attack", "nping_attack")


def shield_file(data_dir: Path) -> Path:
    return Path(data_dir) / SHIELD_FILE


def _empty_state() -> dict[str, Any]:
    return {
        "enabled": False,
        "activated_by": None,
        "reason": "",
        "message": "",
        "activated_at": None,
        "updated_at": None,
        "operator": None,
        "trigger": None,
        "host_ok": None,
        "host": None,
    }


def read_state(data_dir: Path) -> dict[str, Any]:
    path = shield_file(data_dir)
    try:
        if not path.is_file():
            return _empty_state()
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _empty_state()
        state = _empty_state()
        state.update(data)
        state["enabled"] = bool(state.get("enabled", False))
        return state
    except Exception:
        logger.warning("读取坚盾状态失败，按未开启处理。")
        return _empty_state()


def _write_state(data_dir: Path, state: dict[str, Any]) -> dict[str, Any]:
    path = shield_file(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return state


def _now() -> float:
    return time.time()


class ShieldManager:
    """状态读写、自动触发观察与主机层联动。"""

    def __init__(self, data_dir: Path, metrics: Any = None) -> None:
        self.data_dir = Path(data_dir)
        self.metrics = metrics
        self._lock = threading.RLock()
        self._observations: deque[tuple[float, set[str]]] = deque()
        self._publish(read_state(self.data_dir))

    def _publish(self, state: dict[str, Any]) -> None:
        if self.metrics is not None:
            try:
                self.metrics.gauge("shield_mode", 1 if state.get("enabled") else 0)
            except Exception:
                pass

    def status(self) -> dict[str, Any]:
        return read_state(self.data_dir)

    def is_enabled(self) -> bool:
        return bool(read_state(self.data_dir).get("enabled"))

    def _host_apply(self, *, enabled: bool, message: str, emergency_active: bool) -> dict[str, Any]:
        try:
            from .host_shield import apply_host_shield

            return apply_host_shield(
                self.data_dir, enabled=enabled, message=message, emergency_active=emergency_active,
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("shield_host_apply_failed")
            return {"applied": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}

    def enable(
        self,
        *,
        activated_by: str,
        reason: str,
        message: str | None = None,
        trigger: dict[str, Any] | None = None,
        operator: str = "admin",
    ) -> dict[str, Any]:
        from .maintenance import read_state as read_emergency_state

        with self._lock:
            current = read_state(self.data_dir)
            if current.get("enabled"):
                return current
            now = _now()
            state = _empty_state()
            state.update(
                {
                    "enabled": True,
                    "activated_by": activated_by,
                    "reason": reason,
                    "message": (message if message is not None else (current.get("message") or DEFAULT_MESSAGE))[:300],
                    "activated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                    "operator": operator,
                    "trigger": trigger,
                }
            )
            emergency_active = bool(read_emergency_state(self.data_dir).get("enabled"))
            host = self._host_apply(
                enabled=True, message=state["message"], emergency_active=emergency_active,
            )
            host_ok = bool(host.get("applied")) or host.get("reason") == "HOST_SHIELD_ENABLED=false" or host.get("skipped") == "maintenance_active"
            state["host_ok"] = host_ok
            state["host"] = host
            state = _write_state(self.data_dir, state)
            self._publish(state)
            if self.metrics is not None:
                try:
                    self.metrics.inc("shield_activations_total", by=activated_by)
                except Exception:
                    pass
            logger.warning("shield_enabled by=%s reason=%s host_ok=%s emergency_active=%s", activated_by, reason, host_ok, emergency_active)
            return state

    def disable(self, *, operator: str = "admin", reason: str = "manual_disable") -> dict[str, Any]:
        from .maintenance import read_state as read_emergency_state

        with self._lock:
            current = read_state(self.data_dir)
            if not current.get("enabled"):
                return current
            emergency_active = bool(read_emergency_state(self.data_dir).get("enabled"))
            host = self._host_apply(
                enabled=False, message=current.get("message", ""), emergency_active=emergency_active,
            )
            host_ok = bool(host.get("applied")) or host.get("reason") == "HOST_SHIELD_ENABLED=false" or host.get("skipped") == "maintenance_active"
            if not host_ok:
                # 边缘还原失败：保持 enabled，避免半开半关；由管理员重试或检查 Caddy。
                out = dict(current)
                out["host_ok"] = False
                out["host"] = host
                out["disable_error"] = host.get("warning") or host.get("error") or "边缘坚盾规则还原失败"
                self._publish(out)
                return out
            state = _empty_state()
            state.update(
                {
                    "enabled": False,
                    "activated_by": None,
                    "reason": reason,
                    "message": current.get("message", ""),
                    "activated_at": None,
                    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_now())),
                    "operator": operator,
                    "trigger": current.get("trigger"),
                    "host_ok": host_ok,
                    "host": host,
                }
            )
            state = _write_state(self.data_dir, state)
            self._publish(state)
            logger.warning("shield_disabled by=%s host_ok=%s emergency_active=%s", operator, host_ok, emergency_active)
            return state

    def reapply_host(self, *, emergency_active: bool) -> dict[str, Any]:
        """在紧急关停恢复后，若坚盾仍开启则重新应用边缘规则。"""
        current = read_state(self.data_dir)
        if not current.get("enabled"):
            return {"applied": False, "reason": "shield_disabled"}
        with self._lock:
            host = self._host_apply(
                enabled=True, message=current.get("message", ""), emergency_active=emergency_active,
            )
            host_ok = bool(host.get("applied")) or host.get("reason") == "HOST_SHIELD_ENABLED=false"
            current = dict(current)
            current["host_ok"] = host_ok
            current["host"] = host
            current = _write_state(self.data_dir, current)
            return current

    def _categories(self, decision: Any) -> set[str]:
        signals = getattr(decision, "signals", {}) or {}
        reasons = set(getattr(decision, "reasons", []) or [])
        cats: set[str] = set()
        for cat in _ATTACK_CATS:
            if float(signals.get(cat, 0.0) or 0.0) >= 0.5 or cat in reasons:
                cats.add(cat)
        if float(signals.get("automation", 0.0) or 0.0) >= 0.6 or "automation_detected" in reasons:
            cats.add("automation")
        if float(signals.get("proxy_signals", 0.0) or 0.0) >= 0.45 or "proxy_signals" in reasons:
            cats.add("proxy")
        if float(signals.get("failure_rate", 0.0) or 0.0) >= 0.5 or "high_failure_rate" in reasons:
            cats.add("failure")
        if float(signals.get("path_sequence", 0.0) or 0.0) >= 0.5 or "path_sequence_anomaly" in reasons:
            cats.add("probe")
        if "high_frequency" in reasons:
            cats.add("high_frequency")
        if "model_anomaly" in reasons:
            cats.add("model_anomaly")
        if "behavior_anomaly" in reasons:
            cats.add("behavior_anomaly")
        return cats

    def observe(self, decision: Any, *, request_id: str | None = None) -> dict[str, Any] | None:
        """观察一次评分结果；满足复杂多向量条件时自动开启坚盾模式。"""
        if self.is_enabled():
            return None
        cats = self._categories(decision)
        if not cats:
            return None
        now = _now()
        with self._lock:
            self._observations.append((now, cats))
            while self._observations and (now - self._observations[0][0]) > SHIELD_WINDOW_SECONDS:
                self._observations.popleft()
            union: set[str] = set()
            for _ts, item in self._observations:
                union |= item
            attack = union & set(_ATTACK_CATS)
            other = union - set(_ATTACK_CATS)
            triggered = (
                len(attack) >= 2
                or (len(attack) >= 1 and len(other) >= 2)
                or len(union) >= 5
            )
            if not triggered:
                return None
            self._observations.clear()
        trigger = {
            "policy": "complex_multi_vector_attack",
            "window_seconds": SHIELD_WINDOW_SECONDS,
            "categories": sorted(union),
            "attack_categories": sorted(attack),
            "other_categories": sorted(other),
            "request_id": request_id,
            "detected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        }
        state = self.enable(
            activated_by="auto",
            reason="complex_multi_vector_attack",
            message=None,
            trigger=trigger,
            operator="system",
        )
        return {"triggered": True, "shield": state}
