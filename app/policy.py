"""策略加载、校验、热更新与版本管理。

策略文件（默认 policies/rules.json）是唯一可信配置源；管理端热更新会先做完整
校验、原子写盘，再切换内存中的策略，保证失败时旧策略继续生效。
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .constants import ACTIONS

logger = logging.getLogger("risk.policy")

CORE_WEIGHT_KEYS: tuple[str, ...] = (
    "ip_frequency",
    "ua_frequency",
    "request_interval",
    "behavior_anomaly",
    "path_sequence",
    "fingerprint_consistency",
    "failure_rate",
    "proxy_signals",
    "automation",
)
ATTACK_WEIGHT_KEYS: tuple[str, ...] = ("dos_flood", "cc_attack", "nping_attack")
WEIGHT_KEYS: tuple[str, ...] = CORE_WEIGHT_KEYS + ATTACK_WEIGHT_KEYS
RATE_KEYS: tuple[str, ...] = (
    "ip_burst_window_seconds", "ip_burst_warn", "ip_burst_max",
    "ip_rate_window_seconds", "ip_rate_warn", "ip_rate_max",
    "ua_burst_window_seconds", "ua_burst_warn", "ua_burst_max",
    "ua_rate_window_seconds", "ua_rate_warn", "ua_rate_max",
)
ATTACK_KEYS: tuple[str, ...] = (
    "dos_ip_burst_warn", "dos_ip_burst_max",
    "dos_ip_rate_warn", "dos_ip_rate_max",
    "dos_global_qps_warn", "dos_global_qps_max",
    "dos_burst_ratio_warn", "dos_burst_ratio_max",
    "cc_path_qps_warn", "cc_path_qps_max",
    "cc_distinct_ips_warn", "cc_distinct_ips_max",
    "cc_path_concentration_warn", "cc_path_concentration_max",
    "cc_ua_concentration_warn", "cc_ua_concentration_max",
    "cc_new_session_ratio_warn", "cc_new_session_ratio_max",
    "nping_icmp_pps_warn", "nping_icmp_pps_max",
    "nping_udp_pps_warn", "nping_udp_pps_max",
    "nping_syn_pps_warn", "nping_syn_pps_max",
    "nping_distinct_ports_warn", "nping_distinct_ports_max",
    "nping_fragment_ratio_warn", "nping_fragment_ratio_max",
)
ATTACK_PAIRS: tuple[tuple[str, str], ...] = (
    ("dos_ip_burst_warn", "dos_ip_burst_max"),
    ("dos_ip_rate_warn", "dos_ip_rate_max"),
    ("dos_global_qps_warn", "dos_global_qps_max"),
    ("dos_burst_ratio_warn", "dos_burst_ratio_max"),
    ("cc_path_qps_warn", "cc_path_qps_max"),
    ("cc_distinct_ips_warn", "cc_distinct_ips_max"),
    ("cc_path_concentration_warn", "cc_path_concentration_max"),
    ("cc_ua_concentration_warn", "cc_ua_concentration_max"),
    ("cc_new_session_ratio_warn", "cc_new_session_ratio_max"),
    ("nping_icmp_pps_warn", "nping_icmp_pps_max"),
    ("nping_udp_pps_warn", "nping_udp_pps_max"),
    ("nping_syn_pps_warn", "nping_syn_pps_max"),
    ("nping_distinct_ports_warn", "nping_distinct_ports_max"),
    ("nping_fragment_ratio_warn", "nping_fragment_ratio_max"),
)
FAIL_MODES: tuple[str, ...] = ("fail_open", "fail_closed")
_BASE_VERSION = "2027.01.01.1"

DEFAULT_POLICY: dict[str, Any] = {
    "version": _BASE_VERSION,
    "thresholds": {"challenge": 0.35, "throttle": 0.65, "block": 0.85},
    "action_ttl_seconds": {"allow": 0, "challenge": 60, "throttle": 30, "block": 300},
    "fail_mode": {"browse": "fail_open", "login": "fail_closed", "payment": "fail_closed"},
    "degraded_fallback": {"rate_limit": {"max_requests": 60, "window_seconds": 60}},
    "weights": {
        "ip_frequency": 0.20,
        "ua_frequency": 0.04,
        "request_interval": 0.10,
        "behavior_anomaly": 0.20,
        "path_sequence": 0.10,
        "fingerprint_consistency": 0.10,
        "failure_rate": 0.08,
        "proxy_signals": 0.08,
        "automation": 0.10,
        "dos_flood": 0.55,
        "cc_attack": 0.55,
        "nping_attack": 0.50,
    },
    "rate": {
        "ip_burst_window_seconds": 10,
        "ip_burst_warn": 4,
        "ip_burst_max": 12,
        "ip_rate_window_seconds": 60,
        "ip_rate_warn": 15,
        "ip_rate_max": 50,
        "ua_burst_window_seconds": 10,
        "ua_burst_warn": 4,
        "ua_burst_max": 12,
        "ua_rate_window_seconds": 60,
        "ua_rate_warn": 15,
        "ua_rate_max": 50,
    },
    "attack": {
        "dos_ip_burst_warn": 12,
        "dos_ip_burst_max": 40,
        "dos_ip_rate_warn": 45,
        "dos_ip_rate_max": 180,
        "dos_global_qps_warn": 40,
        "dos_global_qps_max": 200,
        "dos_burst_ratio_warn": 2.0,
        "dos_burst_ratio_max": 8.0,
        "cc_path_qps_warn": 15,
        "cc_path_qps_max": 80,
        "cc_distinct_ips_warn": 30,
        "cc_distinct_ips_max": 200,
        "cc_path_concentration_warn": 0.55,
        "cc_path_concentration_max": 0.95,
        "cc_ua_concentration_warn": 0.55,
        "cc_ua_concentration_max": 0.95,
        "cc_new_session_ratio_warn": 0.5,
        "cc_new_session_ratio_max": 0.95,
        "nping_icmp_pps_warn": 100,
        "nping_icmp_pps_max": 1000,
        "nping_udp_pps_warn": 300,
        "nping_udp_pps_max": 3000,
        "nping_syn_pps_warn": 200,
        "nping_syn_pps_max": 2000,
        "nping_distinct_ports_warn": 10,
        "nping_distinct_ports_max": 100,
        "nping_fragment_ratio_warn": 0.2,
        "nping_fragment_ratio_max": 0.8,
    },
    "model": {
        "enabled": True,
        "weight": 0.35,
        "candidates": [
            {"name": "gru", "file": "gru.onnx", "version": "gru-v1"},
            {"name": "transformer", "file": "transformer.onnx", "version": "transformer-v1"},
        ],
        "input_name": "input",
        "output_name": "score",
        "seq_len": 10,
        "feature_dim": 8,
        "timeout_ms": 50,
        "reason_threshold": 0.75,
    },
}

_TOP_KEYS = {"version", "thresholds", "action_ttl_seconds", "fail_mode", "degraded_fallback", "weights", "rate", "attack", "model"}
_MODEL_KEYS = {
    "enabled", "weight", "candidates", "input_name", "output_name", "seq_len",
    "feature_dim", "timeout_ms", "reason_threshold",
}
_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.onnx$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class PolicyError(Exception):
    """策略校验/读取失败（消息可安全展示给管理员）。"""

    def __init__(self, message: str, user_action: str | None = None) -> None:
        self.message = message
        self.user_action = user_action or "请检查策略配置后重试；原策略保持生效。"
        super().__init__(message)


class PolicyWriteError(PolicyError):
    """策略写盘失败。"""


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _require_number(value: Any, name: str, *, low: float, high: float, allow_equal_low: bool = True) -> float:
    if not _is_number(value):
        raise PolicyError(f"{name} 必须是数字。")
    number = float(value)
    if (number < low) or (not allow_equal_low and number == low) or number > high:
        left = ">" if not allow_equal_low else "≥"
        raise PolicyError(f"{name} 需满足 {left} {low} 且 ≤ {high}。")
    return number


def _require_int(value: Any, name: str, *, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{name} 必须是整数。")
    if value < low or value > high:
        raise PolicyError(f"{name} 需在 {low}–{high} 之间。")
    return value


def validate_policy(data: Any) -> dict[str, Any]:
    """校验并返回规范化后的完整策略（补全默认值）。非法时抛 PolicyError。"""
    if not isinstance(data, dict):
        raise PolicyError("策略文件内容必须是 JSON 对象。")
    unknown_top = set(data) - _TOP_KEYS
    if unknown_top:
        raise PolicyError(f"策略包含未知字段：{', '.join(sorted(unknown_top))}。")
    merged = _deep_merge(DEFAULT_POLICY, data)

    version = merged.get("version")
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version.strip()):
        raise PolicyError("策略 version 格式不正确（仅允许字母、数字、点、下划线与连字符，1–64 字符）。")
    merged["version"] = version.strip()

    # 阈值：0 < challenge < throttle < block < 1
    thresholds = merged.get("thresholds")
    if not isinstance(thresholds, dict):
        raise PolicyError("thresholds 必须是对象。")
    c = _require_number(thresholds.get("challenge"), "challenge 阈值", low=0.01, high=0.98)
    t = _require_number(thresholds.get("throttle"), "throttle 阈值", low=0.02, high=0.99)
    b = _require_number(thresholds.get("block"), "block 阈值", low=0.03, high=0.99)
    if not (0 < c < t < b < 1):
        raise PolicyError("阈值必须满足 0 < challenge < throttle < block < 1。")
    merged["thresholds"] = {"challenge": round(c, 4), "throttle": round(t, 4), "block": round(b, 4)}

    # 动作 TTL
    ttls = merged.get("action_ttl_seconds")
    if not isinstance(ttls, dict):
        raise PolicyError("action_ttl_seconds 必须是对象。")
    merged["action_ttl_seconds"] = {
        action: _require_int(ttls.get(action), f"action_ttl_seconds.{action}", low=0, high=86400)
        for action in ACTIONS
    }

    # 失败策略
    fail_mode = merged.get("fail_mode")
    if not isinstance(fail_mode, dict):
        raise PolicyError("fail_mode 必须是对象。")
    cleaned_fail: dict[str, str] = {}
    for scene in ("browse", "login", "payment"):
        mode = fail_mode.get(scene)
        if mode not in FAIL_MODES:
            raise PolicyError(f"fail_mode.{scene} 只能是 fail_open 或 fail_closed。")
        cleaned_fail[scene] = mode
    merged["fail_mode"] = cleaned_fail

    # 降级兜底限流
    degraded = merged.get("degraded_fallback")
    if not isinstance(degraded, dict) or not isinstance(degraded.get("rate_limit"), dict):
        raise PolicyError("degraded_fallback.rate_limit 必须是对象。")
    rl = degraded["rate_limit"]
    merged["degraded_fallback"] = {
        "rate_limit": {
            "max_requests": _require_int(rl.get("max_requests"), "degraded_fallback.rate_limit.max_requests", low=1, high=100000),
            "window_seconds": _require_int(rl.get("window_seconds"), "degraded_fallback.rate_limit.window_seconds", low=1, high=3600),
        }
    }

    # 权重
    weights = merged.get("weights")
    if not isinstance(weights, dict):
        raise PolicyError("weights 必须是对象。")
    unknown_weights = set(weights) - set(WEIGHT_KEYS)
    if unknown_weights:
        raise PolicyError(f"weights 包含未知信号：{', '.join(sorted(unknown_weights))}。")
    cleaned_weights: dict[str, float] = {}
    for key in WEIGHT_KEYS:
        cleaned_weights[key] = _require_number(weights.get(key), f"weights.{key}", low=0.0, high=1.0)
    core_total = sum(cleaned_weights[key] for key in CORE_WEIGHT_KEYS)
    if core_total <= 0:
        raise PolicyError("核心规则权重之和必须大于 0。")
    if core_total < 0.9 or core_total > 1.1:
        raise PolicyError("核心规则权重之和需在 0.9–1.1 之间（建议为 1.0）；dos_flood/cc_attack/nping_attack 为额外攻击信号权重。")
    merged["weights"] = {k: round(v, 4) for k, v in cleaned_weights.items()}

    # 频率规则参数
    rate = merged.get("rate")
    if not isinstance(rate, dict):
        raise PolicyError("rate 必须是对象。")
    cleaned_rate: dict[str, int] = {}
    for key in RATE_KEYS:
        if key.endswith("_seconds"):
            cleaned_rate[key] = _require_int(rate.get(key), f"rate.{key}", low=1, high=3600)
        else:
            cleaned_rate[key] = _require_int(rate.get(key), f"rate.{key}", low=1, high=100000)
    for prefix in ("ip_burst", "ip_rate", "ua_burst", "ua_rate"):
        if cleaned_rate[f"{prefix}_warn"] >= cleaned_rate[f"{prefix}_max"]:
            raise PolicyError(f"rate.{prefix}_warn 必须小于 rate.{prefix}_max。")
    merged["rate"] = cleaned_rate

    # 攻击检测参数（DoS / CC / NPING）
    attack = merged.get("attack")
    if not isinstance(attack, dict):
        raise PolicyError("attack 必须是对象。")
    unknown_attack = set(attack) - set(ATTACK_KEYS)
    if unknown_attack:
        raise PolicyError(f"attack 包含未知字段：{', '.join(sorted(unknown_attack))}。")
    unit_keys = {
        "cc_path_concentration_warn", "cc_path_concentration_max",
        "cc_ua_concentration_warn", "cc_ua_concentration_max",
        "cc_new_session_ratio_warn", "cc_new_session_ratio_max",
        "nping_fragment_ratio_warn", "nping_fragment_ratio_max",
    }
    cleaned_attack: dict[str, float] = {}
    for key in ATTACK_KEYS:
        cleaned_attack[key] = _require_number(
            attack.get(key),
            f"attack.{key}",
            low=0.0,
            high=1.0 if key in unit_keys else 1_000_000.0,
        )
    for warn_key, max_key in ATTACK_PAIRS:
        if cleaned_attack[warn_key] >= cleaned_attack[max_key]:
            raise PolicyError(f"attack.{warn_key} 必须小于 attack.{max_key}。")
    merged["attack"] = {k: round(v, 4) for k, v in cleaned_attack.items()}

    # 模型配置：文件只能是模型目录下的 .onnx 文件名，禁止路径穿越。
    model = merged.get("model")
    if not isinstance(model, dict):
        raise PolicyError("model 必须是对象。")
    unknown_model = set(model) - _MODEL_KEYS
    if unknown_model:
        raise PolicyError(f"model 包含未知字段：{', '.join(sorted(unknown_model))}。")
    enabled = model.get("enabled")
    if not isinstance(enabled, bool):
        raise PolicyError("model.enabled 必须是布尔值。")
    candidates_raw = model.get("candidates")
    if not isinstance(candidates_raw, list) or len(candidates_raw) > 5:
        raise PolicyError("model.candidates 必须是最多 5 项的数组。")
    candidates: list[dict[str, str]] = []
    for idx, item in enumerate(candidates_raw):
        if not isinstance(item, dict):
            raise PolicyError(f"model.candidates[{idx}] 必须是对象。")
        name = item.get("name")
        file = item.get("file")
        version = item.get("version")
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise PolicyError(f"model.candidates[{idx}].name 格式不正确。")
        if not isinstance(file, str) or "/" in file or "\\" in file or ".." in file or not _FILE_RE.fullmatch(file):
            raise PolicyError(f"model.candidates[{idx}].file 只能是模型目录下的 .onnx 文件名。")
        if not isinstance(version, str) or not _VERSION_RE.fullmatch(version.strip()):
            raise PolicyError(f"model.candidates[{idx}].version 格式不正确。")
        candidates.append({"name": name, "file": file, "version": version.strip()})
    input_name = model.get("input_name")
    output_name = model.get("output_name")
    if not isinstance(input_name, str) or not _IDENT_RE.fullmatch(input_name):
        raise PolicyError("model.input_name 格式不正确。")
    if not isinstance(output_name, str) or not _IDENT_RE.fullmatch(output_name):
        raise PolicyError("model.output_name 格式不正确。")
    seq_len = _require_int(model.get("seq_len"), "model.seq_len", low=1, high=64)
    feature_dim = _require_int(model.get("feature_dim"), "model.feature_dim", low=1, high=64)
    if feature_dim != 8:
        raise PolicyError("model.feature_dim 当前必须为 8（与内置序列特征契约一致）。")
    timeout_ms = _require_int(model.get("timeout_ms"), "model.timeout_ms", low=1, high=5000)
    reason_threshold = _require_number(model.get("reason_threshold"), "model.reason_threshold", low=0.0, high=1.0)
    weight = _require_number(model.get("weight"), "model.weight", low=0.0, high=1.0)
    merged["model"] = {
        "enabled": enabled,
        "weight": round(weight, 4),
        "candidates": candidates,
        "input_name": input_name,
        "output_name": output_name,
        "seq_len": seq_len,
        "feature_dim": feature_dim,
        "timeout_ms": timeout_ms,
        "reason_threshold": round(reason_threshold, 4),
    }
    return merged


def _next_version(current_version: str) -> str:
    """生成递增版本号：优先在当前日期内递增末尾序号。"""
    today = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    prefix = today + "."
    if current_version.startswith(prefix):
        tail = current_version[len(prefix):]
        if tail.isdigit():
            candidate = f"{prefix}{int(tail) + 1}"
            return candidate
    candidate = f"{prefix}1"
    if candidate == current_version:  # pragma: no cover - 极端情况
        candidate = f"{prefix}2"
    return candidate


class PolicyManager:
    """线程安全的策略管理器。"""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._current: dict[str, Any] = copy.deepcopy(DEFAULT_POLICY)
        self._source: str = "defaults"
        self._last_loaded_at: str = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._load_initial()

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def current(self) -> dict[str, Any]:
        """返回当前策略引用。调用方不得修改；更新时整体替换，读侧无需加锁。"""
        return self._current

    @property
    def source(self) -> str:
        return self._source

    @property
    def last_loaded_at(self) -> str:
        return self._last_loaded_at

    def _read_file(self) -> dict[str, Any]:
        if not self.path.is_file():
            raise PolicyError("未找到策略文件。", "请确认策略文件已部署，或由管理员检查 POLICY_PATH。")
        try:
            # 兼容 Windows 编辑器可能写入的 UTF-8 BOM
            raw = json.loads(self.path.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as exc:
            raise PolicyError("策略文件不是合法的 JSON。") from exc
        except OSError as exc:
            raise PolicyError("无法读取策略文件，请检查文件权限。") from exc
        return validate_policy(raw)

    def _load_initial(self) -> None:
        try:
            loaded = self._read_file()
            self._current = loaded
            self._source = "file"
            logger.info("策略已加载 version=%s source=file", loaded["version"])
        except PolicyError as exc:
            # 首次启动容错：策略文件缺失/损坏时使用内置基线策略，保证服务可启动，
            # 同时在日志与健康状态中明确暴露，避免“静默降级”。
            logger.error("策略文件加载失败，使用内置基线策略：%s", exc.message)
            self._current = copy.deepcopy(DEFAULT_POLICY)
            self._source = "defaults"
        self._last_loaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def reload(self) -> dict[str, Any]:
        """从磁盘重新加载策略；失败抛 PolicyError，旧策略保持不变。"""
        with self._lock:
            loaded = self._read_file()
            self._current = loaded
            self._source = "file"
            self._last_loaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            logger.info("策略已重载 version=%s", loaded["version"])
            return copy.deepcopy(loaded)

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        """局部更新策略并原子写盘；成功后切换内存策略。"""
        with self._lock:
            old = self._current
            merged = copy.deepcopy(old)
            unknown = set(patch) - {"thresholds", "action_ttl_seconds", "fail_mode", "weights", "version"}
            if unknown:
                raise PolicyError(f"不允许更新字段：{', '.join(sorted(unknown))}。")
            for key in ("thresholds", "action_ttl_seconds", "fail_mode", "weights"):
                if key in patch and patch[key] is not None:
                    if not isinstance(patch[key], dict):
                        raise PolicyError(f"{key} 必须是对象。")
                    merged[key] = {**merged.get(key, {}), **patch[key]}
            requested_version = patch.get("version")
            if requested_version is not None:
                if not isinstance(requested_version, str) or not _VERSION_RE.fullmatch(requested_version.strip()):
                    raise PolicyError("version 格式不正确。")
                requested_version = requested_version.strip()
            if requested_version and requested_version != old.get("version"):
                merged["version"] = requested_version
            else:
                merged["version"] = _next_version(old.get("version", _BASE_VERSION))
            if merged["version"] == old.get("version"):  # pragma: no cover - 防御
                merged["version"] = _next_version(old.get("version", _BASE_VERSION))

            normalized = validate_policy(merged)
            self._write_atomic(normalized)
            self._current = normalized
            self._source = "file"
            self._last_loaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            logger.info("策略已更新 old=%s new=%s", old.get("version"), normalized["version"])
            return copy.deepcopy(normalized)

    def _write_atomic(self, policy: dict[str, Any]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".rules-", suffix=".json.tmp", dir=str(self.path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(policy, handle, ensure_ascii=False, indent=2)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, self.path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise PolicyWriteError("策略保存失败，请检查策略文件写入权限。") from exc

    def candidate_files(self) -> list[dict[str, Any]]:
        """返回模型候选（仅文件名，不含路径；用于管理端展示）。"""
        candidates = self._current.get("model", {}).get("candidates", [])
        return [dict(item) for item in candidates]
