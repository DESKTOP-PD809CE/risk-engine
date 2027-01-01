"""规则层：把请求元数据、会话历史与滑动频率转成可解释的分项信号。

核心 9 个信号（0–1）按策略权重归一化加权，叠加 3 个攻击信号：
1. ip_frequency           IP 突发/分钟频率
2. ua_frequency           UA 突发/分钟频率
3. request_interval       请求间隔过短
4. behavior_anomaly       行为摘要异常（无交互、速度异常等）
5. path_sequence          路径序列异常（探测、重复、API 抓取、敏感路径）
6. fingerprint_consistency 会话内指纹/UA 不一致
7. failure_rate           失败率偏高
8. proxy_signals          代理/VPN/机房/Tor 特征
9. automation             UA/无头/WebDriver 自动化特征
10. dos_flood             单 IP 突发/站点 QPS 突增/网络层 SYN·UDP·ICMP 洪泛
11. cc_attack             多 IP 多会话集中打热点路径的 HTTP 洪泛（CC）
12. nping_attack          NPING / ICMP·UDP·SYN 洪泛、分片与端口扫描

每个信号都会输出 0–1 分值（signals）与可读原因（reasons），便于管理端解释与调参。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .privacy import automation_ua_score, is_api_path
from .schemas import RiskScoreInput

# 信号 -> (原因码, 触发原因的最小信号值)
_SIGNAL_REASON: dict[str, tuple[str, float]] = {
    "ip_frequency": ("high_frequency", 0.25),
    "ua_frequency": ("high_frequency", 0.25),
    "request_interval": ("high_frequency", 0.5),
    "behavior_anomaly": ("behavior_anomaly", 0.5),
    "path_sequence": ("path_sequence_anomaly", 0.5),
    "fingerprint_consistency": ("fingerprint_inconsistency", 0.55),
    "failure_rate": ("high_failure_rate", 0.5),
    "proxy_signals": ("proxy_signals", 0.45),
    "automation": ("automation_detected", 0.6),
    "dos_flood": ("dos_flood", 0.5),
    "cc_attack": ("cc_attack", 0.5),
    "nping_attack": ("nping_attack", 0.5),
}

_CORE_SIGNALS: tuple[str, ...] = (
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
_ATTACK_SIGNALS: tuple[str, ...] = ("dos_flood", "cc_attack", "nping_attack")

# 路径探测关键词（小写匹配）。命中即视为明显探测行为。
_PROBE_KEYWORDS: tuple[str, ...] = (
    ".env", "/.git", "wp-admin", "wp-login", "phpmyadmin", "../", "..%2f",
    "%2e%2e", "/etc/passwd", "union select", "<script", "javascript:",
    "cmd.exe", "eval(", "base64_decode", "php://", "jndi:", "actuator",
    "/console", "/shell", "__debug__",
)

# 敏感路径片段（登录/支付/管理/导出等），用于路径序列上下文判断。
_SENSITIVE_SEGMENTS: frozenset[str] = frozenset(
    {
        "admin", "manage", "management", "login", "signin", "register", "signup",
        "checkout", "payment", "pay", "withdraw", "transfer", "export",
        "download", "backup", "config", "internal", "debug", "console", "shell",
        "actuator", "env", "git",
    }
)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _norm(value: float, warn: float, maximum: float) -> float:
    """把计数值映射到 0–1：<= warn 为 0，>= maximum 为 1。"""
    if maximum <= warn:
        return 1.0 if value > warn else 0.0
    return _clamp((float(value) - warn) / (maximum - warn))


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        if isinstance(value, bool):
            return default
        number = float(value)
        if math.isnan(number) or math.isinf(number):
            return default
        return number
    except (TypeError, ValueError):
        return default


@dataclass
class RuleResult:
    """规则层输出。"""

    rule_score: float
    signals: dict[str, float]
    reasons: list[str] = field(default_factory=list)
    reason_contributions: dict[str, float] = field(default_factory=dict)


class RuleEngine:
    """读取策略权重与频率参数，对单次请求计算规则分。"""

    def __init__(self, policy_manager: Any) -> None:
        self.policy_manager = policy_manager

    # -- 各信号 -------------------------------------------------------------
    def _ip_frequency(self, counts: dict[str, int], rate_cfg: dict[str, Any]) -> float:
        burst = _norm(counts.get("ip_burst", 0), rate_cfg["ip_burst_warn"], rate_cfg["ip_burst_max"])
        minute = _norm(counts.get("ip_rate", 0), rate_cfg["ip_rate_warn"], rate_cfg["ip_rate_max"])
        return max(burst, minute)

    def _ua_frequency(self, counts: dict[str, int], rate_cfg: dict[str, Any]) -> float:
        burst = _norm(counts.get("ua_burst", 0), rate_cfg["ua_burst_warn"], rate_cfg["ua_burst_max"])
        minute = _norm(counts.get("ua_rate", 0), rate_cfg["ua_rate_warn"], rate_cfg["ua_rate_max"])
        return max(burst, minute)

    def _request_interval(self, interval_ms: int | None) -> float:
        """间隔越短分越高：>=800ms 为 0；<=100ms 为 1；中间线性。"""
        if interval_ms is None:
            return 0.0
        value = max(0, int(interval_ms))
        if value <= 100:
            return 1.0
        return _clamp((800.0 - value) / 700.0)

    def _behavior_anomaly(self, payload: RiskScoreInput, is_api: bool) -> float:
        bs = payload.behavior_summary
        mouse = int(bs.mouse_points)
        clicks = int(bs.click_count)
        scrolls = int(bs.scroll_events)
        speed = float(bs.avg_speed)

        interaction = 0.0
        if mouse < 5 and clicks == 0 and scrolls == 0:
            # 页面访问完全无交互更可疑；API 访问无鼠标相对常见，给较低分。
            interaction = 0.55 if is_api else 1.0
        elif mouse < 10 and clicks == 0 and scrolls == 0:
            interaction = 0.35 if is_api else 0.75
        elif clicks == 0 and scrolls == 0 and not is_api:
            interaction = 0.5

        kinesis = 0.0
        if mouse > 0:
            if speed <= 0.02:
                kinesis = 0.7  # 有采样点但速度近乎为 0，可能为脚本注入的固定轨迹
            elif speed > 15.0:
                kinesis = 0.85
            elif speed > 8.0:
                kinesis = 0.4

        # 两种异常同时出现时额外叠加少量分数，但不超过 1。
        return _clamp(max(interaction, kinesis) + 0.2 * min(interaction, kinesis))

    def _path_sequence(self, payload: RiskScoreInput, path: str, history: list[dict[str, Any]]) -> float:
        observed = [str(h.get("path") or "/") for h in history][-19:] + [path]
        provided = list(payload.behavior_summary.path_sequence)
        scan_paths = (observed + provided)[-40:]

        # 1) 探测关键词
        probe = 0.0
        for candidate in scan_paths:
            lowered = candidate.lower()
            if any(keyword in lowered for keyword in _PROBE_KEYWORDS):
                probe = 1.0
                break

        # 2) 同路径重复（仅基于服务端观测到的历史，避免被客户端摘要伪造）
        max_repeat = 0
        if observed:
            counts: dict[str, int] = {}
            for item in observed:
                counts[item] = counts.get(item, 0) + 1
            max_repeat = max(counts.values())
        if max_repeat >= 8:
            repetition = 0.9
        elif max_repeat >= 4:
            repetition = 0.5
        elif max_repeat >= 3:
            repetition = 0.3
        else:
            repetition = 0.0

        # 3) 纯 API 连续抓取：服务端观测序列足够长且几乎全是 API 路径
        analysis = observed if len(observed) >= 2 else (provided + [path] if provided else observed)
        api_ratio = 0.0
        if analysis:
            api_ratio = sum(1 for item in analysis if is_api_path(item)) / len(analysis)
        api_scrape = 0.55 if (len(analysis) >= 6 and api_ratio >= 0.8) else 0.0

        # 4) 敏感/高价值路径（登录、支付、管理、导出、配置等）
        sensitive_hits = 0
        for candidate in scan_paths:
            segments = {seg for seg in candidate.lower().replace("?", "/").split("/") if seg}
            if segments & _SENSITIVE_SEGMENTS:
                sensitive_hits += 1
        if sensitive_hits >= 3:
            sensitive = 0.65
        elif sensitive_hits >= 1:
            sensitive = 0.4
        else:
            sensitive = 0.0

        return max(probe, repetition, api_scrape, sensitive)

    def _fingerprint_consistency(
        self, payload: RiskScoreInput, history: list[dict[str, Any]], ua_hash: str
    ) -> float:
        recent = history[-10:]
        if not recent:
            return 0.0
        n = len(recent)
        fp_mismatch = sum(1 for item in recent if item.get("fp") != payload.fingerprint_hash)
        ua_mismatch = sum(1 for item in recent if item.get("ua") != ua_hash)
        fp_ratio = fp_mismatch / n
        ua_ratio = ua_mismatch / n
        if fp_mismatch > 0:
            # 指纹在会话内发生变化是强信号
            return _clamp(0.55 + 0.45 * fp_ratio + 0.1 * ua_ratio)
        if ua_mismatch > 0:
            return _clamp(0.35 + 0.15 * ua_ratio, 0.0, 0.5)
        return 0.0

    def _failure_rate(self, payload: RiskScoreInput, history: list[dict[str, Any]], *, shield: bool = False) -> float:
        bs = payload.behavior_summary
        rate = 0.0
        samples = 0
        if bs.total_requests is not None and bs.total_requests > 0:
            failed = bs.failed_requests if bs.failed_requests is not None else 0
            rate = min(1.0, max(0.0, failed / bs.total_requests))
            samples = int(bs.total_requests)
        elif bs.error_rate is not None:
            rate = _clamp(float(bs.error_rate))
            samples = 10  # 上游已聚合，按充分样本处理
        else:
            statuses: list[int] = []
            for item in history:
                status = item.get("status")
                if isinstance(status, int) and not isinstance(status, bool):
                    statuses.append(status)
            if payload.status_code is not None:
                statuses.append(int(payload.status_code))
            if statuses:
                samples = len(statuses)
                rate = sum(1 for code in statuses if code >= 400) / samples
        if samples <= 0 or rate <= 0:
            return 0.0
        # 坚盾模式：失败率阈值降级（12% 起算，52% 饱和），更快进入高失败信号。
        start, span = (0.12, 0.40) if shield else (0.25, 0.55)
        base = _clamp((rate - start) / span)
        factor = 1.0 if samples >= (2 if shield else 3) else (0.6 if samples == 2 else 0.35)
        return _clamp(base * factor)

    def _proxy_signals(self, payload: RiskScoreInput) -> float:
        ps = payload.proxy_signals
        parts: list[float] = []
        if ps.is_tor:
            parts.append(1.0)
        if ps.proxy_score > 0:
            parts.append(_clamp(float(ps.proxy_score)))
        if ps.is_datacenter:
            parts.append(0.55)
        if ps.anonymous:
            parts.append(0.5)
        if ps.x_forwarded_for_count >= 2:
            parts.append(min(0.7, 0.4 + 0.1 * (ps.x_forwarded_for_count - 2)))
        if ps.via or ps.forwarded:
            parts.append(0.35)
        if ps.is_vpn:
            parts.append(0.35)
        if not parts:
            return 0.0
        parts.sort(reverse=True)
        return _clamp(parts[0] + 0.15 * sum(parts[1:]))

    def _automation(self, payload: RiskScoreInput) -> float:
        ua_score, ua_flag = automation_ua_score(payload.ua)
        flag_score = 1.0 if (payload.behavior_summary.webdriver or payload.behavior_summary.headless) else 0.0
        signal = max(ua_score, flag_score)
        if ua_flag and flag_score:
            signal = 1.0
        return _clamp(signal)

    def _dos_flood(self, payload: RiskScoreInput, counts: dict[str, int], cfg: dict[str, Any] | None = None) -> float:
        """DoS：单 IP 高速突发（已有频率计数）+ 站点 QPS 突增 + L3/L4 洪泛遥测。"""
        cfg = cfg or self.policy_manager.current["attack"]
        net = payload.network_signals
        agg = payload.aggregate_signals
        per_ip = max(
            _norm(counts.get("ip_burst", 0), cfg["dos_ip_burst_warn"], cfg["dos_ip_burst_max"]),
            _norm(counts.get("ip_rate", 0), cfg["dos_ip_rate_warn"], cfg["dos_ip_rate_max"]),
        )
        site = max(
            _norm(agg.global_qps, cfg["dos_global_qps_warn"], cfg["dos_global_qps_max"]),
            _norm(agg.burst_ratio, cfg["dos_burst_ratio_warn"], cfg["dos_burst_ratio_max"]),
        )
        network = max(
            _norm(net.icmp_pps, cfg["nping_icmp_pps_warn"], cfg["nping_icmp_pps_max"]),
            _norm(net.udp_pps, cfg["nping_udp_pps_warn"], cfg["nping_udp_pps_max"]),
            _norm(net.syn_pps, cfg["nping_syn_pps_warn"], cfg["nping_syn_pps_max"]),
        )
        return _clamp(max(per_ip, site, network))

    def _cc_attack(self, payload: RiskScoreInput, cfg: dict[str, Any] | None = None) -> float:
        """CC（Challenge Collapsar）：大量 IP/会话集中请求少数热点路径。

        没有聚合遥测时返回 0，避免把单 IP 高频误判为分布式 CC；低频慢速 CC
        由 Attention 序列模型补充识别。
        """
        cfg = cfg or self.policy_manager.current["attack"]
        agg = payload.aggregate_signals
        intensity = max(
            _norm(agg.path_qps, cfg["cc_path_qps_warn"], cfg["cc_path_qps_max"]),
            _norm(agg.distinct_ips_1m, cfg["cc_distinct_ips_warn"], cfg["cc_distinct_ips_max"]),
            _norm(agg.distinct_sessions_1m, cfg["cc_distinct_ips_warn"], cfg["cc_distinct_ips_max"]),
        )
        shape = max(
            _norm(agg.path_concentration, cfg["cc_path_concentration_warn"], cfg["cc_path_concentration_max"]),
            _norm(agg.ua_concentration, cfg["cc_ua_concentration_warn"], cfg["cc_ua_concentration_max"]),
            _norm(agg.new_session_ratio, cfg["cc_new_session_ratio_warn"], cfg["cc_new_session_ratio_max"]),
        )
        if intensity <= 0.0:
            return _clamp(0.3 * shape)
        return _clamp(0.7 * intensity + 0.3 * shape)

    def _nping_attack(self, payload: RiskScoreInput, cfg: dict[str, Any] | None = None) -> float:
        """NPING / 网络层攻击：ICMP/UDP/SYN 洪泛、分片、端口扫描。"""
        cfg = cfg or self.policy_manager.current["attack"]
        net = payload.network_signals
        if net.nping_detected:
            return 1.0
        values = [
            _norm(net.icmp_pps, cfg["nping_icmp_pps_warn"], cfg["nping_icmp_pps_max"]),
            _norm(net.udp_pps, cfg["nping_udp_pps_warn"], cfg["nping_udp_pps_max"]),
            _norm(net.syn_pps, cfg["nping_syn_pps_warn"], cfg["nping_syn_pps_max"]),
            _norm(net.distinct_ports, cfg["nping_distinct_ports_warn"], cfg["nping_distinct_ports_max"]),
            _norm(net.fragment_ratio, cfg["nping_fragment_ratio_warn"], cfg["nping_fragment_ratio_max"]),
            _clamp(net.port_scan_score),
        ]
        return _clamp(max(values))

    # -- 主入口 -------------------------------------------------------------
    def evaluate(
        self,
        payload: RiskScoreInput,
        *,
        history: list[dict[str, Any]],
        counts: dict[str, int],
        effective_interval_ms: int | None,
        ua_hash: str,
        scene: str = "browse",  # 预留：未来可对登录/支付场景做差异化规则
        shield: bool = False,
    ) -> RuleResult:
        policy = self.policy_manager.current
        rate_cfg = dict(policy["rate"])
        attack_cfg = dict(policy["attack"])
        if shield:
            # 坚盾模式：频率/攻击阈值降级（warn/max 都收紧），不改变策略文件本身。
            for key in ("ip_burst_warn", "ip_burst_max", "ip_rate_warn", "ip_rate_max",
                        "ua_burst_warn", "ua_burst_max", "ua_rate_warn", "ua_rate_max"):
                if key in rate_cfg:
                    rate_cfg[key] = max(1, int(round(float(rate_cfg[key]) * 0.5)))
            for key in attack_cfg:
                if key.endswith("_warn") or key.endswith("_max"):
                    attack_cfg[key] = max(1, int(round(float(attack_cfg[key]) * 0.6))) if isinstance(attack_cfg[key], int) else round(float(attack_cfg[key]) * 0.6, 4)
        weights_cfg = policy["weights"]
        is_api = is_api_path(payload.path)

        signals: dict[str, float] = {
            "ip_frequency": self._ip_frequency(counts, rate_cfg),
            "ua_frequency": self._ua_frequency(counts, rate_cfg),
            "request_interval": self._request_interval(effective_interval_ms),
            "behavior_anomaly": self._behavior_anomaly(payload, is_api),
            "path_sequence": self._path_sequence(payload, payload.path, history),
            "fingerprint_consistency": self._fingerprint_consistency(payload, history, ua_hash),
            "failure_rate": self._failure_rate(payload, history, shield=shield),
            "proxy_signals": self._proxy_signals(payload),
            "automation": self._automation(payload),
            "dos_flood": self._dos_flood(payload, counts, attack_cfg),
            "cc_attack": self._cc_attack(payload, attack_cfg),
            "nping_attack": self._nping_attack(payload, attack_cfg),
        }

        # 核心 9 信号保持原有归一化语义；攻击信号作为额外加分项叠加，避免削弱原规则。
        core_sum = sum(float(weights_cfg.get(key, 0.0)) for key in _CORE_SIGNALS) or 1.0
        contributions: dict[str, float] = {
            key: round(signals[key] * float(weights_cfg.get(key, 0.0)) / core_sum, 6)
            for key in _CORE_SIGNALS
        }
        for key in _ATTACK_SIGNALS:
            contributions[key] = round(signals[key] * float(weights_cfg.get(key, 0.0)), 6)
        rule_score = _clamp(sum(contributions.values()))

        # 按原因聚合贡献并排序；同一原因（如多种高频信号）只出现一次。
        reason_order: list[str] = []
        reason_contrib: dict[str, float] = {}
        for key, (reason, threshold) in _SIGNAL_REASON.items():
            if reason not in reason_contrib:
                reason_contrib[reason] = 0.0
                reason_order.append(reason)
            reason_contrib[reason] += contributions.get(key, 0.0)
        triggered: list[tuple[float, int, str]] = []
        for index, reason in enumerate(reason_order):
            hit = any(
                signals[key] >= threshold and _SIGNAL_REASON[key][0] == reason
                for key, threshold in ((k, v[1]) for k, v in _SIGNAL_REASON.items())
            )
            if hit:
                triggered.append((-reason_contrib.get(reason, 0.0), index, reason))
        triggered.sort()
        reasons = [reason for _, _, reason in triggered]
        ordered_contrib = {reason: round(reason_contrib[reason], 4) for reason in reasons}

        return RuleResult(
            rule_score=round(rule_score, 6),
            signals={key: round(value, 4) for key, value in signals.items()},
            reasons=reasons,
            reason_contributions=ordered_contrib,
        )
