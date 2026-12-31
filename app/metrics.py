"""轻量进程内指标注册表（Prometheus 文本格式）。

不引入 prometheus_client 依赖；所有指标线程安全，适合单进程 Uvicorn。
多副本部署时由 Prometheus 分别抓取各实例，或改用 pushgateway/集中式指标。
"""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any

PREFIX = "risk_"

_HELP: dict[str, str] = {
    "http_requests_total": "HTTP 请求总数。",
    "http_request_duration_seconds": "HTTP 请求耗时（秒）。",
    "decisions_total": "风险判定总数（按动作）。",
    "score_duration_seconds": "风险评分耗时（秒，不含响应序列化）。",
    "model_inference_seconds": "ONNX 模型推理耗时（秒）。",
    "model_inference_total": "模型推理尝试次数。",
    "model_fallbacks_total": "模型推理失败/超时回退规则次数。",
    "redis_fallbacks_total": "Redis 操作失败后回退进程内存储次数。",
    "redis_degraded": "当前 Redis 是否处于降级状态（1=是）。",
    "redis_up": "当前 Redis 是否可用（1=是）。",
    "model_loaded": "模型是否加载（1=是）。",
    "model_degraded": "模型是否处于降级状态（1=是）。",
    "appeals_submitted_total": "申诉提交总数。",
    "appeals_reviewed_total": "申诉审核总数（按动作）。",
    "rate_limited_total": "限流触发次数（按场景）。",
    "errors_total": "内部错误/降级失败次数（按错误码）。",
    "allowlist_hits_total": "人工白名单命中次数。",
    "fallback_decisions_total": "失败策略降级判定次数（fail_open/fail_closed）。",
    "appeals_pending": "当前待处理申诉数。",
    "active_allowlist": "当前有效的人工白名单条目数。",
    "admin_actions_total": "管理操作次数（按动作）。",
    "service_info": "服务版本与策略/模型版本信息。",
}

_LABEL_ORDER: dict[str, tuple[str, ...]] = {
    "http_requests_total": ("method", "status"),
    "decisions_total": ("action",),
    "appeals_reviewed_total": ("action",),
    "rate_limited_total": ("scope",),
    "errors_total": ("code",),
    "fallback_decisions_total": ("mode",),
    "admin_actions_total": ("action",),
    "service_info": ("version", "policy_version", "model_version"),
}


def _escape_label(value: Any) -> str:
    text = str(value)
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: dict[str, Any]) -> str:
    if not labels:
        return ""
    parts = [f'{key}="{_escape_label(value)}"' for key, value in sorted(labels.items())]
    return "{" + ",".join(parts) + "}"


class Metrics:
    """线程安全的基础指标集合。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._summaries: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = {}

    @staticmethod
    def _key(name: str, labels: dict[str, Any] | None) -> tuple[str, tuple[tuple[str, str], ...]]:
        clean = {str(k): str(v) for k, v in (labels or {}).items()}
        # 固定标签顺序，避免不同插入顺序生成重复时间序列
        order = _LABEL_ORDER.get(name, ())
        if order:
            ordered = tuple((k, clean.get(k, "")) for k in order if k in clean)
            for k in sorted(clean):
                if k not in order:
                    ordered += ((k, clean[k]),)
        else:
            ordered = tuple(sorted(clean.items()))
        return name, ordered

    def inc(self, name: str, value: float = 1.0, **labels: Any) -> None:
        key = self._key(name, labels)
        with self._lock:
            self._counters[key] += float(value)

    def gauge(self, name: str, value: float, **labels: Any) -> None:
        key = self._key(name, labels)
        with self._lock:
            self._gauges[key] = float(value)

    def observe(self, name: str, value: float, **labels: Any) -> None:
        key = self._key(name, labels)
        with self._lock:
            entry = self._summaries.get(key)
            if entry is None:
                entry = [0.0, 0.0]  # [sum, count]
                self._summaries[key] = entry
            entry[0] += float(value)
            entry[1] += 1.0

    def counter_value(self, name: str, **labels: Any) -> float:
        key = self._key(name, labels)
        with self._lock:
            return float(self._counters.get(key, 0.0))

    def snapshot(self) -> dict[str, Any]:
        """供测试/调试读取当前指标快照（不参与响应）。"""
        with self._lock:
            return {
                "counters": {f"{n}{_format_labels(dict(l))}": v for (n, l), v in self._counters.items()},
                "gauges": {f"{n}{_format_labels(dict(l))}": v for (n, l), v in self._gauges.items()},
                "summaries": {
                    f"{n}{_format_labels(dict(l))}": {"sum": v[0], "count": v[1]}
                    for (n, l), v in self._summaries.items()
                },
            }

    def render(self, extra_gauges: dict[str, float] | None = None, info_labels: dict[str, str] | None = None) -> str:
        """渲染 Prometheus 文本格式。"""
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
            summaries = {k: list(v) for k, v in self._summaries.items()}
        # 合并动态 gauges（如 DB 计数）
        for name, value in (extra_gauges or {}).items():
            gauges[self._key(name, None)] = float(value)

        lines: list[str] = []
        emitted: set[str] = set()

        def emit_header(metric: str, metric_type: str) -> None:
            base = metric[len(PREFIX):] if metric.startswith(PREFIX) else metric
            if metric in emitted:
                return
            emitted.add(metric)
            help_text = _HELP.get(base, base)
            lines.append(f"# HELP {PREFIX}{base} {help_text}")
            lines.append(f"# TYPE {PREFIX}{base} {metric_type}")

        # counters
        counter_names = sorted({PREFIX + name for name, _ in counters})
        for full in counter_names:
            emit_header(full, "counter")
            base = full[len(PREFIX):]
            for (name, labels), value in sorted(counters.items()):
                if PREFIX + name == full:
                    lines.append(f"{full}{_format_labels(dict(labels))} {value:g}")

        # gauges
        gauge_names = sorted({PREFIX + name for name, _ in gauges})
        for full in gauge_names:
            emit_header(full, "gauge")
            for (name, labels), value in sorted(gauges.items()):
                if PREFIX + name == full:
                    lines.append(f"{full}{_format_labels(dict(labels))} {value:g}")

        # summaries
        summary_names = sorted({PREFIX + name for name, _ in summaries})
        for full in summary_names:
            emit_header(full, "summary")
            for (name, labels), entry in sorted(summaries.items()):
                if PREFIX + name == full:
                    label_str = _format_labels(dict(labels))
                    lines.append(f"{full}_sum{label_str} {entry[0]:.9f}")
                    lines.append(f"{full}_count{label_str} {entry[1]:g}")

        if info_labels:
            full = PREFIX + "service_info"
            emit_header(full, "gauge")
            lines.append(f"{full}{_format_labels(info_labels)} 1")

        lines.append("")
        return "\n".join(lines)


class RequestMetricsMiddleware:
    """纯 ASGI 指标中间件：记录 HTTP 计数与耗时（不记录查询串/UA/Cookie）。"""

    def __init__(self, app: Any, metrics: Metrics) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        import time

        start = time.perf_counter()
        status_holder = {"status": 500}
        method = str(scope.get("method", "GET"))

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            elapsed = time.perf_counter() - start
            status = int(status_holder["status"])
            self.metrics.inc("http_requests_total", method=method, status=str(status))
            self.metrics.observe("http_request_duration_seconds", elapsed)
