"""轻量序列特征工程（供 ONNX 模型推理）。

序列输入契约（与 scripts/export_onnx.py、scripts/train_gru.py 保持一致）：
- 输入名：模型配置 input_name，默认 "input"；形状 [batch=1, seq_len=10, feature_dim=8]，float32；
- 输出名：模型配置 output_name，默认 "score"；形状 [1, 1] 或 [1, 2]；
  - [1,1]：视为异常 logit，在线做 sigmoid；
  - [1,2]：二分类 logits，在线做 softmax 取第 1 类（异常类）概率；
- 序列按时间从旧到新排列，不足 seq_len 时在左侧补零；只使用行为摘要/统计量，
  绝不使用原始鼠标轨迹或页面内容。
"""

from __future__ import annotations

from typing import Any

from .privacy import is_api_path

FEATURE_NAMES: tuple[str, ...] = (
    "interval_pressure",   # 0: 请求间隔越短越高
    "mouse_absence",       # 1: 几乎无鼠标采样点
    "speed_anomaly",       # 2: 平均移动速度偏离常见人类区间
    "interaction_missing", # 3: 无点击且无滚动
    "is_api",              # 4: 当前步骤为 API 路径
    "fp_changed",          # 5: 指纹相对上一步发生变化
    "failure",             # 6: 该步状态码 >= 400
    "automation",          # 7: 该步命中自动化 UA / webdriver / headless
)
FEATURE_DIM = len(FEATURE_NAMES)
DEFAULT_SEQ_LEN = 10


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def build_event(
    *,
    ts: int,
    path: str,
    method: str,
    fingerprint_hash: str,
    ua_hash: str,
    status_code: int | None,
    interval_ms: int | None,
    mouse_points: int,
    avg_speed: float,
    click_count: int,
    scroll_events: int,
    automation: bool,
) -> dict[str, Any]:
    """构造会话历史事件（只含摘要字段，不含原始 UA / 轨迹）。"""
    return {
        "ts": int(ts),
        "path": path,
        "method": method,
        "fp": fingerprint_hash,
        "ua": ua_hash,
        "status": status_code,
        "interval_ms": interval_ms,
        "mouse_points": int(mouse_points),
        "avg_speed": float(avg_speed),
        "click_count": int(click_count),
        "scroll_events": int(scroll_events),
        "auto": 1 if automation else 0,
    }


def _event_features(event: dict[str, Any], prev: dict[str, Any] | None) -> list[float]:
    interval = event.get("interval_ms")
    if interval is None:
        interval_pressure = 0.0
    else:
        interval_pressure = _clamp(1.0 - float(interval) / 1000.0)

    mouse_points = int(event.get("mouse_points") or 0)
    avg_speed = float(event.get("avg_speed") or 0.0)
    clicks = int(event.get("click_count") or 0)
    scrolls = int(event.get("scroll_events") or 0)

    mouse_absence = 1.0 if mouse_points < 5 else 0.0
    if mouse_points > 0:
        # 人类常见平均速度约 0.3–2.5 px/ms；离 0.8 越远越异常，截断到 1。
        speed_anomaly = _clamp(abs(avg_speed - 0.8) / 8.0)
    else:
        speed_anomaly = 0.0
    interaction_missing = 1.0 if (clicks == 0 and scrolls == 0) else 0.0
    api_flag = 1.0 if is_api_path(str(event.get("path") or "/")) else 0.0
    fp_changed = 1.0 if (prev is not None and event.get("fp") != prev.get("fp")) else 0.0
    status = event.get("status")
    failure = 1.0 if (isinstance(status, int) and status >= 400) else 0.0
    automation = 1.0 if event.get("auto") else 0.0
    return [
        interval_pressure,
        mouse_absence,
        speed_anomaly,
        interaction_missing,
        api_flag,
        fp_changed,
        failure,
        automation,
    ]


def build_model_sequence(
    history: list[dict[str, Any]],
    current: dict[str, Any],
    *,
    seq_len: int = DEFAULT_SEQ_LEN,
    feature_dim: int = FEATURE_DIM,
) -> list[list[float]]:
    """将最近会话历史与当前请求拼成定长特征序列。"""
    length = max(1, int(seq_len))
    events = [e for e in history if isinstance(e, dict)][-(length - 1):] if length > 1 else []
    events = events + [current]
    rows: list[list[float]] = []
    prev: dict[str, Any] | None = None
    for event in events:
        rows.append(_event_features(event, prev))
        prev = event
    pad_row = [0.0] * feature_dim
    if feature_dim != FEATURE_DIM:
        # 配置校验已限制 feature_dim=8；此分支仅作防御。
        adjusted = []
        for row in rows:
            if feature_dim <= FEATURE_DIM:
                adjusted.append(row[:feature_dim])
            else:
                adjusted.append(row + [0.0] * (feature_dim - FEATURE_DIM))
        rows = adjusted
        pad_row = [0.0] * feature_dim
    while len(rows) < length:
        rows.insert(0, list(pad_row))
    return rows[-length:]
