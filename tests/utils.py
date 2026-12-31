"""测试公共构造器与断言辅助。"""

from __future__ import annotations

import time
from typing import Any

NORMAL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
AUTOMATION_UA = "python-requests/2.31.0"


def make_payload(**overrides: Any) -> dict[str, Any]:
    """构造一份“正常”评分请求；支持 behavior / proxy 子对象局部覆盖。"""
    behavior = {
        "mouse_points": 120,
        "avg_speed": 0.8,
        "click_count": 3,
        "scroll_events": 5,
        "request_interval_ms": 800,
        "path_sequence": ["/", "/search", "/api/list"],
    }
    behavior.update(overrides.pop("behavior", {}) or {})
    proxy = dict(overrides.pop("proxy_signals", {}) or {})
    data: dict[str, Any] = {
        "session_id": "s-normal-1",
        "ip": "203.0.113.10",
        "ua": NORMAL_UA,
        "method": "GET",
        "path": "/api/list",
        "timestamp": int(time.time()),
        "fingerprint_hash": "fp-normal-1",
        "behavior_summary": behavior,
    }
    if proxy:
        data["proxy_signals"] = proxy
    data.update(overrides)
    return data


def make_hf_payload(index: int = 0, **overrides: Any) -> dict[str, Any]:
    """高频自动化请求：0 交互 + 50ms 上报间隔 + 纯 API 路径。"""
    data = make_payload(
        session_id="s-high-freq",
        ip="203.0.113.50",
        fingerprint_hash="fp-high-freq",
        path="/api/list",
        timestamp=int(time.time()) + index,
        behavior={
            "mouse_points": 0,
            "avg_speed": 0,
            "click_count": 0,
            "scroll_events": 0,
            "request_interval_ms": 50,
            "path_sequence": ["/api/list"],
        },
    )
    data.update(overrides)
    return data


def assert_error_shape(response: Any, *, code: str | None = None, status: int | None = None) -> dict[str, Any]:
    """断言统一错误格式，并返回 error 对象。"""
    if status is not None:
        assert response.status_code == status, response.text
    data = response.json()
    assert "request_id" in data and isinstance(data["request_id"], str)
    assert data["request_id"].startswith("req-")
    error = data["error"]
    for key in ("code", "message", "user_action", "retry_after", "appeal_url"):
        assert key in error, f"missing error.{key}: {data}"
    assert error["message"] and error["user_action"]
    if code is not None:
        assert error["code"] == code, data
    assert "Traceback" not in response.text
    assert "sqlite" not in response.text.lower()
    assert "redis" not in response.text.lower()
    return error


def login_admin(client: Any, token: str = "test-admin-token") -> None:
    response = client.post("/admin/login", json={"token": token})
    assert response.status_code == 200, response.text
