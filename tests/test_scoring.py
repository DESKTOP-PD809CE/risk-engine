"""评分主链路测试：正常放行、高频挑战、规则原因、隐私与错误格式。"""

from __future__ import annotations

import json
import logging

from tests.utils import AUTOMATION_UA, assert_error_shape, make_hf_payload, make_payload


def test_normal_request_allowed(client, app):
    payload = make_payload()
    response = client.post("/v1/risk/score", json=payload)
    assert response.status_code == 200
    data = response.json()

    # 必需输出字段
    for key in (
        "request_id", "score", "action", "reasons", "ttl_seconds", "appeal_url",
        "scene", "rule_version", "model_version", "policy_version", "model_used",
        "allowlisted", "degraded",
    ):
        assert key in data, f"missing {key}"
    assert data["action"] == "allow"
    assert 0.0 <= data["score"] < 0.35
    assert data["ttl_seconds"] == 0
    assert data["appeal_url"] == f"/appeal?request_id={data['request_id']}"
    assert data["request_id"].startswith("req-")
    assert data["rule_version"] == "2026.12.30.1"
    assert data["policy_version"] == "2026.12.30.1"
    assert data["model_version"] == "rules-fallback"
    assert data["model_used"] is False
    assert data["allowlisted"] is False
    assert data["degraded"] is False
    assert data["scene"] == "browse"

    # request_id 响应头/响应体/落库一致
    assert response.headers["X-Request-ID"] == data["request_id"]
    assert response.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    row = app.state.ctx.storage.get_decision(data["request_id"])
    assert row is not None
    assert row["action"] == "allow"
    assert row["score"] == data["score"]
    assert row["signals"]["behavior_anomaly"] == 0.0


def test_high_frequency_escalates_to_challenge(client):
    """同一会话/UA 在短时间内连续 10 次高速请求：先放行，后升级为 challenge。"""
    responses = []
    for index in range(10):
        response = client.post("/v1/risk/score", json=make_hf_payload(index))
        assert response.status_code == 200
        responses.append(response.json())

    assert responses[0]["action"] == "allow", responses[0]
    last = responses[-1]
    assert last["action"] == "challenge", last
    assert last["score"] >= 0.35
    assert "high_frequency" in last["reasons"]
    assert "behavior_anomaly" in last["reasons"]
    assert last["ttl_seconds"] == 60
    assert last["appeal_url"].endswith(last["request_id"])

    # 只有最后阶段才升级，不是首个请求就被误杀
    actions = [item["action"] for item in responses]
    assert actions.index("challenge") >= 4


def test_fingerprint_inconsistency_detected(client):
    first = make_payload(
        session_id="s-fp-consistency",
        ip="203.0.113.21",
        fingerprint_hash="fp-one",
        timestamp=1760000000,
    )
    r1 = client.post("/v1/risk/score", json=first)
    assert r1.status_code == 200
    j1 = r1.json()
    assert j1["action"] == "allow"
    assert "fingerprint_inconsistency" not in j1["reasons"]

    second = make_payload(
        session_id="s-fp-consistency",
        ip="203.0.113.21",
        fingerprint_hash="fp-two",
        ua=AUTOMATION_UA,
        timestamp=1760000002,
        behavior={"request_interval_ms": 800},
    )
    r2 = client.post("/v1/risk/score", json=second)
    assert r2.status_code == 200
    j2 = r2.json()
    assert "fingerprint_inconsistency" in j2["reasons"]
    assert j2["score"] > j1["score"]


def test_rule_reasons_cover_probe_proxy_failure_automation(client):
    """探测路径 + 自动化环境 + Tor/机房代理 + 高失败率 + 零交互应触发多维原因。"""
    payload = make_payload(
        session_id="s-heavy",
        ip="203.0.113.77",
        ua=AUTOMATION_UA,
        path="/.env",
        behavior={
            "mouse_points": 0,
            "avg_speed": 0,
            "click_count": 0,
            "scroll_events": 0,
            "request_interval_ms": 800,
            "path_sequence": ["/.env"],
            "webdriver": True,
            "headless": True,
            "total_requests": 10,
            "failed_requests": 9,
        },
        proxy_signals={
            "via": True,
            "forwarded": True,
            "x_forwarded_for_count": 3,
            "proxy_score": 0.9,
            "is_datacenter": True,
            "is_tor": True,
        },
    )
    response = client.post("/v1/risk/score", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["action"] in {"challenge", "throttle", "block"}
    for reason in (
        "behavior_anomaly",
        "path_sequence_anomaly",
        "high_failure_rate",
        "proxy_signals",
        "automation_detected",
    ):
        assert reason in data["reasons"], (reason, data["reasons"])


def test_scene_inference_and_downgrade_protection(client):
    """登录/支付路径即使用户声明 browse，也按更严格场景处理（不能降级绕过 fail-closed）。"""
    for path, expected in (("/api/login", "login"), ("/api/payment/create", "payment"), ("/checkout", "payment")):
        payload = make_payload(session_id=f"s-scene-{expected}", path=path, scene="browse")
        response = client.post("/v1/risk/score", json=payload)
        assert response.status_code == 200
        assert response.json()["scene"] == expected, (path, response.json())


def test_response_does_not_leak_raw_ip_or_ua(client, app, caplog):
    payload = make_payload(ip="203.0.113.99", ua="Mozilla/5.0 (UniqueTestUA) Chrome/120.0")
    with caplog.at_level(logging.INFO):
        response = client.post("/v1/risk/score", json=payload)
    assert response.status_code == 200
    data = response.json()
    row = app.state.ctx.storage.get_decision(data["request_id"])
    assert row["ip_masked"] == "203.0.*.*"
    assert "203.0.113.99" not in response.text
    assert "UniqueTestUA" not in response.text

    # 数据库文件中不应出现原始 IP / UA
    raw = b""
    for suffix in ("", "-wal", "-shm"):
        path = app.state.ctx.settings.db_path.with_name(app.state.ctx.settings.db_path.name + suffix)
        if path.is_file():
            raw += path.read_bytes()
    assert b"203.0.113.99" not in raw
    assert b"UniqueTestUA" not in raw
    # 日志中也不应出现原始 IP / UA；IP 以脱敏形式记录
    assert "203.0.113.99" not in caplog.text
    assert "UniqueTestUA" not in caplog.text


def test_input_validation_and_friendly_errors(client):
    # 缺少必填字段
    r = client.post("/v1/risk/score", json={"session_id": "s"})
    err = assert_error_shape(r, status=400, code="INVALID_REQUEST")
    assert err["appeal_url"].startswith("/appeal?request_id=req-")
    # 非法 IP
    r = client.post("/v1/risk/score", json=make_payload(ip="not-an-ip"))
    assert_error_shape(r, status=400, code="INVALID_REQUEST")
    # 非法时间戳
    r = client.post("/v1/risk/score", json=make_payload(timestamp=1))
    assert_error_shape(r, status=400, code="INVALID_REQUEST")
    # 拒绝原始轨迹字段（隐私协议层）
    bad = make_payload()
    bad["behavior_summary"]["mouse_trajectory"] = [[1, 2], [3, 4]]
    r = client.post("/v1/risk/score", json=bad)
    assert_error_shape(r, status=400, code="INVALID_REQUEST")
    # 顶部未知字段
    r = client.post("/v1/risk/score", json=make_payload(cookies="sessionid=abc"))
    assert_error_shape(r, status=400, code="INVALID_REQUEST")
    # 错误响应不含内部实现细节
    for resp in (r,):
        text = resp.text.lower()
        for leaked in ("traceback", "pydantic", "sqlite", "redis", "f:\\dsh", "site-packages"):
            assert leaked not in text, leaked


def test_oversized_body_returns_413(client):
    big = json.dumps({"session_id": "s" * 300_000})
    response = client.post("/v1/risk/score", content=big, headers={"Content-Type": "application/json"})
    error = assert_error_shape(response, status=413, code="PAYLOAD_TOO_LARGE")
    assert error["appeal_url"].startswith("/appeal?request_id=")
    assert "X-Request-ID" in response.headers


def test_not_found_and_method_not_allowed_are_unified(client):
    r = client.get("/v1/does-not-exist")
    error = assert_error_shape(r, status=404, code="NOT_FOUND")
    assert error["appeal_url"].startswith("/appeal?request_id=")
    r = client.get("/v1/risk/score")
    assert_error_shape(r, status=405, code="METHOD_NOT_ALLOWED")


def test_health_and_metrics(client):
    health = client.get("/healthz")
    assert health.status_code == 200
    data = health.json()
    assert data["status"] == "ok"
    assert data["service"] == "anti-bot-risk-engine"
    assert data["redis"]["status"] == "disabled"
    assert data["redis"]["backend"] == "memory"
    assert data["model"]["status"] == "rules_only"
    assert data["model"]["loaded"] is False
    assert data["model"]["version"] == "rules-fallback"
    assert data["database"]["status"] == "ok"
    assert data["policy"]["version"] == "2026.12.30.1"
    assert data["degraded"] is False
    assert data["request_id"].startswith("req-")

    client.post("/v1/risk/score", json=make_payload())
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert metrics.headers["content-type"].startswith("text/plain")
    text = metrics.text
    assert 'risk_decisions_total{action="allow"} 1' in text
    assert "risk_http_requests_total" in text
    assert "risk_redis_degraded 0" in text
    assert "risk_model_loaded 0" in text
    assert "risk_service_info{" in text
    assert 'policy_version="2026.12.30.1"' in text
