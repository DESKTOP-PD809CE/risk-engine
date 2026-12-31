"""降级与失败策略测试：Redis 不可用自动回退、浏览 fail-open、登录/支付 fail-closed、500 兜底。"""

from __future__ import annotations

import json
import logging
import time

from fastapi.testclient import TestClient

from tests.utils import assert_error_shape, make_payload


def test_redis_unavailable_falls_back_to_memory(make_app, caplog):
    with caplog.at_level(logging.WARNING):
        app, settings = make_app(
            redis_url="redis://127.0.0.1:6399/0",
            redis_socket_timeout_seconds=0.1,
            redis_connect_timeout_seconds=0.1,
            redis_retry_interval_seconds=60,
        )
    with TestClient(app) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        data = health.json()
        assert data["status"] == "degraded"
        assert data["degraded"] is True
        assert data["redis"]["enabled"] is True
        assert data["redis"]["status"] == "degraded"
        assert data["redis"]["backend"] == "memory"
        assert data["redis"]["warning"]
        assert "降级" in data["redis"]["warning"]
        assert data["database"]["status"] == "ok"

        # 明确告警日志（不包含 Redis URL 或底层错误细节）
        assert "Redis 不可用" in caplog.text or "降级" in caplog.text

        first = make_payload(session_id="s-redis-fallback", ip="203.0.113.71", fingerprint_hash="fp-a", timestamp=1760000000)
        r1 = client.post("/v1/risk/score", json=first)
        assert r1.status_code == 200, r1.text
        j1 = r1.json()
        assert j1["action"] == "allow"
        assert j1["degraded"] is True  # Redis 降级会体现在判定响应中

        # 内存会话历史仍生效：同会话换指纹应被识别
        second = make_payload(
            session_id="s-redis-fallback", ip="203.0.113.71",
            fingerprint_hash="fp-b", timestamp=1760000002,
        )
        r2 = client.post("/v1/risk/score", json=second)
        assert r2.status_code == 200
        j2 = r2.json()
        assert "fingerprint_inconsistency" in j2["reasons"]
        assert j2["degraded"] is True

        metrics = client.get("/metrics").text
        assert "risk_redis_degraded 1" in metrics
        assert "risk_redis_up 0" in metrics
        assert "risk_redis_fallbacks_total" in metrics
        # 响应与日志均不得泄露 Redis 密码/地址或底层异常
        assert "6399" not in r1.text
        assert "6399" not in caplog.text
        assert "ConnectionError" not in r1.text


def test_in_memory_backend_lru_and_sliding_windows(monkeypatch):
    from app import redis_store
    from app.redis_store import InMemoryBackend

    backend = InMemoryBackend(max_sessions=2, max_rate_buckets=2)
    backend.append_session("a", {"path": "/a"}, max_entries=3, ttl_seconds=30)
    backend.append_session("b", {"path": "/b"}, max_entries=3, ttl_seconds=30)
    backend.append_session("c", {"path": "/c"}, max_entries=3, ttl_seconds=30)
    # LRU：最旧的 a 被淘汰
    assert backend.get_session("a") == []
    assert backend.get_session("b") == [{"path": "/b"}]
    assert backend.get_session("c") == [{"path": "/c"}]
    # 访问 b 后 b 变为最新，再插入 d 应淘汰 c
    backend.get_session("b")
    backend.append_session("d", {"path": "/d"}, max_entries=3, ttl_seconds=30)
    assert backend.get_session("c") == []
    assert backend.get_session("b") == [{"path": "/b"}]

    # 条目上限：只保留最近 N 条
    for i in range(5):
        backend.append_session("x", {"i": i}, max_entries=3, ttl_seconds=30)
    assert [e["i"] for e in backend.get_session("x")] == [2, 3, 4]

    # TTL：时钟推进后过期
    fake = {"t": 1000.0}
    monkeypatch.setattr(redis_store, "_clock", lambda: fake["t"])
    backend.append_session("ttl", {"v": 1}, max_entries=3, ttl_seconds=10)
    assert backend.get_session("ttl") == [{"v": 1}]
    fake["t"] = 1011.0
    assert backend.get_session("ttl") == []

    # 滑动窗口计数
    assert backend.hit_rate("ip:1", 10, now=100.0) == 1
    assert backend.hit_rate("ip:1", 10, now=104.0) == 2
    assert backend.hit_rate("ip:1", 10, now=108.0) == 3
    assert backend.hit_rate("ip:1", 10, now=111.0) == 3  # 100.0 滑出，但 104/108 仍在窗口内
    assert backend.hit_rate("ip:1", 10, now=119.0) == 2  # 仅 111.0 与 119.0 在窗口内
    # 桶数量上限
    backend.hit_rate("b1", 10, now=200.0)
    backend.hit_rate("b2", 10, now=200.0)
    backend.hit_rate("b3", 10, now=200.0)
    assert backend.rate_bucket_count() <= 2


def test_fail_open_for_browse_and_fail_closed_for_login_payment(client, app, monkeypatch):
    service = app.state.ctx.risk_service

    def boom(*args, **kwargs):
        raise RuntimeError("secret internal detail: /srv/private/model.onnx redis://secret")

    monkeypatch.setattr(service, "evaluate", boom)

    # 普通浏览：fail-open，返回 allow + 降级标记 + 兜底限流建议
    browse = client.post("/v1/risk/score", json=make_payload(session_id="s-fail-open", path="/api/list"))
    assert browse.status_code == 200, browse.text
    data = browse.json()
    assert data["action"] == "allow"
    assert data["score"] == 0.0
    assert data["degraded"] is True
    assert "degraded_allow" in data["reasons"]
    assert data["fallback"]["mode"] == "fail_open"
    assert data["fallback"]["rate_limit"] == {"max_requests": 60, "window_seconds": 60}
    assert data["model_used"] is False
    assert "secret" not in browse.text.lower()
    assert "RuntimeError" not in browse.text
    # 降级判定仍落库，便于审计
    row = app.state.ctx.storage.get_decision(data["request_id"])
    assert row is not None and row["degraded"] is True and row["reasons"] == ["degraded_allow"]

    # 登录：fail-closed -> 503，不泄露内部异常
    login = client.post("/v1/risk/score", json=make_payload(session_id="s-fail-closed-login", path="/api/login"))
    error = assert_error_shape(login, status=503, code="RISK_ENGINE_UNAVAILABLE")
    assert error["retry_after"] == 5
    assert login.headers["Retry-After"] == "5"
    assert error["appeal_url"].startswith("/appeal?request_id=")
    for leaked in ("secret", "RuntimeError", "model.onnx", "redis://", "Traceback"):
        assert leaked.lower() not in login.text.lower()

    # 支付：fail-closed -> 503
    pay = client.post("/v1/risk/score", json=make_payload(session_id="s-fail-closed-pay", path="/api/pay/confirm"))
    assert_error_shape(pay, status=503, code="RISK_ENGINE_UNAVAILABLE")

    # 降级计数
    metrics = client.get("/metrics").text
    assert 'risk_fallback_decisions_total{mode="fail_open"} 1' in metrics
    assert 'risk_fallback_decisions_total{mode="fail_closed"} 2' in metrics
    assert 'risk_errors_total{code="scoring_failed"} 3' in metrics


def test_unhandled_error_returns_safe_unified_json(make_app, monkeypatch):
    app, _settings = make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        def broken_ping():
            raise RuntimeError("C:/secret/path/risk_engine.db locked")

        monkeypatch.setattr(app.state.ctx.storage, "ping", broken_ping)
        response = client.get("/healthz")
        assert response.status_code == 500
        error = assert_error_shape(response, status=500, code="INTERNAL_ERROR")
        assert error["appeal_url"].startswith("/appeal?request_id=")
        assert response.headers["X-Request-ID"] == response.json()["request_id"]
        assert "Content-Security-Policy" in response.headers
        assert "X-Content-Type-Options" in response.headers
        for leaked in ("C:/secret", "RuntimeError", "Traceback", "site-packages", "risk_engine.db"):
            assert leaked.lower() not in response.text.lower()


def test_fail_open_applies_builtin_rate_limit(make_app, settings_factory, monkeypatch):
    """普通浏览 fail-open 期间，引擎自身执行兜底限流：超过阈值后动作升级为 throttle。"""
    base_settings = settings_factory()
    policy = json.loads(base_settings.policy_path.read_text(encoding="utf-8"))
    policy["degraded_fallback"]["rate_limit"] = {"max_requests": 1, "window_seconds": 60}
    base_settings.policy_path.write_text(json.dumps(policy, ensure_ascii=False, indent=2), encoding="utf-8")
    app, _settings = make_app(policy_path=base_settings.policy_path)
    with TestClient(app) as client:
        def boom(*args, **kwargs):
            raise RuntimeError("scoring unavailable")

        monkeypatch.setattr(app.state.ctx.risk_service, "evaluate", boom)
        first = client.post("/v1/risk/score", json=make_payload(session_id="s-fail-limit", ip="203.0.113.90"))
        assert first.status_code == 200, first.text
        first_data = first.json()
        assert first_data["action"] == "allow"
        assert first_data["fallback"]["mode"] == "fail_open"
        assert first_data["fallback"]["limited"] is False
        assert first_data["fallback"]["rate_limit"] == {"max_requests": 1, "window_seconds": 60}

        second = client.post("/v1/risk/score", json=make_payload(session_id="s-fail-limit", ip="203.0.113.90"))
        assert second.status_code == 200, second.text
        data = second.json()
        assert data["action"] == "throttle"
        assert data["reasons"] == ["degraded_throttle"]
        assert data["ttl_seconds"] == 30
        assert data["degraded"] is True
        assert data["fallback"]["limited"] is True
        assert data["fallback"]["rate_limit"] == {"max_requests": 1, "window_seconds": 60}
        # 判定落库为 throttle，便于审计降级期间的限流
        row = app.state.ctx.storage.get_decision(data["request_id"])
        assert row is not None and row["action"] == "throttle"

        metrics = client.get("/metrics").text
        assert 'risk_rate_limited_total{scope="degraded_browse"} 1' in metrics
        assert 'risk_fallback_decisions_total{mode="fail_open"} 2' in metrics


def test_redis_health_disabled_when_no_url(client):
    health = client.get("/healthz").json()
    assert health["redis"]["enabled"] is False
    assert health["redis"]["status"] == "disabled"
    assert health["redis"]["backend"] == "memory"
    assert health["degraded"] is False
