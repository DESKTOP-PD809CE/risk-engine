"""坚盾守护模式：手动/自动触发、评分收紧、只读/签发冻结与恢复。"""
from __future__ import annotations

import pytest

from tests.utils import login_admin, make_hf_payload, make_payload


def test_shield_manual_blocks_suspicious_and_restores(admin_client):
    assert admin_client.get("/admin/api/shield").json()["enabled"] is False

    response = admin_client.post("/admin/api/shield", json={"enabled": True})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["enabled"] is True
    assert body["activated_by"] == "admin"
    assert body["reason"] == "manual_enable"
    assert body["host_ok"] is True  # 测试环境 HOST_SHIELD_ENABLED=false，按无宿主操作处理

    # 干净的正常请求：没有可疑证据，仍然放行（但响应标记 shield=true）
    clean = admin_client.post("/v1/risk/score", json=make_payload(session_id="s-shield-clean", ip="203.0.113.201"))
    assert clean.status_code == 200
    clean_data = clean.json()
    assert clean_data["shield"] is True
    assert clean_data["action"] == "allow", clean_data

    # 自动化 UA：坚盾下直接 block，并追加 shield_mode 原因
    bad = admin_client.post(
        "/v1/risk/score",
        json=make_payload(ua="python-requests/2.31.0", session_id="s-shield-bad", ip="203.0.113.202"),
    )
    assert bad.status_code == 200
    bad_data = bad.json()
    assert bad_data["action"] == "block", bad_data
    assert "shield_mode" in bad_data["reasons"]
    assert bad_data["shield"] is True

    # 退出后恢复正常：相同自动化请求不再带 shield_mode
    off = admin_client.post("/admin/api/shield", json={"enabled": False})
    assert off.status_code == 200
    assert off.json()["enabled"] is False
    after = admin_client.post(
        "/v1/risk/score",
        json=make_payload(ua="python-requests/2.31.0", session_id="s-shield-after", ip="203.0.113.203"),
    )
    assert after.status_code == 200
    assert "shield_mode" not in after.json()["reasons"]
    assert after.json()["shield"] is False


def test_shield_auto_triggers_on_complex_multi_vector_attack(admin_client):
    login_admin(admin_client)
    attack = make_payload(
        session_id="s-shield-auto",
        ip="203.0.113.210",
        ua="python-requests/2.31.0",
        aggregate_signals={"global_qps": 250, "burst_ratio": 10, "path_qps": 120, "distinct_ips_1m": 300,
                           "distinct_sessions_1m": 280, "path_concentration": 0.98, "ua_concentration": 0.9,
                           "new_session_ratio": 0.92},
        network_signals={"icmp_pps": 5000, "syn_pps": 3000, "udp_pps": 4000, "nping_detected": True,
                         "distinct_ports": 150, "port_scan_score": 0.9},
    )
    response = admin_client.post("/v1/risk/score", json=attack)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["shield_triggered"] is True, data
    assert data["shield"] is True
    assert data["action"] == "block"
    assert "shield_mode" in data["reasons"]

    state = admin_client.get("/admin/api/shield").json()
    assert state["enabled"] is True
    assert state["activated_by"] == "auto"
    assert state["reason"] == "complex_multi_vector_attack"
    trigger = state["trigger"] or {}
    assert {"dos_flood", "cc_attack", "nping_attack"}.issubset(set(trigger.get("attack_categories") or []))
    assert any(item["action"] == "shield.enable" for item in admin_client.get("/admin/api/audit").json()["items"])

    # 自动开启后，普通自动化请求也被直接拒绝
    follow = admin_client.post(
        "/v1/risk/score",
        json=make_payload(ua="python-requests/2.31.0", session_id="s-shield-auto-2", ip="203.0.113.211"),
    )
    assert follow.status_code == 200
    assert follow.json()["action"] == "block"
    assert "shield_mode" in follow.json()["reasons"]

    # 管理员手动退出
    off = admin_client.post("/admin/api/shield", json={"enabled": False})
    assert off.json()["enabled"] is False


def test_plain_high_frequency_client_does_not_auto_enable_shield(client):
    """单客户端高频/自动化不等于复杂多向量攻击，不应自动进入坚盾（避免测试/日常误触发）。"""
    for i in range(8):
        r = client.post("/v1/risk/score", json=make_hf_payload(i))
        assert r.status_code == 200
    assert client.get("/healthz").json()["shield"]["enabled"] is False


def test_shield_requires_admin_and_validates(client, admin_client):
    # 未登录：拒绝
    anonymous = type(client)(client.app)
    r = anonymous.post("/admin/api/shield", json={"enabled": True})
    assert r.status_code == 401
    r = anonymous.get("/admin/api/shield")
    assert r.status_code == 401
    bad = admin_client.post("/admin/api/shield", json={"enabled": True, "unknown": 1})
    assert bad.status_code == 400


def test_shield_failure_rate_threshold_is_lowered():
    """坚盾模式把失败率起算点从 25% 降到 12%，更快触发爆破/失败信号。"""
    import time

    from app.schemas import BehaviorSummary, RiskScoreInput
    from app.rules import RuleEngine

    class PM:
        current = {"thresholds": {}, "attack": {}, "rate": {}, "weights": {}}

    engine = RuleEngine(PM())
    payload = RiskScoreInput(
        session_id="s-fr", ip="203.0.113.220", ua="Mozilla/5.0", method="POST", path="/login", timestamp=int(time.time()),
        fingerprint_hash="fp-fr",
        behavior_summary=BehaviorSummary(total_requests=10, failed_requests=3),
    )
    normal = engine._failure_rate(payload, [], shield=False)
    hardened = engine._failure_rate(payload, [], shield=True)
    assert hardened > normal
    assert hardened >= 0.4
