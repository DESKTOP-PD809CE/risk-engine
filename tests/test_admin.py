"""管理后台测试：来源限制、登录/登出、概览、审核、手动放行、策略热更新与审计。"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from tests.utils import (
    assert_error_shape,
    login_admin,
    make_hf_payload,
    make_payload,
)


def _decision(client, **overrides):
    response = client.post("/v1/risk/score", json=make_payload(**overrides))
    assert response.status_code == 200, response.text
    return response.json()


def _appeal(client, request_id, **overrides):
    data = {
        "request_id": request_id,
        "contact": "appeal.user@example.com",
        "description": "我认为这是正常访问被误拦截，请帮忙人工复核，谢谢。",
    }
    data.update(overrides)
    response = client.post("/v1/appeal", json=data)
    assert response.status_code == 201, response.text
    return response.json()["ticket_id"]


async def _remote_request(app, method: str, path: str, **kwargs):
    transport = httpx.ASGITransport(app=app, client=("10.0.0.9", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as remote:
        return await remote.request(method, path, **kwargs)


def test_admin_page_and_local_auth_flow(client):
    page = client.get("/admin")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "X-Frame-Options" in page.headers

    # 未登录访问管理 API
    assert_error_shape(client.get("/admin/api/overview"), status=401, code="ADMIN_AUTH_REQUIRED")
    session = client.get("/admin/api/session").json()
    assert session["login_required"] is True
    assert session["authenticated"] is False
    assert session["actor"] is None

    # 错误 Token
    bad = client.post("/admin/login", json={"token": "wrong-token"})
    assert_error_shape(bad, status=401, code="INVALID_ADMIN_TOKEN")

    # 正确 Token -> Cookie
    good = client.post("/admin/login", json={"token": "test-admin-token"})
    assert good.status_code == 200
    assert good.json()["ok"] is True
    cookie = good.headers.get("set-cookie", "")
    assert "risk_admin_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert client.get("/admin/api/session").json()["authenticated"] is True
    overview = client.get("/admin/api/overview")
    assert overview.status_code == 200
    assert "service" in overview.json()
    assert "counts" in overview.json()

    # 退出后失效
    assert client.post("/admin/logout").status_code == 200
    assert_error_shape(client.get("/admin/api/overview"), status=401, code="ADMIN_AUTH_REQUIRED")
    assert client.get("/admin/api/session").json()["authenticated"] is False

    # Bearer / X-Admin-Token 供脚本/curl 使用
    headers = {"Authorization": "Bearer test-admin-token"}
    assert client.get("/admin/api/overview", headers=headers).status_code == 200
    assert client.get("/admin/api/overview", headers={"X-Admin-Token": "test-admin-token"}).status_code == 200
    assert_error_shape(client.get("/admin/api/overview", headers={"X-Admin-Token": "nope"}), status=401, code="ADMIN_AUTH_REQUIRED")


def test_no_token_mode_is_local_only(make_app):
    app, _settings = make_app(admin_token=None)
    from fastapi.testclient import TestClient

    with TestClient(app) as local:
        session = local.get("/admin/api/session")
        assert session.status_code == 200
        assert session.json()["authenticated"] is True
        assert session.json()["login_required"] is False
        assert local.get("/admin/api/overview").status_code == 200

    remote = asyncio.run(_remote_request(app, "GET", "/admin/api/overview"))
    assert_error_shape(remote, status=403, code="ADMIN_ACCESS_DENIED")


def test_remote_admin_policy(client):
    # 默认 ADMIN_BIND=127.0.0.1：远程来源被拒绝
    remote_page = asyncio.run(_remote_request(client.app, "GET", "/admin"))
    assert_error_shape(remote_page, status=403, code="ADMIN_ACCESS_DENIED")
    remote_api = asyncio.run(_remote_request(client.app, "GET", "/admin/api/overview"))
    assert_error_shape(remote_api, status=403, code="ADMIN_ACCESS_DENIED")


def test_remote_admin_allowed_when_explicitly_configured(make_app):
    app, _settings = make_app(admin_bind="0.0.0.0", admin_token="remote-secret")

    async def scenario():
        transport = httpx.ASGITransport(app=app, client=("10.0.0.9", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as remote:
            # 远程未登录可拿到登录页与 session 状态，但数据 API 需登录
            page = await remote.get("/admin")
            assert page.status_code == 200
            session = await remote.get("/admin/api/session")
            assert session.status_code == 200
            assert session.json()["login_required"] is True
            assert session.json()["authenticated"] is False
            denied = await remote.get("/admin/api/overview")
            assert denied.status_code == 401
            login = await remote.post("/admin/login", json={"token": "remote-secret"})
            assert login.status_code == 200
            overview = await remote.get("/admin/api/overview")
            assert overview.status_code == 200

    asyncio.run(scenario())


def test_admin_login_rate_limit(make_app):
    app, _settings = make_app(admin_login_rate_limit=2, admin_login_rate_window_seconds=300)
    from fastapi.testclient import TestClient

    with TestClient(app) as local:
        assert local.post("/admin/login", json={"token": "wrong"}).status_code == 401
        assert local.post("/admin/login", json={"token": "wrong"}).status_code == 401
        limited = local.post("/admin/login", json={"token": "test-admin-token"})
        error = assert_error_shape(limited, status=429, code="RATE_LIMITED")
        assert error["retry_after"] == 300
        assert limited.headers["Retry-After"] == "300"
        # 管理 API 的 429 不提供申诉入口
        assert error["appeal_url"] is None


def test_admin_csrf_origin_check(client):
    login_admin(client)
    response = client.put(
        "/admin/api/policy",
        json={"thresholds": {"challenge": 0.4, "throttle": 0.7, "block": 0.9}},
        headers={"Origin": "http://evil.example"},
    )
    error = assert_error_shape(response, status=403, code="FORBIDDEN")
    assert error["appeal_url"] is None
    # 同源 Origin 允许
    ok = client.put(
        "/admin/api/policy",
        json={"thresholds": {"challenge": 0.36, "throttle": 0.66, "block": 0.86}},
        headers={"Origin": "http://testserver"},
    )
    assert ok.status_code == 200, ok.text


def test_overview_decisions_pagination_and_filters(client):
    r1 = _decision(client, session_id="s-page-a", ip="203.0.113.31")
    r2 = _decision(client, session_id="s-page-b", ip="203.0.113.32", path="/.env", behavior={
        "mouse_points": 0, "avg_speed": 0, "click_count": 0, "scroll_events": 0,
        "path_sequence": ["/.env"],
    }, ua="python-requests/2.31.0")
    r3 = _decision(client, session_id="s-page-c", ip="203.0.113.33")
    login_admin(client)

    overview = client.get("/admin/api/overview").json()
    assert overview["counts"]["total"] == 3
    assert overview["counts"]["allow"] >= 2
    assert sum(item["count"] for item in overview["action_distribution"]) == 3
    assert len(overview["recent_decisions"]) == 3
    assert overview["service"]["policy"]["version"] == "2027.01.01.1"

    page1 = client.get("/admin/api/decisions?page=1&page_size=2").json()
    assert page1["total"] == 3 and page1["total_pages"] == 2 and page1["page"] == 1
    assert len(page1["items"]) == 2
    assert page1["items"][0]["request_id"] == r3["request_id"]
    page2 = client.get("/admin/api/decisions?page=2&page_size=2").json()
    assert len(page2["items"]) == 1
    assert page2["items"][0]["request_id"] == r1["request_id"]

    # 动作筛选
    challenged = client.get("/admin/api/decisions?action=challenge").json()
    assert all(item["action"] == "challenge" for item in challenged["items"])
    # 关键字筛选（session_id）
    searched = client.get("/admin/api/decisions?q=s-page-b").json()
    assert searched["total"] == 1
    assert searched["items"][0]["request_id"] == r2["request_id"]
    assert "signals" in searched["items"][0]
    assert "behavior_summary" in searched["items"][0]

    # 非法参数
    assert_error_shape(client.get("/admin/api/decisions?action=hack"), status=400, code="INVALID_REQUEST")
    assert_error_shape(client.get("/admin/api/decisions?page=0"), status=400, code="INVALID_REQUEST")
    assert_error_shape(client.get("/admin/api/decisions?page_size=101"), status=400, code="INVALID_REQUEST")
    assert_error_shape(client.get("/admin/api/decisions?q=" + "x" * 65), status=400, code="INVALID_REQUEST")
    assert_error_shape(client.get("/admin/api/appeals?status=unknown"), status=400, code="INVALID_REQUEST")


def test_review_flow_release_uphold_escalate(client):
    decision = _decision(client, session_id="s-review", ip="203.0.113.41", path="/api/list", fingerprint_hash="fp-review")
    rid = decision["request_id"]
    ticket1 = _appeal(client, rid, contact="first@example.com")
    ticket2 = _appeal(client, rid, contact="second@example.com")
    ticket3 = _appeal(client, rid, contact="third@example.com")
    login_admin(client)

    pending = client.get("/admin/api/appeals?status=pending&page=1&page_size=10").json()
    assert pending["total"] == 3
    assert {item["ticket_id"] for item in pending["items"]} == {ticket1, ticket2, ticket3}
    assert pending["items"][0]["decision"]["request_id"] == rid

    # 1) 放行：写入白名单
    reviewed = client.post(
        f"/admin/review/{ticket1}",
        json={"action": "release", "note": "核实为正常用户"},
    )
    assert reviewed.status_code == 200, reviewed.text
    body = reviewed.json()
    assert body["status"] == "released"
    assert body["status_label"] == "已放行"
    assert body["allowlist"]["scopes"] == ["session", "fingerprint"]
    assert body["allowlist"]["ttl_seconds"] == 1800
    assert body["appeal"]["reviewer"] == "admin"
    assert body["appeal"]["review_note"] == "核实为正常用户"

    public = client.get(f"/v1/appeal/{ticket1}").json()
    assert public["status"] == "released"
    assert "已通过" in public["message"]
    assert "核实为正常用户" not in json.dumps(public, ensure_ascii=False)

    # 终态不可重复审核
    again = client.post(f"/admin/review/{ticket1}", json={"action": "release"})
    assert_error_shape(again, status=409, code="APPEAL_ALREADY_REVIEWED")

    # 放行后的同会话请求直接 allow（保持原分用于审计，动作强制 allow）
    allow_request = make_payload(session_id="s-review", ip="203.0.113.41", fingerprint_hash="fp-review")
    allowed = client.post("/v1/risk/score", json=allow_request)
    assert allowed.status_code == 200
    allowed_data = allowed.json()
    assert allowed_data["action"] == "allow"
    assert allowed_data["allowlisted"] is True
    assert allowed_data["reasons"][0] == "manual_allow"
    assert allowed_data["ttl_seconds"] == 0

    # 2) 维持原判
    upheld = client.post(f"/admin/review/{ticket2}", json={"action": "uphold", "note": "行为确认异常"})
    assert upheld.status_code == 200
    assert upheld.json()["status"] == "upheld"
    assert upheld.json()["allowlist"] is None
    public2 = client.get(f"/v1/appeal/{ticket2}").json()
    assert public2["status"] == "upheld"
    assert "维持" in public2["message"]
    assert_error_shape(client.post(f"/admin/review/{ticket2}", json={"action": "release"}), status=409, code="APPEAL_ALREADY_REVIEWED")

    # 3) 升级人工；升级后仍可继续处理 -> 放行
    escalated = client.post(f"/admin/review/{ticket3}", json={"action": "escalate", "note": "需进一步核实"})
    assert escalated.status_code == 200
    assert escalated.json()["status"] == "escalated"
    assert escalated.json()["allowlist"] is None
    released_later = client.post(f"/admin/review/{ticket3}", json={"action": "release", "note": "复核通过"})
    assert released_later.status_code == 200
    assert released_later.json()["status"] == "released"
    assert released_later.json()["allowlist"] is not None

    # 无效操作 / 不存在工单 / 非法工单号
    assert_error_shape(client.post(f"/admin/review/{ticket2}", json={"action": "delete"}), status=400, code="INVALID_REVIEW_ACTION")
    assert_error_shape(client.post("/admin/review/AP-20261230-ZZZZZZ", json={"action": "release"}), status=404, code="APPEAL_NOT_FOUND")
    assert_error_shape(client.post("/admin/review/not-a-ticket", json={"action": "release"}), status=400, code="INVALID_TICKET")

    # 筛选已放行 / 升级记录
    released_list = client.get("/admin/api/appeals?status=released").json()
    assert released_list["total"] == 2
    escalated_list = client.get("/admin/api/appeals?status=escalated").json()
    assert escalated_list["total"] == 0
    detail = client.get(f"/admin/api/appeals/{ticket1}")
    assert detail.status_code == 200
    assert detail.json()["appeal"]["status"] == "released"

    # 审计包含审核动作
    audit = client.get("/admin/api/audit?page=1&page_size=50").json()
    actions = [item["action"] for item in audit["items"]]
    assert actions.count("appeal.review") == 4
    review_items = [item for item in audit["items"] if item["action"] == "appeal.review"]
    assert all(item["actor"] == "admin" for item in review_items)
    assert any(item["detail"].get("action") == "release" for item in review_items)


def test_manual_release_endpoint(client):
    decision = _decision(client, session_id="s-manual", ip="203.0.113.51", fingerprint_hash="fp-manual", path="/.env", behavior={
        "mouse_points": 0, "avg_speed": 0, "click_count": 0, "scroll_events": 0,
        "path_sequence": ["/.env"],
    })
    rid = decision["request_id"]
    login_admin(client)

    unknown = client.post("/admin/api/decisions/req-missing-000000/release", json={"note": "x"})
    assert_error_shape(unknown, status=404, code="DECISION_NOT_FOUND")

    released = client.post(
        f"/admin/api/decisions/{rid}/release",
        json={"note": "人工核实为安全测试", "ttl_seconds": 120},
    )
    assert released.status_code == 200, released.text
    body = released.json()
    assert body["ok"] is True
    assert body["target_request_id"] == rid
    assert body["allowlist"]["ttl_seconds"] == 120
    assert body["allowlist"]["scopes"] == ["session", "fingerprint"]

    followup = client.post(
        "/v1/risk/score",
        json=make_payload(session_id="s-manual", ip="203.0.113.51", fingerprint_hash="fp-manual", path="/.env"),
    )
    assert followup.status_code == 200
    followup_data = followup.json()
    assert followup_data["allowlisted"] is True
    assert followup_data["action"] == "allow"
    assert followup_data["reasons"][0] == "manual_allow"

    audit = client.get("/admin/api/audit").json()["items"]
    assert any(item["action"] == "decision.manual_release" and item["target_id"] == rid for item in audit)


def test_policy_get_update_reload_and_audit(client, settings):
    login_admin(client)
    initial = client.get("/admin/api/policy").json()
    assert initial["policy"]["version"] == "2027.01.01.1"
    assert initial["policy"]["thresholds"] == {"challenge": 0.35, "throttle": 0.65, "block": 0.85}
    assert initial["model_candidates"][0]["file"] == "attention.onnx"
    assert "path" not in initial["model_candidates"][0]

    # 调整阈值：把单次“零交互页面访问”（规则分 0.2）直接判为 block
    updated = client.put(
        "/admin/api/policy",
        json={
            "thresholds": {"challenge": 0.05, "throttle": 0.1, "block": 0.15},
            "note": "测试降低阈值",
        },
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["updated"] is True
    assert body["policy"]["thresholds"] == {"challenge": 0.05, "throttle": 0.1, "block": 0.15}
    new_version = body["policy"]["version"]
    assert new_version != "2027.01.01.1"
    # 不可通过该接口修改模型配置
    assert body["policy"]["model_weight"] == 0.35

    blocked = client.post(
        "/v1/risk/score",
        json=make_payload(
            session_id="s-policy-block", ip="203.0.113.61", path="/search",
            behavior={"mouse_points": 0, "avg_speed": 0, "click_count": 0, "scroll_events": 0,
                      "request_interval_ms": 900, "path_sequence": ["/search"]},
        ),
    )
    assert blocked.status_code == 200
    assert blocked.json()["action"] == "block"
    assert blocked.json()["ttl_seconds"] == 300
    assert blocked.json()["policy_version"] == new_version

    # 非法更新：校验失败，旧策略/旧版本保持生效
    bad = client.put(
        "/admin/api/policy",
        json={"thresholds": {"challenge": 0.9, "throttle": 0.2, "block": 0.5}},
    )
    error = assert_error_shape(bad, status=400, code="INVALID_POLICY")
    assert "challenge" in error["message"]
    still = client.get("/admin/api/policy").json()
    assert still["policy"]["version"] == new_version
    assert still["policy"]["thresholds"]["block"] == 0.15
    # 文件中也是旧策略
    on_disk = json.loads(settings.policy_path.read_text(encoding="utf-8"))
    assert on_disk["version"] == new_version

    # 从文件重载：手工把文件恢复为更高阈值并更新版本
    on_disk["version"] = "2026.12.30.99"
    on_disk["thresholds"] = {"challenge": 0.35, "throttle": 0.65, "block": 0.85}
    settings.policy_path.write_text(json.dumps(on_disk, ensure_ascii=False, indent=2), encoding="utf-8")
    reloaded = client.post("/admin/policy/reload")
    assert reloaded.status_code == 200, reloaded.text
    assert reloaded.json()["policy_version"] == "2026.12.30.99"
    assert reloaded.json()["rule_version"] == "2026.12.30.99"
    assert reloaded.json()["model"]["status"] == "rules_only"

    # 损坏的策略文件：reload 失败，旧策略保持生效
    settings.policy_path.write_text("{broken", encoding="utf-8")
    broken = client.post("/admin/policy/reload")
    assert_error_shape(broken, status=400, code="INVALID_POLICY")
    assert client.get("/admin/api/policy").json()["policy"]["version"] == "2026.12.30.99"

    # 空更新
    empty = client.put("/admin/api/policy", json={"note": "没有任何修改"})
    assert_error_shape(empty, status=400, code="INVALID_POLICY")

    # 审计记录
    audit = client.get("/admin/api/audit?page=1&page_size=50").json()
    actions = [item["action"] for item in audit["items"]]
    assert "policy.update" in actions
    assert "policy.reload" in actions
    update_item = next(item for item in audit["items"] if item["action"] == "policy.update")
    assert update_item["actor"] == "admin"
    assert "thresholds" in update_item["detail"]["changed"]
    assert update_item["detail"]["note"] == "测试降低阈值"


def test_review_and_manual_release_aliases(client):
    """审核兼容 decision/result 别名与中文动作；手动放行兼容 ttl 简写。"""
    decision = _decision(client, session_id="s-alias-review", ip="203.0.113.160")
    rid = decision["request_id"]
    ticket1 = _appeal(client, rid)
    ticket2 = _appeal(client, rid)
    login_admin(client)

    released = client.post(f"/admin/review/{ticket1}", json={"decision": "approve", "note": "英文别名审核"})
    assert released.status_code == 200, released.text
    assert released.json()["status"] == "released"

    escalated = client.post(f"/admin/review/{ticket2}", json={"result": "升级人工", "note": "中文别名"})
    assert escalated.status_code == 200, escalated.text
    assert escalated.json()["status"] == "escalated"

    manual = client.post(f"/admin/api/decisions/{rid}/release", json={"ttl": 120})
    assert manual.status_code == 200, manual.text
    assert manual.json()["allowlist"]["ttl_seconds"] == 120
