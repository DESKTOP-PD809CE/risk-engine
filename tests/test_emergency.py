"""紧急关停 / 维护模式测试。"""
from __future__ import annotations

from tests.utils import make_payload


def test_emergency_maintenance_flow(admin_client, settings):
    state_file = settings.data_dir / "maintenance.json"
    assert not state_file.exists()

    # 开启紧急关停
    response = admin_client.post(
        "/admin/api/emergency",
        json={"enabled": True, "message": "正在升级风控引擎，预计 10 分钟"},
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["ok"] is True
    assert data["enabled"] is True
    assert data["message"] == "正在升级风控引擎，预计 10 分钟"
    assert state_file.is_file()

    # 业务 API 停止：503 MAINTENANCE
    score = admin_client.post("/v1/risk/score", json=make_payload())
    assert score.status_code == 503, score.text
    body = score.json()
    assert body["maintenance"] is True
    assert body["error"]["code"] == "MAINTENANCE"
    assert body["error"]["retry_after"] == 60
    assert body["maintenance_url"] == "/maintenance"
    assert score.headers.get("Retry-After") == "60"

    # 浏览器业务页面 302 跳转维护页
    appeal = admin_client.get("/appeal", headers={"Accept": "text/html"}, follow_redirects=False)
    assert appeal.status_code == 302
    assert appeal.headers["location"] == "/maintenance"
    root = admin_client.get("/", headers={"Accept": "text/html"}, follow_redirects=False)
    assert root.status_code == 302
    assert root.headers["location"] == "/maintenance"

    # 维护页可访问且显示维护文案
    page = admin_client.get("/maintenance")
    assert page.status_code == 200
    assert "正在升级风控引擎" in page.text
    assert "系统维护中" in page.text

    # 管理端、健康检查、指标保持可用
    assert admin_client.get("/admin/api/overview").status_code == 200
    health = admin_client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["maintenance"]["enabled"] is True
    assert admin_client.get("/metrics").status_code == 200

    # 关闭维护模式
    response = admin_client.post("/admin/api/emergency", json={"enabled": False})
    assert response.status_code == 200, response.text
    assert response.json()["enabled"] is False
    assert admin_client.post("/v1/risk/score", json=make_payload()).status_code == 200
    assert admin_client.get("/appeal", headers={"Accept": "text/html"}).status_code == 200


def test_emergency_state_persists_and_is_returned(admin_client, settings):
    response = admin_client.post("/admin/api/emergency", json={"enabled": True})
    assert response.status_code == 200
    state = admin_client.get("/admin/api/emergency")
    assert state.status_code == 200
    data = state.json()
    assert data["enabled"] is True
    assert data["updated_by"] == "admin"
    # 未提供 message 时保留默认空值（页面使用默认维护文案）
    assert data["message"] == ""
    # 再次关闭
    assert admin_client.post("/admin/api/emergency", json={"enabled": False}).status_code == 200


def test_emergency_requires_admin_auth(client, settings):
    response = client.post("/admin/api/emergency", json={"enabled": True})
    assert response.status_code == 401, response.text
    assert response.json()["error"]["code"] == "ADMIN_AUTH_REQUIRED"
    assert not (settings.data_dir / "maintenance.json").exists()
