"""主机层紧急关停（Caddy 维护路由）纯函数测试；不访问真实 Caddy。"""
from __future__ import annotations

from app.host_emergency import apply_host_emergency, build_maintenance_config


def _sample_config():
    return {
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": ["127.0.0.1:443"],
                        "routes": [{"match": [{"host": ["www.lamio.site"]}], "handle": [{"handler": "reverse_proxy"}], "terminal": True}],
                    },
                    "srv1": {
                        "listen": ["127.0.0.1:80"],
                        "routes": [{"handle": [{"handler": "static_response", "status_code": 301}]}],
                    },
                }
            }
        }
    }


def test_build_maintenance_config_prepends_routes_and_preserves_original():
    original = _sample_config()
    hosts = ["lamio.site", "www.lamio.site", "opanda.tech", "notes.lamio.site"]
    page = "<html><body>系统维护中</body></html>"
    cfg = build_maintenance_config(original, hosts, page)
    # 原对象未被修改，传入配置被深拷贝
    assert len(original["apps"]["http"]["servers"]["srv0"]["routes"]) == 1
    routes = cfg["apps"]["http"]["servers"]["srv0"]["routes"]
    assert len(routes) == 3
    page_route, redirect_route, existing = routes
    assert page_route["handle"][0]["status_code"] == 503
    assert page_route["handle"][0]["body"] == page
    assert page_route["match"][0]["host"] == hosts
    assert page_route["match"][0]["path"] == ["/maintenance"]
    assert redirect_route["handle"][0]["status_code"] == 302
    assert redirect_route["handle"][0]["headers"]["Location"] == ["https://{http.request.host}/maintenance"]
    assert redirect_route["match"][0]["host"] == hosts
    assert existing["handle"][0]["handler"] == "reverse_proxy"
    # HTTP(80) server 保持原样：它的 301 会先把浏览器带到 HTTPS
    assert len(cfg["apps"]["http"]["servers"]["srv1"]["routes"]) == 1
    # 保留本机 admin 监听，避免 /load 后失联
    assert cfg["admin"]["listen"] == "127.0.0.1:2019"


def test_host_emergency_is_noop_by_default(monkeypatch, tmp_path):
    monkeypatch.delenv("HOST_EMERGENCY_ENABLED", raising=False)
    result = apply_host_emergency(tmp_path, enabled=True, message="test")
    assert result["applied"] is False
    assert result["reason"] == "HOST_EMERGENCY_ENABLED=false"
