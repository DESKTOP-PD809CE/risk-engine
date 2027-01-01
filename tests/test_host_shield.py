"""坚盾主机层 Caddy 规则构建（纯函数，不访问真实 Caddy）。"""
from __future__ import annotations

from app.host_shield import build_shield_config


def _sample():
    return {
        "apps": {"http": {"servers": {
            "srv0": {"listen": ["127.0.0.1:443"], "routes": [{"handle": [{"handler": "reverse_proxy"}]}]},
            "srv1": {"listen": ["127.0.0.1:80"], "routes": [{"handle": [{"handler": "static_response", "status_code": 301}]}]},
        }}}
    }


def test_build_shield_config_adds_https_forced_and_readonly_rules():
    original = _sample()
    hosts = ["lamio.site", "www.lamio.site"]
    cfg = build_shield_config(original, hosts)
    assert len(original["apps"]["http"]["servers"]["srv0"]["routes"]) == 1
    https_routes = cfg["apps"]["http"]["servers"]["srv0"]["routes"]
    https_original = https_routes[-1]
    assert https_original["handle"][0]["handler"] == "reverse_proxy"
    # HSTS + UA block + probe block + issuance block + readonly block + 原路由
    assert len(https_routes) == 6
    hsts = https_routes[0]["handle"][0]
    assert hsts["response"]["set"]["Strict-Transport-Security"][0].startswith("max-age=63072000")
    assert "header_regexp" in https_routes[1]["match"][0]
    assert https_routes[1]["match"][0]["header_regexp"]["User-Agent"]["pattern"].startswith("(?i)")
    assert "path_regexp" in https_routes[2]["match"][0]
    assert "path_regexp" in https_routes[3]["match"][0]
    readonly = https_routes[4]["match"][0]["method"]
    assert {"POST", "PUT", "PATCH", "DELETE"}.issubset(set(readonly))
    assert "SHIELD_MODE" in https_routes[1]["handle"][0]["body"]
    # HTTP 前置 308 强制 HTTPS
    http_routes = cfg["apps"]["http"]["servers"]["srv1"]["routes"]
    assert len(http_routes) == 2
    redirect = http_routes[0]["handle"][0]
    assert redirect["status_code"] == 308
    assert redirect["headers"]["Location"] == ["https://{http.request.host}{http.request.uri}"]
    assert cfg["admin"]["listen"] == "127.0.0.1:2019"
