"""EDR-lite：只读主机视图、薄弱设置、AC 特征码与主防命中测试。"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.utils import make_payload

ROOT = Path(__file__).resolve().parents[1]


def test_signature_scanner_loads_signature_base_and_matches_patterns():
    from app.signatures import AhoCorasick, SignatureScanner

    ac = AhoCorasick(["union select", "sqlmap"])
    assert set(ac.search("GET /x?q=UNION SELECT 1 and sqlmap")) == {0, 1}
    assert ac.search("normal hello world") == []

    scanner = SignatureScanner(ROOT)
    status = scanner.status()
    assert status["loaded"] is True
    assert status["total_patterns"] > 1000
    assert status["signature_base"]["license"] == "Detection Rule License (DRL) 1.1"
    assert status["local"]["count"] >= 30
    hits = scanner.scan_text("GET /search?q=union select 1 from users -- sqlmap", limit=20)
    patterns = {h["pattern"] for h in hits}
    assert "union select" in patterns
    assert "sqlmap" in patterns
    assert any(h["source"].startswith("signature-base/") for h in scanner.scan_text("contact evil-c2 suroot.com now"))
    # 原始来源文件与许可证随仓库保留
    assert (ROOT / "signatures" / "signature-base" / "LICENSE").is_file()
    assert (ROOT / "signatures" / "signature-base" / "iocs" / "c2-iocs.txt").is_file()


def test_signature_match_blocks_risk_request(client):
    response = client.post(
        "/v1/risk/score",
        json=make_payload(ua="sqlmap/1.7", session_id="s-sig-block", ip="203.0.113.230"),
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["action"] == "block"
    assert "signature_match" in data["reasons"], data
    # 此时没有手动开启坚盾
    assert data["shield"] is False


def test_edr_page_and_readonly_overview(admin_client):
    page = admin_client.get("/admin/edr")
    assert page.status_code == 200
    assert "EDR" in page.text and "/static/assets/edr.js" in page.text

    overview = admin_client.get("/admin/api/edr/overview")
    assert overview.status_code == 200, overview.text
    data = overview.json()
    assert data["ok"] is True
    assert data["read_only"] is True
    assert "host" in data and "memory" in data and "firewall" in data
    assert "ports" in data and "processes_top" in data and "behavior" in data
    assert data["signatures"]["loaded"] is True
    assert isinstance(data.get("controlled_services"), list)
    assert any(item["unit"] == "pclass-tcp.service" for item in data["controlled_services"])
    assert isinstance(data.get("outbound"), dict)
    assert "connections" in data["outbound"]
    assert "yara" in data and "hash_ioc" in data
    weak = data["weak"]
    assert weak["summary"]
    assert len(weak["checks"]) >= 10

    weak2 = admin_client.get("/admin/api/edr/weak-settings")
    assert weak2.status_code == 200
    assert weak2.json()["checks"]

    scan = admin_client.post("/admin/api/edr/scan-signatures")
    assert scan.status_code == 200, scan.text
    body = scan.json()
    assert body["available"] is True
    assert "scanned" in body and "matches" in body


def test_edr_apis_require_admin(client):
    fresh = type(client)(client.app)
    assert fresh.get("/admin/api/edr/overview").status_code == 401
    assert fresh.get("/admin/api/edr/weak-settings").status_code == 401
    assert fresh.post("/admin/api/edr/scan-signatures").status_code == 401


def test_edr_port_action_protected_units_and_validation(admin_client):
    for unit in ("ssh.service", "caddy.service", "haproxy.service", "risk-engine.service", "risk-admin-gateway.service", "../x"):
        response = admin_client.post("/admin/api/edr/ports/action", json={"unit": unit, "action": "stop"})
        assert response.status_code == 200, response.text
        assert response.json()["ok"] is False, unit
        assert "受保护" in response.json()["error"] or "白名单" in response.json()["error"] or "无效" in response.json()["error"]
    bad = admin_client.post("/admin/api/edr/ports/action", json={"unit": "pclass-tcp.service", "action": "restart"})
    assert bad.status_code == 400


def test_edr_port_action_allowed_unit_uses_allowlisted_systemctl(admin_client, monkeypatch):
    import app.edr as edr_mod

    calls = []

    def fake_run(cmd, timeout=6):
        calls.append(list(cmd))
        if cmd[:4] == ["sudo", "-n", "systemctl", "stop"]:
            return 0, "", ""
        if cmd[:2] == ["systemctl", "is-active"]:
            return 3, "inactive\n", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(edr_mod, "_run", fake_run)
    response = admin_client.post("/admin/api/edr/ports/action", json={"unit": "lamio-site.service", "action": "stop"})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["ok"] is True, data
    assert data["unit"] == "lamio-site.service"
    assert data["state"] == "inactive"
    assert ["sudo", "-n", "systemctl", "stop", "lamio-site.service"] in calls
    items = admin_client.get("/admin/api/audit").json()["items"]
    assert any(item["action"] == "edr.port.stop" and item["target_id"] == "lamio-site.service" for item in items)


def test_yara_engine_loads_local_rules_and_scans_webshell():
    pytest.importorskip("yara")
    from app.yara_engine import YaraEngine

    engine = YaraEngine([ROOT / "signatures" / "yara"])
    assert engine.available, engine.error
    status = engine.status()
    assert status["rule_files"] >= 1
    hits = engine.scan_bytes(b"<?php eval($_POST['x']); ?> clean? no")
    assert any(h["rule"] == "webshell_php_common" for h in hits), hits
    assert engine.scan_bytes(b"ordinary benign text without any patterns") == []


def test_edr_scan_files_reports_without_deleting(admin_client, tmp_workspace):
    sample = tmp_workspace / "webshell_probe.php"
    sample.write_text("<?php eval($_POST['x']); ?>", encoding="utf-8")
    response = admin_client.post("/admin/api/edr/scan-files", json={"paths": [str(tmp_workspace)], "max_files": 20})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["ok"] is True
    assert data["scanned_files"] >= 1
    assert any(item["path"] == str(sample) for item in data["findings"]), data
    # 只读：不删除/不移动样本
    assert sample.is_file()
    # 不允许越权扫描非白名单根目录（如 /etc）
    denied = admin_client.post("/admin/api/edr/scan-files", json={"paths": ["/etc"], "max_files": 5})
    assert denied.status_code == 200
    assert denied.json()["ok"] is False
