"""DoS / CC / NPING 新增攻击信号的规则与接口测试。"""
from __future__ import annotations

from tests.utils import make_payload


def _score(client, **overrides):
    payload = make_payload(**overrides)
    response = client.post("/v1/risk/score", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def test_dos_signal_from_site_qps_and_network_telemetry(client):
    data = _score(
        client,
        aggregate_signals={"global_qps": 250, "burst_ratio": 10},
        network_signals={"syn_pps": 3000, "udp_pps": 4000},
    )
    assert "dos_flood" in data["reasons"], data
    assert data["action"] in {"challenge", "throttle", "block"}
    assert data["score"] >= 0.5


def test_cc_signal_from_distributed_path_flood(client):
    data = _score(
        client,
        aggregate_signals={
            "path_qps": 120,
            "distinct_ips_1m": 300,
            "distinct_sessions_1m": 280,
            "path_concentration": 0.98,
            "ua_concentration": 0.9,
            "new_session_ratio": 0.92,
        },
    )
    assert "cc_attack" in data["reasons"], data
    assert data["action"] in {"challenge", "throttle", "block"}
    assert data["score"] >= 0.5


def test_cc_shape_only_without_intensity_does_not_trigger(client):
    data = _score(
        client,
        aggregate_signals={"path_concentration": 1.0, "ua_concentration": 1.0, "new_session_ratio": 1.0},
    )
    assert "cc_attack" not in data["reasons"], data
    assert data["action"] == "allow", data


def test_nping_signal_from_icmp_flood_and_signature(client):
    data = _score(
        client,
        network_signals={"icmp_pps": 5000, "nping_detected": True},
    )
    assert "nping_attack" in data["reasons"], data
    assert data["action"] in {"challenge", "throttle", "block"}
    assert data["score"] >= 0.5


def test_nping_port_scan_without_flag(client):
    data = _score(
        client,
        network_signals={"distinct_ports": 150, "port_scan_score": 0.9},
    )
    assert "nping_attack" in data["reasons"], data
    assert data["action"] in {"challenge", "throttle", "block"}


def test_attack_signals_do_not_break_normal_request(client):
    data = _score(client)
    assert data["action"] == "allow", data
    assert "dos_flood" not in data["reasons"]
    assert "cc_attack" not in data["reasons"]
    assert "nping_attack" not in data["reasons"]


def test_attack_fields_are_strictly_validated(client):
    bad = make_payload(network_signals={"icmp_pps": -1})
    response = client.post("/v1/risk/score", json=bad)
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "INVALID_REQUEST"

    unknown = make_payload(aggregate_signals={"not_a_signal": 1})
    response = client.post("/v1/risk/score", json=unknown)
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "INVALID_REQUEST"

    out_of_range = make_payload(aggregate_signals={"path_concentration": 1.5})
    response = client.post("/v1/risk/score", json=out_of_range)
    assert response.status_code == 400, response.text

