"""ONNX 模型加载、热重载、Transformer 候选与回退测试。

未安装 onnx/onnxruntime 时自动跳过；它们是 requirements-dev.txt 中的开发依赖。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.utils import login_admin, make_hf_payload, make_payload

ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = ROOT / "scripts" / "export_onnx.py"


def _export(arch: str, out_dir: Path) -> None:
    pytest.importorskip("onnx")
    pytest.importorskip("onnxruntime")
    proc = subprocess.run(
        [sys.executable, str(EXPORT_SCRIPT), "--arch", arch, "--out-dir", str(out_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, f"export failed: {proc.stdout}\n{proc.stderr}"
    assert (out_dir / f"{arch}.onnx").is_file()


def test_gru_model_hot_reload_and_scoring(settings_factory, make_app):
    """模型目录初始为空 -> rules_only；导出 gru.onnx 后重载 -> loaded 且参与评分。"""
    base_settings = settings_factory()
    model_dir = base_settings.model_dir
    app, settings = make_app(model_dir=model_dir)
    with TestClient(app) as client:
        health = client.get("/healthz").json()
        assert health["model"]["status"] == "rules_only"
        assert health["model"]["loaded"] is False
        assert health["model"]["version"] == "rules-fallback"

        _export("gru", model_dir)
        login_admin(client)
        reload = client.post("/admin/policy/reload")
        assert reload.status_code == 200, reload.text
        body = reload.json()
        assert body["model"]["status"] == "loaded"
        assert body["model"]["name"] == "gru"
        assert body["model"]["version"] == "gru-v1"
        assert body["model_version"] == "gru-v1"

        health_after = client.get("/healthz").json()
        assert health_after["model"]["loaded"] is True
        assert health_after["model"]["mode"] == "model"
        assert health_after["degraded"] is False

        response = client.post("/v1/risk/score", json=make_payload())
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["model_used"] is True
        assert data["model_version"] == "gru-v1"
        assert data["action"] == "allow"
        assert 0.0 < data["score"] < 0.35
        assert data["degraded"] is False

        metrics = client.get("/metrics").text
        assert "risk_model_loaded 1" in metrics
        assert 'risk_model_inference_total 1' in metrics

        # 高频序列下模型分 > 规则分时会抬升最终分（至少仍为 challenge 或更强）
        hf = client.post("/v1/risk/score", json=make_hf_payload(0, ip="203.0.113.88"))
        assert hf.status_code == 200
        assert hf.json()["model_used"] is True


def test_transformer_candidate_used_when_gru_missing(settings_factory, make_app):
    base_settings = settings_factory()
    model_dir = base_settings.model_dir
    _export("transformer", model_dir)
    app, _settings = make_app(model_dir=model_dir)
    with TestClient(app) as client:
        health = client.get("/healthz").json()
        assert health["model"]["status"] == "loaded"
        assert health["model"]["name"] == "transformer"
        assert health["model"]["version"] == "transformer-v1"
        data = client.post("/v1/risk/score", json=make_payload()).json()
        assert data["model_used"] is True
        assert data["model_version"] == "transformer-v1"
        assert data["action"] == "allow"


def test_invalid_model_falls_back_to_rules(settings_factory, make_app, caplog):
    base_settings = settings_factory()
    model_dir = base_settings.model_dir
    model_dir.mkdir(parents=True, exist_ok=True)
    (model_dir / "gru.onnx").write_bytes(b"this is not a valid onnx model")
    app, _settings = make_app(model_dir=model_dir)
    with TestClient(app) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        h = health.json()
        assert h["status"] == "degraded"
        assert h["degraded"] is True
        assert h["model"]["status"] == "degraded"
        assert h["model"]["loaded"] is False
        assert h["model"]["version"] == "rules-fallback"
        assert h["model"]["warning"]
        assert "WARNING" in caplog.text or "加载失败" in caplog.text
        # 不暴露模型绝对路径
        assert str(model_dir) not in health.text
        assert "gru.onnx" not in health.text

        response = client.post("/v1/risk/score", json=make_payload())
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["model_used"] is False
        assert data["model_version"] == "rules-fallback"
        assert data["action"] == "allow"
        assert data["degraded"] is True
        assert "Traceback" not in response.text
        assert str(model_dir) not in response.text


def test_attention_model_loaded_and_ranks_low_freq_above_normal(settings_factory, make_app):
    """随仓库提供的 attention.onnx 应自动加载，并给低慢攻击序列更高分。"""
    pytest.importorskip("onnxruntime")
    from scripts.generate_low_freq_data import generate_dataset

    base_settings = settings_factory()
    model_dir = base_settings.model_dir
    src = ROOT / "models" / "attention.onnx"
    assert src.is_file(), "attention.onnx 缺失；请运行 scripts/train_attention.py"
    (model_dir / "attention.onnx").write_bytes(src.read_bytes())
    app, _settings = make_app(model_dir=model_dir)
    with TestClient(app) as client:
        health = client.get("/healthz").json()
        assert health["model"]["status"] == "loaded", health["model"]
        assert health["model"]["name"] == "attention"
        assert health["model"]["version"] == "attention-v1"

        normal = client.post("/v1/risk/score", json=make_payload())
        assert normal.status_code == 200
        body = normal.json()
        assert body["model_used"] is True
        assert body["model_version"] == "attention-v1"
        assert body["degraded"] is False

        rows = generate_dataset(120, seed=7)
        attacks = [r["seq"] for r in rows if r["label"] == 1][:12]
        normals = [r["seq"] for r in rows if r["label"] == 0][:12]
        manager = app.state.ctx.model_manager
        attack_scores = [manager.predict(seq) for seq in attacks]
        normal_scores = [manager.predict(seq) for seq in normals]
        assert all(s is not None for s in attack_scores + normal_scores)
        assert sum(attack_scores) / len(attack_scores) > sum(normal_scores) / len(normal_scores) + 0.3


def test_inference_error_falls_back_without_failing_request(settings_factory, make_app):
    base_settings = settings_factory()
    model_dir = base_settings.model_dir
    _export("gru", model_dir)
    app, _settings = make_app(model_dir=model_dir)
    with TestClient(app) as client:
        assert client.get("/healthz").json()["model"]["status"] == "loaded"
        manager = app.state.ctx.model_manager
        active = manager._active
        assert active is not None
        original = active["session"]

        class ExplodingSession:
            def run(self, *args, **kwargs):
                raise RuntimeError("secret inference failure /srv/private/model.onnx")

        active["session"] = ExplodingSession()
        try:
            response = client.post("/v1/risk/score", json=make_payload(session_id="s-model-fail"))
        finally:
            active["session"] = original
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["action"] == "allow"
        assert data["model_used"] is False
        assert data["model_version"] == "rules-fallback"
        assert data["degraded"] is True
        assert "secret" not in response.text.lower()
        assert "RuntimeError" not in response.text
        health = client.get("/healthz").json()
        assert health["model"]["status"] == "degraded"
        assert health["model"]["warning"]
        # 指标记录推理失败回退
        metrics = client.get("/metrics").text
        assert "risk_model_fallbacks_total 1" in metrics
