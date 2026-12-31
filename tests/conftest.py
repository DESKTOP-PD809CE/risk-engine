"""pytest 夹具。

注意：本环境对系统临时目录有沙箱限制，测试数据统一放在项目内 tests/_tmp/
（已加入 .gitignore），每个测试独立目录并在结束后清理。
"""

from __future__ import annotations

import os
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TMP_ROOT = ROOT / "tests" / "_tmp"
TMP_ROOT.mkdir(parents=True, exist_ok=True)
# 避免导入 app.main 时模块级全局 app 在项目 data/ 下创建数据库。
os.environ.setdefault("DATA_DIR", str(TMP_ROOT / "_global_data"))
os.environ.setdefault("REDIS_URL", "")
os.environ.pop("ADMIN_TOKEN", None)

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from tests.utils import login_admin, make_hf_payload, make_payload  # noqa: E402,F401


@pytest.fixture()
def tmp_workspace() -> Iterator[Path]:
    path = TMP_ROOT / f"case-{uuid.uuid4().hex[:12]}"
    path.mkdir(parents=True, exist_ok=True)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture()
def settings_factory(tmp_workspace: Path) -> Callable[..., Settings]:
    counter = {"n": 0}

    def factory(**overrides: Any) -> Settings:
        counter["n"] += 1
        n = counter["n"]
        data_dir = tmp_workspace / f"data-{n}"
        data_dir.mkdir(parents=True, exist_ok=True)
        policy_path = tmp_workspace / f"policy-{n}.json"
        shutil.copyfile(ROOT / "policies" / "rules.json", policy_path)
        model_dir = tmp_workspace / f"models-{n}"
        model_dir.mkdir(parents=True, exist_ok=True)
        base: dict[str, Any] = dict(
            base_dir=ROOT,
            app_env="test",
            data_dir=data_dir,
            db_path=data_dir / "risk_engine.db",
            evidence_dir=data_dir / "evidence",
            policy_path=policy_path,
            model_dir=model_dir,
            admin_token="test-admin-token",
            admin_bind="127.0.0.1",
            admin_name="admin",
            hash_salt="test-salt",
            redis_url="",
            log_level="INFO",
        )
        base.update(overrides)
        return Settings(**base)

    return factory


@pytest.fixture()
def make_app(settings_factory: Callable[..., Settings]) -> Iterator[Callable[..., tuple[Any, Settings]]]:
    created: list[Any] = []

    def factory(**overrides: Any) -> tuple[Any, Settings]:
        settings = settings_factory(**overrides)
        app = create_app(settings)
        created.append(app)
        return app, settings

    yield factory
    for app in created:
        try:
            app.state.ctx.close()
        except Exception:
            pass


@pytest.fixture()
def app_and_settings(make_app: Callable[..., tuple[Any, Settings]]) -> tuple[Any, Settings]:
    return make_app()


@pytest.fixture()
def app(app_and_settings: tuple[Any, Settings]) -> Any:
    return app_and_settings[0]


@pytest.fixture()
def settings(app_and_settings: tuple[Any, Settings]) -> Settings:
    return app_and_settings[1]


@pytest.fixture()
def client(app: Any) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def admin_client(client: TestClient) -> TestClient:
    login_admin(client)
    return client
