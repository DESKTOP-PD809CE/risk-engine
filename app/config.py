"""应用配置。

所有配置来自环境变量（可选从项目根目录 .env 加载，不覆盖已有环境变量）。
不引入额外依赖，使用 dataclass + 显式解析，便于测试注入。
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent


class ConfigError(ValueError):
    """启动配置错误（仅写入日志，不返回给客户端）。"""


def load_dotenv(path: Path | None = None) -> None:
    """轻量 .env 加载：KEY=VALUE、支持 export 前缀与引号、忽略注释。

    已存在的环境变量优先，不被 .env 覆盖。
    """
    env_path = path or (BASE_DIR / ".env")
    if not env_path.is_file():
        return
    try:
        # utf-8-sig：兼容 Windows 记事本/PowerShell 写入的 UTF-8 BOM
        lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        if not key or not key.replace("_", "").isalnum():
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key not in os.environ:
            os.environ[key] = value


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip()


def _env_int(name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"环境变量 {name} 必须是整数。") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"环境变量 {name} 不能小于 {minimum}。")
    if maximum is not None and value > maximum:
        raise ConfigError(f"环境变量 {name} 不能大于 {maximum}。")
    return value


def _env_float(name: str, default: float, *, minimum: float | None = None, maximum: float | None = None) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"环境变量 {name} 必须是数字。") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"环境变量 {name} 不能小于 {minimum}。")
    if maximum is not None and value > maximum:
        raise ConfigError(f"环境变量 {name} 不能大于 {maximum}。")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on", "y"}:
        return True
    if value in {"0", "false", "no", "off", "n"}:
        return False
    raise ConfigError(f"环境变量 {name} 必须是 true/false。")
    # pragma: no cover


def _env_path(name: str, default: Path, base_dir: Path) -> Path:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    path = Path(raw.strip()).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve()


def _is_loopback_bind(bind: str) -> bool:
    value = (bind or "").strip().lower()
    if value in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class Settings:
    """运行配置。测试中可直接构造，不依赖环境变量。"""

    base_dir: Path = BASE_DIR
    app_name: str = "anti-bot-risk-engine"
    service_version: str = "1.0.0"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8080
    enable_docs: bool = False

    # ---- 管理后台 ----
    # ADMIN_BIND=127.0.0.1 时管理面仅允许回环访问；设为 0.0.0.0/其他地址时
    # 才允许远程管理（且必须已配置 ADMIN_TOKEN）。实际监听地址仍由 HOST 决定。
    admin_bind: str = "127.0.0.1"
    admin_token: str | None = None
    admin_name: str = "admin"
    admin_session_ttl_seconds: int = 8 * 3600
    admin_cookie_secure: bool = False
    admin_login_rate_limit: int = 10
    admin_login_rate_window_seconds: int = 300

    # ---- 存储与路径 ----
    data_dir: Path = BASE_DIR / "data"
    db_path: Path = BASE_DIR / "data" / "risk_engine.db"
    evidence_dir: Path = BASE_DIR / "data" / "evidence"
    policy_path: Path = BASE_DIR / "policies" / "rules.json"
    model_dir: Path = BASE_DIR / "models"
    hash_salt: str = "risk-engine-local-salt"

    # ---- Redis / 会话窗口 ----
    redis_url: str = ""
    redis_socket_timeout_seconds: float = 0.25
    redis_connect_timeout_seconds: float = 0.25
    redis_retry_interval_seconds: float = 5.0
    redis_key_prefix: str = "risk"
    session_ttl_seconds: int = 1800
    session_max_entries: int = 20
    memory_max_sessions: int = 10000
    memory_max_rate_buckets: int = 50000

    # ---- 请求体 / 附件限制 ----
    max_body_bytes: int = 256 * 1024
    max_appeal_body_bytes: int = 16 * 1024 * 1024
    max_evidence_files: int = 3
    max_evidence_file_bytes: int = 5 * 1024 * 1024

    # ---- 申诉防滥用 ----
    appeal_rate_limit: int = 5
    appeal_rate_window_seconds: int = 600
    appeal_query_rate_limit: int = 60
    appeal_query_rate_window_seconds: int = 60
    challenge_rate_limit: int = 30
    challenge_rate_window_seconds: int = 60
    challenge_ttl_seconds: int = 300
    appeal_challenge_required: bool = False
    appeal_expected_response_hours: int = 48

    # ---- 人工放行 ----
    manual_release_ttl_seconds: int = 1800

    # ---- 代理 / 客户端 IP ----
    # 仅在受信任反向代理之后才开启：开启后限流按 X-Forwarded-For 首个地址；
    # 管理后台的回环校验始终使用真实 socket 地址，绝不信任转发头。
    trust_proxy_headers: bool = False

    # ---- 日志 ----
    log_level: str = "INFO"

    # 派生字段（不来自环境变量）
    admin_local_only: bool = field(default=True, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "admin_local_only", _is_loopback_bind(self.admin_bind))
        # 防御：admin token 留空字符串等同于未设置
        if self.admin_token is not None and not self.admin_token.strip():
            object.__setattr__(self, "admin_token", None)

    @property
    def effective_redis_url(self) -> str | None:
        value = (self.redis_url or "").strip()
        return value or None

    @classmethod
    def from_env(cls, *, env_file: Path | None = None, load_env: bool = True) -> "Settings":
        """从环境变量构建配置；默认读取项目根目录 .env。"""
        if load_env:
            load_dotenv(env_file)
        base = BASE_DIR
        data_dir = _env_path("DATA_DIR", base / "data", base)
        db_raw = _env_str("DB_PATH", "")
        evidence_raw = _env_str("EVIDENCE_DIR", "")
        db_path = Path(db_raw).expanduser() if db_raw else data_dir / "risk_engine.db"
        if not db_path.is_absolute():
            db_path = (base / db_path).resolve()
        evidence_dir = Path(evidence_raw).expanduser() if evidence_raw else data_dir / "evidence"
        if not evidence_dir.is_absolute():
            evidence_dir = (base / evidence_dir).resolve()
        settings = cls(
            base_dir=base,
            app_name=_env_str("APP_NAME", "anti-bot-risk-engine"),
            service_version=_env_str("SERVICE_VERSION", "1.0.0"),
            app_env=_env_str("APP_ENV", "development"),
            host=_env_str("HOST", "127.0.0.1"),
            port=_env_int("PORT", 8080, minimum=1, maximum=65535),
            enable_docs=_env_bool("ENABLE_DOCS", False),
            admin_bind=_env_str("ADMIN_BIND", "127.0.0.1"),
            admin_token=(os.environ.get("ADMIN_TOKEN") or "").strip() or None,
            admin_name=_env_str("ADMIN_NAME", "admin"),
            admin_session_ttl_seconds=_env_int("ADMIN_SESSION_TTL_SECONDS", 8 * 3600, minimum=60, maximum=7 * 86400),
            admin_cookie_secure=_env_bool("ADMIN_COOKIE_SECURE", False),
            admin_login_rate_limit=_env_int("ADMIN_LOGIN_RATE_LIMIT", 10, minimum=1, maximum=1000),
            admin_login_rate_window_seconds=_env_int("ADMIN_LOGIN_RATE_WINDOW_SECONDS", 300, minimum=10, maximum=86400),
            data_dir=data_dir,
            db_path=db_path,
            evidence_dir=evidence_dir,
            policy_path=_env_path("POLICY_PATH", base / "policies" / "rules.json", base),
            model_dir=_env_path("MODEL_DIR", base / "models", base),
            hash_salt=_env_str("HASH_SALT", "risk-engine-local-salt"),
            redis_url=_env_str("REDIS_URL", ""),
            redis_socket_timeout_seconds=_env_float("REDIS_SOCKET_TIMEOUT_SECONDS", 0.25, minimum=0.02, maximum=5.0),
            redis_connect_timeout_seconds=_env_float("REDIS_CONNECT_TIMEOUT_SECONDS", 0.25, minimum=0.02, maximum=5.0),
            redis_retry_interval_seconds=_env_float("REDIS_RETRY_INTERVAL_SECONDS", 5.0, minimum=0.1, maximum=300.0),
            redis_key_prefix=_env_str("REDIS_KEY_PREFIX", "risk"),
            session_ttl_seconds=_env_int("SESSION_TTL_SECONDS", 1800, minimum=10, maximum=86400),
            session_max_entries=_env_int("SESSION_MAX_ENTRIES", 20, minimum=1, maximum=200),
            memory_max_sessions=_env_int("MEMORY_MAX_SESSIONS", 10000, minimum=10, maximum=1000000),
            memory_max_rate_buckets=_env_int("MEMORY_MAX_RATE_BUCKETS", 50000, minimum=10, maximum=2000000),
            max_body_bytes=_env_int("MAX_BODY_BYTES", 256 * 1024, minimum=1024, maximum=10 * 1024 * 1024),
            max_appeal_body_bytes=_env_int("MAX_APPEAL_BODY_BYTES", 16 * 1024 * 1024, minimum=1024, maximum=64 * 1024 * 1024),
            max_evidence_files=_env_int("MAX_EVIDENCE_FILES", 3, minimum=1, maximum=10),
            max_evidence_file_bytes=_env_int("MAX_EVIDENCE_FILE_BYTES", 5 * 1024 * 1024, minimum=1024, maximum=32 * 1024 * 1024),
            appeal_rate_limit=_env_int("APPEAL_RATE_LIMIT", 5, minimum=1, maximum=1000),
            appeal_rate_window_seconds=_env_int("APPEAL_RATE_WINDOW_SECONDS", 600, minimum=10, maximum=86400),
            appeal_query_rate_limit=_env_int("APPEAL_QUERY_RATE_LIMIT", 60, minimum=1, maximum=10000),
            appeal_query_rate_window_seconds=_env_int("APPEAL_QUERY_RATE_WINDOW_SECONDS", 60, minimum=10, maximum=86400),
            challenge_rate_limit=_env_int("CHALLENGE_RATE_LIMIT", 30, minimum=1, maximum=10000),
            challenge_rate_window_seconds=_env_int("CHALLENGE_RATE_WINDOW_SECONDS", 60, minimum=10, maximum=86400),
            challenge_ttl_seconds=_env_int("CHALLENGE_TTL_SECONDS", 300, minimum=30, maximum=3600),
            appeal_challenge_required=_env_bool("APPEAL_CHALLENGE_REQUIRED", False),
            appeal_expected_response_hours=_env_int("APPEAL_EXPECTED_RESPONSE_HOURS", 48, minimum=1, maximum=720),
            manual_release_ttl_seconds=_env_int("MANUAL_RELEASE_TTL_SECONDS", 1800, minimum=60, maximum=86400),
            trust_proxy_headers=_env_bool("TRUST_PROXY_HEADERS", False),
            log_level=_env_str("LOG_LEVEL", "INFO").upper(),
        )
        return settings

    def sanitized_summary(self) -> dict[str, Any]:
        """用于日志/启动信息；绝不包含 ADMIN_TOKEN、HASH_SALT 等敏感值。"""
        return {
            "app_env": self.app_env,
            "host": self.host,
            "port": self.port,
            "admin_bind": self.admin_bind,
            "admin_token_configured": bool(self.admin_token),
            "redis_configured": bool(self.redis_url),
            "policy_path": str(self.policy_path),
            "model_dir": str(self.model_dir),
            "data_dir": str(self.data_dir),
            "appeal_challenge_required": self.appeal_challenge_required,
        }


def get_settings() -> Settings:
    """读取环境配置。导入期异常由调用方（main）转换为清晰启动错误。"""
    return Settings.from_env()


def describe_settings_fields() -> list[str]:
    return [f.name for f in fields(Settings) if f.init]


__all__ = ["BASE_DIR", "ConfigError", "Settings", "get_settings", "load_dotenv", "_is_loopback_bind"]
