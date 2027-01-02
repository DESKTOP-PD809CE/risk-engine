"""请求/数据校验模型。

隐私设计：
- 风险评分输入只接受行为摘要、统计特征、哈希与代理信号；
- 任何未知字段（如 mouse_trajectory、cookies、raw_events）都会被拒绝（extra=forbid），
  从协议层避免把原始轨迹/Cookie 传入风险引擎。
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .constants import APPEAL_REQUEST_ID_RE
from .privacy import normalize_path

Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
Scene = Literal["browse", "login", "payment"]

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ProxySignals(BaseModel):
    """网关/边缘节点提供的代理特征；没有时可省略。"""

    model_config = ConfigDict(extra="forbid")

    via: bool = False
    forwarded: bool = False
    x_forwarded_for_count: int = Field(default=0, ge=0, le=20)
    proxy_score: float = Field(default=0.0, ge=0.0, le=1.0)
    is_datacenter: bool = False
    is_vpn: bool = False
    is_tor: bool = False
    anonymous: bool = False


class AggregateSignals(BaseModel):
    """边缘/网关聚合的站点级流量特征（DoS / CC 检测用）；没有时可省略。"""

    model_config = ConfigDict(extra="forbid")

    global_qps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="站点总 QPS")
    path_qps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="当前路径 QPS")
    distinct_ips_1m: int = Field(default=0, ge=0, le=10_000_000, description="当前路径近 1 分钟独立 IP 数")
    distinct_sessions_1m: int = Field(default=0, ge=0, le=10_000_000, description="当前路径近 1 分钟独立会话数")
    path_concentration: float = Field(default=0.0, ge=0.0, le=1.0, description="Top 路径流量占比")
    ua_concentration: float = Field(default=0.0, ge=0.0, le=1.0, description="Top UA 占比")
    new_session_ratio: float = Field(default=0.0, ge=0.0, le=1.0, description="新会话占比")
    burst_ratio: float = Field(default=0.0, ge=0.0, le=1000.0, description="相对基线的流量突增倍数")
    avg_interval_ms: float | None = Field(default=None, ge=0.0, le=3_600_000, description="聚合法平均请求间隔")
    requests_per_session_1m: float = Field(default=0.0, ge=0.0, le=1_000_000, description="近 1 分钟每会话请求数")


class NetworkSignals(BaseModel):
    """L3/L4 网络层遥测（NPING / 洪水 / 端口扫描检测用）；由边缘节点提供。"""

    model_config = ConfigDict(extra="forbid")

    icmp_pps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="ICMP 每秒包数")
    udp_pps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="UDP 每秒包数")
    syn_pps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="TCP SYN 每秒包数")
    tcp_pps: float = Field(default=0.0, ge=0.0, le=1_000_000, description="TCP 每秒包数")
    distinct_ports: int = Field(default=0, ge=0, le=65_535, description="窗口内被探测的独立端口数")
    fragment_ratio: float = Field(default=0.0, ge=0.0, le=1.0, description="分片包占比")
    avg_packet_size: int = Field(default=0, ge=0, le=65_535, description="平均包大小（字节）")
    port_scan_score: float = Field(default=0.0, ge=0.0, le=1.0, description="边缘 IDS 端口扫描评分")
    nping_detected: bool = Field(default=False, description="边缘是否命中 NPING/洪泛签名")


class BehaviorSummary(BaseModel):
    """前端行为摘要：只允许统计量，不接受原始轨迹。"""

    model_config = ConfigDict(extra="forbid")

    mouse_points: int = Field(default=0, ge=0, le=200_000, description="鼠标采样点数（摘要计数，非轨迹）")
    avg_speed: float = Field(default=0.0, ge=0.0, le=1000.0, description="平均移动速度 px/ms")
    click_count: int = Field(default=0, ge=0, le=10_000)
    scroll_events: int = Field(default=0, ge=0, le=10_000)
    request_interval_ms: int | None = Field(default=None, ge=0, le=3_600_000)
    path_sequence: list[str] = Field(default_factory=list, max_length=20)

    # 以下为可选扩展统计；均为聚合值，不含原始事件
    total_requests: int | None = Field(default=None, ge=0, le=1_000_000)
    failed_requests: int | None = Field(default=None, ge=0, le=1_000_000)
    error_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    page_dwell_ms: int | None = Field(default=None, ge=0, le=86_400_000)
    keystrokes: int | None = Field(default=None, ge=0, le=1_000_000)
    touch_events: int | None = Field(default=None, ge=0, le=1_000_000)
    webdriver: bool = False
    headless: bool = False

    @field_validator("path_sequence")
    @classmethod
    def _validate_sequence(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("path_sequence 必须为字符串数组")
            try:
                path = normalize_path(item)
            except ValueError as exc:
                raise ValueError("path_sequence 中存在非法路径") from exc
            if len(path) > 256:
                raise ValueError("path_sequence 单个路径过长")
            cleaned.append(path)
        return cleaned

    @model_validator(mode="after")
    def _check_failed_total(self) -> "BehaviorSummary":
        if (
            self.total_requests is not None
            and self.failed_requests is not None
            and self.failed_requests > self.total_requests
        ):
            raise ValueError("failed_requests 不能大于 total_requests")
        return self


class RiskScoreInput(BaseModel):
    """POST /v1/risk/score 输入。"""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1, max_length=128)
    ip: str = Field(min_length=2, max_length=45)
    ua: str = Field(default="", max_length=1024)
    method: Method
    path: str = Field(min_length=1, max_length=512)
    timestamp: int = Field(description="Unix 时间戳（秒；兼容毫秒）")
    fingerprint_hash: str = Field(min_length=1, max_length=128)
    behavior_summary: BehaviorSummary
    scene: Scene | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    proxy_signals: ProxySignals = Field(default_factory=ProxySignals)
    aggregate_signals: AggregateSignals = Field(default_factory=AggregateSignals)
    network_signals: NetworkSignals = Field(default_factory=NetworkSignals)

    @field_validator("session_id")
    @classmethod
    def _validate_session(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
            raise ValueError("session_id 含非法字符")
        return value

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        try:
            addr = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("ip 不是合法的 IPv4/IPv6 地址") from exc
        if addr.is_unspecified:
            raise ValueError("ip 不能为未指定地址")
        return str(addr)

    @field_validator("ua")
    @classmethod
    def _validate_ua(cls, value: str) -> str:
        if _CONTROL_RE.search(value) or "\r" in value or "\n" in value:
            raise ValueError("ua 含控制字符")
        return value.strip()

    @field_validator("method", mode="before")
    @classmethod
    def _upper_method(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return normalize_path(value)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _validate_timestamp(cls, value: Any) -> int:
        if isinstance(value, bool):
            raise ValueError("timestamp 必须为数字")
        try:
            ts = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("timestamp 必须为 Unix 时间戳") from exc
        if ts > 1e12:  # 毫秒时间戳自动转换
            ts = ts / 1000.0
        if not (946684800 <= ts <= 4102444800):  # 2000-01-01 ~ 2100-01-01
            raise ValueError("timestamp 超出合理范围")
        return int(ts)

    @field_validator("fingerprint_hash")
    @classmethod
    def _validate_fp(cls, value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
            raise ValueError("fingerprint_hash 含非法字符")
        return value

    @model_validator(mode="after")
    def _validate_failed_total(self) -> "RiskScoreInput":
        if (
            self.behavior_summary.total_requests is not None
            and self.behavior_summary.failed_requests is not None
            and self.behavior_summary.failed_requests > self.behavior_summary.total_requests
        ):
            raise ValueError("failed_requests 不能大于 total_requests")
        return self


# ---------------------------------------------------------------------------
# 申诉输入
# ---------------------------------------------------------------------------


class AppealPayload(BaseModel):
    """申诉表单字段（JSON 与 multipart 共用）。"""

    model_config = ConfigDict(extra="ignore")

    request_id: str = Field(min_length=4, max_length=80)
    contact: str = Field(min_length=3, max_length=128)
    description: str = Field(min_length=5, max_length=2000)
    website: str = Field(default="", max_length=256)  # 蜜罐字段，正常用户留空
    challenge_id: str | None = Field(default=None, max_length=64)
    challenge_answer: str | int | None = None

    @field_validator("request_id")
    @classmethod
    def _validate_request_id(cls, value: str) -> str:
        value = value.strip()
        if not APPEAL_REQUEST_ID_RE.fullmatch(value):
            raise ValueError("request_id 格式不正确")
        return value

    @field_validator("contact")
    @classmethod
    def _validate_contact(cls, value: str) -> str:
        value = value.strip()
        if _CONTROL_RE.search(value) or "\r" in value or "\n" in value:
            raise ValueError("contact 含控制字符")
        if len(value) < 3:
            raise ValueError("contact 过短")
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
        if _CONTROL_RE.search(value):
            raise ValueError("description 含控制字符")
        if len(value) < 5:
            raise ValueError("description 过短")
        if len(value) > 2000:
            raise ValueError("description 过长")
        return value

    @field_validator("challenge_answer", mode="before")
    @classmethod
    def _coerce_answer(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text[:16] or None


class AdminLoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=256)


class EmergencyInput(BaseModel):
    """紧急关停/恢复输入。"""

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    message: str | None = Field(default=None, max_length=300)


class ShieldInput(BaseModel):
    """坚盾守护模式开关输入。"""

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    message: str | None = Field(default=None, max_length=300)


class EdrPortActionInput(BaseModel):
    """EDR 端口开启/关闭输入（只允许预置可控服务）。"""

    model_config = ConfigDict(extra="forbid")

    unit: str = Field(min_length=1, max_length=100)
    action: str = Field(pattern=r"^(start|stop)$")


class EdrFileScanInput(BaseModel):
    """EDR 只读文件扫描输入；paths 为空则扫描默认允许目录。"""

    model_config = ConfigDict(extra="forbid")

    paths: list[str] | None = Field(default=None, max_length=5)
    max_files: int = Field(default=300, ge=1, le=2000)


class ReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # 标准字段为 action；同时兼容 decision / result（不同网关/脚本的常见命名）。
    action: str | None = Field(default=None, max_length=32)
    decision: str | None = Field(default=None, max_length=32)
    result: str | None = Field(default=None, max_length=32)
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("note")
    @classmethod
    def _validate_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.replace("\r\n", "\n").replace("\r", "\n").strip()
        if _CONTROL_RE.search(text):
            raise ValueError("note 含控制字符")
        return text[:1000]


class ManualReleaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str | None = Field(default=None, max_length=300)
    ttl_seconds: int | None = Field(default=None, ge=60, le=86_400)
    # 兼容简写 ttl（与 ttl_seconds 等价）
    ttl: int | None = Field(default=None, ge=60, le=86_400)

    @field_validator("note")
    @classmethod
    def _validate_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.replace("\r\n", "\n").replace("\r", "\n").strip()
        if _CONTROL_RE.search(text):
            raise ValueError("note 含控制字符")
        return text[:300]


class PolicyUpdateInput(BaseModel):
    """PUT /admin/api/policy 局部更新请求。

    仅允许更新阈值、动作 TTL、失败策略与权重；模型文件、模型路径等不能通过
    HTTP 修改，避免被利用加载任意文件，模型变更走策略文件 + reload。
    """

    model_config = ConfigDict(extra="forbid")

    thresholds: dict[str, float] | None = None
    action_ttl_seconds: dict[str, int] | None = None
    fail_mode: dict[str, str] | None = None
    weights: dict[str, float] | None = None
    version: str | None = Field(default=None, max_length=64)
    note: str | None = Field(default=None, max_length=300)

    @field_validator("weights")
    @classmethod
    def _validate_weight_keys(cls, value: dict[str, float] | None) -> dict[str, float] | None:
        if value is None:
            return value
        allowed = {
            "ip_frequency", "ua_frequency", "request_interval", "behavior_anomaly",
            "path_sequence", "fingerprint_consistency", "failure_rate",
            "proxy_signals", "automation",
        }
        unknown = set(value) - allowed
        if unknown:
            raise ValueError("包含未知权重项")
        return value
