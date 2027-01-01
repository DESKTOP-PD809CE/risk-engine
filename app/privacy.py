"""隐私与安全辅助函数。

原则：
- 原始 IP / UA / 联系方式不进入日志；
- IP/UA 仅以哈希或脱敏形式持久化；
- 路径做去查询串、去控制字符处理；
- 任何未经校验的值都不直接参与文件路径或 Redis key 拼接。
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets
import unicodedata
from urllib.parse import urlsplit

from .constants import SCENE_RANK

# 自动化 UA 特征（小写匹配）。正常浏览器 UA 不含这些片段。
_AUTOMATION_UA_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bbot\b",
        r"\bspider\b",
        r"\bcrawl(?:er)?\b",
        r"\bscrapy\b",
        r"python-requests",
        r"python-urllib",
        r"\bhttpx\b",
        r"\baiohttp\b",
        r"curl/",
        r"\bwget\b",
        r"headlesschrome",
        r"phantomjs",
        r"selenium",
        r"playwright",
        r"puppeteer",
        r"webdriver",
        r"go-http-client",
        r"okhttp",
        r"java/",
        r"libwww-perl",
        r"node-fetch",
        r"\baxios\b",
        r"postmanruntime",
        r"insomnia",
        r"httpie",
        r"mechanize",
        r"^python/",
    )
)

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def normalize_path(raw: str) -> str:
    """规范化路径：去查询串与 fragment、去首尾空白、限制长度。

    不做 URL 解码（保留 `..`、`%2e` 等特征供规则识别），但会剔除控制字符。
    """
    if not isinstance(raw, str):
        raise ValueError("path must be a string")
    value = raw.strip()
    if not value:
        raise ValueError("path is empty")
    # 去掉 query / fragment，避免把查询参数里的敏感信息写入存储与日志
    if "?" in value:
        value = value.split("?", 1)[0]
    if "#" in value:
        value = value.split("#", 1)[0]
    value = _CONTROL_RE.sub("", value)
    if not value.startswith("/"):
        raise ValueError("path must start with /")
    if len(value) > 512:
        raise ValueError("path too long")
    return value


def is_api_path(path: str) -> bool:
    """是否 API 风格路径（无鼠标交互相对正常）。"""
    low = path.lower()
    return (
        low == "/api"
        or low.startswith("/api/")
        or low == "/graphql"
        or low.startswith("/v1/")
        or low.startswith("/v2/")
    )


def infer_scene(path: str) -> str:
    """按路径推断业务场景；用于失败策略（浏览 fail-open / 登录支付 fail-closed）。"""
    low = path.lower()
    segments = [seg for seg in re.split(r"[/?&=._-]+", low) if seg]

    payment_words = {
        "pay", "payment", "payments", "checkout", "cashier", "withdraw",
        "transfer", "billing", "recharge", "purchase", "refund",
    }
    login_words = {
        "login", "signin", "sign-in", "signup", "register", "auth", "oauth",
        "token", "password", "passwd", "reset", "session", "sso",
    }
    if any(seg in payment_words for seg in segments):
        return "payment"
    if any(seg in login_words for seg in segments):
        return "login"
    return "browse"


def resolve_scene(path: str, declared: str | None) -> str:
    """解析最终场景。

    安全约束：调用方声明的场景不能把敏感路径降级为 browse（否则可绕过
    fail-closed），只能保持或升级；最终取推断场景与声明场景中更严格者。
    """
    inferred = infer_scene(path)
    if not declared:
        return inferred
    rank_inferred = SCENE_RANK.get(inferred, 0)
    rank_declared = SCENE_RANK.get(declared, 0)
    return inferred if rank_inferred >= rank_declared else declared


def hash_ip(ip: str, salt: str = "") -> str:
    """IP 哈希，用于频控 key 与聚合统计；不可逆。"""
    return _sha256(f"ip:{salt}:{ip}")[:24]


def hash_ua(ua: str, salt: str = "") -> str:
    """UA 哈希，用于会话内 UA 一致性判断；不落原始 UA。"""
    return _sha256(f"ua:{salt}:{ua}")[:24]


def mask_ip(ip: str) -> str:
    """IP 脱敏：IPv4 保留前两段，IPv6 保留前两组，其余打码。"""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "*.*.*.*"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        else:
            groups = addr.exploded.split(":")
            return f"{groups[0]}:{groups[1]}:*:*:*:*:*:*"
    octets = str(addr).split(".")
    return f"{octets[0]}.{octets[1]}.*.*"


def mask_email(email: str) -> str:
    """邮箱脱敏：保留前 2 位与域名。"""
    at = email.find("@")
    if at <= 0:
        return mask_contact(email)
    local, domain = email[:at], email[at + 1 :]
    keep = local[:2] if len(local) > 2 else local[:1]
    return f"{keep}***@{domain}"


def mask_contact(contact: str) -> str:
    """联系方式脱敏；用于日志与审计。"""
    value = (contact or "").strip()
    if not value:
        return "***"
    if "@" in value and "." in value.split("@", 1)[1]:
        return mask_email(value)
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 7:
        return f"{digits[:3]}****{digits[-2:]}"
    if len(value) <= 2:
        return value[0] + "***" if value else "***"
    return value[:2] + "***"


def mask_ua_family(ua: str) -> str:
    """将 UA 归类为浏览器家族，仅用于管理端辅助排查，不保存原始 UA。"""
    low = (ua or "").lower()
    if not low.strip():
        return "Unknown"
    if "headlesschrome" in low:
        return "HeadlessChrome"
    if "edg/" in low or "edge/" in low:
        return "Edge"
    if "chrome/" in low or "crios/" in low:
        return "Chrome"
    if "firefox/" in low or "fxios/" in low:
        return "Firefox"
    if "safari/" in low and "chrome/" not in low:
        return "Safari"
    if "micromessenger" in low:
        return "WeChat"
    if "curl/" in low:
        return "curl"
    if "python" in low:
        return "Python"
    if "okhttp" in low:
        return "OkHttp"
    automation_score, _automation_flag = automation_ua_score(ua)
    if automation_score >= 0.7:
        return "Automation"
    return "Other"


def automation_ua_score(ua: str) -> tuple[float, bool]:
    """返回 (自动化信号分, 是否命中自动化 UA 特征)。"""
    value = (ua or "").strip()
    if not value:
        return 0.35, False
    for pattern in _AUTOMATION_UA_PATTERNS:
        if pattern.search(value):
            return 0.9, True
    return 0.0, False


def sanitize_filename(name: str, fallback: str = "evidence") -> str:
    """清理上传文件名，仅用于展示；真实存储名由服务端生成。"""
    raw = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    raw = unicodedata.normalize("NFKC", raw)
    raw = _CONTROL_RE.sub("", raw)
    raw = re.sub(r"[^\w.\- ()\u4e00-\u9fff]", "_", raw).strip(" .")
    if not raw:
        return fallback
    if len(raw) > 100:
        stem, dot, ext = raw.rpartition(".")
        if dot and len(ext) <= 8:
            raw = stem[: 99 - len(ext)] + "." + ext
        else:
            raw = raw[:100]
    return raw


def safe_slug(value: str, max_len: int = 64) -> str:
    """用于文件名/目录片段的严格安全化。"""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", value or "")
    return cleaned[:max_len] or "unknown"


def new_opaque_id(prefix: str, nbytes: int = 12) -> str:
    """生成高熵不可猜测 ID。"""
    return f"{prefix}-{secrets.token_hex(nbytes)}"


def mask_query_dict(data: dict) -> dict:
    """审计/日志中递归脱敏常见敏感字段。"""
    sensitive_keys = {
        "contact", "email", "phone", "token", "password", "ua", "cookie",
        "authorization", "ip", "evidence", "description", "note",
    }
    result: dict = {}
    for key, value in data.items():
        if key in sensitive_keys:
            if isinstance(value, str):
                if key == "contact":
                    result[key] = mask_contact(value)
                elif key in {"description", "note"}:
                    result[key] = (value[:40] + "…") if len(value) > 40 else value
                elif key == "ip":
                    result[key] = mask_ip(value)
                else:
                    result[key] = "***"
            else:
                result[key] = "***"
        elif isinstance(value, dict):
            result[key] = mask_query_dict(value)
        elif isinstance(value, list) and key in {"changed", "scopes"}:
            result[key] = value
        else:
            result[key] = value
    return result


def is_safe_identifier(value: str, max_len: int = 128) -> bool:
    """会话 ID / 指纹等标识符的宽松安全校验。"""
    return bool(value) and len(value) <= max_len and bool(_SAFE_ID_RE.match(value))


def safe_origin_matches(origin: str | None, host: str) -> bool:
    """校验 Origin 是否与当前 Host 同源；用于管理端 Cookie 写操作的额外 CSRF 防护。"""
    if not origin:
        return True
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"}:
        return False
    return (parts.netloc or "").lower() == (host or "").lower()
