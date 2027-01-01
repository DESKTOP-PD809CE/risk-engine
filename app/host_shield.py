"""坚盾守护模式的主机层边缘规则（Caddy Admin API）。

开启时（HOST_SHIELD_ENABLED=true 且不处于紧急关停）：
- 所有 Caddy 站点的 HTTP 80：308 强制跳转到 https://<host><uri>；
- HTTPS：HSTS（max-age=63072000; includeSubDomains; preload）；
- 拒绝脚本/扫描器/空 UA（curl、wget、python、go-http、scrapy、headless、selenium、nmap...）；
- 拒绝常见探测路径（.env/.git/wp-admin/../actuator/...）；
- 拒绝账户/许可/管理/签发类 API 路径（含 PClass 与 /api 通用前缀）；
- 全站只读：拒绝 POST/PUT/PATCH/DELETE/TRACE/CONNECT（GET/HEAD 仍可用）；
  → 从边缘层面暂停账户/许可签发、登录爆破与业务写入，不依赖具体签发接口路径。
- 恢复：`sudo -n systemctl reload caddy` 重新加载 Caddyfile；失败回退应急前备份。

边界：只覆盖 80/443 的 Caddy 站点；42719 网关管理窗口、8444、SMTP、RDP 不动。
默认关闭（HOST_SHIELD_ENABLED=false），测试/本地不触发宿主操作。
"""
from __future__ import annotations

import copy
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from .host_emergency import (
    _caddy_reload,
    _get_caddy_config,
    _post_caddy_config,
    caddy_admin_base,
    caddy_hosts,
)

logger = logging.getLogger("risk.host_shield")

BACKUP_NAME = "caddy-shield-backup.json"
HSTS_VALUE = "max-age=63072000; includeSubDomains; preload"
UA_RE = r"(?i)(^$|curl|wget|python-requests|python-urllib|go-http-client|scrapy|headless|selenium|playwright|phantomjs|httpclient|libwww-perl|nmap|masscan|nikto|sqlmap|nuclei)"
PROBE_RE = r"(?i)(/\.env|/\.git|wp-admin|wp-login|phpmyadmin|\.\./|%2e%2e|/etc/passwd|union\s+select|/actuator|/console|/shell|/__debug__|/debug/)"
ISSUE_RE = r"(?i)(^/pclass/(api/)?admin|^/pclass/api/(license|licen[cs]e|invite|register|signup|account|issue|activation)|^/api/(admin|license|licen[cs]e|invite|register|signup|account|issue|activation))"


def host_shield_enabled() -> bool:
    raw = os.getenv("HOST_SHIELD_ENABLED", "false").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _json_text(text: str, status: int = 403, *, headers: dict[str, list[str]] | None = None) -> dict[str, Any]:
    h = {"Content-Type": ["text/plain; charset=utf-8"], "Cache-Control": ["no-store"]}
    if headers:
        h.update(headers)
    return {
        "handle": [{"handler": "static_response", "status_code": status, "body": text, "headers": h}],
        "terminal": True,
    }


def _block_route(match: dict[str, Any], text: str) -> dict[str, Any]:
    route = _json_text(text, 403)
    route["match"] = [match]
    return route


def build_shield_routes(hosts: list[str], message: str = "") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """返回 (HTTPS 前置路由, HTTP 前置路由)。"""
    hsts = {
        "match": [{"host": hosts}],
        "handle": [
            {
                "handler": "headers",
                "response": {
                    "set": {
                        "Strict-Transport-Security": [HSTS_VALUE],
                        "X-Content-Type-Options": ["nosniff"],
                        "Referrer-Policy": ["no-referrer"],
                    }
                },
            }
        ],
    }
    ua_block = _block_route(
        {"host": hosts, "header_regexp": {"User-Agent": {"name": "shield_ua", "pattern": UA_RE}}},
        "SHIELD_MODE: automated/scanner user-agent rejected. 坚盾守护模式：已拒绝可疑自动化流量。",
    )
    probe_block = _block_route(
        {"host": hosts, "path_regexp": {"name": "shield_probe", "pattern": PROBE_RE}},
        "SHIELD_MODE: probe path rejected. 坚盾守护模式：已拒绝探测/攻击路径。",
    )
    issue_block = _block_route(
        {"host": hosts, "path_regexp": {"name": "shield_issue", "pattern": ISSUE_RE}},
        "SHIELD_MODE: account/license/admin issuance is frozen. 坚盾守护模式：已暂停账户/许可签发与管理接口。",
    )
    readonly_text = (
        "SHIELD_MODE: read-only protection active. 坚盾守护模式：业务站点只读，"
        "已暂停账户/许可签发、登录及数据写入（POST/PUT/PATCH/DELETE）。"
    )
    readonly_block = _block_route(
        {"host": hosts, "method": ["POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"]},
        readonly_text,
    )
    https_routes = [hsts, ua_block, probe_block, issue_block, readonly_block]
    http_redirect = {
        "match": [{"host": hosts}],
        "handle": [
            {
                "handler": "static_response",
                "status_code": 308,
                "headers": {
                    "Location": ["https://{http.request.host}{http.request.uri}"],
                    "Cache-Control": ["no-store"],
                },
            }
        ],
        "terminal": True,
    }
    return https_routes, [http_redirect]


def build_shield_config(original: dict[str, Any], hosts: list[str]) -> dict[str, Any]:
    cfg = copy.deepcopy(original)
    servers = ((cfg.get("apps") or {}).get("http") or {}).get("servers")
    if not isinstance(servers, dict) or not servers:
        raise ValueError("Caddy 配置中没有 http.servers")
    https_routes, http_routes = build_shield_routes(hosts)
    changed = 0
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        listens = server.get("listen") or []
        routes = server.get("routes")
        if not isinstance(routes, list):
            routes = []
            server["routes"] = routes
        if any(str(item).endswith(":443") for item in listens):
            routes[:0] = copy.deepcopy(https_routes)
            changed += 1
        elif any(str(item).endswith(":80") for item in listens):
            routes[:0] = copy.deepcopy(http_routes)
            changed += 1
    if not changed:
        raise ValueError("没有找到 :443/:80 的 Caddy server")
    cfg["admin"] = {"listen": caddy_admin_base().split("://", 1)[-1]}
    return cfg


def _has_shield(cfg: dict[str, Any], hosts: list[str]) -> bool:
    servers = ((cfg.get("apps") or {}).get("http") or {}).get("servers") or {}
    hostset = set(hosts)
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        for route in server.get("routes") or []:
            if not isinstance(route, dict):
                continue
            match = route.get("match") or []
            matched = set()
            for m in match:
                if isinstance(m, dict):
                    matched.update(str(x).lower() for x in (m.get("host") or []))
            if not hostset.issubset(matched):
                continue
            for handler in route.get("handle") or []:
                if isinstance(handler, dict) and handler.get("handler") == "static_response":
                    if "SHIELD_MODE" in str(handler.get("body", "")):
                        return True
    return False


def _write_backup(data_dir: Path, cfg: dict[str, Any]) -> Path:
    path = Path(data_dir) / BACKUP_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return path


def _read_backup(data_dir: Path) -> dict[str, Any] | None:
    path = Path(data_dir) / BACKUP_NAME
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("apps"), dict):
                return data
    except Exception:
        logger.warning("读取 Caddy 坚盾备份失败")
    return None


def apply_host_shield(data_dir: Path, *, enabled: bool, message: str = "", emergency_active: bool = False) -> dict[str, Any]:
    if not host_shield_enabled():
        return {"enabled": False, "applied": False, "reason": "HOST_SHIELD_ENABLED=false"}
    if emergency_active:
        return {"enabled": bool(enabled), "applied": False, "skipped": "maintenance_active"}
    data_dir = Path(data_dir)
    backup_path = data_dir / BACKUP_NAME
    try:
        hosts = caddy_hosts()
        if enabled:
            backup = _read_backup(data_dir)
            if backup is not None:
                original = backup
            else:
                original = _get_caddy_config()
                _write_backup(data_dir, original)
            new_cfg = build_shield_config(original, hosts)
            _post_caddy_config(new_cfg)
            after = _get_caddy_config()
            applied = _has_shield(after, hosts)
            logger.warning("host_shield_enable hosts=%s applied=%s", ",".join(hosts), applied)
            return {
                "enabled": True, "applied": bool(applied), "hosts": hosts,
                "method": "caddy_admin", "backup": str(backup_path),
                "warning": "" if applied else "Caddy 坚盾配置下发后未校验到规则",
            }
        reloaded, reload_detail = _caddy_reload()
        used_fallback = False
        if reloaded:
            time.sleep(0.8)
            try:
                after = _get_caddy_config()
                if _has_shield(after, hosts):
                    reloaded = False
                    reload_detail = "reload 后仍检测到坚盾规则"
            except Exception as exc:  # noqa: BLE001
                reloaded = False
                reload_detail = f"reload 后读取配置失败: {exc}"
        if not reloaded:
            backup = _read_backup(data_dir)
            if backup is not None:
                _post_caddy_config(backup)
                used_fallback = True
                time.sleep(0.3)
                try:
                    reloaded = not _has_shield(_get_caddy_config(), hosts)
                    if reloaded:
                        reload_detail = "Caddy Admin 回退坚盾配置成功"
                except Exception as exc:  # noqa: BLE001
                    reload_detail = f"回退后读取配置失败: {exc}"
        if reloaded:
            try:
                backup_path.unlink(missing_ok=True)
            except OSError:
                pass
        logger.warning("host_shield_disable applied=%s fallback=%s detail=%s", reloaded, used_fallback, reload_detail)
        return {
            "enabled": False, "applied": bool(reloaded), "hosts": hosts,
            "method": "caddyfile_reload" if not used_fallback else "admin_backup_restore",
            "fallback": used_fallback,
            "warning": "" if reloaded else reload_detail,
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("host_shield_failed enabled=%s", enabled)
        return {"enabled": bool(enabled), "applied": False, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
