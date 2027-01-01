"""紧急关停的主机层编排：把全部 Caddy 站点（80/443）切到维护页。

Risk Engine 自身的业务拦截见 maintenance.py；本模块由管理端的紧急关停接口调用，
通过本机 Caddy Admin API（默认 127.0.0.1:2019，无公网暴露）下发临时配置：

- 对所有已配置的业务域名：任意路径 302 -> https://<host>/maintenance；
- /maintenance 由 Caddy 直接返回 503 维护页（带 30 秒自动刷新），不依赖上游业务进程；
- 恢复时优先 `sudo -n systemctl reload caddy`，从 /etc/caddy/Caddyfile 还原；
  若 reload 失败则回退到应急前保存的配置备份；
- 只改 Caddy 管理的 80/443 站点；SMTP(25)、RDP(3389)、SSH、8444 等不在本模块范围。

默认关闭（HOST_EMERGENCY_ENABLED=false），测试/本地环境不会触发宿主操作。
"""
from __future__ import annotations

import copy
import json
import logging
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .maintenance import _DEFAULT_MESSAGE, maintenance_page_html

logger = logging.getLogger("risk.host_emergency")

DEFAULT_HOSTS = (
    "lamio.site,www.lamio.site,opanda.tech,www.opanda.tech,notes.lamio.site"
)
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
BACKUP_NAME = "caddy-maintenance-backup.json"


def _flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def host_emergency_enabled() -> bool:
    return _flag("HOST_EMERGENCY_ENABLED", False)


def caddy_admin_base() -> str:
    raw = (os.getenv("HOST_EMERGENCY_CADDY_ADMIN") or "http://127.0.0.1:2019").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    # 只允许本机 Caddy Admin API，避免被配置成向外部地址下发配置。
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("HOST_EMERGENCY_CADDY_ADMIN 必须是本机 http 地址")
    return raw


def caddy_hosts() -> list[str]:
    raw = (os.getenv("HOST_EMERGENCY_CADDY_HOSTS") or DEFAULT_HOSTS).strip()
    hosts = [h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()]
    if not hosts:
        raise ValueError("HOST_EMERGENCY_CADDY_HOSTS 为空")
    for host in hosts:
        if not HOST_RE.match(host) or len(host) > 253:
            raise ValueError(f"非法域名: {host!r}")
    # 去重保序
    return list(dict.fromkeys(hosts))


def _http_json(method: str, path: str, payload: Any | None = None, timeout: float = 6.0) -> Any:
    url = caddy_admin_base() + path
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    if not raw.strip():
        return None
    return json.loads(raw.decode("utf-8"))


def _get_caddy_config() -> dict[str, Any]:
    cfg = _http_json("GET", "/config/")
    if not isinstance(cfg, dict) or not isinstance(cfg.get("apps"), dict):
        raise ValueError("Caddy Admin API 返回的配置不合法")
    return cfg


def _post_caddy_config(cfg: dict[str, Any]) -> None:
    _http_json("POST", "/load", cfg, timeout=10.0)


def _maintenance_page(message: str) -> str:
    return maintenance_page_html(
        {"enabled": True, "message": message or _DEFAULT_MESSAGE},
        footer="观澜 · 站点维护窗口",
    )


def build_maintenance_route(hosts: list[str], page_html: str) -> list[dict[str, Any]]:
    """返回插到 HTTPS server 最前面的两条路由：维护页与全路径 302。"""
    return [
        {
            "match": [{"host": hosts, "path": ["/maintenance"]}],
            "handle": [
                {
                    "handler": "static_response",
                    "status_code": 503,
                    "body": page_html,
                    "headers": {
                        "Content-Type": ["text/html; charset=utf-8"],
                        "Cache-Control": ["no-store"],
                        "Retry-After": ["60"],
                    },
                }
            ],
            "terminal": True,
        },
        {
            "match": [{"host": hosts}],
            "handle": [
                {
                    "handler": "static_response",
                    "status_code": 302,
                    "headers": {
                        "Location": ["https://{http.request.host}/maintenance"],
                        "Cache-Control": ["no-store"],
                    },
                }
            ],
            "terminal": True,
        },
    ]


def build_maintenance_config(original: dict[str, Any], hosts: list[str], page_html: str) -> dict[str, Any]:
    """复制一份 Caddy 配置，在所有 HTTPS server 的路由最前面插入维护路由。"""
    cfg = copy.deepcopy(original)
    servers = ((cfg.get("apps") or {}).get("http") or {}).get("servers")
    if not isinstance(servers, dict) or not servers:
        raise ValueError("Caddy 配置中没有 http.servers")
    changed = 0
    routes_to_add = build_maintenance_route(hosts, page_html)
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        listens = server.get("listen") or []
        if not any(str(item).endswith(":443") for item in listens):
            continue
        routes = server.get("routes")
        if not isinstance(routes, list):
            routes = []
            server["routes"] = routes
        # 备份来自“应急前”的配置，理论不会重复；仍做一次幂等保护：
        already = any(
            isinstance(r, dict)
            and any(
                isinstance(h, dict) and h.get("handler") == "static_response" and h.get("status_code") == 503
                and isinstance(h.get("body"), str) and "系统维护中" in h.get("body", "")
                for h in (r.get("handle") or [])
            )
            for r in routes
        )
        if not already:
            routes[:0] = copy.deepcopy(routes_to_add)
            changed += 1
    if not changed:
        raise ValueError("没有找到监听 :443 的 Caddy server 或已处于维护配置")
    parsed = urllib.parse.urlsplit(caddy_admin_base())
    # 通过 Admin API /load 会替换整个配置；显式保留本机 admin 监听，避免下发后失联。
    cfg["admin"] = {"listen": parsed.netloc}
    return cfg


def _config_has_maintenance(cfg: dict[str, Any], hosts: list[str]) -> bool:
    servers = ((cfg.get("apps") or {}).get("http") or {}).get("servers") or {}
    hostset = set(hosts)
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        listens = server.get("listen") or []
        if not any(str(item).endswith(":443") for item in listens):
            continue
        for route in server.get("routes") or []:
            if not isinstance(route, dict):
                continue
            match = route.get("match") or []
            matched_hosts = set()
            for m in match:
                if isinstance(m, dict):
                    matched_hosts.update(str(x).lower() for x in (m.get("host") or []))
            if not hostset.issubset(matched_hosts):
                continue
            for handler in route.get("handle") or []:
                if isinstance(handler, dict) and handler.get("handler") == "static_response" and handler.get("status_code") == 503:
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
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("apps"), dict):
            return data
    except Exception:
        logger.warning("读取 Caddy 应急备份失败：%s", path)
    return None


def _caddy_reload() -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["sudo", "-n", "systemctl", "reload", "caddy"],
            capture_output=True, text=True, timeout=20, check=False,
        )
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"
    if proc.returncode == 0:
        return True, "systemctl reload caddy ok"
    detail = (proc.stderr or proc.stdout or "").strip().replace("\n", " ")[:300]
    return False, f"reload caddy exit={proc.returncode}: {detail}"


def apply_host_emergency(data_dir: Path, *, enabled: bool, message: str = "") -> dict[str, Any]:
    """开启/恢复 Caddy 全站维护。返回可观测结果；任何失败都不抛给 HTTP 调用方。"""
    if not host_emergency_enabled():
        return {"enabled": False, "applied": False, "reason": "HOST_EMERGENCY_ENABLED=false"}
    data_dir = Path(data_dir)
    backup_path = data_dir / BACKUP_NAME
    try:
        hosts = caddy_hosts()
        if enabled:
            page = _maintenance_page(message)
            backup = _read_backup(data_dir)
            if backup is not None:
                # 已存在应急前备份：以它为准重建，保证重复开启不会叠加维护路由。
                original = backup
            else:
                original = _get_caddy_config()
                _write_backup(data_dir, original)
            new_cfg = build_maintenance_config(original, hosts, page)
            _post_caddy_config(new_cfg)
            after = _get_caddy_config()
            applied = _config_has_maintenance(after, hosts)
            logger.warning("host_emergency_enable hosts=%s applied=%s", ",".join(hosts), applied)
            return {
                "enabled": True, "applied": bool(applied), "hosts": hosts,
                "method": "caddy_admin", "backup": str(backup_path),
                "warning": "" if applied else "Caddy 配置已下发但未校验到维护路由",
            }

        # 关闭：先用 Caddyfile 重新加载，确保磁盘配置是最终真理；失败再回退备份。
        reloaded, reload_detail = _caddy_reload()
        used_fallback = False
        if reloaded:
            time.sleep(0.8)
            try:
                after = _get_caddy_config()
                still = _config_has_maintenance(after, hosts)
                if still:
                    reloaded = False
                    reload_detail = "reload 后仍检测到维护路由"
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
                    after = _get_caddy_config()
                    still = _config_has_maintenance(after, hosts)
                    reloaded = not still
                    if reloaded:
                        reload_detail = "Caddy Admin 回退配置成功"
                except Exception as exc:  # noqa: BLE001
                    reload_detail = f"回退后读取配置失败: {exc}"
        if reloaded:
            try:
                backup_path.unlink(missing_ok=True)
            except OSError:
                pass
        logger.warning(
            "host_emergency_disable applied=%s fallback=%s detail=%s",
            reloaded, used_fallback, reload_detail,
        )
        return {
            "enabled": False, "applied": bool(reloaded), "hosts": hosts,
            "method": "caddyfile_reload" if not used_fallback else "admin_backup_restore",
            "fallback": used_fallback,
            "warning": "" if reloaded else reload_detail,
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("host_emergency_failed enabled=%s", enabled)
        return {
            "enabled": bool(enabled), "applied": False,
            "error": f"{type(exc).__name__}: {str(exc)[:300]}",
        }
