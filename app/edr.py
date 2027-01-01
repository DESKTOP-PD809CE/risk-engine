"""轻量只读 EDR 主机视图：防火墙、端口、内存/行为、薄弱设置、AC 特征扫描。

边界（重要）：
- 当前服务以 xiaoxiao 用户运行，仅使用已授权的 sudo 命令（ps/ss/ufw/journalctl/systemctl）
  与可读的 /proc、/etc 配置，故这是**只读的 EDR-lite**，不是内核级 EDR；
- 不读取其他进程内存、不做 eBPF/ptrace/文件完整性驱动、不修改防火墙/端口；
- 深度主机监控需 root 侧 lamio-shield-agent（systemd + Unix Socket），见 docs/EDR.md。
"""
from __future__ import annotations

import collections
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("risk.edr")

_SAMPLE_INTERVAL = 15.0
_SAMPLE_KEEP = 120


def _run(cmd: list[str], timeout: float = 6.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:  # noqa: BLE001
        return 126, "", f"{type(exc).__name__}: {exc}"


def _read_text(path: str | Path, limit: int = 262144) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _meminfo() -> dict[str, Any]:
    vals: dict[str, int] = {}
    for line in _read_text("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                vals[parts[0][:-1]] = int(parts[1])
            except ValueError:
                pass
    total = int(vals.get("MemTotal", 0)) * 1024
    available = int(vals.get("MemAvailable", vals.get("MemFree", 0))) * 1024
    swap_total = int(vals.get("SwapTotal", 0)) * 1024
    swap_free = int(vals.get("SwapFree", 0)) * 1024
    used = max(0, total - available)
    return {
        "total_bytes": total,
        "available_bytes": available,
        "used_bytes": used,
        "used_percent": round(used / total * 100, 1) if total else None,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": max(0, swap_total - swap_free),
    }


def _uptime_seconds() -> float | None:
    try:
        return float(_read_text("/proc/uptime").split()[0])
    except Exception:
        return None


def _failed_ssh_summary() -> dict[str, Any]:
    rc, out, _err = _run(
        ["sudo", "-n", "journalctl", "-u", "ssh", "--since", "24 hours ago", "--no-pager", "-o", "short-iso"],
        timeout=10,
    )
    if rc != 0:
        return {"available": False, "window_hours": 24, "failed_password": 0, "invalid_user": 0, "unique_sources": 0, "recent": []}
    failed = invalid = 0
    sources: set[str] = set()
    recent: list[str] = []
    for line in out.splitlines():
        is_failed = ("Failed password" in line or "authentication failure" in line)
        is_invalid = "Invalid user" in line
        if is_failed or is_invalid:
            m = re.search(r"from\s+([0-9a-fA-F:.]+)", line)
            if m:
                sources.add(m.group(1))
        if is_failed:
            failed += 1
            recent.append(line[-220:])
        if is_invalid:
            invalid += 1
    return {
        "available": True,
        "window_hours": 24,
        "failed_password": failed,
        "invalid_user": invalid,
        "unique_sources": len(sources),
        "recent": recent[-5:],
    }


class EdrService:
    def __init__(self, settings: Any, signature_scanner: Any = None) -> None:
        self.settings = settings
        self.scanner = signature_scanner
        self._samples: collections.deque[dict[str, Any]] = collections.deque(maxlen=_SAMPLE_KEEP)
        self._lock = threading.Lock()
        self._sampler_started = False
        self._last_sample = 0.0

    # -- 基础采样 -----------------------------------------------------------
    def _basic_sample(self) -> dict[str, Any]:
        try:
            load = os.getloadavg()[0]
        except Exception:
            load = None
        mem = _meminfo()
        try:
            du = shutil.disk_usage("/")
            disk_pct = round(du.used / du.total * 100, 1) if du.total else None
        except Exception:
            disk_pct = None
        try:
            proc_count = sum(1 for p in os.listdir("/proc") if p.isdigit())
        except Exception:
            proc_count = None
        return {
            "t": int(time.time()),
            "load1": round(load, 2) if load is not None else None,
            "cpu_count": os.cpu_count(),
            "memory_percent": mem.get("used_percent"),
            "disk_percent": disk_pct,
            "process_count": proc_count,
        }

    def _sampler_loop(self) -> None:
        while True:
            try:
                sample = self._basic_sample()
                with self._lock:
                    self._samples.append(sample)
                self._last_sample = time.time()
            except Exception:
                logger.exception("edr_sample_failed")
            time.sleep(_SAMPLE_INTERVAL)

    def _ensure_sampler(self) -> None:
        with self._lock:
            if self._sampler_started:
                return
            self._sampler_started = True
        try:
            self._samples.append(self._basic_sample())
        except Exception:
            pass
        thread = threading.Thread(target=self._sampler_loop, name="edr-sampler", daemon=True)
        thread.start()

    def behavior_history(self) -> dict[str, Any]:
        self._ensure_sampler()
        with self._lock:
            samples = list(self._samples)
        return {
            "interval_seconds": _SAMPLE_INTERVAL,
            "retention_samples": _SAMPLE_KEEP,
            "samples": samples,
            "note": "基础资源/进程数的周期采样；无内核/系统调用级追踪（需 root agent）。",
        }

    # -- 命令解析 -----------------------------------------------------------
    def _ports(self) -> list[dict[str, Any]]:
        rc, out, _ = _run(["sudo", "-n", "ss", "-ltnpH"], timeout=6)
        ports: list[dict[str, Any]] = []
        if rc != 0:
            return ports
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[3]
            try:
                host, port_s = local.rsplit(":", 1)
                port = int(port_s)
            except Exception:
                continue
            host = host.strip("[]")
            proc = ""
            if len(parts) >= 6:
                proc = " ".join(parts[5:])
            m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', proc)
            process = m.group(1) if m else ""
            pid = int(m.group(2)) if m else None
            loopback = host in {"127.0.0.1", "::1", "::ffff:127.0.0.1"} or host.startswith("127.")
            ports.append({"address": host, "port": port, "process": process, "pid": pid,
                          "loopback": loopback, "public": not loopback})
        ports.sort(key=lambda x: (x["port"], x["address"]))
        return ports

    def _processes(self, limit: int = 12, all_count: bool = False) -> list[dict[str, Any]]:
        fmt = "pid=,user=,pcpu=,pmem=,rss=,etime=,comm=,args="
        if all_count:
            cmd = ["sudo", "-n", "ps", "-eo", fmt, "--no-headers"]
        else:
            cmd = ["sudo", "-n", "ps", "-eo", fmt, "--no-headers", "--sort=-pcpu"]
        rc, out, _ = _run(cmd, timeout=6)
        rows: list[dict[str, Any]] = []
        if rc != 0:
            return rows
        for line in out.splitlines():
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            try:
                pid = int(parts[0]); pcpu = float(parts[2]); pmem = float(parts[3]); rss = int(parts[4])
            except ValueError:
                continue
            rows.append({
                "pid": pid, "user": parts[1], "cpu_percent": pcpu, "memory_percent": pmem,
                "rss_kb": rss, "etime": parts[5], "command": parts[6],
                "args": parts[7][:500],
            })
        return rows

    def _firewall(self) -> dict[str, Any]:
        rc, out, err = _run(["sudo", "-n", "ufw", "status", "verbose"], timeout=6)
        if rc != 0:
            return {"tool": "ufw", "available": False, "status": "unknown", "rules": [], "detail": (err or out).strip()[:200]}
        lines = out.splitlines()
        status = "unknown"
        for line in lines[:3]:
            if "Status:" in line:
                status = line.split(":", 1)[1].strip().lower()
                break
        rules = [ln.strip() for ln in lines if ln.strip() and not ln.startswith("Status:") and not ln.startswith("--") and not ln.startswith("Logging:")]
        return {"tool": "ufw", "available": True, "status": status, "rules": rules[:80]}

    def _services(self) -> list[str]:
        rc, out, _ = _run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"], timeout=6)
        if rc != 0:
            return []
        names = []
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                names.append(parts[0])
        return names[:120]

    def snapshot(self) -> dict[str, Any]:
        self._ensure_sampler()
        mem = _meminfo()
        try:
            du = shutil.disk_usage("/")
            disk = {"total_bytes": du.total, "used_bytes": du.used, "free_bytes": du.free,
                    "used_percent": round(du.used / du.total * 100, 1) if du.total else None}
        except Exception:
            disk = {}
        try:
            load = [round(x, 2) for x in os.getloadavg()]
        except Exception:
            load = []
        ports = self._ports()
        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": {
                "hostname": socket.gethostname(),
                "kernel": os.uname().release,
                "cpu_count": os.cpu_count(),
                "uptime_seconds": _uptime_seconds(),
                "loadavg": load,
            },
            "memory": mem,
            "disk": disk,
            "ports": ports,
            "public_ports": [p for p in ports if p["public"]],
            "firewall": self._firewall(),
            "processes_top": self._processes(12),
            "process_count": sum(1 for p in os.listdir("/proc") if p.isdigit()) if os.path.isdir("/proc") else None,
            "failed_logins": _failed_ssh_summary(),
            "services_running": self._services(),
            "behavior": self.behavior_history(),
            "signatures": self.scanner.status() if self.scanner else {"loaded": False},
            "read_only": True,
        }

    # -- 薄弱设置扫描（只读） ------------------------------------------------
    def scan_weak_settings(self) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []

        def add(cid: str, title: str, status: str, severity: str, detail: str, recommendation: str) -> None:
            checks.append({"id": cid, "title": title, "status": status, "severity": severity,
                           "detail": detail, "recommendation": recommendation})

        # SSH 配置（只读读取；不打印任何密钥）
        ssh_vals: dict[str, str] = {}
        sources = [Path("/etc/ssh/sshd_config")] + sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf")) if Path("/etc/ssh/sshd_config.d").is_dir() else [Path("/etc/ssh/sshd_config")]
        ssh_readable = False
        for path in sources:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                ssh_readable = True
            except OSError:
                continue
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.replace("=", " ").split()
                if len(parts) >= 2 and parts[0].lower() in {"permitrootlogin", "passwordauthentication", "pubkeyauthentication", "x11forwarding", "maxauthtries", "port", "permitemptypasswords"}:
                    ssh_vals[parts[0].lower()] = parts[1].lower()
        if not ssh_readable:
            add("ssh-config", "SSH 配置可读性", "unknown", "info", "无法读取 /etc/ssh/sshd_config（权限不足）", "如需评估请由 root agent 读取。")
        else:
            root_login = ssh_vals.get("permitrootlogin", "default")
            if root_login in {"yes", "without-password", "prohibit-password"}:
                add("ssh-root-login", "SSH root 登录", "fail" if root_login == "yes" else "warn", "high" if root_login == "yes" else "medium",
                    f"PermitRootLogin={root_login}", "建议设为 no（或至少 prohibit-password）；优先使用非 root 账号 + sudo。")
            else:
                add("ssh-root-login", "SSH root 登录", "pass", "high", f"PermitRootLogin={root_login}", "保持。")
            pwd = ssh_vals.get("passwordauthentication", "default(通常 yes)")
            if pwd in {"yes", "default(通常 yes)"}:
                add("ssh-password-auth", "SSH 密码认证", "warn", "medium", f"PasswordAuthentication={pwd}",
                    "建议设为 no，强制 SSH 密钥登录；并限制 22 来源 IP。")
            else:
                add("ssh-password-auth", "SSH 密码认证", "pass", "medium", f"PasswordAuthentication={pwd}", "保持密钥登录。")
            if ssh_vals.get("x11forwarding") == "yes":
                add("ssh-x11", "SSH X11 转发", "warn", "low", "X11Forwarding=yes", "服务器无需图形转发时建议 no，减少攻击面。")
            else:
                add("ssh-x11", "SSH X11 转发", "pass", "low", f"X11Forwarding={ssh_vals.get('x11forwarding','default(no)')}", "保持。")

        # 防火墙
        fw = self._firewall()
        if fw.get("available"):
            if fw.get("status") == "active":
                add("firewall-active", "主机防火墙 (UFW)", "pass", "high", f"ufw status={fw.get('status')}, rules={len(fw.get('rules', []))}", "保持，并只允许必要端口。")
            else:
                add("firewall-active", "主机防火墙 (UFW)", "fail", "high", f"ufw status={fw.get('status')}（未启用）",
                    "建议启用 UFW 默认拒绝入站，仅放行 22/80/443 及必要管理来源；注意保留 SSH 规则，避免锁死。")
        else:
            add("firewall-active", "主机防火墙 (UFW)", "unknown", "high", "无法读取 ufw 状态", "请由 root agent 检查 nftables/ufw。")

        # 端口暴露
        ports = self._ports()
        by_port: dict[int, list[dict[str, Any]]] = {}
        for p in ports:
            if p["public"]:
                by_port.setdefault(p["port"], []).append(p)
        if 3389 in by_port:
            add("public-rdp", "公网 RDP (3389)", "fail", "high", f"公网监听: {', '.join(p['address'] for p in by_port[3389])}",
                "强烈建议只允许管理员固定 IP 或 VPN；关闭公网 3389。")
        if 22 in by_port:
            add("public-ssh", "公网 SSH (22)", "warn", "high", f"公网监听: {', '.join(p['address'] for p in by_port[22])}",
                "SSH 必须保留远程运维时，至少限制云安全组/主机防火墙来源 IP、禁用密码、仅密钥 + 2FA。")
        if 42719 in by_port:
            add("public-admin-gateway", "公网管理网关 (42719)", "warn", "medium", "隐藏入口 + 密码/TOTP + SNI，但仍公网可达",
                "建议再叠加云安全组/UFW 来源 IP 白名单或仅 VPN 访问。")
        if 8444 in by_port:
            add("public-pclass-8444", "公网 PClass TCP (8444)", "warn", "medium", "TLS 服务对公网开放，未纳入坚盾只读",
                "评估是否需要公网直连；如仅客户端使用，限制来源或使用独立网关。")
        if 25 in by_port:
            add("public-smtp-25", "公网 SMTP (25)", "warn", "low", "邮件入站服务对公网开放",
                "保留业务所需时，建议限速、反垃圾/SPF/DKIM 校验与日志监控。")
        if not by_port:
            add("public-ports", "公网监听端口", "pass", "info", "未发现非回环监听端口", "保持最小暴露面。")

        # sudo 权限范围
        rc, out, _ = _run(["sudo", "-n", "-l"], timeout=6)
        sudo_text = out
        if rc == 0:
            broad = [cmd for cmd in ("apt", "apt-get", "dpkg", "snap", "systemctl", "service") if re.search(r"/" + re.escape(cmd) + r"\b", sudo_text)]
            if broad:
                add("sudo-broad", "xiaoxiao 的 sudo 范围", "fail", "high",
                    f"可无密 sudo 的 root 等价命令: {', '.join(broad)}",
                    "apt/dpkg/snap/systemctl/service 等可间接执行 root 代码；改为 root 侧最小 lamio-shield-agent，只允许固定动作。")
            else:
                add("sudo-broad", "xiaoxiao 的 sudo 范围", "pass", "high", "未见 apt/systemctl/dpkg 等宽命令", "保持最小 sudo 权限。")
        else:
            add("sudo-broad", "xiaoxiao 的 sudo 范围", "unknown", "high", "无法读取 sudo -l（需要 tty/密码）", "由 root agent 审计 sudoers。")

        # 服务沙箱
        units = ["lamio-site", "storylnrec", "pclass-tcp", "cvmail-inbound"]
        weak_units: list[str] = []
        for unit in units:
            rc2, out2, _ = _run(["systemctl", "show", unit, "-p", "NoNewPrivileges", "-p", "ProtectSystem", "--no-pager"], timeout=5)
            if rc2 == 0 and ("NoNewPrivileges=no" in out2 or "ProtectSystem=no" in out2):
                weak_units.append(unit)
        if weak_units:
            add("service-hardening", "业务服务 systemd 沙箱", "warn", "medium",
                "NoNewPrivileges=no 或 ProtectSystem=no: " + ", ".join(weak_units),
                "为业务 unit 增加 NoNewPrivileges=yes、PrivateTmp=yes、ProtectSystem=strict、ReadWritePaths=必要目录等（需 root）。")
        else:
            add("service-hardening", "业务服务 systemd 沙箱", "pass", "medium", "关键服务具备 NoNewPrivileges/ProtectSystem 加固", "保持。")

        # 内核参数
        sync = _read_text("/proc/sys/net/ipv4/tcp_syncookies").strip()
        aslr = _read_text("/proc/sys/kernel/randomize_va_space").strip()
        add("sysctl-syncookies", "TCP SYN Cookies", "pass" if sync == "1" else "warn", "medium", f"tcp_syncookies={sync or 'unknown'}", "建议为 1，缓解 SYN Flood。")
        add("sysctl-aslr", "ASLR 地址随机化", "pass" if aslr == "2" else "warn", "medium", f"randomize_va_space={aslr or 'unknown'}", "建议为 2（完全随机化）。")

        # 家目录权限
        home_problems: list[str] = []
        for user in ("xiaoxiao", "ubuntu"):
            p = Path("/home") / user
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                if mode & 0o077:
                    home_problems.append(f"/home/{user} mode={oct(mode)}（应为 700）")
            except OSError:
                pass
        if home_problems:
            add("home-permissions", "家目录隔离", "warn", "medium", "; ".join(home_problems), "建议 chmod 700 并确保属主正确。")
        else:
            add("home-permissions", "家目录隔离", "pass", "medium", "/home/xiaoxiao、/home/ubuntu 均为 700（组/其他无权限）", "保持；注意 /home 本身仅目录可枚举。")

        # fail2ban
        rc, out, _ = _run(["systemctl", "is-active", "fail2ban"], timeout=5)
        add("fail2ban", "Fail2Ban 服务", "pass" if out.strip() == "active" else "warn", "medium", f"fail2ban={out.strip() or 'unknown'}",
            "确认 SSH/网关爆破 jail 生效；建议对公网 42719、8444、25 也配置告警。")

        # 登录失败
        fl = _failed_ssh_summary()
        failed = int(fl.get("failed_password", 0)) + int(fl.get("invalid_user", 0))
        add("ssh-failed-logins", "SSH 24h 登录失败", "pass" if failed == 0 else ("warn" if failed < 100 else "fail"), "medium",
            f"failed={failed}, unique_sources={fl.get('unique_sources', 0)}",
            "持续监控；失败激增时检查 fail2ban、来源 IP 白名单与备份/审计日志。")

        # 应用配置（不输出秘密）
        env_token = os.getenv("ADMIN_TOKEN", "")
        add("admin-token", "管理令牌强度", "pass" if len(env_token) >= 32 else "warn", "high", f"ADMIN_TOKEN 长度={len(env_token)}（值不展示）",
            "建议 ≥32 位随机值；当前网关另用密码+TOTP+CSRF，后台令牌仍应保持高熵。")
        app_env = os.getenv("APP_ENV", "")
        add("app-env", "运行环境", "pass" if app_env.lower() in {"production", "prod"} else "warn", "low", f"APP_ENV={app_env or 'unset'}", "生产应设置为 production。")

        # 资源
        mem = _meminfo(); mem_pct = mem.get("used_percent") or 0
        add("memory-usage", "内存使用率", "pass" if mem_pct < 80 else ("warn" if mem_pct < 90 else "fail"), "medium", f"used={mem_pct}%", "接近阈值时检查异常进程/内存泄漏；EDR 行为采样会记录趋势。")
        try:
            du = shutil.disk_usage("/"); disk_pct = round(du.used / du.total * 100, 1) if du.total else 0
        except Exception:
            disk_pct = 0
        add("disk-usage", "根分区使用率", "pass" if disk_pct < 80 else ("warn" if disk_pct < 90 else "fail"), "medium", f"used={disk_pct}%", "建议保持低于 80%；预留日志/备份空间。")

        summary: dict[str, int] = {"pass": 0, "warn": 0, "fail": 0, "unknown": 0}
        for c in checks:
            summary[c["status"]] = summary.get(c["status"], 0) + 1
        return {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "summary": summary, "checks": checks,
                "note": "只读基线扫描；不会自动修改配置。高危项需 root/管理员审批后手工修复。"}

    # -- AC 特征扫描（行为观测） --------------------------------------------
    def scan_signatures(self) -> dict[str, Any]:
        if self.scanner is None:
            return {"available": False, "matches": [], "error": "signature scanner unavailable"}
        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        process_rows = self._processes(limit=100, all_count=True)
        for row in process_rows:
            ctx = f"pid={row['pid']} user={row['user']} args={row['args']}"
            for m in self.scanner.scan_text(ctx, limit=10):
                key = ("process", m["id"], m["pattern"])
                if key in seen:
                    continue
                seen.add(key)
                matches.append({"source": "process", "context": ctx[:450], **m})
                if len(matches) >= 50:
                    break
            if len(matches) >= 50:
                break
        # SSH 登录日志（最近 24h，仅按行扫描；不把用户名/密码当秘密展示）
        rc, out, _ = _run(["sudo", "-n", "journalctl", "-u", "ssh", "--since", "24 hours ago", "--no-pager", "-o", "short-iso"], timeout=10)
        lines = out.splitlines()[-2000:] if rc == 0 else []
        log_matches = 0
        for line in lines:
            for m in self.scanner.scan_text(line, limit=5):
                key = ("ssh_log", m["id"], m["pattern"])
                if key in seen:
                    continue
                seen.add(key)
                matches.append({"source": "ssh_log", "context": line[-450:], **m})
                log_matches += 1
                if len(matches) >= 50:
                    break
            if len(matches) >= 50:
                break
        return {
            "available": True,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scanned": {"processes": len(process_rows), "ssh_log_lines": len(lines)},
            "matches": matches[:50],
            "note": "AC 匹配进程命令行与近 24h SSH 日志；无 root 时无法扫描所有进程内存/文件内容，哈希 IOC 文件扫描待后续。命中需人工复核。",
        }
