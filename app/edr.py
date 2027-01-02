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

# 允许从 EDR 端口页直接开/关的业务服务；管理/入口/远程支撑服务不在其中（避免自锁）。
CONTROLLED_SERVICES: dict[str, dict[str, Any]] = {
    "lamio-site.service": {
        "label": "主站 lamio-site", "ports": [3000],
        "warning": "关闭后 lamio.site / opanda.tech 等站点将不可用（Caddy 上游断开）；请确认影响。",
    },
    "pclass-tcp.service": {
        "label": "PClass TCP 8444", "ports": [8444],
        "warning": "关闭将断开 8444 的 PClass TCP 服务（客户端可能不可用）。",
    },
    "cvmail-inbound.service": {
        "label": "cvmail 入站 SMTP 25", "ports": [25],
        "warning": "关闭后将暂停 lamio.site 的 SMTP 入站邮件接收；请确认。",
    },
    "storylnrec.service": {
        "label": "StoryLnRec Web", "ports": [],
        "warning": "关闭将影响 StoryLnRec 网站/笔记服务（Caddy 上游）；请确认。",
    },
    "storylnrec-upload.service": {
        "label": "StoryLnRec 上传服务", "ports": [],
        "warning": "关闭将影响 StoryLnRec 备份/上传接口；请确认。",
    },
    "pclass-ai.service": {
        "label": "PClass AI 后端（按需）", "ports": [],
        "warning": "当前通常为 disabled/inactive；开启前请确认端口/配置可用。",
    },
}

# 明确禁止通过本接口操作的关键服务（仅用于提示/校验；实际 allowlist 是上面的白名单）。
PROTECTED_UNITS = {
    "ssh.service", "sshd.service", "caddy.service", "haproxy.service",
    "risk-engine.service", "risk-admin-gateway.service",
}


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
    def __init__(self, settings: Any, signature_scanner: Any = None, yara_engine: Any = None) -> None:
        self.settings = settings
        self.scanner = signature_scanner
        self.yara = yara_engine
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

    @staticmethod
    def _pid_unit(pid: int | None) -> str:
        if not pid:
            return ""
        text = _read_text(f"/proc/{int(pid)}/cgroup", limit=8192)
        found = re.findall(r"([A-Za-z0-9_@.\-]+\.service)", text)
        # cgroup 可能是 user.slice/.../user@1003.service/app.slice/risk-engine.service；
        # 取最内层的实际 unit，而不是外层 user manager。
        return found[-1] if found else ""

    def _process_map(self) -> dict[int, dict[str, Any]]:
        return {int(row["pid"]): row for row in self._processes(limit=1000, all_count=True)}

    @staticmethod
    def _split_endpoint(value: str) -> tuple[str, int | None]:
        try:
            host, port_s = value.rsplit(":", 1)
            return host.strip("[]"), int(port_s)
        except Exception:
            return value, None

    @staticmethod
    def _is_local_host(host: str) -> bool:
        h = (host or "").lower()
        return h in {"", "*", "0.0.0.0", "::", "[::]", "127.0.0.1", "::1"} or h.startswith("127.") or h.startswith("::ffff:127.")

    def _outbound(self) -> dict[str, Any]:
        """活跃外联连接及进程/服务/PID 溯源（ss -tnp/-unp，只读；无历史抓包）。"""
        rows: list[dict[str, Any]] = []
        seen: set[tuple[Any, ...]] = set()
        pmap = self._process_map()
        listening_ports = {int(p["port"]) for p in self._ports() if p.get("port")}
        for proto, cmd in (
            ("tcp", ["sudo", "-n", "ss", "-tnpH"]),
            ("udp", ["sudo", "-n", "ss", "-unpH"]),
        ):
            rc, out, _ = _run(cmd, timeout=6)
            if rc != 0:
                continue
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue
                state, local_raw, remote_raw = parts[0], parts[3], parts[4]
                lhost, lport = self._split_endpoint(local_raw)
                rhost, rport = self._split_endpoint(remote_raw)
                if self._is_local_host(rhost) or not rport:
                    continue
                # 只保留服务端主动外联：排除以本地监听端口进来的入站会话（如 SSH/HTTP）。
                if lport in listening_ports:
                    continue
                if proto == "tcp" and state not in {"ESTAB", "ESTABLISHED", "SYN-SENT", "SYN-RECV"}:
                    continue
                proc_text = " ".join(parts[5:]) if len(parts) > 5 else ""
                m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', proc_text)
                process = m.group(1) if m else ""
                pid = int(m.group(2)) if m else None
                info = pmap.get(pid or -1, {})
                unit = self._pid_unit(pid)
                exe = ""
                if pid:
                    try:
                        exe = os.readlink(f"/proc/{pid}/exe")
                    except OSError:
                        exe = ""
                key = (proto, local_raw, remote_raw, pid, state)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({
                    "proto": proto, "state": state, "local": local_raw,
                    "remote": remote_raw, "remote_host": rhost, "remote_port": rport,
                    "process": process or info.get("command", ""), "pid": pid,
                    "user": info.get("user", ""), "unit": unit,
                    "exe": exe, "command": info.get("command", ""),
                    "args": info.get("args", ""),
                })
        rows.sort(key=lambda r: (r.get("unit", ""), r.get("process", ""), str(r.get("remote"))))
        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "count": len(rows),
            "connections": rows[:200],
            "note": "仅当前活跃的外联 TCP/UDP 连接（ss）；溯源到进程/PID/用户/systemd unit/可执行路径；无历史 conntrack/pcap（需 root agent）。",
        }

    def controlled_services(self) -> list[dict[str, Any]]:
        live_ports = self._ports()
        out: list[dict[str, Any]] = []
        for unit, meta in CONTROLLED_SERVICES.items():
            rc, raw, _ = _run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "SubState", "-p", "MainPID", "-p", "Description", "--no-pager"], timeout=5)
            info: dict[str, str] = {}
            for line in raw.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip()
            main_pid = None
            try:
                main_pid = int(info.get("MainPID", "0")) or None
            except ValueError:
                pass
            live = [p["port"] for p in live_ports if p.get("pid") == main_pid and main_pid]
            ports = sorted(set(int(x) for x in (meta.get("ports") or [])) | set(live))
            out.append({
                "unit": unit, "label": meta.get("label", unit), "ports": ports,
                "active_state": info.get("ActiveState", "unknown"),
                "sub_state": info.get("SubState", ""), "main_pid": main_pid,
                "description": info.get("Description", ""),
                "warning": meta.get("warning", ""),
                "allowed": True,
            })
        return out

    def set_controlled_service(self, unit: str, action: str) -> dict[str, Any]:
        """仅允许对白名单业务服务执行 start/stop；不会操作 ssh/caddy/haproxy/risk-engine/gateway。"""
        if unit in PROTECTED_UNITS or unit not in CONTROLLED_SERVICES:
            return {"ok": False, "unit": unit, "action": action, "error": "该服务受保护或不在 EDR 可控白名单中（需 root agent/人工处理）"}
        if action not in {"start", "stop"}:
            return {"ok": False, "unit": unit, "action": action, "error": "无效动作"}
        meta = CONTROLLED_SERVICES[unit]
        rc, out, err = _run(["sudo", "-n", "systemctl", action, unit], timeout=20)
        time.sleep(0.5)
        rc2, state, _ = _run(["systemctl", "is-active", unit], timeout=5)
        state = state.strip() or "unknown"
        expected = "active" if action == "start" else "inactive"
        ok = rc == 0 and (state == expected or (action == "stop" and state not in {"active", "activating"}))
        detail = (err or out or "").strip().replace("\n", " ")[:300]
        if not detail and rc == 0:
            detail = "systemctl " + action + " 成功"
        return {
            "ok": bool(ok), "unit": unit, "action": action, "state": state,
            "detail": detail, "warning": meta.get("warning", ""),
            "ports": meta.get("ports", []),
        }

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
        for p in ports:
            p["unit"] = self._pid_unit(p.get("pid"))
            p["controllable"] = p["unit"] in CONTROLLED_SERVICES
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
            "controlled_services": self.controlled_services(),
            "outbound": self._outbound(),
            "firewall": self._firewall(),
            "processes_top": self._processes(12),
            "process_count": sum(1 for p in os.listdir("/proc") if p.isdigit()) if os.path.isdir("/proc") else None,
            "failed_logins": _failed_ssh_summary(),
            "services_running": self._services(),
            "behavior": self.behavior_history(),
            "signatures": self.scanner.status() if self.scanner else {"loaded": False},
            "yara": self.yara.status() if self.yara else {"available": False},
            "hash_ioc": self.hash_ioc_status(),
            "read_only": True,
        }

    # -- 文件查杀（只读）：YARA + MalwareBazaar hash IOC + AC 文本特征 ----------
    def _allowed_scan_roots(self) -> list[str]:
        raw = (os.getenv("EDR_FILE_SCAN_ROOTS") or "").strip()
        if raw:
            roots = [p.strip() for p in raw.split(",") if p.strip()]
        else:
            base = Path(str(self.settings.base_dir)).resolve()
            roots = [str(base), str((base.parent / "admin-gateway").resolve()), "/tmp"]
        out: list[str] = []
        for p in roots:
            try:
                rp = str(Path(p).resolve())
                if Path(rp).exists() and rp not in out:
                    out.append(rp)
            except OSError:
                continue
        return out

    def _hash_feed_path(self) -> Path:
        return Path(str(self.settings.data_dir)) / "intel" / "malwarebazaar-hashes.json"

    def _load_hash_iocs(self) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        path = self._hash_feed_path()
        try:
            if not path.is_file():
                return {}, {"available": False, "count": 0, "path": str(path)}
            data = json.loads(path.read_text(encoding="utf-8"))
            items = data.get("samples") or []
            mapping = {str(x.get("sha256", "")).lower(): x for x in items if isinstance(x, dict) and len(str(x.get("sha256", ""))) == 64}
            return mapping, {"available": True, "count": len(mapping), "fetched_at": data.get("fetched_at"), "source": data.get("source")}
        except Exception:
            return {}, {"available": False, "count": 0, "error": "invalid hash feed"}

    def hash_ioc_status(self) -> dict[str, Any]:
        _mapping, status = self._load_hash_iocs()
        return status

    def scan_files(self, paths: list[str] | None = None, *, max_files: int = 300, max_bytes: int = 5 * 1024 * 1024) -> dict[str, Any]:
        """只读文件查杀：YARA + 哈希 IOC + AC 文本特征；不隔离/不删除。"""
        import hashlib

        allowed = self._allowed_scan_roots()
        targets: list[str] = []
        if paths:
            for raw in paths:
                try:
                    rp = str(Path(raw).resolve())
                except OSError:
                    continue
                if any(rp == root or rp.startswith(root + os.sep) for root in allowed):
                    targets.append(rp)
        else:
            targets = list(allowed)
        if not targets:
            return {"available": False, "error": "no allowed scan roots", "allowed_roots": allowed, "findings": []}
        hash_map, feed_status = self._load_hash_iocs()
        skip_dirs = {".git", ".venv", "node_modules", "__pycache__", "data", "logs", ".pytest_cache", "pytest-cache-files"}
        skip_suffixes = {".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".onnx", ".png", ".jpg", ".jpeg", ".gif", ".zip", ".gz", ".xz", ".woff", ".woff2"}
        findings: list[dict[str, Any]] = []
        scanned = 0
        total_bytes = 0
        skipped: list[str] = []
        seen: set[tuple[str, str, str]] = set()
        for target in targets:
            if scanned >= max_files:
                break
            for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
                dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith("pytest-cache-files-") and not os.path.islink(os.path.join(dirpath, d))]
                for name in filenames:
                    if scanned >= max_files or len(findings) >= 120:
                        break
                    full = os.path.join(dirpath, name)
                    if os.path.islink(full):
                        continue
                    try:
                        st = os.stat(full)
                        if not os.path.isfile(full) or st.st_size > max_bytes:
                            skipped.append(full)
                            continue
                        if Path(name).suffix.lower() in skip_suffixes:
                            skipped.append(full)
                            continue
                        data = Path(full).read_bytes()
                    except OSError:
                        skipped.append(full)
                        continue
                    scanned += 1
                    total_bytes += len(data)
                    sha = hashlib.sha256(data).hexdigest()
                    hit = hash_map.get(sha)
                    if hit:
                        key = (full, "hash_ioc", sha)
                        if key not in seen:
                            seen.add(key)
                            findings.append({"path": full, "sha256": sha, "size": len(data), "source": "malwarebazaar-hash", "rule": "hash_ioc", "severity": "high", "detail": f"MalwareBazaar: {hit.get('signature') or ''} {hit.get('file_type') or ''}"})
                    if self.yara is not None:
                        try:
                            for m in self.yara.scan_bytes(data):
                                key = (full, "yara", str(m.get("rule")))
                                if key in seen:
                                    continue
                                seen.add(key)
                                findings.append({"path": full, "sha256": sha, "size": len(data), "source": "yara", **m})
                        except Exception:
                            logger.exception("yara_scan_failed path=%s", full)
                    if self.scanner is not None and b"\x00" not in data[:2048] and len(data) <= 1_000_000:
                        text = data.decode("utf-8", "ignore")
                        for m in self.scanner.scan_text(text, limit=5):
                            key = (full, "ac", str(m.get("id")))
                            if key in seen:
                                continue
                            seen.add(key)
                            findings.append({"path": full, "sha256": sha, "size": len(data), "source": "ac", "rule": m.get("id"), "pattern": m.get("pattern"), "severity": m.get("severity"), "category": m.get("category"), "detail": m.get("description")})
        return {
            "available": True,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "allowed_roots": allowed,
            "scanned_files": scanned,
            "scanned_bytes": total_bytes,
            "skipped_count": len(skipped),
            "findings": findings[:120],
            "yara": self.yara.status() if self.yara else {"available": False},
            "hash_ioc": feed_status,
            "note": "只读扫描可读目录（默认 risk-engine/admin-gateway/tmp）；不扫描 /home/ubuntu 或系统目录（需 root agent）；不自动隔离/删除。命中可能误报，需人工复核。",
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
        hb_ports = sorted(p for p in by_port if 21115 <= p <= 21119)
        if hb_ports:
            add("public-rustdesk-relay", "RustDesk 中继端口公网开放", "warn", "medium",
                "公网监听: " + ", ".join(str(p) for p in hb_ports),
                "如非必要，将 21115-21119 限制到管理员/受信来源或仅内网使用；EDR 已识别 hbbs/hbbr。")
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
