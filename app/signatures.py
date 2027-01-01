"""Aho-Corasick 多模式特征码扫描（主防/EDR 共用）。

特征来源：
- 本地人工筛选：signatures/local-signatures.json（Web 攻击、WebShell、反弹 Shell、扫描器、挖矿等）
- Neo23x0/signature-base（Detection Rule License 1.1）：iocs/c2-iocs.txt、iocs/keywords.txt
  （仓库文件已随 signatures/signature-base/ 一并保留 LICENSE 与其余 IOC 文件，供合规审计/后续扩展）。
- filename-iocs / hash-iocs 暂不进入在线 AC（前者是正则/Windows 路径特征，后者需文件哈希扫描）；
  后续 EDR 文件扫描可按哈希 IOC 集合查询。
"""
from __future__ import annotations

import json
import logging
import time
from collections import deque
from pathlib import Path
from typing import Any

logger = logging.getLogger("risk.signatures")

SIGNATURE_BASE_URL = "https://github.com/Neo23x0/signature-base"
SIGNATURE_BASE_LICENSE = "Detection Rule License (DRL) 1.1"


class AhoCorasick:
    """纯 Python Aho-Corasick；模式先转小写，文本扫描时也转小写。"""

    def __init__(self, patterns: list[str]) -> None:
        self.goto: list[dict[str, int]] = [{}]
        self.fail: list[int] = [0]
        self.out: list[list[int]] = [[]]
        for index, pattern in enumerate(patterns):
            if not pattern:
                continue
            node = 0
            for ch in pattern:
                nxt = self.goto[node].get(ch)
                if nxt is None:
                    nxt = len(self.goto)
                    self.goto[node][ch] = nxt
                    self.goto.append({})
                    self.fail.append(0)
                    self.out.append([])
                node = nxt
            self.out[node].append(index)
        q: deque[int] = deque()
        for child in self.goto[0].values():
            q.append(child)
        while q:
            node = q.popleft()
            for ch, child in self.goto[node].items():
                q.append(child)
                f = self.fail[node]
                while f and ch not in self.goto[f]:
                    f = self.fail[f]
                self.fail[child] = self.goto[f].get(ch, 0)
                self.out[child].extend(self.out[self.fail[child]])

    def search(self, text: str, limit: int = 100) -> list[int]:
        """返回命中的模式下标（去重），最多 limit 个。"""
        if not text:
            return []
        node = 0
        hits: list[int] = []
        seen: set[int] = set()
        for ch in text.lower():
            while node and ch not in self.goto[node]:
                node = self.fail[node]
            node = self.goto[node].get(ch, 0)
            for idx in self.out[node]:
                if idx not in seen:
                    seen.add(idx)
                    hits.append(idx)
                    if len(hits) >= limit:
                        return hits
        return hits


class SignatureScanner:
    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir)
        self.root = self.base_dir / "signatures"
        self.patterns: list[dict[str, Any]] = []
        self._ac: AhoCorasick | None = None
        self._load()

    @staticmethod
    def _read_lines(path: Path) -> list[str]:
        try:
            return path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

    def _load(self) -> None:
        items: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add(pattern: str, *, source: str, sid: str, category: str, severity: str, description: str) -> None:
            pattern = (pattern or "").strip().lower()
            if len(pattern) < 3 or len(pattern) > 200 or pattern in seen:
                return
            seen.add(pattern)
            items.append({
                "pattern": pattern, "id": sid, "source": source,
                "category": category, "severity": severity, "description": description,
            })

        # 本地 Web/EDR 特征码
        local_path = self.root / "local-signatures.json"
        try:
            data = json.loads(local_path.read_text(encoding="utf-8"))
            for item in data.get("signatures", []):
                add(str(item.get("pattern", "")), source="local", sid=str(item.get("id", "")),
                    category=str(item.get("category", "unknown")), severity=str(item.get("severity", "medium")),
                    description=str(item.get("description", "")))
        except Exception as exc:  # noqa: BLE001
            logger.warning("加载本地特征码失败：%s", type(exc).__name__)

        # Neo23x0/signature-base：C2 IOC（域名/IP）与关键字
        sigbase = self.root / "signature-base" / "iocs"
        for i, line in enumerate(self._read_lines(sigbase / "c2-iocs.txt")):
            raw = line.split(";", 1)[0].strip()
            if not raw or raw.startswith("#") or any(ch in raw for ch in "[]()"):
                continue
            add(raw, source="signature-base/c2-iocs", sid=f"c2-{i}", category="c2_ioc",
                severity="high", description="Neo23x0 signature-base C2 IOC")
        for i, line in enumerate(self._read_lines(sigbase / "keywords.txt")):
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            add(raw, source="signature-base/keywords", sid=f"kw-{i}", category="malware_keyword",
                severity="high", description="Neo23x0 signature-base keyword IOC")

        self.patterns = items
        self._ac = AhoCorasick([p["pattern"] for p in items]) if items else None
        logger.info(
            "特征码加载完成 total=%d local=%d signature_base=%d",
            len(items), sum(1 for p in items if p["source"] == "local"),
            sum(1 for p in items if p["source"].startswith("signature-base")),
        )

    def scan_text(self, text: str, *, limit: int = 50) -> list[dict[str, Any]]:
        if self._ac is None or not text:
            return []
        out: list[dict[str, Any]] = []
        for idx in self._ac.search(text[:200_000], limit=limit):
            if 0 <= idx < len(self.patterns):
                out.append(dict(self.patterns[idx]))
        return out

    def scan_risk_request(self, *, path: str, ua: str, method: str = "", path_sequence: list[str] | None = None) -> list[dict[str, Any]]:
        text = " ".join([str(method or ""), str(path or ""), str(ua or "")] + [str(x) for x in (path_sequence or [])])
        # 请求上下文中命中的特征码：只返回高/中危，避免把极短关键词误报用于阻断。
        return [m for m in self.scan_text(text, limit=20) if m.get("severity") in {"medium", "high"}]

    def status(self) -> dict[str, Any]:
        by_source: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for item in self.patterns:
            by_source[item["source"]] = by_source.get(item["source"], 0) + 1
            by_category[item["category"]] = by_category.get(item["category"], 0) + 1
        return {
            "loaded": self._ac is not None,
            "total_patterns": len(self.patterns),
            "by_source": by_source,
            "by_category": by_category,
            "signature_base": {
                "repo": SIGNATURE_BASE_URL,
                "license": SIGNATURE_BASE_LICENSE,
                "loaded_ioc_files": ["iocs/c2-iocs.txt", "iocs/keywords.txt"],
                "vendored_files": ["LICENSE", "README.md", "iocs/README.txt", "iocs/keywords.txt", "iocs/c2-iocs.txt", "iocs/filename-iocs.txt", "iocs/hash-iocs.txt"],
                "note": "filename-iocs/hash-iocs 已随仓库保留；在线 AC 暂只加载 c2-iocs 与 keywords，哈希文件扫描待后续 EDR 文件能力。",
            },
            "local": {"file": "signatures/local-signatures.json", "count": by_source.get("local", 0)},
            "algorithm": "Aho-Corasick (pure Python, case-insensitive)",
            "loaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
