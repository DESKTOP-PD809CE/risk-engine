"""可选 YARA 文件规则引擎（yara-python）。

- 本地项目规则：signatures/yara/*.yar（项目自有，报告只读命中）
- 外部规则可放 data/yara-rules/**/*.yar（由 scripts/edr/fetch_yara_rules.py 下载；各自许可证见其目录）
- yara-python 缺失时不阻塞主服务，状态标 unavailable。
"""
from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("risk.yara")


class YaraEngine:
    def __init__(self, rule_dirs: list[Path]) -> None:
        self.rule_dirs = [Path(p) for p in rule_dirs]
        self._yara: Any = None
        self._rules: Any = None
        self._compiled: list[tuple[str, Any]] = []
        self.errors: list[str] = []
        self.available = False
        self.error = ""
        self.rule_files: list[str] = []
        self._load()

    def _load(self) -> None:
        try:
            import yara  # type: ignore
        except Exception as exc:  # noqa: BLE001
            self.error = f"yara-python unavailable: {type(exc).__name__}"
            return
        self._yara = yara
        files: list[Path] = []
        for base in self.rule_dirs:
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*.yar")) + sorted(base.rglob("*.yara")):
                files.append(path)
        if not files:
            self.error = "no .yar rule files"
            return
        for path in files:
            try:
                compiled = yara.compile(filepath=str(path))
                self._compiled.append((str(path), compiled))
                self.rule_files.append(str(path))
            except Exception as exc:  # noqa: BLE001
                self.errors.append(f"{path.name}: {type(exc).__name__}: {str(exc)[:120]}")
        if self._compiled:
            self.available = True
        else:
            self.error = "all rules failed to compile" + (": " + self.errors[0] if self.errors else "")
            logger.warning("YARA 规则全部编译失败（%s）。", self.error)

    def status(self) -> dict[str, Any]:
        return {
            "available": bool(self.available),
            "engine": "yara-python" if self.available else "unavailable",
            "rule_files": len(self.rule_files),
            "rule_dirs": [str(p) for p in self.rule_dirs],
            "error": self.error,
            "errors_count": len(self.errors),
            "note": "YARA 文件规则与 AC 字面量匹配互补；YARA 只做只读检测，不自动隔离/删除。",
        }

    def scan_bytes(self, data: bytes, timeout_seconds: int = 5) -> list[dict[str, Any]]:
        if not self.available:
            return []
        out: list[dict[str, Any]] = []
        for _path, rules in self._compiled:
            try:
                matches = rules.match(data=data, timeout=timeout_seconds)
            except Exception as exc:  # noqa: BLE001
                logger.warning("YARA 匹配异常（%s）。", type(exc).__name__)
                continue
            for match in matches:
                meta = dict(getattr(match, "meta", {}) or {})
                out.append({
                    "rule": getattr(match, "rule", ""),
                    "tags": list(getattr(match, "tags", []) or []),
                    "severity": str(meta.get("severity", "medium")),
                    "category": str(meta.get("category", "yara")),
                    "description": str(meta.get("description", "")),
                })
        return out
