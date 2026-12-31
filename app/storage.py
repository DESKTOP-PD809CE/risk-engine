"""SQLite 持久化：判定记录、申诉工单、审核与审计日志、人工白名单。

设计：
- 单进程单连接 + RLock（SQLite WAL）；首版面向单实例/低并发管理写入；
- 原始 IP、UA、请求体不落库；IP 仅存脱敏值与哈希，UA 仅存家族与哈希；
- 审核、人工放行、审计日志在同一事务中完成，保证可追溯；
- 预留 PostgreSQL：接口按仓储方法组织，后续可替换实现。
"""

from __future__ import annotations

import copy
import json
import logging
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .constants import (
    APPEAL_STATUSES,
    APPEAL_STATUS_META,
    REVIEW_ACTION_TO_STATUS,
    TERMINAL_APPEAL_STATUSES,
    TICKET_ALPHABET,
)
from .privacy import mask_contact

logger = logging.getLogger("risk.storage")


# ---- 异常类型 -------------------------------------------------------------
class StorageError(Exception):
    pass


class AppealNotFoundError(StorageError):
    pass


class AppealConflictError(StorageError):
    pass


class DecisionNotFoundError(StorageError):
    pass


# ---- 时间辅助 -------------------------------------------------------------
def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="milliseconds").replace("+00:00", "Z")


def iso_from_epoch(epoch: float | int) -> str:
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def generate_ticket_id(now: datetime | None = None) -> str:
    """生成工单号：AP-YYYYMMDD-XXXXXX（UTC 日期 + 高熵随机字符）。"""
    day = (now or utc_now()).astimezone(timezone.utc).strftime("%Y%m%d")
    suffix = "".join(secrets.choice(TICKET_ALPHABET) for _ in range(6))
    return f"AP-{day}-{suffix}"


def _loads(value: Any, fallback: Any) -> Any:
    if value is None:
        return copy.deepcopy(fallback)
    if isinstance(value, (dict, list)):
        return copy.deepcopy(value)
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return copy.deepcopy(fallback)
    return parsed if isinstance(parsed, type(fallback)) else copy.deepcopy(fallback)


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


# ---- 数据库 ---------------------------------------------------------------
class SQLiteStore:
    """SQLite 仓储实现。"""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=5.0,
            isolation_level=None,  # 手动事务
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    # -- 连接与事务 ---------------------------------------------------------
    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    ip_masked TEXT NOT NULL,
                    ip_hash TEXT NOT NULL,
                    ua_hash TEXT NOT NULL,
                    ua_family TEXT NOT NULL DEFAULT 'Unknown',
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    fingerprint_hash TEXT NOT NULL,
                    score REAL NOT NULL,
                    action TEXT NOT NULL,
                    reasons TEXT NOT NULL DEFAULT '[]',
                    rule_version TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    scene TEXT NOT NULL DEFAULT 'browse',
                    degraded INTEGER NOT NULL DEFAULT 0,
                    allowlisted INTEGER NOT NULL DEFAULT 0,
                    latency_ms REAL NOT NULL DEFAULT 0,
                    behavior_summary TEXT NOT NULL DEFAULT '{}',
                    signals TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_decisions_created ON decisions (id DESC);
                CREATE INDEX IF NOT EXISTS idx_decisions_action ON decisions (action);
                CREATE INDEX IF NOT EXISTS idx_decisions_session ON decisions (session_id);
                CREATE INDEX IF NOT EXISTS idx_decisions_request ON decisions (request_id);

                CREATE TABLE IF NOT EXISTS appeals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ticket_id TEXT NOT NULL UNIQUE,
                    appealed_request_id TEXT NOT NULL,
                    contact TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    evidence TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    reviewer TEXT,
                    review_note TEXT,
                    reviewed_at TEXT,
                    client_ip_hash TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_appeals_request ON appeals (appealed_request_id);
                CREATE INDEX IF NOT EXISTS idx_appeals_status ON appeals (status);
                CREATE INDEX IF NOT EXISTS idx_appeals_created ON appeals (id DESC);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_type TEXT,
                    target_id TEXT,
                    detail TEXT NOT NULL DEFAULT '{}',
                    request_id TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (id DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action);

                CREATE TABLE IF NOT EXISTS manual_allowlist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    value TEXT NOT NULL,
                    reason TEXT,
                    ticket_id TEXT,
                    target_request_id TEXT,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    UNIQUE (scope, value)
                );
                CREATE INDEX IF NOT EXISTS idx_allow_expires ON manual_allowlist (expires_at);
                """
            )
            cur.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        """写事务：BEGIN IMMEDIATE；异常自动回滚。"""
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                yield cur
                cur.execute("COMMIT")
            except Exception:
                try:
                    cur.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                cur.close()

    def _read(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            try:
                return cur.fetchall()
            finally:
                cur.close()

    def _read_one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        rows = self._read(sql, params)
        return rows[0] if rows else None

    def ping(self) -> bool:
        try:
            row = self._read_one("SELECT 1 AS ok")
            return bool(row and row["ok"] == 1)
        except sqlite3.Error:
            return False

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover
                pass

    # -- 判定记录 -----------------------------------------------------------
    @staticmethod
    def _decision_from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "request_id": row["request_id"],
            "created_at": row["created_at"],
            "ts": row["ts"],
            "session_id": row["session_id"],
            "ip_masked": row["ip_masked"],
            "ip_hash": row["ip_hash"],
            "ua_hash": row["ua_hash"],
            "ua_family": row["ua_family"],
            "method": row["method"],
            "path": row["path"],
            "fingerprint_hash": row["fingerprint_hash"],
            "score": row["score"],
            "action": row["action"],
            "reasons": _loads(row["reasons"], []),
            "rule_version": row["rule_version"],
            "model_version": row["model_version"],
            "policy_version": row["policy_version"],
            "scene": row["scene"],
            "degraded": bool(row["degraded"]),
            "allowlisted": bool(row["allowlisted"]),
            "latency_ms": row["latency_ms"],
            "behavior_summary": _loads(row["behavior_summary"], {}),
            "signals": _loads(row["signals"], {}),
        }

    def insert_decision(self, decision: dict[str, Any]) -> None:
        """写入判定记录。decision 为已脱敏数据（禁止传原始 IP/UA）。"""
        created_at = decision.get("created_at") or iso_now()
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO decisions (
                    request_id, created_at, ts, session_id, ip_masked, ip_hash, ua_hash,
                    ua_family, method, path, fingerprint_hash, score, action, reasons,
                    rule_version, model_version, policy_version, scene, degraded,
                    allowlisted, latency_ms, behavior_summary, signals
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision["request_id"],
                    created_at,
                    int(decision["ts"]),
                    decision["session_id"],
                    decision["ip_masked"],
                    decision["ip_hash"],
                    decision["ua_hash"],
                    decision.get("ua_family", "Unknown"),
                    decision["method"],
                    decision["path"],
                    decision["fingerprint_hash"],
                    float(decision["score"]),
                    decision["action"],
                    _dumps(decision.get("reasons", [])),
                    decision["rule_version"],
                    decision["model_version"],
                    decision["policy_version"],
                    decision.get("scene", "browse"),
                    1 if decision.get("degraded") else 0,
                    1 if decision.get("allowlisted") else 0,
                    float(decision.get("latency_ms", 0.0)),
                    _dumps(decision.get("behavior_summary", {})),
                    _dumps(decision.get("signals", {})),
                ),
            )

    def get_decision(self, request_id: str) -> dict[str, Any] | None:
        row = self._read_one("SELECT * FROM decisions WHERE request_id = ?", (request_id,))
        return self._decision_from_row(row) if row else None

    @staticmethod
    def _escape_like(value: str) -> str:
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def list_decisions(
        self,
        *,
        page: int,
        page_size: int,
        action: str | None = None,
        query: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if action:
            where.append("action = ?")
            params.append(action)
        if query:
            like = f"%{self._escape_like(query)}%"
            where.append("(request_id LIKE ? ESCAPE '\\' OR session_id LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\')")
            params.extend([like, like, like])
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        total_row = self._read_one(f"SELECT COUNT(*) AS c FROM decisions{where_sql}", tuple(params))
        total = int(total_row["c"]) if total_row else 0
        offset = (page - 1) * page_size
        rows = self._read(
            f"SELECT * FROM decisions{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            tuple(params + [page_size, offset]),
        )
        return [self._decision_from_row(row) for row in rows], total

    def overview_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "total": 0, "allow": 0, "challenge": 0, "throttle": 0, "block": 0,
            "appeals_total": 0, "appeals_pending": 0, "appeals_released": 0,
            "appeals_upheld": 0, "appeals_escalated": 0,
        }
        for row in self._read("SELECT action, COUNT(*) AS c FROM decisions GROUP BY action"):
            key = str(row["action"])
            if key in counts:
                counts[key] = int(row["c"])
            counts["total"] += int(row["c"])
        for row in self._read("SELECT status, COUNT(*) AS c FROM appeals GROUP BY status"):
            key = str(row["status"])
            if key in {"pending", "released", "upheld", "escalated"}:
                counts[f"appeals_{key}"] = int(row["c"])
            counts["appeals_total"] += int(row["c"])
        return counts

    # -- 申诉工单 -----------------------------------------------------------
    @staticmethod
    def _appeal_from_row(row: sqlite3.Row) -> dict[str, Any]:
        status = row["status"]
        meta = APPEAL_STATUS_META.get(status, {"label": status, "message": ""})
        return {
            "id": row["id"],
            "ticket_id": row["ticket_id"],
            "appealed_request_id": row["appealed_request_id"],
            "contact": row["contact"],
            "description": row["description"],
            "status": status,
            "status_label": meta["label"],
            "evidence": _loads(row["evidence"], []),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "reviewer": row["reviewer"],
            "review_note": row["review_note"],
            "reviewed_at": row["reviewed_at"],
            "client_ip_hash": row["client_ip_hash"],
        }

    @staticmethod
    def _decision_brief(decision: dict[str, Any] | None) -> dict[str, Any] | None:
        if not decision:
            return None
        return {
            "request_id": decision["request_id"],
            "action": decision["action"],
            "score": decision["score"],
            "path": decision["path"],
            "method": decision["method"],
            "ip_masked": decision["ip_masked"],
            "created_at": decision["created_at"],
            "reasons": decision["reasons"],
        }

    def _attach_decisions(self, appeals: list[dict[str, Any]]) -> list[dict[str, Any]]:
        request_ids = [a["appealed_request_id"] for a in appeals]
        if not request_ids:
            return appeals
        placeholders = ",".join("?" for _ in request_ids)
        rows = self._read(f"SELECT * FROM decisions WHERE request_id IN ({placeholders})", tuple(request_ids))
        mapping = {row["request_id"]: self._decision_from_row(row) for row in rows}
        for appeal in appeals:
            decision = mapping.get(appeal["appealed_request_id"])
            appeal["decision"] = self._decision_brief(decision)
        return appeals

    def create_appeal(
        self,
        *,
        ticket_id: str,
        appealed_request_id: str,
        contact: str,
        description: str,
        evidence: list[dict[str, Any]],
        client_ip_hash: str,
        audit_request_id: str,
    ) -> dict[str, Any]:
        """创建申诉工单，并写入 appeal.submitted 审计记录。"""
        now = iso_now()
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO appeals (
                    ticket_id, appealed_request_id, contact, description, status,
                    evidence, created_at, updated_at, client_ip_hash
                ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?)
                """,
                (
                    ticket_id, appealed_request_id, contact, description,
                    _dumps(evidence), now, now, client_ip_hash,
                ),
            )
            self._insert_audit(
                cur,
                actor="user",
                action="appeal.submitted",
                target_type="appeal",
                target_id=ticket_id,
                detail={
                    "ticket_id": ticket_id,
                    "appealed_request_id": appealed_request_id,
                    "contact": mask_contact(contact),
                    "evidence_count": len(evidence),
                },
                request_id=audit_request_id,
                created_at=now,
            )
            row = cur.execute("SELECT * FROM appeals WHERE ticket_id = ?", (ticket_id,)).fetchone()
        appeal = self._appeal_from_row(row)
        appeal["decision"] = self._decision_brief(self.get_decision(appealed_request_id))
        return appeal

    def get_appeal(self, ticket_id: str) -> dict[str, Any] | None:
        row = self._read_one("SELECT * FROM appeals WHERE ticket_id = ?", (ticket_id,))
        return self._appeal_from_row(row) if row else None

    def get_appeal_admin(self, ticket_id: str) -> dict[str, Any] | None:
        appeal = self.get_appeal(ticket_id)
        if appeal is None:
            return None
        return self._attach_decisions([appeal])[0]

    def list_appeals(
        self,
        *,
        page: int,
        page_size: int,
        status: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ""
        params: list[Any] = []
        if status:
            where = " WHERE status = ?"
            params.append(status)
        total_row = self._read_one(f"SELECT COUNT(*) AS c FROM appeals{where}", tuple(params))
        total = int(total_row["c"]) if total_row else 0
        offset = (page - 1) * page_size
        rows = self._read(
            f"SELECT * FROM appeals{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            tuple(params + [page_size, offset]),
        )
        appeals = [self._appeal_from_row(row) for row in rows]
        return self._attach_decisions(appeals), total

    def review_appeal(
        self,
        *,
        ticket_id: str,
        action: str,
        note: str | None,
        reviewer: str,
        ttl_seconds: int,
        audit_request_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """审核申诉：更新状态、按需写入人工白名单，并记录审计日志。

        返回 (更新后的申诉, allowlist 信息或 None)。
        """
        new_status = REVIEW_ACTION_TO_STATUS.get(action)
        if new_status is None:
            raise ValueError("invalid review action")
        now_iso = iso_now()
        now_epoch = utc_now().timestamp()
        allowlist_info: dict[str, Any] | None = None
        with self._tx() as cur:
            row = cur.execute("SELECT * FROM appeals WHERE ticket_id = ?", (ticket_id,)).fetchone()
            if row is None:
                raise AppealNotFoundError(ticket_id)
            old_status = row["status"]
            if old_status in TERMINAL_APPEAL_STATUSES:
                raise AppealConflictError(ticket_id)
            scopes: list[str] = []
            if action == "release":
                decision_row = cur.execute(
                    "SELECT * FROM decisions WHERE request_id = ?", (row["appealed_request_id"],)
                ).fetchone()
                if decision_row is not None:
                    decision = self._decision_from_row(decision_row)
                    expires_at = now_epoch + ttl_seconds
                    session_id = decision.get("session_id") or ""
                    fingerprint = decision.get("fingerprint_hash") or ""
                    if session_id:
                        self._upsert_allowlist(
                            cur,
                            scope="session",
                            value=session_id,
                            reason=f"appeal:{ticket_id}",
                            ticket_id=ticket_id,
                            target_request_id=row["appealed_request_id"],
                            created_by=reviewer,
                            created_at=now_iso,
                            expires_at=expires_at,
                        )
                        scopes.append("session")
                    if fingerprint and fingerprint != "unknown":
                        self._upsert_allowlist(
                            cur,
                            scope="fingerprint",
                            value=fingerprint,
                            reason=f"appeal:{ticket_id}",
                            ticket_id=ticket_id,
                            target_request_id=row["appealed_request_id"],
                            created_by=reviewer,
                            created_at=now_iso,
                            expires_at=expires_at,
                        )
                        scopes.append("fingerprint")
                    allowlist_info = {
                        "scopes": scopes,
                        "ttl_seconds": ttl_seconds,
                        "expires_at": iso_from_epoch(expires_at),
                    }
            cur.execute(
                """
                UPDATE appeals
                SET status = ?, reviewer = ?, review_note = ?, reviewed_at = ?, updated_at = ?
                WHERE ticket_id = ?
                """,
                (new_status, reviewer, note or None, now_iso, now_iso, ticket_id),
            )
            audit_detail: dict[str, Any] = {
                "ticket_id": ticket_id,
                "appealed_request_id": row["appealed_request_id"],
                "action": action,
                "old_status": old_status,
                "new_status": new_status,
                "note": (note or "")[:300],
            }
            if allowlist_info is not None:
                audit_detail["allowlist"] = allowlist_info
            self._insert_audit(
                cur,
                actor=reviewer,
                action="appeal.review",
                target_type="appeal",
                target_id=ticket_id,
                detail=audit_detail,
                request_id=audit_request_id,
                created_at=now_iso,
            )
            updated_row = cur.execute("SELECT * FROM appeals WHERE ticket_id = ?", (ticket_id,)).fetchone()
        appeal = self._appeal_from_row(updated_row)
        appeal = self._attach_decisions([appeal])[0]
        return appeal, allowlist_info

    # -- 人工白名单 ---------------------------------------------------------
    @staticmethod
    def _upsert_allowlist(
        cur: sqlite3.Cursor,
        *,
        scope: str,
        value: str,
        reason: str | None,
        ticket_id: str | None,
        target_request_id: str | None,
        created_by: str,
        created_at: str,
        expires_at: float,
    ) -> None:
        cur.execute(
            """
            INSERT INTO manual_allowlist (
                scope, value, reason, ticket_id, target_request_id, created_by, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope, value) DO UPDATE SET
                reason = excluded.reason,
                ticket_id = excluded.ticket_id,
                target_request_id = excluded.target_request_id,
                created_by = excluded.created_by,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (scope, value, reason, ticket_id, target_request_id, created_by, created_at, expires_at),
        )

    def manual_release_decision(
        self,
        *,
        request_id: str,
        ttl_seconds: int,
        note: str | None,
        actor: str,
        audit_request_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """管理员对单条判定手动放行：写入会话/指纹白名单并记审计。"""
        now_iso = iso_now()
        now_epoch = utc_now().timestamp()
        expires_at = now_epoch + ttl_seconds
        with self._tx() as cur:
            row = cur.execute("SELECT * FROM decisions WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                raise DecisionNotFoundError(request_id)
            decision = self._decision_from_row(row)
            scopes: list[str] = []
            if decision.get("session_id"):
                self._upsert_allowlist(
                    cur,
                    scope="session",
                    value=decision["session_id"],
                    reason=f"manual:{request_id}",
                    ticket_id=None,
                    target_request_id=request_id,
                    created_by=actor,
                    created_at=now_iso,
                    expires_at=expires_at,
                )
                scopes.append("session")
            if decision.get("fingerprint_hash") and decision["fingerprint_hash"] != "unknown":
                self._upsert_allowlist(
                    cur,
                    scope="fingerprint",
                    value=decision["fingerprint_hash"],
                    reason=f"manual:{request_id}",
                    ticket_id=None,
                    target_request_id=request_id,
                    created_by=actor,
                    created_at=now_iso,
                    expires_at=expires_at,
                )
                scopes.append("fingerprint")
            allowlist_info = {
                "scopes": scopes,
                "ttl_seconds": ttl_seconds,
                "expires_at": iso_from_epoch(expires_at),
            }
            self._insert_audit(
                cur,
                actor=actor,
                action="decision.manual_release",
                target_type="decision",
                target_id=request_id,
                detail={
                    "target_request_id": request_id,
                    "session_id": decision.get("session_id"),
                    "note": (note or "")[:300],
                    "allowlist": allowlist_info,
                },
                request_id=audit_request_id,
                created_at=now_iso,
            )
        return decision, allowlist_info

    def find_active_allowlist(
        self,
        *,
        session_id: str,
        fingerprint_hash: str,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """查询当前生效的人工白名单（session 优先，其次 fingerprint）。"""
        now_epoch = utc_now().timestamp() if now is None else float(now)
        row = self._read_one(
            """
            SELECT * FROM manual_allowlist
            WHERE expires_at > ? AND (
                (scope = 'session' AND value = ?) OR (scope = 'fingerprint' AND value = ?)
            )
            ORDER BY CASE WHEN scope = 'session' THEN 0 ELSE 1 END, expires_at DESC
            LIMIT 1
            """,
            (now_epoch, session_id, fingerprint_hash),
        )
        if row is None:
            return None
        return {
            "scope": row["scope"],
            "ticket_id": row["ticket_id"],
            "target_request_id": row["target_request_id"],
            "reason": row["reason"],
            "expires_at": row["expires_at"],
            "expires_at_iso": iso_from_epoch(row["expires_at"]),
        }

    def count_active_allowlist(self, now: float | None = None) -> int:
        now_epoch = utc_now().timestamp() if now is None else float(now)
        row = self._read_one("SELECT COUNT(*) AS c FROM manual_allowlist WHERE expires_at > ?", (now_epoch,))
        return int(row["c"]) if row else 0

    # -- 审计日志 -----------------------------------------------------------
    @staticmethod
    def _insert_audit(
        cur: sqlite3.Cursor,
        *,
        actor: str,
        action: str,
        target_type: str | None,
        target_id: str | None,
        detail: dict[str, Any] | None,
        request_id: str | None,
        created_at: str | None = None,
    ) -> None:
        cur.execute(
            """
            INSERT INTO audit_logs (created_at, actor, action, target_type, target_id, detail, request_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (created_at or iso_now(), actor, action, target_type, target_id, _dumps(detail or {}), request_id),
        )

    def add_audit(
        self,
        *,
        actor: str,
        action: str,
        target_type: str | None,
        target_id: str | None,
        detail: dict[str, Any] | None,
        request_id: str | None,
    ) -> None:
        with self._tx() as cur:
            self._insert_audit(
                cur,
                actor=actor,
                action=action,
                target_type=target_type,
                target_id=target_id,
                detail=detail,
                request_id=request_id,
            )

    @staticmethod
    def _audit_from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "actor": row["actor"],
            "action": row["action"],
            "target_type": row["target_type"],
            "target_id": row["target_id"],
            "detail": _loads(row["detail"], {}),
            "request_id": row["request_id"],
        }

    def list_audit(self, *, page: int, page_size: int) -> tuple[list[dict[str, Any]], int]:
        total_row = self._read_one("SELECT COUNT(*) AS c FROM audit_logs")
        total = int(total_row["c"]) if total_row else 0
        offset = (page - 1) * page_size
        rows = self._read(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
            (page_size, offset),
        )
        return [self._audit_from_row(row) for row in rows], total

    # -- 管理端序列化辅助 ---------------------------------------------------
    @staticmethod
    def serialize_decision_admin(decision: dict[str, Any]) -> dict[str, Any]:
        """管理端 Decision 对象（不含内部哈希）。"""
        return {
            "id": decision["id"],
            "request_id": decision["request_id"],
            "created_at": decision["created_at"],
            "ts": decision["ts"],
            "session_id": decision["session_id"],
            "ip_masked": decision["ip_masked"],
            "ua_family": decision["ua_family"],
            "method": decision["method"],
            "path": decision["path"],
            "fingerprint_hash": decision["fingerprint_hash"],
            "score": decision["score"],
            "action": decision["action"],
            "reasons": decision["reasons"],
            "rule_version": decision["rule_version"],
            "model_version": decision["model_version"],
            "policy_version": decision["policy_version"],
            "scene": decision["scene"],
            "degraded": decision["degraded"],
            "allowlisted": decision["allowlisted"],
            "latency_ms": decision["latency_ms"],
            "behavior_summary": decision["behavior_summary"],
            "signals": decision["signals"],
        }

    @staticmethod
    def serialize_appeal_admin(appeal: dict[str, Any]) -> dict[str, Any]:
        """管理端 Appeal 对象：补充证据下载地址，隐藏存储文件名与内部哈希。"""
        evidence = []
        for item in appeal.get("evidence", []):
            ev_id = item.get("id")
            evidence.append(
                {
                    "id": ev_id,
                    "filename": item.get("filename", "evidence"),
                    "content_type": item.get("content_type", "application/octet-stream"),
                    "size": item.get("size", 0),
                    "download_url": f"/admin/api/appeals/{appeal['ticket_id']}/evidence/{ev_id}",
                }
            )
        result = {
            "id": appeal["id"],
            "ticket_id": appeal["ticket_id"],
            "appealed_request_id": appeal["appealed_request_id"],
            "contact": appeal["contact"],
            "description": appeal["description"],
            "status": appeal["status"],
            "status_label": appeal.get("status_label") or APPEAL_STATUS_META.get(appeal["status"], {}).get("label", appeal["status"]),
            "evidence": evidence,
            "created_at": appeal["created_at"],
            "updated_at": appeal["updated_at"],
            "reviewer": appeal.get("reviewer"),
            "review_note": appeal.get("review_note"),
            "reviewed_at": appeal.get("reviewed_at"),
            "decision": appeal.get("decision"),
        }
        return result

    def status_counts(self) -> dict[str, int]:
        result: dict[str, int] = {status: 0 for status in APPEAL_STATUSES}
        for row in self._read("SELECT status, COUNT(*) AS c FROM appeals GROUP BY status"):
            if row["status"] in result:
                result[row["status"]] = int(row["c"])
        return result
