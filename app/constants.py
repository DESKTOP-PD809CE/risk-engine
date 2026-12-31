"""全局常量与状态文案。

集中维护动作、申诉状态、工单规则等，供 API、存储、前端契约共用。
"""

from __future__ import annotations

import re

# ---- 动作 -----------------------------------------------------------------
ACTIONS: tuple[str, ...] = ("allow", "challenge", "throttle", "block")
ACTION_LABELS: dict[str, str] = {
    "allow": "放行",
    "challenge": "挑战",
    "throttle": "限流",
    "block": "拦截",
}

# ---- 场景 -----------------------------------------------------------------
SCENES: tuple[str, ...] = ("browse", "login", "payment")
SCENE_RANK: dict[str, int] = {"browse": 0, "login": 1, "payment": 2}

# ---- 申诉状态 -------------------------------------------------------------
APPEAL_STATUSES: tuple[str, ...] = ("pending", "released", "upheld", "escalated")
TERMINAL_APPEAL_STATUSES: frozenset[str] = frozenset({"released", "upheld"})

APPEAL_STATUS_META: dict[str, dict[str, str]] = {
    "pending": {
        "label": "待处理",
        "message": "申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。",
    },
    "escalated": {
        "label": "升级人工",
        "message": "申诉已升级至人工复核，处理时间可能稍长，请耐心等待。",
    },
    "released": {
        "label": "已放行",
        "message": "申诉已通过，相关访问限制已解除。请稍后重新尝试。",
    },
    "upheld": {
        "label": "维持原判",
        "message": "经复核，原判定维持不变。如仍有疑问，可通过工单中的联系方式联系我们。",
    },
}

# 审核动作 -> 目标状态
REVIEW_ACTION_TO_STATUS: dict[str, str] = {
    "release": "released",
    "uphold": "upheld",
    "escalate": "escalated",
}
REVIEW_ACTIONS: tuple[str, ...] = tuple(REVIEW_ACTION_TO_STATUS.keys())

# ---- 工单号 ---------------------------------------------------------------
TICKET_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 去掉易混淆的 I/O/0/1
TICKET_RE = re.compile(r"^AP-\d{8}-[A-Z0-9]{6}$")
TICKET_GENERATE_RE = re.compile(r"^AP-\d{8}-[A-Z0-9]{6}$")

# ---- 请求编号 -------------------------------------------------------------
# 服务端生成的追踪号形如 req-<24位hex>；申诉填写的编号允许 req- 开头及安全字符。
REQUEST_ID_RE = re.compile(r"^req-[A-Za-z0-9_-]{6,64}$")
# 申诉中允许的请求编号：宽松一些，方便用户在人工核实场景下提交。
APPEAL_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{3,79}$")

# ---- 原因码中文映射（管理端/文档/测试复用） --------------------------------
REASON_LABELS: dict[str, str] = {
    "high_frequency": "高频访问",
    "behavior_anomaly": "行为异常",
    "path_sequence_anomaly": "路径序列异常",
    "fingerprint_inconsistency": "指纹不一致",
    "high_failure_rate": "失败率偏高",
    "proxy_signals": "代理/网络环境风险",
    "automation_detected": "自动化特征",
    "model_anomaly": "模型异常分",
    "manual_allow": "人工放行",
    "degraded_allow": "降级放行",
    "degraded_throttle": "降级限流",
}

# ---- 审计动作中文（前端也维护一份，后端用于文档/日志） --------------------
AUDIT_ACTION_LABELS: dict[str, str] = {
    "admin.login": "登录后台",
    "admin.login_failed": "登录失败",
    "admin.logout": "退出登录",
    "appeal.review": "审核申诉",
    "appeal.submitted": "提交申诉",
    "decision.manual_release": "手动放行",
    "policy.reload": "重载策略",
    "policy.update": "调整策略",
}
