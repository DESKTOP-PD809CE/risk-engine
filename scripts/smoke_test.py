#!/usr/bin/env python3
"""对一个正在运行的服务做端到端冒烟验证（仅使用 Python 标准库）。

用法：
    python scripts/smoke_test.py --base-url http://127.0.0.1:8080 --admin-token "$ADMIN_TOKEN"
    python scripts/smoke_test.py --base-url http://127.0.0.1:8080 --skip-admin

覆盖：健康检查、正常放行、高频挑战、申诉提交/查询、管理端概览/审核放行/审计、
人工白名单生效、策略重载与 Prometheus 指标。
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.error
import urllib.request
from typing import Any

NORMAL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
FAILURES: list[str] = []


def check(condition: bool, label: str, extra: Any = None) -> None:
    if condition:
        print(f"  [OK] {label}")
    else:
        FAILURES.append(label)
        print(f"  [FAIL] {label} {extra if extra is not None else ''}")


def request(
    base_url: str,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], Any]:
    url = base_url.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = exc.code
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"无法连接服务 {url}：{type(exc).__name__}: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = raw
    return status, resp_headers, parsed


def score_payload(session: str, ip: str, *, rapid: bool) -> dict[str, Any]:
    behavior = {
        "mouse_points": 0 if rapid else 120,
        "avg_speed": 0 if rapid else 0.8,
        "click_count": 0 if rapid else 3,
        "scroll_events": 0 if rapid else 5,
        "request_interval_ms": 50 if rapid else 800,
        "path_sequence": ["/api/list"] if rapid else ["/", "/search", "/api/list"],
    }
    return {
        "session_id": session,
        "ip": ip,
        "ua": NORMAL_UA,
        "method": "GET",
        "path": "/api/list",
        "timestamp": int(time.time()),
        "fingerprint_hash": f"fp-{session}",
        "behavior_summary": behavior,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Risk Engine 端到端冒烟测试")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--admin-token", default="")
    parser.add_argument("--skip-admin", action="store_true")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    suffix = f"{int(time.time()) % 100000}-{random.randint(100, 999)}"
    ip = f"203.0.113.{random.randint(20, 240)}"

    print(f"== 1. 健康检查 {base}/healthz")
    status, headers, health = request(base, "GET", "/healthz")
    check(status == 200, "HTTP 200", status)
    check(isinstance(health, dict) and health.get("service") == "anti-bot-risk-engine", "service 字段", health)
    if isinstance(health, dict):
        print(f"  redis={health.get('redis', {}).get('status')} backend={health.get('redis', {}).get('backend')} "
              f"model={health.get('model', {}).get('status')} policy={health.get('policy', {}).get('version')} "
              f"degraded={health.get('degraded')}")

    print("== 2. 正常请求（预期 allow）")
    status, headers, normal = request(base, "POST", "/v1/risk/score", body=score_payload(f"s-smoke-{suffix}", ip, rapid=False))
    check(status == 200, "HTTP 200", status)
    check(isinstance(normal, dict) and normal.get("action") == "allow", "action=allow", normal)
    if isinstance(normal, dict):
        check(normal.get("request_id", "").startswith("req-"), "返回 request_id", normal.get("request_id"))
        check(normal.get("appeal_url", "").endswith(normal.get("request_id", "")), "appeal_url 带 request_id", normal.get("appeal_url"))
        check(headers.get("x-request-id") == normal.get("request_id"), "X-Request-ID 与响应体一致")
        print(f"  score={normal.get('score')} action={normal.get('action')} reasons={normal.get('reasons')} "
              f"model_used={normal.get('model_used')} degraded={normal.get('degraded')}")

    print("== 3. 高频请求（连续 10 次；预期后段 challenge）")
    actions: list[str] = []
    last: dict[str, Any] = {}
    for i in range(10):
        status, _headers, data = request(
            base, "POST", "/v1/risk/score", body=score_payload(f"s-smoke-hf-{suffix}", ip, rapid=True)
        )
        if status != 200 or not isinstance(data, dict):
            FAILURES.append(f"高频请求第 {i + 1} 次失败: {status} {data}")
            break
        actions.append(str(data.get("action")))
        last = data
    print(f"  actions={actions}")
    check(len(actions) == 10, "10 次评分均成功")
    check(actions and actions[0] == "allow", "首个请求放行（避免首包误杀）", actions[:1])
    check(last.get("action") == "challenge", "第 10 次请求为 challenge", last.get("action"))
    check("high_frequency" in (last.get("reasons") or []), "reasons 含 high_frequency", last.get("reasons"))
    high_request_id = str(last.get("request_id", ""))
    print(f"  last: score={last.get('score')} action={last.get('action')} reasons={last.get('reasons')}")

    print("== 4. 申诉提交 / 查询")
    appeal_body = {
        "request_id": high_request_id,
        "contact": f"smoke-{suffix}@example.com",
        "description": "冒烟测试：正常浏览时被拦截，请人工复核，谢谢。",
        "website": "",
    }
    status, _headers, appeal = request(base, "POST", "/v1/appeal", body=appeal_body)
    check(status == 201, "提交申诉 HTTP 201", status)
    ticket = str(appeal.get("ticket_id", "")) if isinstance(appeal, dict) else ""
    check(bool(ticket), "返回 ticket_id", appeal)
    if ticket:
        status, _headers, info = request(base, "GET", f"/v1/appeal/{ticket}")
        check(status == 200 and isinstance(info, dict) and info.get("status") == "pending", "查询状态 pending", info)
        print(f"  ticket={ticket} status={info.get('status') if isinstance(info, dict) else '?'}")

    if args.skip_admin:
        print("== 跳过管理端验证（--skip-admin）")
    else:
        token = args.admin_token
        if not token:
            print("== 未提供 --admin-token，跳过管理端验证")
        else:
            print("== 5. 管理端：概览 / 审核放行 / 白名单 / 审计 / 策略重载")
            status, _headers, session = request(base, "GET", "/admin/api/session", token=token)
            check(status == 200 and isinstance(session, dict) and session.get("authenticated") is True, "Bearer Token 登录态有效", session)

            status, _headers, overview = request(base, "GET", "/admin/api/overview", token=token)
            check(status == 200 and isinstance(overview, dict) and "counts" in overview, "概览可访问", status)
            if isinstance(overview, dict):
                print(f"  counts={overview.get('counts')}")

            if ticket:
                status, _headers, review = request(
                    base, "POST", f"/admin/review/{ticket}",
                    body={"action": "release", "note": "smoke_test：核实为正常用户"},
                    token=token,
                )
                check(status == 200 and isinstance(review, dict) and review.get("status") == "released", "审核放行成功", review)
                if isinstance(review, dict):
                    check(bool(review.get("allowlist")), "放行写入白名单", review.get("allowlist"))

                status, _headers, info = request(base, "GET", f"/v1/appeal/{ticket}")
                check(status == 200 and isinstance(info, dict) and info.get("status") == "released", "公开查询为 released", info)

                # 同会话请求命中人工白名单
                status, _headers, follow = request(
                    base, "POST", "/v1/risk/score",
                    body=score_payload(f"s-smoke-hf-{suffix}", ip, rapid=True),
                )
                check(status == 200 and isinstance(follow, dict) and follow.get("allowlisted") is True and follow.get("action") == "allow",
                      "同会话命中人工白名单 → allow", follow)

            status, _headers, audit = request(base, "GET", "/admin/api/audit?page=1&page_size=20", token=token)
            check(status == 200 and isinstance(audit, dict) and audit.get("total", 0) >= 1, "审计日志可访问", status)
            if isinstance(audit, dict):
                actions = [item.get("action") for item in audit.get("items", [])]
                print(f"  audit actions={actions[:8]}")
                check("appeal.review" in actions, "审计包含 appeal.review", actions[:10])

            status, _headers, reload = request(base, "POST", "/admin/policy/reload", token=token)
            check(status == 200 and isinstance(reload, dict) and reload.get("ok") is True, "策略/模型重载成功", reload)

    print("== 6. Prometheus 指标")
    status, _headers, metrics = request(base, "GET", "/metrics")
    check(status == 200 and isinstance(metrics, str) and "risk_decisions_total" in metrics, "指标包含 risk_decisions_total", status)
    check(isinstance(metrics, str) and "risk_http_requests_total" in metrics, "指标包含 risk_http_requests_total")

    print("\n===== 冒烟结果 =====")
    if FAILURES:
        print(f"失败 {len(FAILURES)} 项：")
        for item in FAILURES:
            print(f"  - {item}")
        return 1
    print("全部通过 ✅")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
