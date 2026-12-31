#!/usr/bin/env bash
# 端到端 curl 示例（需先启动服务；Linux/macOS/WSL/Git Bash）
#
# 用法：
#   ADMIN_TOKEN=你的token bash scripts/curl_examples.sh
#   BASE_URL=http://127.0.0.1:8080 ADMIN_TOKEN=... bash scripts/curl_examples.sh
#
# 说明：
# - 普通评分示例使用 examples/score_normal.json；高频示例使用 examples/score_high_freq.json；
# - 管理接口使用 Bearer Token（等价于登录后的 Cookie）；生产请改用 HTTPS；
# - 脚本只做演示，不校验所有状态码；实际部署请参考 README 的 API 文档与错误格式。
set -euo pipefail

cd "$(dirname "$0")/.."
BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
ADMIN_TOKEN="${ADMIN_TOKEN:-replace-with-a-long-random-token}"
PY="${PYTHON_BIN:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  PY=python
fi

json_get() {
  # 从 stdin 的 JSON 中读取字段：json_get request_id
  "$PY" -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"
}

section() {
  printf '\n========== %s ==========\n' "$1"
}

section "1. 健康检查 GET /healthz"
curl -sS "$BASE_URL/healthz" | "$PY" -m json.tool

section "2. 正常请求 POST /v1/risk/score（预期 allow，score 较低）"
NORMAL_RESP="$(curl -sS -X POST "$BASE_URL/v1/risk/score" \
  -H 'Content-Type: application/json' \
  --data-binary @examples/score_normal.json)"
printf '%s\n' "$NORMAL_RESP" | "$PY" -m json.tool

section "3. 高频请求 POST /v1/risk/score（连续 10 次；后段预期 challenge）"
LAST_RESP=""
for i in $(seq 1 10); do
  LAST_RESP="$(curl -sS -X POST "$BASE_URL/v1/risk/score" \
    -H 'Content-Type: application/json' \
    --data-binary @examples/score_high_freq.json)"
  printf '第 %2d 次: ' "$i"
  printf '%s' "$LAST_RESP" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); print("action=%s score=%s reasons=%s" % (d.get("action"), d.get("score"), d.get("reasons")))'
done
REQUEST_ID="$(printf '%s' "$LAST_RESP" | json_get request_id)"
printf '用于申诉的 request_id: %s\n' "$REQUEST_ID"

section "4. 提交申诉 POST /v1/appeal（JSON）"
APPEAL_RESP="$(curl -sS -X POST "$BASE_URL/v1/appeal" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<JSON
{
  "request_id": "$REQUEST_ID",
  "contact": "user@example.com",
  "description": "我当时在正常浏览列表，可能因为刷新较快被误拦截，请帮忙复核，谢谢。",
  "website": ""
}
JSON
)"
printf '%s\n' "$APPEAL_RESP" | "$PY" -m json.tool
TICKET_ID="$(printf '%s' "$APPEAL_RESP" | json_get ticket_id)"
printf '工单号: %s\n' "$TICKET_ID"

section "5. 查询申诉 GET /v1/appeal/{ticket_id}"
curl -sS "$BASE_URL/v1/appeal/$TICKET_ID" | "$PY" -m json.tool

section "6. 管理端：登录（curl 也可直接用 Bearer Token）"
AUTH="Authorization: Bearer $ADMIN_TOKEN"
curl -sS "$BASE_URL/admin/api/session" -H "$AUTH" | "$PY" -m json.tool

section "7. 管理端：概览 GET /admin/api/overview"
curl -sS "$BASE_URL/admin/api/overview" -H "$AUTH" | "$PY" -m json.tool

section "8. 管理端：最近判定 GET /admin/api/decisions?page=1&page_size=3"
curl -sS "$BASE_URL/admin/api/decisions?page=1&page_size=3" -H "$AUTH" | "$PY" -m json.tool

section "9. 管理端：审核申诉（放行）POST /admin/review/{ticket_id}"
curl -sS -X POST "$BASE_URL/admin/review/$TICKET_ID" \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"action":"release","note":"curl 示例：核实为正常用户"}' | "$PY" -m json.tool

section "10. 再次查询申诉（预期 released）"
curl -sS "$BASE_URL/v1/appeal/$TICKET_ID" | "$PY" -m json.tool

section "11. 重载策略与模型 POST /admin/policy/reload"
curl -sS -X POST "$BASE_URL/admin/policy/reload" -H "$AUTH" | "$PY" -m json.tool

section "12. 审计日志 GET /admin/api/audit?page=1&page_size=5"
curl -sS "$BASE_URL/admin/api/audit?page=1&page_size=5" -H "$AUTH" | "$PY" -m json.tool

section "13. Prometheus 指标 GET /metrics（节选）"
curl -sS "$BASE_URL/metrics" | grep -E '^risk_(decisions_total|http_requests_total|redis_|model_loaded|appeals_pending)' | head -n 20 || true

printf '\n示例流程完成。管理后台：%s/admin   申诉页：%s/appeal\n' "$BASE_URL" "$BASE_URL"
