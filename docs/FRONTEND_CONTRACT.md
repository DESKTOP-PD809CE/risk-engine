# 前端对接契约（Admin Console / Appeal Page）

本文件是前端与后端之间的接口契约。后端按此实现，前端只依赖本文件与 `docs/DESIGN.md` 中的产品要求。

## 1. 静态文件与路由

| 路由 | 文件 | 说明 |
| --- | --- | --- |
| `GET /admin` | `app/static/admin.html` | 管理控制台单页（localhost + token） |
| `GET /appeal` | `app/static/appeal.html` | 面向用户的申诉单页（移动端优先） |
| `GET /static/assets/admin.js` | `app/static/assets/admin.js` | 控制台逻辑 |
| `GET /static/assets/appeal.js` | `app/static/assets/appeal.js` | 申诉页逻辑 |
| `GET /static/assets/admin.css` | `app/static/assets/admin.css` | 控制台样式 |
| `GET /static/assets/appeal.css` | `app/static/assets/appeal.css` | 申诉页样式 |
| `GET /static/assets/base.css` | `app/static/assets/base.css` | 公共变量与重置 |
| `GET /static/assets/logo.svg` | `app/static/assets/logo.svg` | 可选品牌图形 |

约束：
- 纯原生 HTML/CSS/JS，无构建链、无外部 CDN、无外部字体、无内联 `<script>`、无内联事件属性（`onclick` 等），因为响应头有严格 CSP：`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'`。
- 所有动态文本必须做 HTML 转义（推荐创建 DOM 节点 + `textContent`）；禁止把接口数据直接拼进 `innerHTML`。
- 页面必须在桌面（≥1280px）与移动端（360px 宽）都可用。Appeal 页移动端优先，Admin 页桌面优先但窄屏可操作。
- `fetch` 默认同源，携带 cookie（`credentials: 'same-origin'`）。管理 API 的登录态是 HttpOnly cookie；登录表单提交 JSON 到 `POST /admin/login`。
- 所有管理 API 返回 JSON；错误统一格式见第 4 节。前端需展示 `error.message` 与 `error.user_action`，并展示 `request_id` 便于排查。
- 不要使用 `alert()` / `confirm()` / `prompt()`；请用页面内的 toast / 模态框 / 状态区域。
- 时间显示：后端返回 ISO 8601 UTC 字符串（`2026-12-30T10:00:00Z`），前端转为本地时间显示（`Intl.DateTimeFormat('zh-CN', ...)`）。
- 文案全部中文（可保留 request_id、路径等英文数据）。

## 2. 管理控制台（/admin）

### 2.1 认证流程

1. 页面加载时请求 `GET /admin/api/session`：
```json
{
  "request_id": "req-...",
  "authenticated": false,
  "login_required": true,
  "actor": null,
  "admin_local_only": true
}
```
   - `login_required=false` 且 `authenticated=true`：未配置 token 的本机模式，直接进入控制台；顶部提示“本机免密模式”。
   - `authenticated=false`：显示登录遮罩（token 输入框），不请求其他管理 API。
2. 提交登录：`POST /admin/login`，JSON `{"token": "..."}`：
   - 成功：HTTP 200 `{"request_id":"...","ok":true,"actor":"admin","message":"登录成功"}`，同时 `Set-Cookie`（HttpOnly, SameSite=Strict）。前端关闭遮罩并加载数据。
   - 失败：HTTP 401，统一错误格式，`error.code = "INVALID_ADMIN_TOKEN"`；或 429 `RATE_LIMITED`（带 `retry_after`）。错误显示在登录框下方。
3. 退出：`POST /admin/logout`，成功后显示登录遮罩。
4. 任何管理 API 返回 401 时，前端切回登录遮罩；403 显示无权限提示（`error.message`）。

### 2.2 页面结构（建议）

- 顶部栏：品牌（如“观澜 · 行为风险引擎”或自定义简洁品牌）、当前环境/服务状态点、策略版本、刷新按钮、退出按钮（仅 token 模式）。
- 导航（侧栏或顶部标签）：`概览`、`判定记录`、`申诉工单`、`策略与模型`、`审计日志`。
- **概览**
  - 指标卡：判定总量、放行、挑战、限流、拦截、待处理申诉（可加最近 24h 小字，若接口提供）。
  - 动作分布：用 CSS 条/环形图展示各 action 占比（不引第三方图表库）。
  - 系统状态卡：Redis 状态（redis / memory / degraded，带中文说明）、模型状态（loaded / rules_only / degraded，显示模型名与版本）、策略版本、数据库状态。
  - 最近判定（5 条）与最近申诉（5 条），可点击跳转到对应标签页。
- **判定记录**
  - 表格列：时间、request_id、路径/方法、风险分、动作（徽章）、命中原因、IP（已脱敏）、操作。
  - 过滤：动作筛选（全部/allow/challenge/throttle/block）；分页（上一页/下一页，显示总数与页码，可改每页条数 20/50）。
  - 每行操作：`手动放行`（调用放行接口，弹窗填写备注，可选 TTL；成功后刷新列表并 toast 提示，需说明“该会话/指纹在 TTL 内将直接放行”）；可展开查看行为摘要与规则信号。
  - 原因 code → 中文映射：
    - `high_frequency` 高频访问
    - `behavior_anomaly` 行为异常
    - `path_sequence_anomaly` 路径序列异常
    - `fingerprint_inconsistency` 指纹不一致
    - `high_failure_rate` 失败率偏高
    - `proxy_signals` 代理/网络环境风险
    - `automation_detected` 自动化特征
    - `model_anomaly` 模型异常分
    - `manual_allow` 人工放行
    - `degraded_allow` 降级放行
    - `degraded_throttle` 降级限流
  - 动作中文：`allow` 放行、`challenge` 挑战、`throttle` 限流、`block` 拦截。
- **申诉工单**
  - 状态筛选（全部/pending/released/upheld/escalated）；分页。
  - 表格/卡片列：工单号、关联 request_id、联系方式、状态、提交时间、操作。
  - 点击行或“查看”打开详情抽屉/模态框：申诉说明、关联判定（动作、分数、路径、时间、原因）、证据文件下载链接（`<a>` 指向 `download_url`，`target="_blank"` + `rel="noopener"`）、审核备注输入框、三个按钮：
    - `放行`（action=`release`）
    - `维持原判`（action=`uphold`）
    - `升级人工`（action=`escalate`）
  - 点击后调用 `POST /admin/review/{ticket_id}`，body `{"action":"release|uphold|escalate","note":"可选，≤1000字"}`；成功后刷新详情与列表。终态工单（released/upheld）禁用按钮并展示结果；escalated 仍可继续处理。
  - 状态中文：`pending` 待处理、`released` 已放行、`upheld` 维持原判、`escalated` 升级人工。
  - 说明：放行会为关联会话/指纹写入短时白名单（TTL 默认 1800 秒），页面提示管理员。
- **策略与模型**
  - 展示当前策略版本、模型名称/版本/状态、Redis 模式。
  - 阈值表单：`challenge`、`throttle`、`block`（0–1 小数，要求 0 < challenge < throttle < block < 1），以及动作 TTL（allow/challenge/throttle/block 秒）与失败策略（browse/login/payment 各选 fail_open / fail_closed）。
  - 按钮：`保存并应用`（`PUT /admin/api/policy`）、`从文件重载`（`POST /admin/policy/reload`）。
  - 显示当前权重表（只读）与规则说明；可在保存时附备注（审计）。
- **审计日志**
  - 分页表格：时间、操作者、动作、对象、详情摘要。可折叠查看 detail JSON（转义显示）。
  - 动作 code → 中文映射（`admin.login` 登录、`admin.login_failed` 登录失败、`admin.logout` 退出登录、`appeal.review` 审核申诉、`decision.manual_release` 手动放行、`policy.reload` 重载策略、`policy.update` 调整策略）。

### 2.3 管理 API 精确形状

所有响应都含顶层 `request_id`（本次 HTTP 请求追踪号）；下列 JSON 省略 `request_id` 时也会存在。错误格式见第 4 节。

#### GET /admin/api/session（无需登录，受 IP 限制）
```json
{"request_id":"req-...","authenticated":true,"login_required":true,"actor":"admin","admin_local_only":true}
```

#### POST /admin/login
请求 `{"token":"..."}`。成功：
```json
{"request_id":"req-...","ok":true,"actor":"admin","message":"登录成功"}
```

#### POST /admin/logout
成功：`{"request_id":"req-...","ok":true,"message":"已退出登录"}`

#### GET /admin/api/overview
```json
{
  "request_id": "req-...",
  "generated_at": "2026-12-30T10:00:00Z",
  "service": {
    "status": "ok",
    "version": "1.0.0",
    "redis": {"enabled": true, "status": "ok", "backend": "redis", "warning": null},
    "model": {"enabled": true, "loaded": false, "name": null, "version": "rules-fallback", "mode": "rules_only", "status": "rules_only"},
    "database": {"status": "ok"},
    "policy": {"version": "2027.01.01.1", "rule_version": "2027.01.01.1", "model_version": "rules-fallback"}
  },
  "counts": {
    "total": 123, "allow": 100, "challenge": 10, "throttle": 5, "block": 8,
    "appeals_total": 4, "appeals_pending": 2, "appeals_released": 1,
    "appeals_upheld": 0, "appeals_escalated": 1
  },
  "action_distribution": [
    {"action": "allow", "label": "放行", "count": 100},
    {"action": "challenge", "label": "挑战", "count": 10},
    {"action": "throttle", "label": "限流", "count": 5},
    {"action": "block", "label": "拦截", "count": 8}
  ],
  "recent_decisions": [ /* Decision 对象，最多 5 条，见下 */ ],
  "recent_appeals": [ /* Appeal 对象，最多 5 条，见下 */ ]
}
```

#### Decision 对象
```json
{
  "id": 42,
  "request_id": "req-...",
  "created_at": "2026-12-30T10:00:00Z",
  "ts": 1760000000,
  "session_id": "s-123",
  "ip_masked": "1.2.*.*",
  "ua_family": "Chrome",
  "method": "GET",
  "path": "/api/list",
  "fingerprint_hash": "abc",
  "score": 0.42,
  "action": "challenge",
  "reasons": ["high_frequency", "behavior_anomaly"],
  "rule_version": "2027.01.01.1",
  "model_version": "rules-fallback",
  "policy_version": "2027.01.01.1",
  "scene": "browse",
  "degraded": false,
  "allowlisted": false,
  "latency_ms": 3.2,
  "behavior_summary": {"mouse_points": 0, "avg_speed": 0, "click_count": 0, "scroll_events": 0, "request_interval_ms": 50, "path_sequence": ["/api/list"]},
  "signals": {"ip_frequency": 0.5, "ua_frequency": 0.0, "request_interval": 1.0, "behavior_anomaly": 1.0, "path_sequence": 0.0, "fingerprint_consistency": 0.0, "failure_rate": 0.0, "proxy_signals": 0.0, "automation": 0.0}
}
```
`signals` 为 0–1 的分项信号值（仅管理端可见）；`allowlisted` 表示该判定是否由人工白名单直接放行。

#### GET /admin/api/decisions?page=1&page_size=20&action=challenge
参数：`page` ≥ 1；`page_size` 1–100（默认 20）；`action` 可选（allow/challenge/throttle/block）；`q` 可选（按 request_id / session_id / path 模糊搜索，≤64 字符）。
```json
{"request_id":"req-...","items":[/* Decision[] */],"page":1,"page_size":20,"total":42,"total_pages":3}
```
非法参数 → 400 `INVALID_REQUEST`。

#### Appeal 对象（管理端）
```json
{
  "id": 7,
  "ticket_id": "AP-20261230-7KQ2MX",
  "appealed_request_id": "req-...",
  "contact": "user@example.com",
  "description": "我当时正在正常浏览商品列表，可能因为刷新太快被拦截，请帮忙复核。",
  "status": "pending",
  "status_label": "待处理",
  "evidence": [
    {
      "id": "ev-...",
      "filename": "screenshot.png",
      "content_type": "image/png",
      "size": 12345,
      "download_url": "/admin/api/appeals/AP-20261230-7KQ2MX/evidence/ev-..."
    }
  ],
  "created_at": "2026-12-30T10:01:00Z",
  "updated_at": "2026-12-30T10:01:00Z",
  "reviewer": null,
  "review_note": null,
  "reviewed_at": null,
  "decision": {
    "request_id": "req-...",
    "action": "block",
    "score": 0.91,
    "path": "/api/list",
    "method": "GET",
    "ip_masked": "1.2.*.*",
    "created_at": "2026-12-30T10:00:00Z",
    "reasons": ["high_frequency", "behavior_anomaly"]
  }
}
```
`decision` 可能为 `null`（极端情况下原判定记录不存在）。`reviewer`、`review_note`、`reviewed_at` 在未审核时为 `null`。

#### GET /admin/api/appeals?page=1&page_size=20&status=pending
`status` 可选：`pending|released|upheld|escalated`。
```json
{"request_id":"req-...","items":[/* Appeal[] */],"page":1,"page_size":20,"total":3,"total_pages":1}
```

#### GET /admin/api/appeals/{ticket_id}
```json
{"request_id":"req-...","appeal":{/* Appeal */}}
```
不存在 → 404 `APPEAL_NOT_FOUND`。

#### POST /admin/review/{ticket_id}
请求：
```json
{"action": "release", "note": "核实为正常用户，予以放行"}
```
`action` ∈ `release|uphold|escalate`；`note` 可选，≤1000 字符。
成功（200）：
```json
{
  "request_id": "req-...",
  "ok": true,
  "ticket_id": "AP-20261230-7KQ2MX",
  "status": "released",
  "status_label": "已放行",
  "appeal": { /* 更新后的 Appeal */ },
  "allowlist": {
    "scopes": ["session", "fingerprint"],
    "ttl_seconds": 1800,
    "expires_at": "2026-12-30T10:31:00Z"
  },
  "message": "已放行，关联会话在有效期内将直接通过。"
}
```
- `uphold` / `escalate` 时 `allowlist` 为 `null`。
- 工单已是终态（`released` / `upheld`）→ 409 `APPEAL_ALREADY_REVIEWED`；`escalated` 可再次审核。
- 参数错误 → 400 `INVALID_REVIEW_ACTION` 或 `INVALID_REQUEST`。

#### POST /admin/api/decisions/{request_id}/release
请求：`{"note": "可选备注", "ttl_seconds": 1800}`；`ttl_seconds` 可选，范围 60–86400，默认取服务端 `MANUAL_RELEASE_TTL_SECONDS`（1800）。
成功：
```json
{
  "request_id": "req-...",
  "ok": true,
  "target_request_id": "req-...",
  "allowlist": {
    "scopes": ["session", "fingerprint"],
    "ttl_seconds": 1800,
    "expires_at": "2026-12-30T10:31:00Z"
  },
  "message": "已手动放行，关联会话/指纹在有效期内将直接通过。"
}
```
判定不存在 → 404 `DECISION_NOT_FOUND`。

#### GET /admin/api/policy
```json
{
  "request_id": "req-...",
  "policy": {
    "version": "2027.01.01.1",
    "thresholds": {"challenge": 0.35, "throttle": 0.65, "block": 0.85},
    "action_ttl_seconds": {"allow": 0, "challenge": 60, "throttle": 30, "block": 300},
    "fail_mode": {"browse": "fail_open", "login": "fail_closed", "payment": "fail_closed"},
    "weights": {"ip_frequency": 0.2, "ua_frequency": 0.06, "request_interval": 0.1, "behavior_anomaly": 0.2, "path_sequence": 0.1, "fingerprint_consistency": 0.1, "failure_rate": 0.08, "proxy_signals": 0.08, "automation": 0.08},
    "model_weight": 0.35,
    "degraded_fallback": {"rate_limit": {"max_requests": 60, "window_seconds": 60}}
  },
  "model": {"enabled": true, "loaded": false, "name": null, "version": "rules-fallback", "mode": "rules_only", "status": "rules_only"},
  "model_candidates": [{"name": "gru", "file": "gru.onnx", "version": "gru-v1", "present": false}]
}
```
`model_candidates[].file` 仅为文件名（无路径）。

#### PUT /admin/api/policy
请求（字段均可选，只提交要修改的字段；后端合并后校验）：
```json
{
  "thresholds": {"challenge": 0.4, "throttle": 0.7, "block": 0.9},
  "action_ttl_seconds": {"allow": 0, "challenge": 60, "throttle": 30, "block": 300},
  "fail_mode": {"browse": "fail_open", "login": "fail_closed", "payment": "fail_closed"},
  "note": "提高挑战阈值，降低误伤"
}
```
成功返回与 `GET /admin/api/policy` 相同结构，另加 `"updated": true, "message": "策略已更新并生效"`；版本号由服务端自动递增（如 `2026.12.30.2`），也可在请求中传 `version` 显式指定。失败 → 400 `INVALID_POLICY`（旧策略保持不变），错误信息说明校验原因（中文、不暴露文件路径）。

#### POST /admin/policy/reload
无请求体。成功：
```json
{
  "request_id": "req-...",
  "ok": true,
  "policy_version": "2027.01.01.1",
  "rule_version": "2027.01.01.1",
  "model_version": "rules-fallback",
  "model": {"enabled": true, "loaded": false, "name": null, "version": "rules-fallback", "mode": "rules_only", "status": "rules_only"},
  "reloaded_at": "2026-12-30T10:02:00Z",
  "message": "策略与模型已重新加载"
}
```
无效策略 → 400 `INVALID_POLICY`（旧策略保持生效）。

#### GET /admin/api/audit?page=1&page_size=20
```json
{
  "request_id": "req-...",
  "items": [
    {"id": 1, "created_at": "2026-12-30T10:02:00Z", "actor": "admin", "action": "policy.update", "target_type": "policy", "target_id": "2026.12.30.2", "detail": {"changed": ["thresholds"], "note": "..."}, "request_id": "req-..."}
  ],
  "page": 1, "page_size": 20, "total": 1, "total_pages": 1
}
```
注意条目内 `request_id` 是触发该管理操作的那次 HTTP 请求 ID。

## 3. 申诉页（/appeal）

### 3.1 页面结构

- 移动端优先、单页；顶部品牌与“访问安全中心 / 申诉中心”标题；简短安抚文案（“被拦截不一定代表您违规，可能是安全策略误判”）。
- 信息区（可折叠或卡片）：
  - 为什么被拦截：高频访问、自动化行为、异常网络环境、会话指纹不一致等，说明这是自动风控判断，可能有误判。
  - 如何申诉：填写请求编号、联系方式与说明；可附截图；提交后凭工单号查询。
  - 处理时效：通常 1–2 个工作日；升级人工可能稍长。
- 两个标签：`提交申诉` 与 `查询进度`。
- **提交申诉表单**：
  - `request_id`（必填，标签“请求编号 / Request ID”，可预填 URL 查询参数 `request_id`；辅助说明“拦截提示页或错误信息中形如 req-xxxx 的编号”）。
  - `contact`（必填，邮箱或手机号/其他联系方式，3–128 字符）。
  - `description`（必填，5–2000 字，带字数计数，textarea）。
  - `evidence`（可选，最多 3 个文件；支持 PNG/JPG/WebP/GIF/PDF；单个 ≤5MB；前端先校验类型和大小；可移除已选文件；说明“截图仅用于申诉审核”）。
  - 人机校验：页面加载时调用 `GET /v1/appeal/challenge` 获取 `{challenge_id, question, expires_in}`，显示问题与答案输入框；若获取失败，允许不填（后端默认不强制，但生产可开启强制）；提交时若已有 challenge 则带上 `challenge_id` 与 `challenge_answer`；提交失败（如校验过期）后自动刷新题目。
  - 蜜罐字段：隐藏的 `website` 输入框（不要用 `display:none` 之外的方式暴露给用户；用 CSS 隐藏 + `tabindex="-1"` + `autocomplete="off"`），提交时一并带上。
  - 提交按钮带 loading 态；成功后切换到成功视图（不要只用 toast）：
    - 显示工单号 `ticket_id`（大号、可复制）
    - 查询链接 `/appeal?ticket=...` 与按钮“查看处理进度”
    - 说明处理时效与后续联系渠道
  - 失败时在表单上方显示错误卡片：`error.message` + `error.user_action` + `request_id`（可复制），若是 429 显示 `retry_after` 秒后重试。
- **查询进度**：
  - 输入工单号（可预填 URL 查询参数 `ticket`），或从成功视图带入。
  - 调用 `GET /v1/appeal/{ticket_id}`；显示工单状态卡（状态徽章、状态说明、工单号、关联请求编号、提交/更新时间），并用 3–4 步进度条表达：已提交 → 审核中（pending/escalated 高亮）→ 已处理（released/upheld）。
  - 404 显示“未找到该工单，请检查工单号”；格式错误提示以 `AP-` 开头。
  - 查询按钮 loading；可回车提交。
- URL 同步：初始 `?request_id=` 预填表单；`?ticket=` 自动切到查询标签并查询。提交成功后 `history.replaceState` 更新 `?ticket=...`（可选）。
- 页脚：隐私说明（仅收集联系方式、说明与可选截图，用于申诉审核；不收集原始鼠标轨迹/Cookie）、版权/联系邮箱占位。
- 无障碍：所有输入有 label；错误区 `role="alert"`；按钮 disabled 状态；键盘可操作。

### 3.2 申诉 API 精确形状

#### GET /v1/appeal/challenge
```json
{"request_id":"req-...","challenge_id":"ch-...","question":"请计算：7 + 5 = ?","expires_in":300}
```
（可能被限流 429；失败时前端隐藏题目并允许直接提交，若服务端未强制。）

#### POST /v1/appeal
支持两种 Content-Type：
- `application/json`：`{ "request_id": "req-...", "contact": "...", "description": "...", "challenge_id": "ch-...", "challenge_answer": "12", "website": "" }`
- `multipart/form-data`：同名字段 + 一个或多个 `evidence` 文件字段。

说明：`request_id` 为必填的请求编号（建议从拦截提示页复制，格式 `req-...`，也兼容其他安全字符编号）。即使该编号在判定记录中不存在，也允许提交并由人工核实；此时管理端关联的 `decision` 为 `null`。因此提交接口不会因“找不到请求编号”而拒绝。

成功 HTTP 201：
```json
{
  "request_id": "req-...",                 // 本次 HTTP 追踪号
  "ticket_id": "AP-20261230-7KQ2MX",
  "appealed_request_id": "req-blocked-...",
  "status": "pending",
  "status_label": "待处理",
  "message": "申诉已提交，我们会在 1–2 个工作日内完成审核。",
  "query_url": "/v1/appeal/AP-20261230-7KQ2MX",
  "appeal_page_url": "/appeal?ticket=AP-20261230-7KQ2MX",
  "created_at": "2026-12-30T10:01:00Z",
  "expected_response_hours": 48
}
```
错误（统一格式，HTTP 4xx）：
- 400 `INVALID_REQUEST`、`HUMAN_CHECK_REQUIRED`、`HUMAN_CHECK_FAILED`、`INVALID_EVIDENCE`
- 413 `PAYLOAD_TOO_LARGE`（总请求体或单文件超限）
- 415 `UNSUPPORTED_MEDIA_TYPE`
- 429 `RATE_LIMITED`（带 `retry_after` 秒数）
- 503 `SERVICE_UNAVAILABLE`

#### GET /v1/appeal/{ticket_id}
成功 200：
```json
{
  "request_id": "req-...",                 // 本次 HTTP 追踪号
  "ticket_id": "AP-20261230-7KQ2MX",
  "appealed_request_id": "req-blocked-...",
  "status": "pending",
  "status_label": "待处理",
  "message": "申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。",
  "created_at": "2026-12-30T10:01:00Z",
  "updated_at": "2026-12-30T10:01:00Z",
  "expected_response_hours": 48
}
```
状态说明：
- `pending` 待处理：`申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。`
- `escalated` 升级人工：`申诉已升级至人工复核，处理时间可能稍长，请耐心等待。`
- `released` 已放行：`申诉已通过，相关访问限制已解除。请稍后重新尝试。`
- `upheld` 维持原判：`经复核，原判定维持不变。如仍有疑问，可通过工单中的联系方式联系我们。`
未知工单 → 404 `APPEAL_NOT_FOUND`；格式错误 → 400 `INVALID_TICKET`；限流 → 429。

## 4. 统一错误格式

所有非 2xx JSON 响应（含管理 API、404、405、413、429、500）：
```json
{
  "request_id": "req-...",
  "error": {
    "code": "RATE_LIMITED",
    "message": "请求过于频繁，请稍后再试。",
    "user_action": "等待 30 秒后重试，或稍后再提交申诉。",
    "retry_after": 30,
    "appeal_url": "/appeal?request_id=req-..."
  }
}
```
- `retry_after` 可能为 `null`；`appeal_url` 可能为 `null`（管理 API 或申诉相关错误时）。
- 管理 API 的 401/403 同样是此格式。
- 前端需要按 `error.code` 做少量分支（例如 401 → 登录遮罩；429 → 倒计时）。
- 前端不得直接展示 `error` 之外的响应文本；若响应非 JSON，展示通用文案 + request_id（若响应头有 `X-Request-ID`）。

## 5. 视觉与交互方向

- 气质：可信、克制、专业，避免“黑客/赛博朋克”荧光堆砌；Admin 可用深色或浅色主题，但需高对比、信息密度适中；Appeal 使用温暖、安抚性的浅色调，与 Admin 形成“内部工具 vs 对外服务”的区分。
- 建议 Admin：深靛蓝/石板灰背景 + 青绿/琥珀点缀，卡片有细腻边框与层级，数据用等宽字体数字；表格紧凑但可读。Appeal：暖白/浅蓝底、圆角卡片、柔和阴影、清晰的步骤与状态。
- 不使用外部图标库；可用内联 SVG 或纯 CSS 图形。`logo.svg` 可自绘一个抽象“护盾/波纹”标记。
- 不引用任何外部网络资源。
- 注意 XSS：所有接口数据（尤其申诉 contact/description、路径、UA、原因、备注、审计 detail）必须转义后再渲染。
- Admin 页面初始不应显示空白：加载中骨架或加载指示；API 错误给出可操作提示与重试按钮。
