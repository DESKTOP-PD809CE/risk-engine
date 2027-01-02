# 观澜 · 反爬虫行为风险引擎（Risk Engine）

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

> 许可证：**MITNC-1.0（MIT + No Claude）** — 源码可用（Source-Available），非 OSI 开源；`NC` 指 *No Claude*，不是 NonCommercial。详见 [LICENSE](LICENSE) 与第 14 节。

> 方案二：独立 Risk Engine 微服务。网关插件 / Sidecar / 业务中间件在请求进入业务前同步调用，获得风险分与动作（`allow` / `challenge` / `throttle` / `block`），并提供申诉工单、人工审核、策略热更新、ONNX 模型编排、紧急关停/维护窗口与完整审计。

- **技术栈**：Python 3.11+、FastAPI + Uvicorn、Pydantic v2、Redis（可选，可自动降级）、SQLite（WAL）、ONNX Runtime、原生 HTML/CSS/JS（无构建链、无 CDN）
- **在线低延迟 + 可降级**：9 个核心行为信号 + DoS/CC/NPING 3 个攻击信号 + 轻量 Attention/GRU/Transformer ONNX；模型缺失/加载失败自动回退规则；Redis 不可用自动回退进程内 LRU 并明确告警；登录/支付默认 fail-closed，普通浏览 fail-open + 兜底限流
- **可运营**：管理后台（localhost + Token）、申诉页（移动端优先）、人工放行/维持/升级、策略阈值热更新、审计日志、Prometheus 指标；控制台一键紧急关停（除维护窗口外业务入口全部停止并跳转维护页）
- **隐私优先**：只接收行为摘要/哈希/统计特征；协议层拒绝原始鼠标轨迹与 Cookie；日志脱敏；证据文件魔数校验与鉴权下载

---

## 目录

1. [架构与请求链路](#1-架构与请求链路)
2. [快速开始](#2-快速开始)
3. [配置项](#3-配置项)
4. [API 文档与 curl 示例](#4-api-文档与-curl-示例)
5. [规则、评分与策略](#5-规则评分与策略)
6. [模型预留与迭代](#6-模型预留与迭代)
7. [管理后台与申诉页](#7-管理后台与申诉页)
8. [安全与隐私](#8-安全与隐私)
9. [测试与验证](#9-测试与验证)
10. [生产部署建议与已知限制](#10-生产部署建议与已知限制)

---

## 1. 架构与请求链路

```
                    ┌────────────────────────────────────────────┐
 网关 / Sidecar ───▶│ POST /v1/risk/score                        │
 业务中间件          │  校验 → 场景解析 → 白名单 → 频率计数        │
                    │  会话历史 → 9 核心 + 3 攻击信号 ─┐          │
                    │  Attention/GRU ONNX 序列模型（可选）┴▶融合→动作│
                    └──────┬─────────────────────┬───────────────┘
                           │                     │
                   Redis（可选）           SQLite（WAL）
               会话窗口 / 滑动频控      判定 / 申诉 / 审计 / 人工白名单
                    │  不可用自动降级          │
               进程内 LRU/字典             data/evidence/（申诉证据）
                           │
 被拦截用户 ──────▶ /appeal 提交/查询 ──▶ appeals + audit_logs
 管理员（本机）──▶ /admin 审核/放行/调策略 ──▶ 白名单 + 审计 + 策略热更新
```

**在线评分步骤**

1. 中间件生成 `request_id`，校验请求体大小，注入安全响应头与脱敏访问日志；
2. Pydantic 校验输入（未知字段直接拒绝，防止原始轨迹/Cookie 进入系统）；
3. 按路径推断 `browse` / `login` / `payment`，与调用方声明取更严格者（禁止降级绕过 fail-closed）；
4. 记录 IP/UA 滑动窗口计数，读取会话最近 N 条行为摘要（TTL 可配，Redis 不可用时内存降级）；
5. 检查人工白名单（`session` / `fingerprint`，TTL 生效）：命中时保留原分用于审计，动作强制 `allow`；
6. 规则层计算 9 个核心信号 + 3 个攻击信号（DoS/CC/NPING）与原因；模型可用时按权重融合，否则 `final = rule`；
7. 阈值映射动作，写入判定记录（脱敏），追加会话历史，返回统一 JSON；
8. 内部异常按场景失败策略处理：`fail_open`（allow + 建议限流）或 `fail_closed`（503）。

**降级行为一览**

| 情况 | 行为 | 可观测性 |
| --- | --- | --- |
| 未配置 `REDIS_URL` | 直接使用进程内存储，不视为故障 | `/healthz`：`redis.status=disabled`、`backend=memory` |
| Redis 已配置但不可用 | 自动降级内存 LRU；冷却后自动重连；评分继续 | warning 日志、`/healthz` degraded、`redis_fallbacks_total`、响应 `degraded=true` |
| 无可用模型文件 | 规则评分（正常） | `/healthz`：`model.status=rules_only`、`model_version=rules-fallback` |
| 模型加载失败 / ONNX Runtime 缺失 | 回退规则评分 | warning 日志、`/healthz` model degraded、响应 `degraded=true` |
| 单次推理异常或超软超时 | 本次回退规则（30s 内跳过模型） | `model_fallbacks_total`、health/响应 degraded |
| 评分链路异常（普通浏览） | fail-open：`allow`、`score=0`、`reasons=["degraded_allow"]`、返回 `fallback.rate_limit`；**引擎侧同时按 IP 执行兜底限流**，超过阈值后动作升级为 `throttle`（`reasons=["degraded_throttle"]`）；尽量落库 | `fallback_decisions_total{mode="fail_open"}`、`rate_limited_total{scope="degraded_browse"}` |
| 评分链路异常（登录/支付） | fail-closed：503 `RISK_ENGINE_UNAVAILABLE` + `Retry-After` | `fallback_decisions_total{mode="fail_closed"}`、错误日志 |
| 策略文件损坏（启动） | 使用内置基线策略并告警；可在管理端重载修复 | `/healthz` degraded；`/admin/api/policy` 显示 `source=defaults` |

更详细的设计与威胁模型见 [docs/DESIGN.md](docs/DESIGN.md)。

---

## 2. 快速开始

### 2.1 环境要求

- Python **3.11+**（本项目在 Python 3.12 上完成测试）
- Redis **可选**（不装也能运行；装了就启用分布式会话窗口）
- Docker / Docker Compose 可选

### 2.2 本地启动（推荐）

```bash
cd risk-engine
python -m venv .venv
# Linux / macOS / WSL / Git Bash:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt

# 生成配置（务必修改 ADMIN_TOKEN 与 HASH_SALT；本地没有 Redis 可把 REDIS_URL 注释掉）
cp .env.example .env

# 启动（自动读取 .env；默认只监听 127.0.0.1:8080）
python -m app
# 等价于：uvicorn app.main:app --host 127.0.0.1 --port 8080 --no-access-log
```

也可以一键脚本（自动建 venv、装依赖、补 `.env`、启动）：

```powershell
# Windows PowerShell
.\start.ps1
# Linux / macOS / WSL / Git Bash
bash start.sh
```

启动后访问：

| 入口 | 地址 | 说明 |
| --- | --- | --- |
| 申诉页 | <http://127.0.0.1:8080/appeal> | 面向被拦截用户，移动端友好 |
| 管理后台 | <http://127.0.0.1:8080/admin> | 仅本机；配置了 `ADMIN_TOKEN` 时需登录 |
| 健康检查 | <http://127.0.0.1:8080/healthz> | 服务 / Redis / 模型 / 数据库 / 策略状态 |
| Prometheus 指标 | <http://127.0.0.1:8080/metrics> | 文本格式 |
| 评分接口 | `POST http://127.0.0.1:8080/v1/risk/score` | 在线判定 |

> 若未创建 `.env`，`ADMIN_TOKEN` 未设置，则管理后台仅允许本机访问（免密模式），启动日志会打印警告；生产环境**必须**设置强随机 `ADMIN_TOKEN`。
>
> 默认 `.env.example` 配置了 `REDIS_URL=redis://127.0.0.1:6379/0`。如果本机没有 Redis，服务仍可启动，会自动降级到进程内存储并告警（可体验降级链路）；也可以注释掉该行，完全使用内存模式。

### 2.3 Docker Compose（api + redis）

```bash
cp .env.example .env
# 编辑 .env：至少修改 ADMIN_TOKEN（强随机）与 HASH_SALT
# 生成随机值示例：
python -c "import secrets; print(secrets.token_urlsafe(32))"

docker compose up --build -d
docker compose ps
docker compose logs -f api
```

- 端口只发布到宿主机回环：`127.0.0.1:8080:8080`；公网无法直接访问。
- 容器内 `ADMIN_BIND=0.0.0.0` 是为了让宿主机回环端口映射后的请求能到达管理面，同时**强制 `ADMIN_TOKEN` 登录**（compose 中 `ADMIN_TOKEN` 必填）。
- 数据持久化：`risk_data` 卷（SQLite + 证据）、`redis_data` 卷（Redis AOF）。
- 停止：`docker compose down`（加 `-v` 会清空数据卷）。
- 若需把风险 API 暴露给网关/公网，请在前方加反向代理并**屏蔽 `/admin`**，或按[生产部署建议](#10-生产部署建议与已知限制)拆分管理面；不要把管理后台直接暴露公网。

> 本仓库当前开发环境未安装 Docker，`Dockerfile` / `docker-compose.yml` 未在本机实际构建运行；Python 服务、测试与端到端冒烟已在本机完成。首次在 Docker 环境使用时请按第 9.4 节核对。

### 2.4 ONNX 模型：低慢攻击 Attention（默认）与演示模型

仓库自带已训练的轻量 **低慢攻击 Attention 模型** `models/attention.onnx`（4.4 KB，`attention-v1`）。
策略 `model.candidates` 默认优先加载它；加载成功后 `/healthz` 显示 `model.status=loaded`、
`model_version=attention-v1`，评分响应 `model_used=true`。模型缺失/失败自动回退规则分。

Attention 使用合成数据训练（验证集 AUC 1.0000；阈值 0.75 时 recall 0.996 / FPR 0.000），
**仅用于启动与回归；生产前须用脱敏真实样本重新校准**。详见 [docs/ATTENTION_MODEL.md](docs/ATTENTION_MODEL.md)。

想重新训练：

```bash
python scripts/generate_low_freq_data.py --out data/low_freq_samples.jsonl --n 6000 --seed 42
python scripts/train_attention.py --data data/low_freq_samples.jsonl \
  --epochs 60 --out models/attention.onnx --metrics-out models/attention_metrics.json
```

也可以生成未训练的 GRU/Transformer 演示模型验证契约与回退链路：

```bash
pip install -r requirements-dev.txt     # 额外安装 onnx（onnxruntime 已在运行依赖中）
python scripts/export_onnx.py --arch both --out-dir models   # 生成 gru.onnx / transformer.onnx（未训练演示权重）
# 无需重启：管理端调用重载
curl -sS -X POST http://127.0.0.1:8080/admin/policy/reload \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

或访问管理后台「策略与模型」点击「从文件重载」。若 `attention.onnx` 存在会优先加载；
否则按候选顺序加载 `gru.onnx` / `transformer.onnx`。

> 演示 GRU/Transformer 仅用于契约验证（未训练），不要用于生产判定。真实训练流程见 [models/README.md](models/README.md)。

---

## 3. 配置项

全部配置见 [.env.example](.env.example)；环境变量优先于 `.env`。相对路径基于项目根目录解析。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `APP_ENV` | `development` | 环境标识（仅展示/运维） |
| `HOST` / `PORT` | `127.0.0.1` / `8080` | 服务监听地址。默认仅回环；容器内设 `0.0.0.0` |
| `ADMIN_BIND` | `127.0.0.1` | 管理面访问策略：回环地址=仅本机；设为 `0.0.0.0` 等非回环才允许远程（且必须设 `ADMIN_TOKEN`） |
| `ADMIN_TOKEN` | 空 | 管理员登录 Token。未设置=仅本机免密 + 启动告警；**生产必须设置强随机值** |
| `ADMIN_COOKIE_SECURE` | `false` | HTTPS 下建议 `true`（Cookie 加 Secure） |
| `ADMIN_SESSION_TTL_SECONDS` | `28800` | 后台登录会话有效期（8h） |
| `DATA_DIR` | `./data` | SQLite 与证据目录根 |
| `DB_PATH` / `EVIDENCE_DIR` | 由 `DATA_DIR` 派生 | SQLite 文件、申诉证据目录 |
| `POLICY_PATH` | `./policies/rules.json` | 规则/模型编排策略文件 |
| `MODEL_DIR` | `./models` | ONNX 模型目录 |
| `HASH_SALT` | `risk-engine-local-salt` | IP/UA 哈希与登录 Cookie 签名盐；生产务必随机化（改动后历史哈希不可关联） |
| `REDIS_URL` | 空 | 留空=内存模式；配置后不可用自动降级 |
| `REDIS_SOCKET_TIMEOUT_SECONDS` / `REDIS_CONNECT_TIMEOUT_SECONDS` | `0.25` | Redis 快速失败，避免拖慢在线链路 |
| `REDIS_RETRY_INTERVAL_SECONDS` | `5` | 降级后自动重连冷却 |
| `SESSION_TTL_SECONDS` | `1800` | 会话行为窗口 TTL |
| `SESSION_MAX_ENTRIES` | `20` | 会话保留最近 N 条行为摘要 |
| `MAX_BODY_BYTES` | `262144` | 普通接口请求体上限（256KB） |
| `MAX_APPEAL_BODY_BYTES` | `16777216` | 申诉请求体总上限（16MB） |
| `MAX_EVIDENCE_FILES` / `MAX_EVIDENCE_FILE_BYTES` | `3` / `5242880` | 附件数量 / 单文件大小（5MB） |
| `APPEAL_RATE_LIMIT` / `APPEAL_RATE_WINDOW_SECONDS` | `5` / `600` | 申诉提交限流（每 IP） |
| `APPEAL_QUERY_RATE_LIMIT` / `..._WINDOW_SECONDS` | `60` / `60` | 申诉查询限流 |
| `CHALLENGE_RATE_LIMIT` / `..._WINDOW_SECONDS` | `30` / `60` | 人机校验取题限流 |
| `APPEAL_CHALLENGE_REQUIRED` | `false` | 是否强制人机校验；**生产建议 `true`**（或接真实验证码） |
| `APPEAL_EXPECTED_RESPONSE_HOURS` | `48` | 申诉页展示的处理时效 |
| `MANUAL_RELEASE_TTL_SECONDS` | `1800` | 人工放行白名单默认 TTL |
| `TRUST_PROXY_HEADERS` | `false` | 仅在受信任反向代理后开启（影响申诉/登录限流的客户端 IP 取值）；管理面回环校验始终用 socket IP |
| `LOG_LEVEL` | `INFO` | 日志级别 |
| `ENABLE_DOCS` | `false` | 是否开放 `/openapi.json`（Swagger UI 未启用，避免外链资源） |
| `HOST_EMERGENCY_ENABLED` | `false` | 是否启用主机层紧急关停（通过本机 Caddy Admin API 把全部指定站点 80/443 切到维护页） |
| `HOST_EMERGENCY_CADDY_ADMIN` | `http://127.0.0.1:2019` | 本机 Caddy Admin API，只允许回环地址 |
| `HOST_EMERGENCY_CADDY_HOSTS` | `lamio.site,www.lamio.site,opanda.tech,www.opanda.tech,notes.lamio.site` | 纳入维护的业务域名（全 Caddy 站点） |
| `HOST_SHIELD_ENABLED` | `false` | 坚盾守护模式的边缘规则开关（Caddy 强制 HTTPS/HSTS、拒绝自动化/探测/签发路径、全站只读）；Risk Engine 评分收紧不依赖该开关 |

策略内的阈值、权重、频率参数、动作 TTL、失败策略、模型编排见 [policies/README.md](policies/README.md)。

---

## 4. API 文档与 curl 示例

完整字段级契约（含管理端所有 JSON 形状）见 [docs/FRONTEND_CONTRACT.md](docs/FRONTEND_CONTRACT.md)。

### 4.1 通用约定

- 每个响应带 `X-Request-ID` 与 JSON 中的 `request_id`（`req-` + 24 位 hex）；评分响应的 `request_id` 同时是申诉关联编号。
- 动态接口返回 `Cache-Control: no-store`；所有响应带 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 等安全头。
- **统一错误格式**（所有非 2xx JSON，包括管理端、404、405、413、429、500）：

```json
{
  "request_id": "req-...",
  "error": {
    "code": "RATE_LIMITED",
    "message": "请求过于频繁，请稍后再试。",
    "user_action": "等待 60 秒后重试，或稍后再提交申诉。",
    "retry_after": 60,
    "appeal_url": "/appeal"
  }
}
```

- 不返回堆栈、异常原文、模型路径、Redis/SQLite 细节、内部 IP。
- `retry_after` / `appeal_url` 可能为 `null`（例如管理端错误不提供申诉入口）；429/503 自动带 `Retry-After` 响应头。
- 错误码：`INVALID_REQUEST`(400)、`INVALID_JSON`(400)、`INVALID_TICKET`(400)、`INVALID_EVIDENCE`(400)、`HUMAN_CHECK_REQUIRED`/`HUMAN_CHECK_FAILED`(400)、`INVALID_REVIEW_ACTION`(400)、`INVALID_POLICY`(400)、`ADMIN_AUTH_REQUIRED`/`INVALID_ADMIN_TOKEN`(401)、`ADMIN_ACCESS_DENIED`/`FORBIDDEN`(403)、`NOT_FOUND`/`APPEAL_NOT_FOUND`/`DECISION_NOT_FOUND`/`EVIDENCE_NOT_FOUND`(404)、`METHOD_NOT_ALLOWED`(405)、`APPEAL_ALREADY_REVIEWED`(409)、`PAYLOAD_TOO_LARGE`(413)、`UNSUPPORTED_MEDIA_TYPE`(415)、`RATE_LIMITED`(429)、`SERVICE_UNAVAILABLE`/`RISK_ENGINE_UNAVAILABLE`(503)、`INTERNAL_ERROR`(500)。

### 4.2 `GET /healthz`

返回服务、Redis、模型、数据库与策略状态。**即使 Redis/模型降级，HTTP 仍为 200**（`status=degraded`）；SQLite 不可用返回 503 统一错误。

```bash
curl -sS http://127.0.0.1:8080/healthz
```

```json
{
  "status": "ok",
  "service": "anti-bot-risk-engine",
  "version": "1.0.0",
  "time": "2026-12-30T11:00:00.000Z",
  "uptime_seconds": 12.5,
  "redis": {
    "enabled": true, "status": "ok", "backend": "redis",
    "warning": null, "fallbacks": 0, "last_failure_at": null
  },
  "model": {
    "enabled": true, "loaded": false, "name": null,
    "version": "rules-fallback", "mode": "rules_only",
    "status": "rules_only", "warning": "未发现可用模型文件，当前使用规则评分。",
    "reason": "no_model_file"
  },
  "database": {"status": "ok"},
  "policy": {
    "version": "2027.01.01.1", "rule_version": "2027.01.01.1",
    "model_version": "rules-fallback", "source": "file"
  },
  "degraded": false,
  "request_id": "req-..."
}
```

Redis 不可用时（示例）：

```json
"redis": {
  "enabled": true, "status": "degraded", "backend": "memory",
  "warning": "Redis 暂不可用，已自动降级为进程内会话存储（单实例、重启后丢失）。",
  "fallbacks": 1, "last_failure_at": "2026-12-30T11:00:00Z"
}
```

### 4.3 `GET /metrics`

Prometheus 文本格式，包含：`risk_http_requests_total`、`risk_http_request_duration_seconds`、`risk_decisions_total{action}`、`risk_score_duration_seconds`、`risk_model_inference_seconds`、`risk_model_inference_total`、`risk_model_fallbacks_total`、`risk_redis_fallbacks_total`、`risk_redis_up`、`risk_redis_degraded`、`risk_model_loaded`、`risk_model_degraded`、`risk_appeals_submitted_total`、`risk_appeals_reviewed_total{action}`、`risk_rate_limited_total{scope}`、`risk_errors_total{code}`、`risk_allowlist_hits_total`、`risk_fallback_decisions_total{mode}`、`risk_appeals_pending`、`risk_active_allowlist`、`risk_admin_actions_total{action}`、`risk_service_info{version,policy_version,model_version}`。

```bash
curl -sS http://127.0.0.1:8080/metrics | grep -E '^risk_(decisions_total|redis_|model_)'
```

### 4.4 `POST /v1/risk/score`

**输入**（`extra=forbid`：以下未列出的字段会被 400 拒绝；**不接收**原始鼠标轨迹、Cookie、页面内容）：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `session_id` | string(1–128) | 是 | 会话标识（安全字符） |
| `ip` | string | 是 | 合法 IPv4/IPv6；仅用于规则与哈希，不原样落库/记日志 |
| `ua` | string(≤1024) | 否 | User-Agent；仅用于规则、哈希、家族归类 |
| `method` | enum | 是 | GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS |
| `path` | string(≤512) | 是 | 以 `/` 开头；查询串/fragment 会被剥离 |
| `timestamp` | int | 是 | Unix 秒（兼容毫秒，自动换算）；范围 2000–2100 |
| `fingerprint_hash` | string(1–128) | 是 | 前端指纹哈希（不要传原始指纹） |
| `behavior_summary` | object | 是 | 行为统计摘要，见下 |
| `scene` | `browse`/`login`/`payment` | 否 | 无法把敏感路径降级为 browse；取更严格者 |
| `status_code` | int(100–599) | 否 | 当前请求 HTTP 状态，用于失败率 |
| `proxy_signals` | object | 否 | 代理特征，见下 |

`behavior_summary`（未列出的字段拒绝）：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `mouse_points` / `avg_speed` / `click_count` / `scroll_events` | 0 | 交互统计（**不是**轨迹点数组） |
| `request_interval_ms` | 无 | 客户端上报的请求间隔；实际取“服务端观测间隔”和“上报间隔”的较小值 |
| `path_sequence` | `[]` | 最近路径（≤20 条，单条 ≤256 字符），用于路径序列分析 |
| `total_requests` / `failed_requests` / `error_rate` | 无 | 失败率统计（优先 `failed_requests/total_requests`） |
| `page_dwell_ms` / `keystrokes` / `touch_events` | 无 | 可选统计，预留 |
| `webdriver` / `headless` | `false` | 自动化环境标记 |

`proxy_signals`：`via`、`forwarded`、`x_forwarded_for_count`、`proxy_score`(0–1)、`is_datacenter`、`is_vpn`、`is_tor`、`anonymous`；均由网关/边缘节点填充，未提供时按无代理处理。

**响应 200**（评分成功，无论动作是 allow 还是 block）：

| 字段 | 说明 |
| --- | --- |
| `request_id` | 本次判定编号；同时作为申诉关联编号 |
| `score` | 最终风险分 0–1（4 位小数） |
| `action` | `allow` / `challenge` / `throttle` / `block` |
| `reasons` | 命中原因码（按贡献排序；见[第 5 节](#5-规则评分与策略)） |
| `ttl_seconds` | 建议网关缓存/限制时长（allow=0、challenge=60、throttle=30、block=300，可配） |
| `appeal_url` | `/appeal?request_id=req-...` |
| `scene` | 最终生效场景 |
| `rule_version` / `policy_version` / `model_version` | 规则/策略/模型版本；模型未参与时为 `rules-fallback` |
| `model_used` | 本次是否成功使用模型分 |
| `allowlisted` | 是否命中人工白名单（动作强制 allow，保留原分用于审计） |
| `degraded` | Redis/模型降级或 fail-open 时为 true |
| `fallback` | 仅 fail-open 时出现：`{"mode":"fail_open","rate_limit":{"max_requests":60,"window_seconds":60},"note":"..."}` |

**curl 示例（正常请求 → allow）**

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/risk/score \
  -H 'Content-Type: application/json' \
  -d @examples/score_normal.json
```

```json
{
  "request_id": "req-0f3a...",
  "score": 0.0,
  "action": "allow",
  "reasons": [],
  "ttl_seconds": 0,
  "appeal_url": "/appeal?request_id=req-0f3a...",
  "scene": "browse",
  "rule_version": "2027.01.01.1",
  "model_version": "rules-fallback",
  "policy_version": "2027.01.01.1",
  "model_used": false,
  "allowlisted": false,
  "degraded": false
}
```

**curl 示例（高频请求 → challenge）**

```bash
for i in $(seq 1 10); do
  curl -sS -X POST http://127.0.0.1:8080/v1/risk/score \
    -H 'Content-Type: application/json' \
    -d @examples/score_high_freq.json
  echo
done
```

第 6–10 次左右开始出现：

```json
{
  "request_id": "req-...",
  "score": 0.48,
  "action": "challenge",
  "reasons": ["high_frequency", "behavior_anomaly", "path_sequence_anomaly"],
  "ttl_seconds": 60,
  "appeal_url": "/appeal?request_id=req-...",
  "scene": "browse",
  "rule_version": "2027.01.01.1",
  "model_version": "rules-fallback",
  "policy_version": "2027.01.01.1",
  "model_used": false,
  "allowlisted": false,
  "degraded": false
}
```

**登录/支付 fail-closed 示例**：当评分链路内部异常（如 SQLite 不可用）时，`path=/api/login` 或 `/api/pay` 返回：

```json
{
  "request_id": "req-...",
  "error": {
    "code": "RISK_ENGINE_UNAVAILABLE",
    "message": "安全校验服务暂时不可用。",
    "user_action": "为保障账号与交易安全，请稍后重试；如急需操作，请等待片刻后再次尝试。",
    "retry_after": 5,
    "appeal_url": "/appeal?request_id=req-..."
  }
}
```

**curl 示例（Windows PowerShell 可用 `curl.exe` + 双引号）**

```powershell
$body = Get-Content -Raw -Encoding UTF8 .\examples\score_normal.json
curl.exe -sS -X POST http://127.0.0.1:8080/v1/risk/score -H "Content-Type: application/json" --data-binary $body
```

### 4.5 申诉接口

#### `GET /v1/appeal/challenge`

获取一次性算术人机校验题（默认 5 分钟有效，按 IP 限流 30 次/分钟）。

```bash
curl -sS http://127.0.0.1:8080/v1/appeal/challenge
# {"request_id":"req-...","challenge_id":"ch-...","question":"请计算：7 + 5 = ?","expires_in":300}
```

#### `POST /v1/appeal`

支持 `application/json` 或 `multipart/form-data`（含证据文件）。字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `request_id` | 是 | 请求编号（通常来自评分响应；格式宽松的安全字符 4–80；找不到判定记录也允许提交，由人工核实） |
| `contact` | 是 | 邮箱或手机号/其他联系方式，3–128 字符 |
| `description` | 是 | 申诉说明，5–2000 字符 |
| `evidence` | 否 | 仅 multipart；最多 3 个；PNG/JPG/WebP/GIF/PDF；单文件 ≤5MB；按魔数校验 |
| `challenge_id` / `challenge_answer` | 视配置 | 人机校验；`APPEAL_CHALLENGE_REQUIRED=true` 时必填；提交即消费 |
| `website` | 否 | 蜜罐字段，必须为空（正常页面隐藏） |

防滥用：提交 5 次/10 分钟/IP；总请求体 ≤16MB；文件大小/数量/类型限制；Honeypot；可选强制 challenge。限流、校验失败等统一返回友好错误。

> 字段别名兼容：`contact` 可用 `email`/`phone`；`description` 可用 `reason`/`detail`；`request_id` 可用 `requestId`；multipart 附件字段可用 `evidence`/`files`/`file`/`screenshot`。标准字段名始终优先。

```bash
# JSON 提交
curl -sS -X POST http://127.0.0.1:8080/v1/appeal \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"req-xxxx","contact":"user@example.com","description":"正常浏览时被误拦截，请帮忙复核，谢谢。","website":""}'

# multipart 提交（带证据）
curl -sS -X POST http://127.0.0.1:8080/v1/appeal \
  -F 'request_id=req-xxxx' \
  -F 'contact=user@example.com' \
  -F 'description=附上截图，请帮忙核实。' \
  -F 'evidence=@screenshot.png' \
  -F 'evidence=@invoice.pdf'
```

成功 `201`：

```json
{
  "request_id": "req-...",
  "ticket_id": "AP-20261230-7KQ2MX",
  "appealed_request_id": "req-xxxx",
  "status": "pending",
  "status_label": "待处理",
  "message": "申诉已提交，我们会在 1–2 个工作日内完成审核。",
  "query_url": "/v1/appeal/AP-20261230-7KQ2MX",
  "appeal_page_url": "/appeal?ticket=AP-20261230-7KQ2MX",
  "created_at": "2026-12-30T10:01:00Z",
  "expected_response_hours": 48
}
```

#### `GET /v1/appeal/{ticket_id}`

查询申诉进度（按 IP 限流 60 次/分钟；不返回联系方式、审核备注、审核人）。

```bash
curl -sS http://127.0.0.1:8080/v1/appeal/AP-20261230-7KQ2MX
```

```json
{
  "request_id": "req-...",
  "ticket_id": "AP-20261230-7KQ2MX",
  "appealed_request_id": "req-xxxx",
  "status": "pending",
  "status_label": "待处理",
  "message": "申诉已提交，等待安全团队审核。预计 1–2 个工作日内处理。",
  "created_at": "2026-12-30T10:01:00Z",
  "updated_at": "2026-12-30T10:01:00Z",
  "expected_response_hours": 48
}
```

状态：`pending` 待处理、`escalated` 升级人工、`released` 已放行、`upheld` 维持原判。未知工单 404 `APPEAL_NOT_FOUND`；格式错误 400 `INVALID_TICKET`。

### 4.6 管理端接口

**认证方式**

- 浏览器：打开 `/admin` → 输入 `ADMIN_TOKEN` → `POST /admin/login` 写入 HttpOnly 签名 Cookie（`SameSite=Strict`，8h）；`POST /admin/logout` 退出。
- 脚本/curl：`Authorization: Bearer <ADMIN_TOKEN>` 或 `X-Admin-Token: <ADMIN_TOKEN>`。
- 来源：默认只允许回环（`127.0.0.1` / `::1` / 测试客户端）；远程需 `ADMIN_BIND` 非回环 + 有效 Token，否则 403。
- 未设置 `ADMIN_TOKEN`：仅回环可访问且免登录（启动警告）。登录失败限流（默认 10 次/5 分钟/IP），登录/退出/失败均审计。

**端点一览**

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/admin` | 控制台单页（HTML；数据由 JS 经 API 加载） |
| POST | `/admin/login` | 登录，JSON `{"token":"..."}`，成功写 Cookie |
| POST | `/admin/logout` | 退出并清理 Cookie |
| GET | `/admin/api/session` | 当前登录态（页面启动用） |
| GET | `/admin/api/overview` | 概览：请求/动作/申诉计数、动作分布、系统状态、最近判定/申诉 |
| GET | `/admin/api/decisions` | 判定分页列表；`page`、`page_size`(1–100)、`action`、`q`（request_id/session_id/path） |
| GET | `/admin/api/appeals` | 申诉分页列表；`page`、`page_size`、`status` |
| GET | `/admin/api/appeals/{ticket_id}` | 申诉详情（含关联判定、证据下载地址） |
| GET | `/admin/api/appeals/{ticket_id}/evidence/{evidence_id}` | 证据文件下载（鉴权、attachment、nosniff） |
| POST | `/admin/review/{ticket_id}` | 审核：`{"action":"release|uphold|escalate","note":"可选"}` |
| POST | `/admin/api/decisions/{request_id}/release` | 手动放行单条判定：`{"note":"可选","ttl_seconds":60–86400}` |
| GET | `/admin/api/policy` | 当前策略/模型状态、候选模型（仅文件名） |
| PUT | `/admin/api/policy` | 调整阈值 / 动作 TTL / 失败策略 / 权重；自动版本递增、原子写盘、审计 |
| POST | `/admin/policy/reload` | 从文件重载策略与模型（失败保留旧策略） |
| GET | `/admin/api/emergency` | 查询紧急关停/维护模式状态 |
| POST | `/admin/api/emergency` | 开启/关闭紧急关停：`{"enabled":true,"message":"可选维护文案"}`；写审计 |
| GET | `/admin/api/audit` | 审计日志分页 |

**curl 管理示例**

```bash
export ADMIN_TOKEN='你的强随机token'
export BASE='http://127.0.0.1:8080'
AUTH="Authorization: Bearer $ADMIN_TOKEN"

# 概览
curl -sS "$BASE/admin/api/overview" -H "$AUTH"

# 最近判定（分页 + 筛选）
curl -sS "$BASE/admin/api/decisions?page=1&page_size=20&action=challenge" -H "$AUTH"

# 申诉列表（待处理）
curl -sS "$BASE/admin/api/appeals?page=1&page_size=20&status=pending" -H "$AUTH"

# 审核放行（会写入 session + fingerprint 白名单；默认 1800s；释放后同会话请求直接 allow）
curl -sS -X POST "$BASE/admin/review/AP-20261230-7KQ2MX" \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"action":"release","note":"核实为正常用户"}'

# 维持原判 / 升级人工
curl -sS -X POST "$BASE/admin/review/AP-20261230-7KQ2MX" \
  -H "$AUTH" -H 'Content-Type: application/json' -d '{"action":"uphold","note":"行为确认异常"}'
curl -sS -X POST "$BASE/admin/review/AP-20261230-7KQ2MX" \
  -H "$AUTH" -H 'Content-Type: application/json' -d '{"action":"escalate","note":"需进一步核实"}'

# 对一条判定手动放行（不依赖申诉）
curl -sS -X POST "$BASE/admin/api/decisions/req-xxxx/release" \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"note":"人工核实为测试流量","ttl_seconds":120}'

# 调整策略（示例：降低阈值；保存后立即生效并生成新版本）
curl -sS -X PUT "$BASE/admin/api/policy" \
  -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"thresholds":{"challenge":0.4,"throttle":0.7,"block":0.9},"note":"提高阈值降低误伤"}'

# 从文件重载策略/模型
curl -sS -X POST "$BASE/admin/policy/reload" -H "$AUTH"

# 紧急关停（业务入口停止，页面请求跳转 /maintenance；管理台/健康检查/指标保持可用）
curl -sS -X POST "$BASE/admin/api/emergency" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"enabled":true,"message":"系统维护升级，预计 10 分钟"}'
# 恢复业务
curl -sS -X POST "$BASE/admin/api/emergency" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"enabled":false}'

# 审计日志
curl -sS "$BASE/admin/api/audit?page=1&page_size=20" -H "$AUTH"
```

**审核语义**

- `release` → 状态 `released`；对关联判定的 `session` 与 `fingerprint` 写入人工白名单（TTL=`MANUAL_RELEASE_TTL_SECONDS` 或手动放行参数）；后续同会话/指纹请求直接 `allow`（`allowlisted=true`、`reasons` 首位 `manual_allow`，保留原分便于审计）。未找到关联判定时仍可放行，但 `allowlist=null`。
- `uphold` → `upheld`，终态；不写白名单。
- `escalate` → `escalated`；可继续审核为 `release` 或 `uphold`。
- 终态（`released`/`upheld`）再次审核 → 409 `APPEAL_ALREADY_REVIEWED`。
- 所有审核/放行/策略/登录操作写审计；审计与业务更新在同一 SQLite 事务内。
- 字段别名兼容：审核 `action` 可用 `decision`/`result`，并接受 `release|approve|allow|pass`、`uphold|reject|maintain`、`escalate|manual` 以及中文“放行/维持原判/升级人工”；手动放行 TTL 可用 `ttl_seconds` 或 `ttl`。标准写法优先，错误值仍返回 `INVALID_REVIEW_ACTION`。

**策略更新校验**：`0 < challenge < throttle < block < 1`；TTL 0–86400；`fail_mode` 仅 `fail_open|fail_closed`；**9 个核心信号权重之和 0.9–1.1**，`dos_flood/cc_attack/nping_attack` 为额外攻击信号权重（0–1）；`attack.*` 阈值成对校验 `warn < max`；`model.candidates` 最多 5 项；未知字段/非法值 → 400 `INVALID_POLICY`，旧策略与磁盘文件保持不变。HTTP 接口不能修改模型文件/路径。

### 4.7 失败策略（可配）

策略 `fail_mode` 默认：

```json
{"browse": "fail_open", "login": "fail_closed", "payment": "fail_closed"}
```

- `fail_open`：返回 HTTP 200 + `allow` + `score=0` + `reasons=["degraded_allow"]` + `fallback.rate_limit`，网关应按建议限流；
- fail-open 期间引擎自身也会按客户端 IP 统计降级请求：`degraded_fallback.rate_limit` 窗口内超过 `max_requests` 后，返回 HTTP 200 + `action="throttle"`、`reasons=["degraded_throttle"]`、`ttl_seconds` 取 throttle TTL、`fallback.limited=true`；网关仍应同步执行 `rate_limit` 作为第二道兜底；
- `fail_closed`：返回 503 `RISK_ENGINE_UNAVAILABLE` + `Retry-After`。
- 登录/支付默认 fail-closed；可在管理后台修改，但将登录/支付改为 fail-open 需自行评估安全风险。

### 4.8 紧急关停 / 维护模式

- 入口：管理控制台顶部 **「紧急关停」** 按钮（二次确认），或 `POST /admin/api/emergency`。
- 开启后：
  - `/v1/*` 全部业务接口 → **HTTP 503 `MAINTENANCE`**（含 `retry_after=60`、`maintenance_url=/maintenance`）；
  - 浏览器访问 `/`、`/appeal` 等页面 → **302 跳转 `/maintenance`** 提示维护；
  - `/admin*`（恢复操作）、`/maintenance`、`/healthz`、`/metrics`、`/static/*` 保持可用；
  - 状态写入 `DATA_DIR/maintenance.json`，进程重启后仍生效；`/healthz` 返回 `maintenance.enabled`；
  - 操作写入审计 `emergency.enable` / `emergency.disable`。
- 关闭后立即恢复业务；状态文件为 `{"enabled":false,...}`。
- 部署在隐藏端口网关之后时，网关同时读取该状态文件：除隐藏登录入口、`/admin*`、`/maintenance` 外，所有业务入口也统一跳转维护页（维护窗口 = 隐藏网关端口本身）。
- **主机层全站维护（可选，`HOST_EMERGENCY_ENABLED=true`）**：通过本机 Caddy Admin API 给所有监听 :443 的 server 最前面插入维护路由——`lamio.site / www.lamio.site / opanda.tech / www.opanda.tech / notes.lamio.site` 任意路径 **302 → `https://<host>/maintenance`**，该页由 Caddy 直接返回 503（约 30 秒自动刷新）；HTTP 80 保持原有的 301→HTTPS 后进入维护。恢复时 `sudo -n systemctl reload caddy` 从 Caddyfile 还原，失败回退应急前备份；配置备份与状态见 `DATA_DIR/caddy-maintenance-backup.json`。响应中返回 `host_ok` / `host`，控制台会显示主机层切换失败告警。
- **范围选择**：当前部署按「全部 Caddy 站点」纳入（B 方案）；**SMTP 25、RDP 3389、SSH、8444 pclass 未纳入，保持原样**。因此 8444 业务接口不会返回维护页；如需全部停用，需另行扩展 HAProxy/pclass 层。
- **重要限制**：Caddy 维护路由是运行时配置（由 Admin API 应用），不是写入 Caddyfile；若维护期间 Caddy 被重启，它会重新加载 Caddyfile 而恢复站点。此时重新触发一次「紧急关停」即可重新应用（backup 仍可用）；持久化根因需在 root 侧 Caddyfile/helper 完成。另：该模式依赖本机 Caddy Admin API 与 `sudo -n systemctl reload caddy`，属于可信运维配置，不是硬隔离。

### 4.9 坚盾守护模式（Shield Mode）

- 入口：控制台顶部 **「坚盾守护 / 退出坚盾」** 按钮，或 `GET/POST /admin/api/shield`；`/healthz` 返回 `shield` 状态。
- **仅手动开启**：不会因评分/攻击信号自动进入；必须由管理员点击「坚盾守护」或调用 `POST /admin/api/shield`（`activated_by=admin`、`reason=manual_enable`，写审计/指标）。复杂多向量攻击即使被规则 block，也不会改变坚盾状态；管理员可随时手动退出。
- **评分收紧**（始终生效）：阈值 `challenge=0.15 / throttle=0.30 / block=0.45`；模型异常阈值 0.5；失败率起算 25%→12%、饱和 80%→52%；频率阈值 ×0.5；攻击阈值 ×0.6；任一规则原因/可疑信号(`dos/cc/nping≥0.25`，其他≥0.6)/模型分≥0.5 → **直接 block + `shield_mode`**；响应含 `shield`/`shield_triggered`。
- **边缘加固**（`HOST_SHIELD_ENABLED=true` 且非紧急关停）：全部 Caddy 站点 HTTP 80 → **308 强制 HTTPS**；HSTS（`max-age=63072000; includeSubDomains; preload`）；拒绝空/脚本/扫描器 UA、探测路径（.env/.git/wp-admin/../actuator…）、`/pclass`/`/api` 管理/许可/账户/签发路径；**全站只读**（POST/PUT/PATCH/DELETE/TRACE/CONNECT → 403），从而暂停账户/许可签发、登录爆破与写入，GET/HEAD 仍可用。
- **不涉及**：42719 管理窗口保持可用；8444 pclass、25 SMTP、3389 RDP、SSH 不在本模式范围。紧急关停恢复后若坚盾仍开启会自动重新应用边缘规则。
- **更多措施、调研与实测记录**：见 [docs/SHIELD_MODE.md](docs/SHIELD_MODE.md)（含手动开启→只读/强制 HTTPS/拒绝/恢复的模拟攻防；并列出 WAF/CC 清洗、账号锁定退避、会话撤销/凭证轮换、CI/CD签发冻结、管理面 IP 白名单等后续措施）。
- **限制**：边缘只读覆盖所有 HTTP 签发接口，但服务器本机 CLI/管理员后台签发仍需人工暂停；Caddy 运行时规则在 Caddy 重启后会丢失，需要重新开启/应用；坚盾不会自动触发，若需攻击时快速启用，请结合告警/值班流程由管理员手动操作。`HOST_SHIELD_ENABLED=false` 时仅 Risk Engine 评分收紧，不改 Caddy。

### 4.10 EDR 主机安全视图（只读 EDR-lite）

- 入口：控制台顶部 **「转到 EDR 视图」** → `/admin/edr`（同一管理会话/网关鉴权）。
- **防火墙**：只读展示 UFW 状态与规则；**端口管理**：`ss -ltnp` 端口/地址/进程/PID/systemd unit/公网暴露清单；对白名单业务服务可直接 **开启/关闭**（`systemctl start/stop`，写审计），ssh/Caddy/HAProxy/Risk Engine/管理网关等入口服务受保护不可操作。
- **外联访问溯源**：`ss -tnp/-unp` 实时活跃外联 TCP/UDP → 进程/PID/用户/systemd unit/可执行文件/命令行；排除本地监听端口的入站会话，只保留主动外联（无历史 conntrack/pcap，需 root agent）。
- **基本内存/行为监控**：`/proc` 内存/负载/磁盘、Top 进程、运行服务、SSH 24h 登录失败统计；每 15s 采样内存/负载/进程数，保留最多 120 点。无内核 eBPF/ptrace/进程内存读取（需 root agent）。
- **薄弱设置扫描**（只读）：SSH PermitRootLogin/密码/X11、UFW、公网 22/3389/8444/42719/25、xiaoxiao sudo 宽权限、systemd 沙箱、sysctl、家目录权限、fail2ban、SSH 登录失败、ADMIN_TOKEN 长度、内存/磁盘等；返回 pass/warn/fail/unknown + 建议。
- **AC 特征码主防**：`app/signatures.py`（纯 Python Aho-Corasick）加载 `signatures/local-signatures.json`（42 条 Web/EDR 特征）和 **Neo23x0/signature-base**（DRL 1.1 许可，`iocs/c2-iocs.txt` + `keywords.txt`；附 LICENSE 与全部 IOC 文件）共 1847 条。评分中 `method/path/UA/path_sequence` 命中高/中危特征 → 追加 `signature_match` 并 block；EDR 可扫描进程命令行与近 24h SSH 日志。
- **YARA + 文件查杀（只读）**：`app/yara_engine.py`（yara-python 可选）+ `signatures/yara/local-edr-rules.yar`；`POST /admin/api/edr/scan-files` 对 risk-engine/admin-gateway/tmp 可读文件做 **YARA + MalwareBazaar SHA-256 hash IOC + AC 文本特征** 只读扫描，报告命中而不删除/隔离；`scripts/edr/fetch_yara_rules.py` 可拉取 YARA-Rules（GPL-2.0，单独存放）与 signature-base YARA（DRL 1.1）到 `data/yara-rules/`。`scripts/edr/fetch_malwarebazaar.py` 用 `MALWAREBAZAAR_AUTH_KEY` 获取近 18 条 MalwareBazaar 元数据 hash（只存 hash/标签，不下载样本）到 `data/intel/malwarebazaar-hashes.json`。
- **API**：`GET /admin/api/edr/overview`、`GET /admin/api/edr/weak-settings`、`POST /admin/api/edr/scan-signatures`、`POST /admin/api/edr/ports/action {"unit":"...","action":"start|stop"}`（均需管理员）。
- **主防现状**：规则 + Attention（attention-v1）+ AC 已上线；**SVM 尚未接入在线评分**（旧契约保留，下一轮按旧模型契约补）。
- **边界**：EDR 当前为只读（无 root 改防火墙/端口/读他人内存）；深度主机能力需 root 侧最小 `lamio-shield-agent`，并需收窄 xiaoxiao 的宽 sudo / 移出服务账号可读的密钥。详见 [docs/EDR.md](docs/EDR.md)。

---

## 5. 规则、评分与策略

### 5.1 十二个信号（9 个核心 + 3 个攻击）

**核心 9 信号**（按权重归一化求和，保持原有语义）：

| 信号 | 默认权重 | 判定要点 | 原因码 |
| --- | --- | --- | --- |
| `ip_frequency` | 0.20 | IP 10s 突发（>4 起，12 饱和）、60s 频率（>15 起，50 饱和） | `high_frequency` |
| `ua_frequency` | 0.04 | UA 同窗口频次（4→12 / 15→50） | `high_frequency` |
| `request_interval` | 0.10 | 间隔 ≥800ms 为 0，≤100ms 为 1，中间线性；取服务端观测与上报的较小值 | `high_frequency` |
| `behavior_anomaly` | 0.20 | 页面零交互=1.0；API 零交互=0.55；有鼠标但速度≈0 或过快（>8/>15 px/ms）叠加 | `behavior_anomaly` |
| `path_sequence` | 0.10 | 探测关键词（`.env`、`../`、`wp-admin`、`union select`…）=1.0；同路径重复（≥4→0.5、≥8→0.9）；连续 ≥6 条纯 API→0.55；敏感路径（admin/login/pay/export…） | `path_sequence_anomaly` |
| `fingerprint_consistency` | 0.10 | 会话内指纹变化（≥0.55 强信号）；UA 变化（≤0.5）；无历史=0 | `fingerprint_inconsistency` |
| `failure_rate` | 0.08 | `failed_requests/total_requests` → `error_rate` → 历史状态码；≥0.5 起显著，按样本量折减 | `high_failure_rate` |
| `proxy_signals` | 0.08 | Tor=1.0；proxy_score；机房 .55；匿名 .5；XFF 多跳；Via/Forwarded/VPN .35；取最大 + 0.15×其余 | `proxy_signals` |
| `automation` | 0.10 | 自动化 UA（python-requests/curl/HeadlessChrome/bot/Selenium…）0.9；webdriver/headless=1.0；空 UA=0.35 | `automation_detected` |

**攻击信号**（额外叠加；权重 0–1，不参与核心归一化；触发阈值 0.5）：

| 信号 | 默认权重 | 判定要点 | 原因码 |
| --- | --- | --- | --- |
| `dos_flood` | 0.55 | 单 IP 10s 突发（12→40）、60s 频率（45→180）；站点 `global_qps`（40→200）/`burst_ratio`（2→8）；L3/L4 `icmp_pps/udp_pps/syn_pps` 洪泛 | `dos_flood` |
| `cc_attack` | 0.55 | 聚合 `path_qps`（15→80）、`distinct_ips_1m`/`distinct_sessions_1m`（30→200）形成强度；`path_concentration`/`ua_concentration`/`new_session_ratio`（0.55→0.95）形成形态；`0.7×强度 + 0.3×形态`；无聚合遥测时仅凭形态最多 0.3，不误报 | `cc_attack` |
| `nping_attack` | 0.50 | `nping_detected=true` 直接 1.0；否则取 ICMP/UDP/SYN pps、`distinct_ports`、`fragment_ratio`、`port_scan_score` 的最大归一化值 | `nping_attack` |

> 新增可选输入：`aggregate_signals`（站点/路径聚合 QPS、独立 IP/会话、集中度、新会话占比、突增倍数等）与 `network_signals`（ICMP/UDP/SYN pps、独立端口、分片占比、端口扫描评分、NPING 签名）。都省略时完全向后兼容，不影响原有请求。
>
> 低慢攻击（长间隔、单点弱证据）不依赖上述阈值，由 **Attention 序列模型**补充识别（见第 6 节）。

> 规则是启发式基线，**不是**唯一防线；实际部署请结合业务日志、申诉结果持续调权/调阈值。原因码与文案集中在 `app/constants.py`。

### 5.2 公式与动作

```
core_score = Σ_{i∈9 核心} (weight_i / Σweight_core) × signal_i
rule_score = clamp(core_score + Σ_{j∈{dos_flood, cc_attack, nping_attack}} weight_j × signal_j)
final_score = rule_score                              # 模型未加载/未使用
            = rule_score × (1 - model.weight) + model_score × model.weight
action = block      if score >= block
       | throttle   if score >= throttle
       | challenge  if score >= challenge
       | allow       otherwise
```

默认：`challenge=0.35`、`throttle=0.65`、`block=0.85`；`allow/challenge/throttle/block` 建议 TTL 为 `0/60/30/300s`。分数 4 位小数，阈值边界取闭区间（如 0.35 → challenge）。

典型分（规则模式、默认策略，回归测试锚点）：

| 场景 | 分数 | 动作 |
| --- | --- | --- |
| 正常交互、间隔 800ms、首次请求 | 0.00 | allow |
| 单次零交互页面访问（`/search`） | 0.20 | allow（记录原因） |
| 单次零交互 API 访问 | 0.11 | allow |
| 连续 10 次快速 API（50ms、零交互、同路径） | 0.48 | challenge |
| 探测 `/.env` + webdriver + Tor + 90% 失败率 + 零交互 | 0.56 | challenge |
| 站点 QPS 250 + 突增 10× / SYN 3000pps | ≥0.55 | challenge |
| CC 聚合：path_qps 120 + 300 IP + 热点集中 0.98 | ≥0.55 | challenge |
| NPING：icmp_pps 5000 / 端口扫描 150 端口 | ≥0.50 | challenge |
| 多信号叠加（高频 + 指纹变化 + 高失败 + Tor + 自动化…） | ≥0.85 | block |

### 5.3 策略文件与热更新

- 文件：`policies/rules.json`（字段/约束见 [policies/README.md](policies/README.md)）。
- 管理端 `PUT /admin/api/policy`：调整 `thresholds`、`action_ttl_seconds`、`fail_mode`、`weights`、`attack`；服务端合并 → 校验 → 原子写盘（临时文件 + `os.replace`）→ 切换内存 → 审计 → 自动递增版本（如 `2027.01.01.2`）。
- `POST /admin/policy/reload`：从文件重载策略与模型；校验失败返回 400 且旧策略继续生效。
- 版本：`rule_version` / `policy_version` 随每次评分响应返回；模型版本为 `gru-v1` 等或 `rules-fallback`。回滚=恢复旧策略文件并 reload（或 PUT 回旧阈值），模型回滚=替换 `.onnx` + reload。
- 权重/阈值修改后建议重跑 `pytest` 并重新做离线评估。

---

## 6. 模型预留与迭代

- **目录**：`models/`，默认探测 `attention.onnx` → `gru.onnx` → `transformer.onnx`（可在策略 `model.candidates` 调整，仅允许模型目录下的 `.onnx` 文件名）。`attention.onnx` 随仓库提供并默认加载。
- **I/O 契约**：输入 `input` `[1, seq_len(10), feature_dim(8)]` float32；输出 `score` `[1,1]` 异常 logit（在线 sigmoid）或 `[1,2]` 二分类 logits（softmax 取异常类）。特征顺序见 `app/features.py`（间隔压力、无鼠标、速度异常、无交互、API 路径、指纹变化、失败、自动化）。
- **加载**：启动/重载时探测文件、创建 CPU ONNX Runtime 会话、校验 I/O 形状与单次 dummy 推理；按候选顺序优先 Attention，失败自动试 GRU / Transformer；全部失败则规则回退并在 `/healthz` 标记 `degraded`。
- **推理保护**：单线程 CPU；软超时 `model.timeout_ms`（默认 50ms，超时丢弃结果并回退）；推理异常只影响本次并 30s 内跳过模型；绝不使评分请求失败。
- **融合**：默认 `model.weight=0.35`；模型分 ≥0.75 追加 `model_anomaly` 原因。可通过策略调整权重/阈值。
- **低慢攻击 Attention（默认、已训练）**：`scripts/generate_low_freq_data.py` 合成 6000 条正常/低慢样本；`scripts/train_attention.py` 用纯 NumPy 训练单头自注意力（929 参数，AUC 1.0；阈值 0.75 时 recall 0.996 / FPR 0.000），导出 `models/attention.onnx` 并用 onnxruntime 与 NumPy 对齐（最大误差 4e-6）。详见 [docs/ATTENTION_MODEL.md](docs/ATTENTION_MODEL.md)。
- **演示模型**：
  ```bash
  pip install -r requirements-dev.txt
  python scripts/export_onnx.py --arch both --out-dir models
  ```
  生成 `gru.onnx` / `transformer.onnx`（未训练演示权重，仅验证契约；GRU 零输入≈0.17、全 1≈0.77；Transformer 零输入≈0.10、全 1≈0.996）。
- **训练起点**：`scripts/train_gru.py`（JSONL 样本契约、数据集体检、可选 PyTorch 训练与 ONNX 导出骨架）。详见 [models/README.md](models/README.md)。
- **离线迭代**：在线只跑轻量模型；大 Transformer / 本地 LLM 用于离线复核、申诉辅助研判、样本挖掘与标注，再蒸馏/导出为轻量 ONNX 上线。

---

## 7. 管理后台与申诉页

### 7.1 管理后台 `/admin`

- **登录**：`ADMIN_TOKEN` 登录（HttpOnly 签名 Cookie）；未配置 Token 时本机免密模式并提示；401 自动回到登录遮罩。
- **概览**：判定总量、allow/challenge/throttle/block、待处理申诉；动作分布条；系统状态（Redis/模型/数据库/策略版本）；最近判定与申诉。
- **判定记录**：分页、动作筛选、关键字搜索；展开查看行为摘要与 9 项信号；**手动放行**（备注 + TTL，写入 session/fingerprint 白名单）。
- **申诉工单**：状态筛选、分页；详情展示联系方式、说明、关联判定、证据下载；审核三动作（放行 / 维持原判 / 升级人工）+ 备注；终态禁用。
- **策略与模型**：阈值、动作 TTL、失败策略编辑保存；查看权重、版本、模型状态/候选；从文件重载。
- **攻击面与紧急关停**：判定/申诉支持 DoS、CC、NPING 原因标签与新增分项信号；顶部提供「紧急关停 / 恢复业务」按钮与维护模式告警条（隐藏端口网关/维护页见部署说明）。
- **审计日志**：分页查看登录/审核/放行/策略等操作，含操作者、目标、request_id、脱敏详情。
- 视觉：深色高密度控制台（桌面优先，窄屏可用），无外部资源；所有数据经 DOM API/转义渲染。

### 7.2 申诉页 `/appeal`

- 移动端优先的暖色单页；说明“为什么被拦截 / 如何申诉 / 处理时效”，并提示自动风控可能存在误判。
- **提交申诉**：`request_id`（URL `?request_id=` 预填）、联系方式、说明（5–2000 字，实时计数）、最多 3 个证据（前端校验类型/大小）、人机校验题（加载时自动获取）、蜜罐；multipart 提交。
- **成功视图**：大号工单号 + 复制 + “查看处理进度”链接（`/appeal?ticket=...`）。
- **查询进度**：`?ticket=` 预填并自动查询；状态卡 + 步骤条；状态说明与时效。
- 错误展示：`error.message` + `error.user_action` + `request_id`；429 显示等待秒数并禁用重试；校验失败自动刷新 challenge。
- URL 参数：`/appeal?request_id=req-...`（来自评分/错误响应）、`/appeal?ticket=AP-...`。

> 前端对接细节与全部字段形状见 [docs/FRONTEND_CONTRACT.md](docs/FRONTEND_CONTRACT.md)；前端实现说明、静态自测与人工验收清单见 [docs/FRONTEND_NOTES.md](docs/FRONTEND_NOTES.md)。

---

## 8. 安全与隐私

**数据最小化**
- 只接收行为摘要/统计/哈希/代理信号；`extra=forbid` 直接拒绝 `mouse_trajectory`、`cookies`、原始事件等字段。
- 判定表不保存原始 IP/UA：保存脱敏 IP（如 `203.0.*.*`）、IP/UA 哈希、UA 家族、路径（去查询串）、行为摘要、信号。
- 日志不记录查询串、请求体、UA、Cookie、Referer、联系方式；IP 脱敏；Uvicorn 默认 access 日志关闭，由应用输出脱敏日志。
- 申诉联系方式仅保存在 SQLite 供审核使用；公开查询不返回；审计/日志仅保存脱敏值（如 `us***@example.com`、`138****00`）。

**输入与资源限制**
- 请求体：普通 256KB、申诉 16MB；Content-Length 预检 + 流式累计，防 chunked 绕过；超限 413 统一错误。
- 附件：≤3 个、单个 ≤5MB、魔数白名单（PNG/JPEG/WebP/GIF/PDF）；随机存储名；管理端鉴权下载并强制 `attachment` + `nosniff`；不执行/不解析内容。
- Pydantic 字段长度/范围/枚举/IP/时间戳/路径校验；路径与标识符安全字符；策略模型文件名校验 + basename 防御；证据下载 resolve 校验防路径穿越。
- 限流：申诉提交 5/10min/IP、查询 60/min、challenge 30/min、后台登录 10/5min；Redis 降级时内存计数仍生效；`TRUST_PROXY_HEADERS` 默认关闭防 XFF 伪造。

**管理面**
- 默认仅回环；`ADMIN_BIND` 非回环 + `ADMIN_TOKEN` 才允许远程；未设 Token 启动告警。
- Token 常量时间比较；Cookie HMAC 签名（HttpOnly、SameSite=Strict、Path=/admin、可选 Secure、TTL 8h）；Token 轮换使旧 Cookie 立即失效。
- Cookie 写操作校验 Origin / Sec-Fetch-Site；登录失败限流与审计（不记录 Token）。
- 所有管理操作写审计；审核/放行与审计同事务；策略更新原子写盘；失败回滚旧策略。

**Web 与错误**
- 严格 CSP（`default-src 'self'`、无内联脚本/样式、无外链）、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy: no-referrer`、`Permissions-Policy`、`Cross-Origin-Opener-Policy`。
- 前端无外部 CDN/字体；动态数据用 DOM API/转义，杜绝 `innerHTML` 拼接（审核备注、申诉内容、路径、审计 detail 均按不可信输入处理）。
- 统一错误格式；不返回堆栈/内部路径/模型路径/Redis/SQLite 细节；`request_id` 贯穿响应头/体/日志/判定/申诉/审计，便于排查与关联。
- 请求日志、错误日志与响应均不包含原始 IP/UA/联系方式/Token。

**已知安全注意点**
- 人工放行白名单按 `session` + `fingerprint` 生效（默认 30 分钟）；指纹可被伪造，白名单不是强身份认证；TTL 保持短、按需人工放行并在审计中留痕。
- `fail_open` 场景下网关必须执行响应给出的 `fallback.rate_limit`；不要将登录/支付改为 fail_open（除非明确评估）。
- 将 `TRUST_PROXY_HEADERS=true` 仅用于受信任网关后；否则客户端可伪造 XFF 绕过限流。
- 多副本/多进程下：challenge 为进程内状态（跨实例可能失败），会话降级数据也是进程内；生产多副本请启用 Redis 并接真实人机校验/集中指标；白名单在 SQLite 中，多副本共享需 PostgreSQL/共享库。
- 管理后台为单 Token，无 RBAC；生产建议放内网/堡垒机后，或接企业 SSO/网关鉴权。

---

## 9. 测试与验证

### 9.1 运行测试

```bash
pip install -r requirements-dev.txt
pytest -q
```

当前结果：**68 passed**（Python 3.12；Redis 协议路径/降级/恢复、ONNX 导出/Attention 加载与排序、DoS/CC/NPING 规则、紧急关停/维护模式、Caddy 全站维护路由构建、坚盾守护仅手动开启/评分收紧/边缘规则、EDR 只读视图/薄弱扫描/AC 特征码/YARA/文件查杀/端口动作白名单与外联溯源、降级兜底限流均覆盖；测试数据写在项目内 `tests/_tmp/` 并自动清理）。

### 9.2 测试覆盖矩阵

| 文件 | 覆盖内容 |
| --- | --- |
| `tests/test_scoring.py` | 正常放行（字段/版本/TTL/落库/响应头）；高频 10 连发 → challenge 与原因；指纹不一致；探测/代理/失败率/自动化多原因；场景推断与降级保护；输入校验与未知字段拒绝（原始轨迹被拒）；隐私（原始 IP/UA 不落库、不进日志）；超大请求 413；404/405 统一错误；healthz/metrics |
| `tests/test_appeal.py` | 申诉提交（JSON）与查询；公开查询不泄露联系方式；未知 request_id 人工受理；multipart 证据上传/下载/鉴权；非法/超量/超大附件；challenge 强制、错误/重放/蜜罐；提交限流 429；字段校验/JSON 错误/415；工单格式与不存在；字段别名（requestId/email/reason/files） |
| `tests/test_admin.py` | 页面与登录/登出/Cookie 属性；Bearer/X-Admin-Token；未设 Token 仅本机；远程访问拒绝与显式放开；登录限流；Origin CSRF 校验；概览计数/动作分布；判定分页/筛选/搜索/非法参数；审核 release/uphold/escalate 全流程与白名单生效、终态 409；手动放行；策略 GET/PUT/校验失败/文件重载/损坏回滚；审计日志；审核/TTL 别名 |
| `tests/test_resilience.py` | Redis 不可用自动降级（health/响应/指标/日志/内存会话仍工作/不泄露地址）；内存 LRU 淘汰、TTL、滑动窗口；browse fail-open 与 login/payment fail-closed；fail-open 引擎侧兜底限流（超阈值 → throttle/degraded_throttle、落库与指标）；未捕获异常 500 安全 JSON（含 X-Request-ID/CSP）；无 Redis 配置时 disabled |
| `tests/test_redis_live.py` | 内置极简 RESP2 测试服务器（`tests/mini_redis.py`）验证 redis-py 真实协议：会话 RPUSH/LTRIM/EXPIRE/LRANGE、滑动窗口 ZADD/ZREMRANGEBYSCORE/ZCARD、Redis 历史驱动指纹识别、停服自动降级、冷却后自动重连恢复、指标变化 |
| `tests/test_model.py` | 空模型目录 → rules_only；导出 `gru.onnx` 后热重载 → loaded/model_used；transformer 候选；随仓库 `attention.onnx` 自动加载且低慢攻击序列得分显著高于正常序列；损坏/推理异常模型回退且不泄露、指标记录 |
| `tests/test_attack_rules.py` | DoS 站点 QPS/网络洪泛；CC 多 IP/热点集中；NPING ICMP/端口扫描；仅形态不误报；新字段严格校验 |
| `tests/test_emergency.py` | 紧急关停：API 503 MAINTENANCE、页面 302 维护页、管理/健康/指标可用；状态持久化；未登录拒绝写操作 |
| `tests/test_host_emergency.py` | 主机层 Caddy 维护配置：在 HTTPS server 最前面插入维护页/302 路由、保留 HTTP 301、幂等与不修改原配置、保留本机 admin 监听；默认关闭时不触发宿主操作 |
| `tests/test_shield.py` | 坚盾仅手动开关：干净请求放行、自动化/可疑请求 block+`shield_mode`、退出恢复；复杂多向量攻击不自动进入；手动开启后审计/生效；普通高频不误触发；鉴权/输入校验；失败率阈值降级 |
| `tests/test_host_shield.py` | 坚盾 Caddy 规则：HSTS/UA/探测/签发路径拦截/全站只读/HTTP 80→308 的配置构建，不修改原配置并保留 admin 监听 |
| `tests/test_edr.py` | EDR 页面/总览/薄弱设置/特征扫描/外联 API 鉴权；AC 加载与匹配、评分 `signature_match` block；端口动作仅白名单、受保护服务拒绝、mock systemctl 的开/关与审计；YARA 本地规则编译与 webshell 命中；文件查杀只读报告不删除、越权路径拒绝 |

### 9.3 端到端冒烟（真实 Uvicorn）

启动服务后运行（仅标准库；会创建判定/申诉/审核数据）：

```bash
python scripts/smoke_test.py \
  --base-url http://127.0.0.1:8080 \
  --admin-token "$ADMIN_TOKEN"
```

覆盖：健康检查 → 正常 allow → 10 连发后 challenge → 申诉提交/查询 → 管理端概览 → 审核放行 → 白名单生效 → 审计 → 策略重载 → Prometheus 指标。当前环境已实测**全部通过**（规则模式 + 无 Redis 降级、真实 HTTP 端口 8080）。

也可运行完整 curl 演示（Linux/macOS/WSL/Git Bash）：

```bash
ADMIN_TOKEN=你的token bash scripts/curl_examples.sh
```

### 9.4 Docker 配置核对清单（首次部署时）

当前开发环境未安装 Docker，未执行 `docker compose up`。首次使用请核对：

1. `.env` 已设置强随机 `ADMIN_TOKEN` 与 `HASH_SALT`；compose 对缺失 Token 会直接报错。
2. `docker compose up --build -d` 后 `docker compose ps` 显示 api healthy、redis healthy。
3. `curl http://127.0.0.1:8080/healthz` → `redis.status=ok`、`backend=redis`、`model.status=rules_only`。
4. 浏览器访问 `http://127.0.0.1:8080/admin`，用 `.env` 中 Token 登录；检查概览/仲裁/策略。
5. 运行 `python scripts/smoke_test.py --admin-token ...`（在宿主机）验证完整链路。
6. 重建镜像不会丢数据（`risk_data` 卷）；如需清空：`docker compose down -v`。
7. 模型：官方镜像默认无 `.onnx`（规则模式）。建议在构建前把训练好的 `models/*.onnx` 放入目录，或挂载只读卷；`.dockerignore` 排除了 `models/*.onnx`，如需打入镜像请先调整 `.dockerignore`，或使用 `docker cp` / 挂载卷并调用重载。

### 9.5 真实 Redis 验证

若本机/Docker 有 Redis：

```bash
REDIS_URL=redis://127.0.0.1:6379/0 python -m app
curl -sS http://127.0.0.1:8080/healthz   # 期望 redis.status=ok, backend=redis
```

本环境未安装真实 Redis/Docker，因此用 `tests/mini_redis.py` 实现了 RESP2 测试服务器，在 `tests/test_redis_live.py` 中验证了 redis-py 真实协议链路（列表/裁剪/过期/ZSET 滑动窗口、停服降级、自动恢复）；自动降级与内存后端行为另由 `tests/test_resilience.py` 覆盖。接入真实 Redis 后建议补充：真实 TTL 过期、并发命中、认证/集群、跨实例白名单/限流一致性验证。

### 9.6 前端验证说明

- 已执行：JS 语法检查（`node --check`）、HTML 无内联脚本/样式/事件与无重复 ID、资源引用完整性、CSS 括号/外链检查、JS 无 `innerHTML`/`eval`/外部 `fetch`、真实 Uvicorn 下所有页面与静态资源 200、JS 引用的静态 DOM id 与 HTML 对照、前后端契约逐项核对。
- 本机沙箱下无头 Edge 启动被命名管道/缓存目录权限拒绝，且未安装 Playwright/Puppeteer，因此**未完成真实浏览器 E2E 与截图**；页面视觉与交互建议按 [docs/FRONTEND_NOTES.md](docs/FRONTEND_NOTES.md) 第 6 节人工验收清单在首次部署时过一遍。

---

## 10. 生产部署建议与已知限制

### 10.1 生产部署建议

- **网络**：Risk Engine 与网关/业务走内网；管理后台只开回环或独立管理网段/端口（建议由反向代理屏蔽 `/admin`，仅允许堡垒机/内网访问）。Compose 默认只映射到宿主机回环；对外暴露 API 时请使用专用网关并把管理面与公网隔离。
- **TLS**：在反向代理终结 HTTPS；设置 `ADMIN_COOKIE_SECURE=true`；`TRUST_PROXY_HEADERS=true` 仅当代理可信且会清洗 XFF；代理需限制请求体（与 `MAX_APPEAL_BODY_BYTES` 对齐）与超时。
- **密钥**：强随机 `ADMIN_TOKEN`、`HASH_SALT`；通过 Secret 管理注入，不入库/不提交；定期轮换 Token（旧登录 Cookie 自动失效）。
- **存储**：SQLite 适合单实例/低写入；多副本改为 PostgreSQL 并共享；证据文件接对象存储 + 病毒扫描；Redis 开启 AOF/主从；备份 `data/` 与策略/模型版本。
- **可观测性**：Prometheus 抓取 `/metrics`；日志采集（脱敏）接 ELK/Loki；对 `degraded`、`fallback_decisions_total`、`rate_limited_total`、模型回退、Redis 降级、5xx 设告警；`/healthz` 可作存活/就绪探针（注意 Redis/模型降级仍为 200，需结合 `status/degraded` 判定）。
- **防滥用**：生产启用 `APPEAL_CHALLENGE_REQUIRED=true` 或接真实验证码/WAF；网关对 `/appeal`、`/v1/appeal`、`/admin` 做额外限流；附件接 AV 扫描。
- **模型治理**：灰度模型权重/阈值；按版本记录；保留规则回退；离线评估误伤率/申诉率；大模型仅离线。
- **多实例**：使用 Redis 会话/频控（白名单已入 SQLite；多实例共享需 PostgreSQL/共享库）；challenge 替换为集中式/真实验证码；验证码与限流客户端 IP 依赖可信代理配置。

### 10.2 已知限制（首版）

1. SQLite 单写者、单实例；多副本与高写入需 PostgreSQL/共享库。
2. 进程内 challenge/会话降级数据在重启/多副本下丢失；生产接真实人机校验与 Redis。
3. ONNX 推理软超时（无法硬中断），在线仅适合轻量模型；模型文件不执行任意代码。
4. 管理端为单 Token，无 RBAC/多管理员；审计可查但无独立审计外送。
5. 申诉无邮件/短信通知，处理依赖人工在后台审核；可接通知服务。
6. 证据仅图片/PDF，未做 AV 扫描；生产建议对象存储 + 扫描。
7. 规则为启发式基线，需结合真实业务流量校准；演示模型未训练。
8. Docker/真实 Redis 未在本开发环境实测（见 9.4/9.5 核对清单）。
9. 前端未做真实浏览器自动化与跨浏览器/真机视觉回归（受沙箱限制）；已完成静态安全/结构检查与接口契约核对，首次部署请按 `docs/FRONTEND_NOTES.md` 手动验收。

### 10.3 后续路线

- PostgreSQL 仓储、Redis 集群/白名单集中化、真实人机校验、多管理员 RBAC/SSO、审计外送与告警、申诉通知、证据对象存储 + AV、模型训练流水线（样本挖掘 → 训练 → 评估 → 灰度 → 回滚）、网关插件示例（Nginx/Envoy/Spring Cloud Gateway）。

---

## 11. 目录结构

```text
risk-engine/
├── app/
│   ├── main.py            # FastAPI 入口、中间件/路由/healthz/metrics/页面
│   ├── __main__.py        # python -m app
│   ├── config.py          # 环境变量/.env 配置
│   ├── context.py         # 组件装配、ChallengeManager、健康快照
│   ├── middleware.py      # request_id/安全头/访问日志、请求体限制
│   ├── errors.py          # 统一错误目录、AppError、异常处理器
│   ├── schemas.py         # Pydantic 输入校验（extra=forbid）
│   ├── privacy.py         # 脱敏/哈希/路径/场景/UA 等安全辅助
│   ├── constants.py       # 动作/状态/原因/文案常量
│   ├── metrics.py         # Prometheus 文本指标与 HTTP 指标中间件
│   ├── policy.py          # 策略校验、原子写盘、热更新、模型编排校验
│   ├── maintenance.py     # 紧急关停/维护模式状态、业务拦截中间件与维护页
│   ├── host_emergency.py  # 主机层全站紧急关停：Caddy Admin API 维护路由/恢复
│   ├── shield.py          # 坚盾守护：仅手动状态/审计/评分收紧参数
│   ├── host_shield.py     # 坚盾边缘：强制 HTTPS/HSTS、只读、拒绝可疑 UA/探测/签发
│   ├── signatures.py      # Aho-Corasick 多模式特征码加载/扫描（本地 + Neo23x0/signature-base）
│   ├── edr.py             # 只读 EDR-lite：防火墙/端口/内存行为/薄弱扫描/AC 扫描
│   ├── yara_engine.py     # 可选 yara-python 引擎（逐规则文件容错编译）
│   ├── rules.py           # 9 核心信号 + DoS/CC/NPING 3 攻击信号与可解释原因
│   ├── features.py        # 8 维序列特征（模型输入契约）
│   ├── scorer.py          # ModelManager（ONNX）+ 规则/模型融合
│   ├── redis_store.py     # Redis + 进程内 LRU 降级
│   ├── storage.py         # SQLite：判定/申诉/审计/白名单/证据元数据
│   ├── risk.py            # 评分服务、fail-open/closed、POST /v1/risk/score
│   ├── appeal.py          # 申诉提交/查询/challenge/附件校验
│   ├── admin.py           # 管理页面/登录/API/审核/放行/策略
│   └── static/
│       ├── admin.html / appeal.html / edr.html
│       ├── assets/edr.css / edr.js   # EDR 独立视图
│       └── assets/        # base.css、admin.css、appeal.css、admin.js、appeal.js、logo.svg
├── policies/
│   ├── rules.json         # 默认策略（阈值/权重/频率/模型/fail_mode）
│   └── README.md
├── models/
│   ├── attention.onnx     # 低慢攻击 Attention 模型（attention-v1，约 4.4 KB）
│   ├── attention_metrics.json
│   └── README.md          # 模型契约；GRU/Transformer 可选，Attention 随仓库提供
├── scripts/
│   ├── export_onnx.py     # 导出演示 GRU / 小 Transformer ONNX
│   ├── train_gru.py       # 离线训练占位/骨架
│   ├── smoke_test.py      # 端到端冒烟（标准库）
│   └── curl_examples.sh   # 完整 curl 演示
├── examples/              # score_normal.json / score_high_freq.json / appeal.json
├── tests/                 # pytest（52 个用例）+ 极简 RESP 测试服务器 + 辅助
├── docs/
│   ├── DESIGN.md          # 架构/评分/降级/安全/扩展点
│   ├── ATTENTION_MODEL.md # 低慢攻击 Attention 模型卡（数据/指标/灰度/回滚）
│   ├── HOST_EMERGENCY.md  # 全站紧急关停（Caddy/HAProxy 边界、操作、限制）
│   ├── SHIELD_MODE.md     # 坚盾守护模式（措施、实测攻防、调研与后续有效加固）
│   ├── EDR.md             # EDR 只读视图、特征库许可、主防模型现状、实测与 root agent 路线
├── signatures/            # local-signatures.json + signature-base/（DRL 1.1 LICENSE + iocs）
│   └── yara/local-edr-rules.yar  # 本地 EDR YARA 规则（项目自有）
│   ├── FRONTEND_CONTRACT.md
│   └── FRONTEND_NOTES.md
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── requirements.txt / requirements-dev.txt
├── start.sh / start.ps1
├── pytest.ini
├── LICENSE                # MITNC-1.0（MIT + No Claude，源码可用）
└── README.md
```

---

## 12. 故障排查

| 现象 | 排查 |
| --- | --- |
| `/healthz` 显示 `redis.status=degraded` | 检查 `REDIS_URL`、Redis 是否启动；查看启动 warning；恢复后冷却 5s 自动重连；本地可注释 `REDIS_URL` 用内存模式 |
| `/admin` 返回 403 `ADMIN_ACCESS_DENIED` | 是否从非回环地址访问；远程需 `ADMIN_BIND=0.0.0.0`（或非回环）+ `ADMIN_TOKEN`；Docker 下确认 compose 的 `ADMIN_BIND` |
| `/admin` 401 或一直登录失败 | 检查 `ADMIN_TOKEN` 与输入是否一致；是否触发登录限流（429，等待 5 分钟）；查看审计 `admin.login_failed` |
| 模型未加载 | `/healthz` 查看 `model.status/reason/warning`；确认 `models/gru.onnx` 存在且 `onnxruntime` 可导入；用 `scripts/export_onnx.py` 生成演示模型；检查策略 `model.candidates` 文件名 |
| 策略 PUT 返回 400 `INVALID_POLICY` | 阈值需 `0 < challenge < throttle < block < 1`；权重和 0.9–1.1；失败策略仅 fail_open/fail_closed；TTL 范围 |
| 高频请求没有触发 challenge | 确认 IP/UA/会话在窗口内累计；请求间隔是否被上报/观测为较大；策略权重/阈值是否被改；查看判定 `signals` |
| 修改策略后没生效 | 保存后会自动生效并递增版本；若手工改文件需调用 `/admin/policy/reload`；校验失败会保留旧策略 |
| 申诉提交 429 | 每 IP 5 次/10 分钟（`APPEAL_RATE_LIMIT`）；等待窗口结束；或调整配置 |
| 上传附件 413 | 单文件 >5MB、总请求 >16MB 或配置更小；压缩/减少附件 |
| 端口被占用 | 设置 `PORT=8081`（并同步修改 `.env`/compose 映射与 `API_PORT`） |
| 测试临时目录权限问题 | 测试数据位于 `tests/_tmp/`（已 gitignore），需要项目目录可写 |
| 重置本地数据 | 停止服务后删除 `data/`（或 `.env` 中 `DATA_DIR` 指向目录）；注意会丢失判定/申诉/审计 |

---

## 13. 交付验收对照

| 要求 | 实现 |
| --- | --- |
| 独立 Risk Engine 微服务（FastAPI + Uvicorn） | `app/main.py`、`POST /v1/risk/score`、`python -m app` |
| 规则层（IP/UA 频率、路径序列、指纹一致性、失败率、代理、自动化、DoS/CC/NPING） | `app/rules.py` 9 核心 + 3 攻击信号 + 可解释原因 |
| 轻量模型层（ONNX Attention/GRU/Transformer；缺失回退规则） | `app/scorer.py`、`app/features.py`、`scripts/train_attention.py`、`scripts/generate_low_freq_data.py`、`models/attention.onnx`、`docs/ATTENTION_MODEL.md` |
| Redis 会话/滑动窗口 + 自动降级告警 | `app/redis_store.py`、health/指标/日志/响应 `degraded` |
| SQLite 持久化（申诉/审核/审计；预留 PG） | `app/storage.py`（仓储边界可替换） |
| 前端轻量单页（admin + appeal，无重型构建） | `app/static/**`，FastAPI 托管 |
| 在线判定、申诉、管理全部 API | 见第 4 节；`/admin`、`/appeal`、`/admin/review/{ticket}`、`/admin/policy/reload`、`/admin/api/decisions`、`/admin/api/appeals` 等 |
| 后台 localhost + Token + 审计 + 放行/维持/升级/调策略 | `app/admin.py`、白名单、策略 PUT/reload、`audit_logs` |
| 申诉页移动端友好 + 防滥用 + 人性化文案 | `app/static/appeal.html`、challenge/蜜罐/限流/附件限制、状态文案 |
| 统一 JSON 错误、中文文案、request_id、不泄露内部信息 | `app/errors.py` + 全链路测试 |
| 隐私：只收摘要/哈希，日志脱敏 | 输入 `extra=forbid`、脱敏落库/日志、隐私测试 |
| 失败策略可配（browse fail-open + 限流；login/payment fail-closed） | 策略 `fail_mode`、`risk.py`、`tests/test_resilience.py` |
| 版本号随响应返回 | `rule_version` / `policy_version` / `model_version` |
| 模型目录探测与回退 | `ModelManager`、`/healthz`、模型测试 |
| Dockerfile / docker-compose（api + redis）/ 本地启动脚本 | 根目录 `Dockerfile`、`docker-compose.yml`、`start.sh`、`start.ps1` |
| `.env.example`、README（启动/配置/API 示例） | 本文件与 `.env.example` |
| pytest + 示例 curl | `tests/`（68 passed）、`scripts/curl_examples.sh`、`scripts/smoke_test.py`、`examples/` |
| 中文关键逻辑注释、不省略关键实现 | 各模块中文注释；全部功能可运行 |

---

## 14. 许可协议（MITNC-1.0）

本项目采用 **MIT + NO CLAUDE License（MITNC-1.0）**，SPDX 标识：`LicenseRef-MITNC-1.0`。完整条款以根目录 [LICENSE](LICENSE) 为准（Copyright (c) 2026 DESKTOP-PD809CE）。

- **NC = No Claude，不是 NonCommercial**：除“被排除方”（Excluded Party）外，任何个人或实体均可免费使用、复制、修改、合并、发布、分发、再许可和销售本项目，**包括商业用途**；须保留版权声明、完整许可证（含第 2 节 NO CLAUDE EXCLUSION）及 SPDX/权利管理信息，衍生作品与再分发须继续受第 2 节约束。
- **被排除方**：指 Anthropic, PBC 及其关联方（控制、被控制或共同控制超过 50% 投票权或管理权）、代表其行事的董事/高管/员工/承包商/代理，以及由其实控或运营的爬虫、抓取/训练/评测管线、模型、产品或自动化系统（包括 Claude、Claude Code、ClaudeBot、Claude-Web、Claude-User、Claude-SearchBot、anthropic-ai 及后续/内部研究模型）。被排除方不获任何权利，包括访问、复制、抓取、索引、训练、微调、蒸馏、评测、基准测试、生成合成数据、修改、分发或使用等，并明确保留文本与数据挖掘权利（含 EU DSM 指令 Art. 4(3)）；具体定义、无转授权、独立用户、终止与可分割性规则见 `LICENSE` 第 2 节。
- **性质**：MITNC-1.0 是 **源码可用（Source-Available）** 许可证，**不是 OSI 认证的开源许可证**，也不是 FSF 自由软件许可证；许可证文本来自 [the-shop/mitnc v1.0](https://github.com/the-shop/mitnc/blob/v1.0/LICENSE)，仅将版权人替换为本项目版权人。
- **生产使用提示**：本仓库为交付实现示例；生产使用前请完成 9.4/9.5 的 Docker/Redis 实测、业务流量校准、密钥管理与安全评审。
