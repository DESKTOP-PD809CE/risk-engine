# 设计说明（Risk Engine）

> 配套文档：[README](../README.md)（启动/配置/API）、[FRONTEND_CONTRACT](FRONTEND_CONTRACT.md)（前端精确对接）、[policies/README](../policies/README.md)、[models/README](../models/README.md)。

## 1. 目标与边界

**要解决的问题**：把反爬/反自动化判定从业务代码中解耦为独立 Risk Engine；网关插件 / Sidecar / 业务中间件在请求进入业务前同步调用，获得可解释的风险分与动作（allow / challenge / throttle / block），并可在被拦截后走申诉与人工审核闭环。

**非目标（首版）**：
- 不做真实人机验证码渲染（仅算术题占位 + 提交校验，生产替换为验证码/WAF）；
- 不在线运行大模型/LLM（仅轻量 GRU / 小 Transformer ONNX；大模型用于离线复核与样本挖掘）；
- 不替代网关做限流/封禁执行（引擎只输出判定与建议 TTL，执行由网关负责）；
- 不收集原始鼠标轨迹、Cookie、页面内容或表单正文；只接收统计摘要、哈希与代理信号。

## 2. 组件与数据流

```
             ┌──────────────────────────────┐
 网关/业务 ──▶│ POST /v1/risk/score          │
             │  Pydantic 校验 → 场景解析     │
             │  人工白名单 → 频率计数        │
             │  会话历史 → 规则层 ─┐         │
             │  ONNX 模型（可选） ─┴▶ 融合   │
             │  阈值映射 → 落库 → 响应       │
             └───────┬──────────┬───────────┘
                     │          │
              Redis（会话/频控）  SQLite（判定/申诉/审计/白名单）
                     │          │
             不可用自动降级      证据文件落盘 data/evidence/
                     │
 被拦截用户 ──▶ /appeal（提交/查询）──▶ appeals + audit_logs
 管理员     ──▶ /admin（localhost + token）──▶ 审核/放行/策略/审计
```

### 2.1 在线评分链路

1. 中间件生成 `request_id`（`req-` + 24 位 hex），注入 `X-Request-ID`、安全头与脱敏访问日志；限制请求体大小（普通 256KB、申诉 16MB）。
2. Pydantic 校验输入：只接受显式字段，`extra=forbid` 拒绝 `mouse_trajectory`、`cookies` 等原始数据；路径去查询串/控制字符；时间戳兼容秒/毫秒并限制在 2000–2100。
3. 解析场景：按路径推断 `login` / `payment` / `browse`，并与调用方声明场景取更严格者（禁止把登录/支付降级为 browse 绕过 fail-closed）。
4. 记录 IP/UA 的滑动窗口命中（突发 10s + 分钟 60s），读取会话最近 N 条摘要（TTL 可配）。
5. 查询人工白名单（session / fingerprint，TTL 生效）；白名单命中时仍计算原分用于审计，但动作强制 `allow`、`ttl_seconds=0`、`reasons` 首位为 `manual_allow`。
6. 规则层输出 9 个信号（0–1）与原因；模型层在可用时输出异常分；`final = rule*(1-w) + model*w`，模型不可用则 `final = rule`。
7. 阈值映射动作；写入判定（脱敏字段 + 信号 + 行为摘要）→ 追加会话历史 → 返回。
8. 非预期异常按场景 `fail_mode` 处理：`fail_open` 返回降级 allow + 建议限流参数；`fail_closed` 返回 503 统一错误。

### 2.2 存储职责

| 存储 | 内容 | 降级/扩展 |
| --- | --- | --- |
| Redis | `risk:session:<sid>`（最近 N 条摘要）、`risk:rate:<bucket>`（ZSET 滑动窗口） | 不可用自动切进程内 LRU/字典；冷却后自动重连；`/healthz` 与日志告警 |
| SQLite（WAL） | `decisions`、`appeals`、`audit_logs`、`manual_allowlist` | 首版单实例；仓储方法可替换为 PostgreSQL；DB 故障按 fail_mode 处理 |
| `data/evidence/<ticket>/` | 证据文件（服务端随机名） | 管理端鉴权下载；文件魔数校验；限制 3 个 × 5MB |
| 进程内 | challenge（一次性算术题）、指标、限流/会话降级数据 | 多副本需改用 Redis/验证码/集中指标（见生产建议） |

## 3. 评分设计

### 3.1 信号、权重与原因

默认权重（策略 `weights`，归一化后求和）：

| 信号 | 权重 | 触发逻辑（摘要） | 原因码 |
| --- | --- | --- | --- |
| `ip_frequency` | 0.20 | IP 10s 突发 >4→12 饱和；60s 频率 >15→50 饱和 | `high_frequency` |
| `ua_frequency` | 0.04 | UA 同窗口频次 | `high_frequency` |
| `request_interval` | 0.10 | 间隔 ≥800ms 为 0，≤100ms 为 1；服务器观测与上报取更短者 | `high_frequency` |
| `behavior_anomaly` | 0.20 | 页面零交互=1.0；API 零交互=0.55；速度异常（≈0 或 >8/15 px/ms）叠加 | `behavior_anomaly` |
| `path_sequence` | 0.10 | 探测关键词（`.env`、`../`、`wp-admin` 等）=1.0；同路径重复≥4/8；连续≥6 条纯 API；敏感路径（登录/支付/管理/导出等） | `path_sequence_anomaly` |
| `fingerprint_consistency` | 0.10 | 会话内指纹变化（强信号，≥0.55 起）；UA 变化（≤0.5） | `fingerprint_inconsistency` |
| `failure_rate` | 0.08 | 优先 `failed_requests/total_requests`，其次 `error_rate`，否则历史状态码；按样本量折减 | `high_failure_rate` |
| `proxy_signals` | 0.08 | Tor=1.0；`proxy_score`；机房 .55；匿名 .5；XFF 多跳；Via/Forwarded/VPN .35；最大项 + 0.15×其余 | `proxy_signals` |
| `automation` | 0.10 | 自动化 UA（python-requests、curl、HeadlessChrome、bot、Selenium…）=0.9；webdriver/headless=1.0；空 UA=0.35 | `automation_detected` |

阈值默认：`challenge=0.35`、`throttle=0.65`、`block=0.85`；动作 TTL：allow=0、challenge=60、throttle=30、block=300 秒。

### 3.2 校准示例（规则模式，默认策略）

| 场景 | 组合 | 规则分 | 动作 |
| --- | --- | --- | --- |
| 正常页面/API 浏览 | 交互正常、间隔 800ms、单次 | 0.00 | allow |
| 单次零交互页面访问 | behavior 1.0×0.20 | 0.20 | allow（仅记录原因） |
| 单次零交互 API 访问 | behavior 0.55×0.20 | 0.11 | allow |
| 10 次快速 API（50ms、零交互、同会话重复） | ip .15 + ua .03 + interval .10 + behavior .11 + path .09 | 0.48 | challenge |
| 探测 `/.env` + webdriver + Tor + 失败率 90% + 零交互 | behavior .20 + path .10 + automation .10 + failure .08 + proxy .08 | 0.56 | challenge |
| 高频 + 多信号叠加 | 如再叠加指纹变化/高失败/Tor | ≥0.85 | block |

> 这些数字是回归测试的锚点（`tests/test_scoring.py` 等）；调整权重/阈值后请重跑测试并重新校准。

### 3.3 模型融合

- 模型加载成功且推理成功：`score = rule*(1-model.weight) + model_score*model.weight`（默认 0.35）；
- 模型缺失、runtime 缺失、加载失败、推理异常或超过 `model.timeout_ms` 软预算：`score = rule`，`model_used=false`，`model_version="rules-fallback"`；加载失败/推理异常使 `/healthz` 的 model 状态为 `degraded`；
- 模型分 ≥ `reason_threshold` 时追加 `model_anomaly`（即使最终动作为 allow，也保留可解释原因）；
- 版本：`rule_version` / `policy_version` 来自策略 `version`；`model_version` 为已加载候选的 version（如 `gru-v1`）或 `rules-fallback`。回滚策略=恢复策略文件版本+reload；回滚模型=替换 `.onnx` 并 reload。

### 3.4 模型契约

输入 `[1, 10, 8]` float32，输出 `[1,1]` logit 或 `[1,2]` 二分类 logits；特征顺序见 `app/features.py`。`models/README.md` 有完整说明与演示导出命令。在线只做轻量推理，不在请求链路跑大模型。

## 4. 失败与降级矩阵

| 情况 | 行为 | 可观测性 |
| --- | --- | --- |
| `REDIS_URL` 为空 | 直接使用进程内存储 | health: redis disabled/backend memory；不视为 degraded |
| Redis 已配置但不可用 | 自动降级内存 LRU；冷却后自动重连 | warning 日志；health degraded；指标 `redis_fallbacks_total`；评分响应 `degraded=true` |
| 模型文件缺失 | 规则评分 | health: model rules_only；`model_version=rules-fallback`；不 degraded |
| ONNX Runtime 缺失/模型加载失败 | 回退规则 | warning 日志；health model degraded；响应 `degraded=true` |
| 单次推理异常/超时 | 该次回退规则（30s 内跳过模型） | warning 日志；`model_fallbacks_total`；health/响应 degraded |
| 评分链路异常 + browse | fail-open：返回 allow、score 0、`reasons=["degraded_allow"]`、`fallback.rate_limit` 建议；引擎侧同时按 IP 执行兜底限流，超阈值后返回 `action=throttle`、`reasons=["degraded_throttle"]`、`fallback.limited=true`；尽量落库 | `fallback_decisions_total{mode=fail_open}`、`rate_limited_total{scope=degraded_browse}`；响应 `degraded=true` |
| 评分链路异常 + login/payment（默认） | fail-closed：503 `RISK_ENGINE_UNAVAILABLE` + `Retry-After` + 统一错误 | `fallback_decisions_total{mode=fail_closed}`；日志记录堆栈 |
| SQLite 写入失败 | 与评分异常同路径处理（fail-open/closed）；fail-open 尽量返回 | errors/fallback 指标、日志 |
| 策略文件损坏/缺失（启动） | 使用内置基线策略并告警，health degraded | `/admin/api/policy` source=defaults；管理端 reload 可修复 |
| 策略重载/更新校验失败 | 返回 400 `INVALID_POLICY`，旧策略保持生效 | 审计不记录失败（日志记录原因） |
| 审核/放行/策略写盘成功但审计写失败 | 返回 503 提示审计失败（策略可能已生效） | 服务端日志错误 |
| Redis 会话丢失（切换/重启） | 会话窗口重置；频率计数由内存重新累积；不影响服务 | 下一次请求可能少识别指纹变化，属可接受降级 |

## 5. 安全设计

### 5.1 管理面

- 默认 `HOST=127.0.0.1`；`ADMIN_BIND=127.0.0.1` 时管理面仅回环/测试来源可访问（非回环直接 403，统一 JSON）。
- 远程管理必须同时满足：`ADMIN_BIND` 非回环 + `ADMIN_TOKEN` 非空 + 有效 Token。未设置 Token 时永远只允许回环（启动告警）。
- 登录采用 Token 常量时间比较；Cookie 为 `HMAC-SHA256` 签名（HttpOnly、SameSite=Strict、Path=/admin、可选 Secure、8h 过期），Token 轮换自动失效旧 Cookie。
- 写操作在 Cookie 认证下额外校验 `Origin` / `Sec-Fetch-Site`；Bearer 调用不受 CSRF 影响。
- 登录失败限流（按真实 socket IP，不信任 XFF）；失败/成功/退出均审计（不记录 Token）。
- 管理 API 不暴露模型路径；模型候选仅文件名；错误不泄露 SQLite/Redis 异常。

### 5.2 申诉面

- 按客户端 IP 限流：提交 5 次/10 分钟、查询 60 次/分钟、challenge 30 次/分钟（可配；Redis 降级时内存计数仍生效）。
- 人机校验占位：一次性算术题（HMAC 常量时间比较、消费即失效）；`APPEAL_CHALLENGE_REQUIRED=true` 时强制；默认关闭以保持 API 兼容，生产建议开启或接真实验证码。
- 蜜罐字段 `website`；附件按魔数白名单（PNG/JPEG/WebP/GIF/PDF），单个 5MB、最多 3 个、总请求 16MB；随机存储名；拒绝可执行内容；证据仅管理端鉴权下载并强制 `attachment` + `nosniff`。
- 公开查询仅返回工单号、关联请求号、状态/时间/文案；不返回联系方式、审核备注、审核人、内部哈希。
- 未知 `request_id` 也允许提交（防绕过/防枚举，便于人工核实）；关联判定可能为空，此时放行不写白名单。
- `TRUST_PROXY_HEADERS=false` 默认；仅在受信任反向代理后开启，避免 XFF 伪造绕过限流。管理面回环校验始终使用 socket 地址，不读 XFF。

### 5.3 输入、日志与隐私

- 只接收显式摘要字段；未知字段拒绝，从协议层拒绝原始轨迹/Cookie。
- 日志：访问日志不记录查询串、请求体、UA、Cookie、Referer；IP 脱敏；不记录联系方式（审计/日志仅存脱敏）；模型推理异常只记录异常类型；Uvicorn 默认 access 日志关闭。
- 数据库：判定表保存脱敏 IP、IP/UA 哈希、UA 家族、路径、行为摘要与信号；不保存原始 IP、原始 UA、请求体；申诉表保存联系方式（审核必需），但公开接口/日志/审计脱敏。
- 响应：统一错误格式；不返回堆栈、内部 IP、模型路径、Redis/SQLite 细节；`request_id` 贯穿响应头、响应体、判定、申诉与审计。
- Web：严格 CSP（无内联脚本/样式/外链）、X-Frame-Options DENY、nosniff、Referrer-Policy、Permissions-Policy；前端所有动态内容经 DOM textContent/转义；无 CDN 依赖。
- 请求体：Content-Length 预检 + 流式累计（防 chunked 绕过）；Pydantic 字段边界；路径/标识符安全字符；策略模型文件名校验禁止路径穿越；证据下载二次路径约束。

### 5.4 威胁模型要点

| 威胁 | 缓解 |
| --- | --- |
| 伪造高间隔/低频率绕过 | 频率按服务端时钟计数；间隔取服务端观测与上报的较小值；白名单/放行有 TTL |
| 伪造 `scene=browse` 绕过 fail-closed | 场景取路径推断与声明中更严格者 |
| 恶意大包/慢请求 | 中间件大小限制、超时（Uvicorn/socket/模型软超时）、限流、附件约束 |
| XSS/CSRF | 严格 CSP、前端转义、SameSite Cookie + Origin/Sec-Fetch 校验 |
| 路径穿越/任意文件读取 | 证据随机存储名 + basename + resolve 校验；策略 `file` 校验；下载仅管理端 |
| 管理员凭据暴力破解 | 强 Token 建议、登录限流、审计、失败不暴露细节、可选远程限制 |
| 申诉刷单/垃圾附件 | IP 限流、蜜罐、challenge、附件限制与魔数校验、限流计数在 Redis 降级时仍生效 |
| 内部信息泄露 | 统一错误文案；日志只留服务端；健康/管理端只给安全摘要；证据仅管理员可下载 |
| 模型投毒/供应链 | 模型文件只从 `models/` 固定候选加载；不执行模型内代码；ONNX Runtime CPU；策略版本化与回滚 |

## 6. 可扩展点

- **PostgreSQL**：`SQLiteStore` 的仓储方法即接口边界；新增 `PostgresStore` 并在 `context.AppContext` 装配，表结构可直接迁移（`decisions`/`appeals`/`audit_logs`/`manual_allowlist`）。
- **Redis 集群/多副本**：会话/频控/白名单可全部放 Redis；challenge 需改为 Redis 或真实验证码；指标改 Prometheus 集中采集。
- **真实人机校验**：替换 `ChallengeManager` 与 `GET /v1/appeal/challenge` 内部实现（可接 hCaptcha/Turnstile/国内验证码），保持字段 `challenge_id/challenge_answer` 或整体改为 token 校验。
- **告警/审计外送**：`_insert_audit` 与 `Metrics` 可接 Kafka/ClickHouse/Prometheus；`/metrics` 保持 Prometheus 文本。
- **模型迭代**：离线样本表 → `scripts/train_gru.py` → ONNX → 灰度权重/阈值 → 观察申诉率与误伤 → 版本化回滚。
- **网关联动**：响应 `ttl_seconds`、`fallback.rate_limit`、`appeal_url` 可直接用于挑战页/限流/申诉引导。

## 7. 已知限制（首版）

1. SQLite 与进程内 challenge/会话降级均面向单实例；多副本请使用 Redis/PostgreSQL 并替换 challenge 实现。
2. ONNX 推理无法硬中断；`timeout_ms` 为软预算（超时丢弃结果），需控制模型体量（在线仅轻量模型）。
3. 申诉不发送邮件/短信通知，仅提供工单查询；生产可接通知服务。
4. 管理端为单 Token 模型，无 RBAC/多管理员账号；需要时接入企业 SSO/网关鉴权。
5. 演示模型未训练；默认模型目录为空，规则分即最终分。
6. 证据仅支持 PNG/JPEG/WebP/GIF/PDF，未做病毒扫描；生产建议接对象存储 + AV 扫描。
7. 远程管理依赖 `ADMIN_BIND` + 强 Token + 网络限制；更严格的生产形态是独立管理端口/进程或管理网关。
