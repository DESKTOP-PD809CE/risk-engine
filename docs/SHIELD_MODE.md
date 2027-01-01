# 坚盾守护模式（Shield Mode）

> 面向「高度针对性 / 复杂网络攻击」的可用性受限安全模式。参考华为鸿蒙「坚盾守护模式」的**主动启用、收缩攻击面、限制功能、可查询状态、可手动退出**思路（[*鸿蒙电脑如何使用坚盾守护模式*](https://consumer.huawei.com/cn/support/content/zh-cn16046669/)、[ArkWeb 坚盾守护模式](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/web-secure-shield-mode)），结合本项目的规则引擎、边缘 Caddy 与多站点环境实现。

## 1. 何时进入（仅手动）

- **只由管理员手动开启**：管理台顶部「坚盾守护」按钮，或 `POST /admin/api/shield {"enabled":true}`；状态为 `activated_by=admin`、`reason=manual_enable`。
- **不会自动进入**：Risk Engine 观察到复杂多向量攻击（DoS+CC+NPING+自动化等）时，仍按普通规则评分/block，但**不会改变坚盾状态**（`shield=false`、`shield_triggered=false`）；必须管理员确认后手动开启。
- 由管理员手动退出；不会自动过期。`shield_triggered` 字段保留用于兼容，始终为 `false`。

## 2. 开启后的措施

### 2.1 Risk Engine 评分（始终生效）

- **可疑流量全部拒绝**：追加 `shield_mode`；只要存在任一规则原因、任一分项信号达可疑线（攻击信号 ≥0.25，其他 ≥0.6）或模型异常分 ≥0.5，动作直接升级为 **block**。
- **阈值降级**：最终阈值收紧为 `challenge=0.15 / throttle=0.30 / block=0.45`；模型异常原因阈值降到 0.5。
- **爆破/失败阈值降级**：失败率起算点 25% → **12%**，饱和点 80% → 52%；样本达到 2 条即按满权重；频率 warn/max 阈值统一 ×0.5；DoS/CC/NPING 攻击阈值 warn/max 统一 ×0.6。策略文件本身不变，退出即恢复。
- 评分响应新增 `shield` / `shield_triggered` 字段；手动开启/退出写入审计 `shield.enable` / `shield.disable`（actor=管理员）。
- **人工放行白名单优先级**：仍高于自动判定（保留 `manual_allow`）；如安全要求连白名单也失效，可另行配置。

### 2.2 边缘 Caddy（`HOST_SHIELD_ENABLED=true` 且非紧急关停时）

通过 Caddy Admin API 动态前置以下规则（覆盖全部 Caddy 站点：`lamio.site`、`www.lamio.site`、`opanda.tech`、`www.opanda.tech`、`notes.lamio.site`）：

| 规则 | 行为 |
| --- | --- |
| **强制 HTTPS** | 80 端口所有路径 → **308** `https://<host><uri>`（保留方法） |
| **HSTS** | 响应头 `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`（站点原有 HSTS 仍保留/覆盖为各自的 max-age；所有被拒响应使用强 HSTS） |
| **拒绝自动化/扫描器流量** | 空 UA、curl/wget/python-requests/go-http/scrapy/headless/selenium/playwright/phantomjs/nmap/masscan/nikto/sqlmap/nuclei 等 → 403 `SHIELD_MODE` |
| **拒绝探测路径** | `.env`、`.git`、wp-admin/wp-login、phpmyadmin、`../`、`%2e%2e`、`/etc/passwd`、union select、actuator、console、shell、__debug__、debug/ 等 → 403 |
| **拒绝高危签发/管理路径** | `/pclass/(api/)?admin*`、`/pclass/api/(license|invite|register|signup|account|issue|activation)*`、`/api/(admin|license|…|account|issue|activation)*` → 403 |
| **全站只读（暂停账户/许可签发与写入）** | **POST / PUT / PATCH / DELETE / TRACE / CONNECT → 403**；GET/HEAD 保持可用。覆盖 PClass 登录爆破、记录写入、文件上传、任何 HTTP 账户/许可签发接口（无需逐一识别路径） |

管理窗口 `https://lamio.site:42719/...` 不在 Caddy 业务站点内，仍可用管理员网关登录控制台退出坚盾。**8444 pclass、25 邮件、3389 RDP、SSH 不在本模式范围**（维持维护通道）。

### 2.3 状态与接口

- `GET /admin/api/shield`：当前状态（enabled / activated_by / reason / trigger / host_ok / host / message）。
- `POST /admin/api/shield {"enabled": true|false, "message":"可选"}`：管理员开关；写审计 `shield.enable` / `shield.disable`。
- 状态文件：`DATA_DIR/shield.json`；Caddy 备份：`DATA_DIR/caddy-shield-backup.json`（恢复成功即删）。
- `/healthz` 返回 `shield` 状态；控制台顶部「坚盾守护 / 退出坚盾」按钮与蓝色横幅（手动开启来源）。

### 2.4 与紧急关停的关系

- 紧急关停期间 Caddy 已全站维护；此时开启坚盾会跳过 Caddy 边缘规则（`host.skipped=maintenance_active`），Risk Engine 评分仍按坚盾收紧。
- 紧急关停恢复时，如果坚盾仍开启，会从 Caddyfile 重载后**自动重新应用**坚盾边缘规则，避免遗漏。
- 退出坚盾：`sudo -n systemctl reload caddy` 还原 Caddyfile；失败回退坚盾前配置；再失败保持坚盾状态并报错。
- 已知限制：Caddy 运行时规则在 Caddy 重启后会丢失（需重新开启坚盾/重新应用）；与紧急关停相同，真正持久化需要 root 侧 Caddyfile 或 helper。`shield.json` 不会自动触发 Caddy 重放。

## 3. 生产模拟攻防记录（2027-01-01 手动版，已恢复）

**阶段一：复杂攻击不自动进入** — 向 Risk Engine 发送复合 DoS+CC+NPING+自动化载荷（一个请求同时携带站点/路径聚合与网络遥测）：

| 观察 | 结果 |
| --- | --- |
| 未手动开启时响应 | 200，`action=throttle`、`shield=false`、`shield_triggered=false`、score 0.654；状态仍 disabled（不会自动进入） |
| 手动 POST `/admin/api/shield {"enabled":true}` | 200，`enabled=true`，`activated_by=admin`，`reason=manual_enable`，`host_ok=true` |

**阶段二：手动开启后的边缘/评分加固** — 同一攻击载荷与边缘探测：

| 观察 | 结果 |
| --- | --- |
| 手动开启后评分响应 | 200，`action=block`，`shield=true`，`shield_triggered=false`，score 0.654；reasons 含攻击/自动化原因与 `shield_mode` |
| 正常浏览器 GET `https://www.lamio.site/` | **200**，HSTS 响应头存在（未被误杀） |
| `http://www.lamio.site/` | **308** → `https://www.lamio.site/` |
| `POST https://www.lamio.site/pclass/api/login`（浏览器 UA） | **403**，`SHIELD_MODE: read-only...`（账户签发/登录/写入冻结） |
| `GET /` with UA `curl/8.0` | **403**，自动化 UA 拒绝 |
| `GET /.env`（浏览器 UA） | **403**，探测路径拒绝 |
| `GET /pclass/api/admin/users` | **403**，签发/管理路径拒绝 |
| `https://notes.lamio.site/` 浏览器 GET | **200**（可用性保持） |
| `https://lamio.site:42719/g-.../login` | **200**（管理窗口保持） |

**退出阶段**（管理员 POST `enabled:false`）：

- `enabled=false`、`host_ok=true`、notice「已退出坚盾守护模式，业务运行恢复正常。」；
- `https://www.lamio.site/` 恢复 200；`http://www.lamio.site/` 恢复 301；`POST /pclass/api/login` 恢复为 400（非盾 403）；
- Caddy 配置与测试前 `apps` 完全一致；Caddy 备份文件已删除；`shield.json` 为 disabled。

本地测试：**60 passed**（含 `tests/test_shield.py` 与 `tests/test_host_shield.py`；以 `HOST_EMERGENCY_ENABLED=false HOST_SHIELD_ENABLED=false` 运行避免宿主副作用）。

## 4. 更多有效措施：调研与落地建议

调研到的更多有效实践（未全部在本轮上线，建议按业务风险逐项补）：

1. **边缘 WAF/CDN 抗 DDoS/CC**：按 IP/会话/路径做阶梯限流、挑战、封禁；攻击时优先启用云 WAF 的 CC 防护与大流量清洗。当前我们用 Caddy 只读/UA/探测/签发路径拦截 + Risk Engine 评分；HAProxy 层尚未加连接限速/HTTP 速率限制。参考 [Alibaba Cloud CC 防护最佳实践](https://www.alibabacloud.com/help/zh/waf/web-application-firewall-2-0/use-cases/best-practices-for-preventing-http-flood-attacks)。
2. **认证爆破专项**：按账号+IP 统计失败次数，采用 5–10 次滚动窗口锁定、指数退避、CAPTCHA/2FA，避免永久锁号造成 DoS；坚盾下我们直接冻结登录 POST，属于更强限制。参考 [OWASP Automated Threats Handbook](https://wiki.owasp.org/images/archive/3/33/20180216140833%21Automated-threat-handbook.pdf)。
3. **身份与凭据遏制**：发现入侵迹象时撤销活跃会话、轮换密码/密钥/API Token、禁用可疑高权限账号；不要只依赖封 IP；配合重认证（2FA/CAPTCHA）、异常登录监控与权限最小化。参考 [OWASP Automated Threats Handbook](https://wiki.owasp.org/images/archive/3/33/20180216140833%21Automated-threat-handbook.pdf) 中的凭据枚举/撞库遏制建议。
4. **账号/许可签发冻结**：在应用层设置 issuance kill-switch 与审批，而不只靠边缘只读；HTTP 侧本轮已通过只读全部拦截，但**服务器本机 CLI/管理员后台签发仍需操作员暂停**（边缘看不到本机进程）。`shield.json` 可作为其他服务检查的状态源；建议后续把 PClass/签发器接到该状态并增加 `issuance_frozen` 审计。
5. **最小攻击面（鸿蒙思路）**：坚盾期间停用非必要功能（JIT/WebAssembly/PDF 预览/陌生人链接图片等）；对本站可进一步停用文件上传、备份接口、AI 分析、搜索、公开注册、第三方回调，仅保留只读内容与管理窗口。当前已做到全站 HTTP 只读；可扩展为“白名单可用路径”。
6. **管理面隔离**：管理台仅隐藏端口 + 2FA/密码 + 会话绑定 IP/UA；坚盾期间建议只允许管理员 IP 白名单访问 42719，并禁止新管理员登录（保留现有会话退出）。
7. **人工决策与告警辅助**：坚盾仅手动开启，避免评分遥测被污染/公开评分接口被伪造多向量信号诱导进入坚盾（拒绝服务）。建议对多向量攻击/登录失败/403 激增设值班告警，由管理员按预案手动开启；评分 API 仍应仅限内网/签名来源，遥测带来源认证。
8. **可观测性与演练**：对 `shield_mode`、激活次数、403 原因、只读拒绝、登录失败、Caddy reload 失败设告警；定期桌面演练（手动开启→只读/HTTPS/拒绝/恢复）；保留审计与基线配置备份。当前已写 `shield.enable/disable` 审计、`shield_activations_total{by}`、`shield_mode` gauge，并完成上述生产模拟攻防。
9. **网络层与主机层**：HAProxy 可加 `tcp-request connection`/`stick-table` 速率限制、连接上限、SYN cookie；云安全组可先清洗/限流；主机层 `ulimit`、systemd `MemoryMax` 等。当前 Caddy/HAProxy 配置由另一组运维脚本管理，未在本轮改动。
10. **纵深防御**：对关键 API 加 mTLS、IP 白名单、WAF 规则、异常出站检测、备份离线校验；避免单靠“一个模式”解决高级攻击。坚盾模式也保留完全退出/手动管理的 break-glass 路径。

## 5. 配置

```ini
HOST_SHIELD_ENABLED=true   # 生产启用边缘坚盾；默认 false
```

- 环境默认 false，本地测试不触发 Caddy。
- 评分收紧参数见 `app/shield.py` 顶部常量（`SHIELD_THRESHOLDS`、`SHIELD_RATE_SCALE`、`SHIELD_ATTACK_SCALE`、`SHIELD_SUSPICION_SIGNAL`、`SHIELD_MODEL_SUSPICION`）；`SHIELD_WINDOW_SECONDS` 为旧自动触发保留常量，现不参与状态切换。
- 坚盾不会自动触发；需要更快响应可配置告警/值班预案，由管理员手动开启，或后续加入 HAProxy/云 WAF 层限速。
