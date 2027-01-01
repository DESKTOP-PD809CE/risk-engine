# 全站紧急关停（主机层 Caddy 维护）

> 目标：除维护窗口本身外，把 Risk Engine 业务接口、隐藏网关业务页以及所有 Caddy 托管站点的 80/443 入口统一切到维护状态。
> 实现分两层：**Risk Engine/网关层**（`app/maintenance.py`）+ **主机层 Caddy 编排**（`app/host_emergency.py`）。

## 1. 当前生产拓扑（2027-01-01 起）

```text
公网 :80/:443 ─▶ HAProxy (b_http/b_https, TCP, PROXY protocol)
                    └▶ Caddy 127.0.0.1:80/443（TLS 终止 + 域名路由）
                         ├─ lamio.site / www.lamio.site ─▶ 127.0.0.1:3000
                         ├─ opanda.tech / www.opanda.tech ─▶ 127.0.0.1:3000
                         ├─ notes.lamio.site ─▶ 127.0.0.1:3100
                         └─ 默认 403
公网 :42719 ─▶ HAProxy b_gateway（要求域名 SNI，拒绝 IP/空 SNI）
                 └▶ admin-gateway 127.0.0.1:42719 ─▶ Risk Engine 127.0.0.1:8080
公网 :8444  ─▶ HAProxy b_pclass ─▶ pclass-tcp 127.0.0.1:8444（**本方案不动**）
公网 :25/:3389/SSH 等由其他服务负责（**本方案不动，保留维护通道**）
```

- **管理控制台必须用域名 SNI**：`https://lamio.site:42719/g-4d0308da1dd7/login`；`https://43.132.168.198:42719/...` 会被 HAProxy 拒绝。
- 网关会话已持久化到 `~/admin-gateway/sessions.json`，重启网关不掉登录；会话丢失时 `/admin/login` 返回 JSON 401，不再出现 `INVALID_RESPONSE`。

## 2. 开启紧急关停时发生什么

管理端 `POST /admin/api/emergency {"enabled":true,"message":"..."}`（控制台顶部按钮同样）：

1. 写 `DATA_DIR/maintenance.json`（`enabled=true`）；
2. Risk Engine 中间件：`/v1/*` → 503 `MAINTENANCE`；`/appeal` 等页面 → 302 `/maintenance`；`/admin*`、`/maintenance`、`/healthz`、`/metrics`、`/static/*` 保持可用；
3. 网关读取状态文件：除隐藏登录入口、`/admin*`、`/maintenance` 等外统一维护页；
4. 若 `HOST_EMERGENCY_ENABLED=true`：
   - `app/host_emergency.py` 读取 Caddy Admin API `GET /config/`，将原始配置存到 `DATA_DIR/caddy-maintenance-backup.json`（600）；
   - 在所有监听 `:443` 的 Caddy server 路由**最前面**插入两条路由：
     - 匹配 `HOST_EMERGENCY_CADDY_HOSTS` + `/maintenance`：直接返回 **503** 维护页（标题「系统维护中」，30 秒自动刷新）；
     - 匹配 `HOST_EMERGENCY_CADDY_HOSTS` 其他任意路径：**302 → `https://<host>/maintenance`**；
   - 通过 `POST /load` 应用，保留 `admin.listen=127.0.0.1:2019`，并回读校验 `host.applied`；
   - HTTP 80 不修改：保持原有 `301→HTTPS`，浏览器随后进入 HTTPS 维护路由；
   - 结果写入响应 `host_ok` / `host` 与审计 detail；失败不会回滚 Risk Engine 维护状态，但 notice/控制台会显示「站点维护页切换失败」。

默认纳入域名（B 方案，全部 Caddy 站点）：

```
lamio.site, www.lamio.site, opanda.tech, www.opanda.tech, notes.lamio.site
```

## 3. 关闭时发生什么

`POST /admin/api/emergency {"enabled":false}`：

1. 先执行 `sudo -n systemctl reload caddy`，从 `/etc/caddy/Caddyfile` 重新加载原始站点配置；
2. 回读 Caddy Admin API 配置确认不再含维护路由；
3. 若 reload 失败：回退到 `caddy-maintenance-backup.json` 通过 Admin API 恢复；再失败则**保持 `maintenance.json.enabled=true`** 并在响应/控制台报错，避免半开半关；
4. 恢复成功后才把 `maintenance.json` 写为 `enabled=false`、删除备份，并清掉 Risk Engine/网关维护状态；
5. 控制台提示「已恢复业务运行」。

## 4. 实测结果（2027-01-01 20:36，生产环境）

开启：

| 请求 | 结果 |
| --- | --- |
| `POST /v1/risk/score` | 503 `MAINTENANCE` |
| `GET /appeal`（浏览器） | 302 `/maintenance` |
| `/admin/api/overview` | 200（管理台仍可用） |
| `https://www.lamio.site/` | 302 → `https://www.lamio.site/maintenance` |
| `https://lamio.site/` | 302 → `https://lamio.site/maintenance` |
| `https://opanda.tech/` | 302 → `https://opanda.tech/maintenance` |
| `https://notes.lamio.site/` | 302 → `https://notes.lamio.site/maintenance` |
| `https://www.lamio.site/maintenance` | 503，含维护文案 |
| `https://lamio.site:42719/maintenance` | 200（维护窗口） |

关闭：上述 4 个站点恢复 200/301；`/maintenance` 回到 404（未定义路由）；Caddy 配置与开启前 `apps` 完全一致；备份文件已删除；`/healthz maintenance.enabled=false`；`POST /v1/risk/score` 200 allow。

本地测试：`HOST_EMERGENCY_ENABLED=false .venv/bin/python -m pytest -q` → **54 passed**。生产环境测试后已关闭维护并恢复。

## 5. 配置

```ini
HOST_EMERGENCY_ENABLED=true
HOST_EMERGENCY_CADDY_ADMIN=http://127.0.0.1:2019
HOST_EMERGENCY_CADDY_HOSTS=lamio.site,www.lamio.site,opanda.tech,www.opanda.tech,notes.lamio.site
```

- `HOST_EMERGENCY_ENABLED` 默认 `false`，本地/测试环境不触发宿主操作；
- `HOST_EMERGENCY_CADDY_ADMIN` 仅允许 `http://127.0.0.1|localhost|::1`；
- 域名逐项校验（只允许合法主机名字符），避免注入 Caddy 配置；
- 需要 `xiaoxiao` 有 `sudo -n systemctl reload caddy` 权限（当前已配置）；Caddy Admin API 仅监听回环。

## 6. 边界与剩余风险（请知悉）

1. **8444 `pclass-tcp`、25 `cvmail-inbound`、3389 RDP、SSH 未纳入**（用户选择 B 方案）。8444 不会返回维护页；邮件/RDP/SSH 保留作为维护与运维通道。
2. **Caddy 运行时配置非持久**：维护期间 Caddy 若重启，会重载 Caddyfile 而提前恢复站点；此时重新点击「紧急关停」即可重新下发（备份仍有效）。真正持久需要 root 侧修改 Caddyfile 或 root helper。
3. **HAProxy 本身不感知维护**：80/443 由 Caddy 维护路由处理；42719 网关继续作为维护窗口；管理员登录仍然依赖网关 + 后端。
4. **Caddy 管理 API 无认证、仅本机监听**。任何能登录 `xiaoxiao` 的本机进程都能改 Caddy 运行时配置；与当前 sudo 范围（含 `apt`/`systemctl`）一样，属于可信运维模型，不是硬隔离。
5. **sudo 范围偏大**：当前 `xiaoxiao` 可无密 sudo 使用 `apt/apt-get/dpkg/snap/systemctl/service/ufw/ip/...`，其中 `apt`/`systemctl` 等足以造成大范围影响。若需要更强安全边界，建议由 root 安装最小 helper（只允许维护开/关、指定 unit reload/restart），收紧 `/etc/sudoers.d/xiaoxiao`。
6. **状态文件/备份权限**：`maintenance.json`、`caddy-maintenance-backup.json` 尽量 0600；备份不含密钥，但含完整 Caddy 路由配置。
7. **如果后端进程在维护期间重启**：`maintenance.json` 仍在，Risk Engine/网关继续维护；但 Caddy 运行时维护配置不会自动重新应用（除非 Caddy 重启后你重新开启）；可在恢复后重新检查或后续加入开机/定时对账。
8. **当前生产维护模式测试后已关闭**；如果后续看到 `enabled:true` 但主站仍可访问，请先查看 `host_ok/host` 字段和 Caddy 是否被重启，再看 `/healthz`。
