# EDR 主机安全视图（只读 EDR-lite）

> 入口：管理控制台顶部 **「转到 EDR 视图」** → `/admin/edr`（同一管理员会话/网关鉴权）。
> 当前定位：**只读主机安全视图 + 浅层行为采样 + 薄弱设置基线 + AC 特征码**。
> 因服务以 `xiaoxiao` 运行，仅使用已授权 sudo（ps/ss/ufw/journalctl/systemctl）与可读 `/proc`、`/etc`，**不是内核级 EDR**；深度内存/系统调用/文件驱动能力需要 root 侧 agent。

## 1. 已实现功能

| 功能 | 实现 | 说明 |
| --- | --- | --- |
| 防火墙 | `GET /admin/api/edr/overview` → `firewall` | `sudo -n ufw status verbose` 只读；当前 UFW=inactive 会标 fail |
| 端口管理（只读清单 + 白名单开关） | `overview.ports` / `public_ports` / `controlled_services`；`POST /admin/api/edr/ports/action` | 解析端口、地址、进程、PID、systemd unit、是否公网；白名单业务服务支持 `systemctl start/stop`（写审计）；ssh/Caddy/HAProxy/Risk Engine/网关等受保护 |
| 外联访问溯源 | `overview.outbound` | `ss -tnp/-unp` 解析当前活跃主动外联 TCP/UDP → 进程/PID/用户/systemd unit/可执行路径/命令行；排除本地监听端口的入站会话；无历史 conntrack/pcap |
| 基本内存监控 | `overview.memory`、`disk`、`host.loadavg`、`behavior.samples` | `/proc/meminfo`、`/proc/loadavg`、`shutil.disk_usage`；守护线程每 15s 采样（最多 120 点，保留 30 分钟） |
| 行为监控 | `overview.processes_top`、`failed_logins`、`services_running`、`behavior` | Top 进程（ps）、SSH 近 24h 登录失败（journalctl）、运行服务列表；**无 syscall/eBPF/进程内存读取** |
| 薄弱设置扫描 | `GET /admin/api/edr/weak-settings` | 只读基线：SSH root/密码/X11、UFW、公网 22/3389/42744/42719/25 等、sudo 范围、systemd 沙箱、sysctl、家目录权限、fail2ban、登录失败、ADMIN_TOKEN 长度、内存/磁盘等 |
| AC 特征码 | `POST /admin/api/edr/scan-signatures`；Risk Engine 评分内置签名命中 | Aho-Corasick 纯 Python 多模式匹配；进程命令行 + SSH 日志扫描；评分中命中追加 `signature_match` 并 block；响应/UI 展示 |
| YARA + 文件查杀 | `POST /admin/api/edr/scan-files`；`overview.yara/hash_ioc` | yara-python 逐文件容错编译；`signatures/yara/local-edr-rules.yar`；扫描 risk-engine/admin-gateway/tmp 可读文件，YARA + MalwareBazaar SHA-256 hash IOC + AC 文本特征；只报告不删除/不隔离 |
| MalwareBazaar hash IOC | `scripts/edr/fetch_malwarebazaar.py` | Auth-Key 从 env/`data/malwarebazaar.key` 读取，不提交；仅抓取最近元数据（本次 18 条）到 `data/intel/malwarebazaar-hashes.json`；不下载样本 |
| 特征库 | `signatures/` | 本地 42 条 Web/EDR 特征 + **Neo23x0/signature-base**（DRL 1.1）`c2-iocs.txt`(1792 生效) + `keywords.txt`(13 生效)；总 1847 条 |
| 控制台入口 | `/admin` 顶栏「转到 EDR 视图」 | `app/static/edr.html`、`edr.css`、`edr.js`（独立深色只读视图，可刷新/运行 AC 扫描/返回控制台） |

### 只读 API

- `GET /admin/api/edr/overview`：总览（host/memory/disk/ports/firewall/processes_top/failed_logins/behavior/signatures/weak）。
- `GET /admin/api/edr/weak-settings`：薄弱设置检查明细（`pass/warn/fail/unknown` + severity + 建议）。
- `POST /admin/api/edr/scan-signatures`：AC 扫描进程命令行 + 近 24h SSH 日志（最多返回 50 条命中，需人工复核）。
- `POST /admin/api/edr/ports/action {"unit":"lamio-site.service","action":"start|stop"}`：仅允许白名单业务服务（lamio-site/pclass-tcp/cvmail-inbound/storylnrec/storylnrec-upload/pclass-ai）；每个动作写 `edr.port.start/stop` 审计；受保护服务（ssh/caddy/haproxy/risk-engine/gateway）返回拒绝。
- `POST /admin/api/edr/scan-files {"paths":["/tmp"],"max_files":300}`：只读文件查杀；paths 可省略则扫描默认允许根目录；路径必须位于允许根（默认 risk-engine/admin-gateway/tmp），越权返回 ok=false；不删除/不隔离。

所有 API 需管理员鉴权（网关会话/后台登录）；`/admin/edr` 页面同样受管理面 IP 守卫与网关保护。

## 2. 特征码库与合规

- **Neo23x0/signature-base**：<https://github.com/Neo23x0/signature-base>，Detection Rule License (**DRL 1.1**)；已随仓库保留 `LICENSE`、`README.md`、`iocs/README.txt`、`c2-iocs.txt`、`keywords.txt`、`filename-iocs.txt`、`hash-iocs.txt`。
  - 在线 AC 当前加载：`c2-iocs.txt`、`keywords.txt`（大小写不敏感子串）。
  - `filename-iocs.txt`（Windows 文件名/正则形态）与 `hash-iocs.txt`（SHA-256 IOC 列表）随仓库保留但**未在线加载**：前者需规范化/正则匹配，后者需要文件扫描能力（读全部文件需 root / 专门 agent）。
- **本地特征**：`signatures/local-signatures.json`（SQLi、XSS、路径穿越、WebShell、反弹 Shell、挖矿、扫描器 UA、勒索片段等 42 条），每条含 id/category/severity/description。
- 算法：纯 Python **Aho-Corasick**，一次构建、线性扫描；扫描结果去重，限制上限，避免性能问题。
- 评分集成：`RiskService` 对 `method + path + ua + path_sequence` 做 AC 扫描；高/中危命中 → `action=block`、reason `signature_match`（人工放行白名单优先）。该能力在坚盾关闭/开启时都生效。

## 3. 主防模型现状

| 模型 | 状态 |
| --- | --- |
| 规则（9 核心 + DoS/CC/NPING） | 已上线 |
| **Attention**（低慢攻击 ONNX，attention-v1） | 已上线（此前版本） |
| **AC 自动机**（特征码） | 本轮已上线（本地 + signature-base） |
| **SVM** | **尚未接入在线评分**；旧模型契约存在但本轮未训练/未导出/未上线。下一步可按旧契约（序列特征汇总或独立 tabular 输入）补 `scripts/train_svm.py` + ONNX，再接入 `models` 候选/融合 |

> 用户提到的「SVM＋ATTENTION＋AC 自助机」：本轮实现为 **Attention + AC 自动机 + 规则**；SVM 未完成，未在 UI 中宣称已启用。

## 4. 生产实测（2027-01-01 21:24，生产运行）

- `/admin/edr` 200，`/admin/api/edr/overview` 200；
- 主机：`VM-0-16-ubuntu`，2 核，内存 32.1%，根分区 27.0%，负载 0.17；
- 监听端口 29 个；公网监听含 22、25、80、443、3389、8444、42719、21115-21119（hbbs/hbbr）；
- UFW=inactive；薄弱扫描摘要：**pass 9 / warn 6 / fail 5 / unknown 0**；
  - fail 高：SSH PermitRootLogin=yes、UFW inactive、3389 公网 RDP、xiaoxiao sudo 范围含 apt/dpkg/snap/systemctl/service；
  - warn：SSH X11Forwarding=yes、公网 22、公网管理网关 42719、公网 PClass 8444、公网 SMTP 25、systemd 沙箱弱（lamio-site/storylnrec）、SSH 24h 登录失败 119（116 invalid + 3 failed）；
- AC 特征库：1847 条（local 42、signature-base c2 1792、keywords 13）；扫描 143 个进程、2000 行 SSH 日志，命中 0 条；
- 评分主防验证：UA `sqlmap/1.7` 命中 `signature_match` → `action=block`；
- 端口 unit 映射后（截取 /proc/PID/cgroup 最内层 unit）：风险引擎=risk-engine.service、网关=risk-admin-gateway.service、Caddy/HAProxy/sshd 等均标为受保护；可控服务为 lamio-site、pclass-tcp(8444)、cvmail-inbound(25)、storylnrec(3100)、storylnrec-upload(3050)、pclass-ai(8081/8443)。只读展示，不自动开关。
- 外联溯源：`ss` 活跃外联会排除本地监听端口的入站连接（如 SSH/HTTP），保留进程主动外联；每条含协议/状态/本地/远端/进程/PID/用户/unit/exe/args。
- 服务测试：**66 passed**（含 `tests/test_edr.py`；新增端口动作白名单/受保护拒绝/mock systemctl 审计测试）。
- Phase A 文件查杀实测（2027-01-02 21:04）：YARA 引擎 yara-python 可用、1 个本地规则文件编译成功；MalwareBazaar hash IOC 18 条；对 `/tmp` 中临时 probe 文件扫描 11 个文件，命中 YARA `webshell_php_common` + AC `webshell-eval`（只报告，样本保留）；探测文件随即删除。测试 **68 passed**。
- 外部规则：`scripts/edr/fetch_yara_rules.py` 可拉取 YARA-Rules/rules（GPL-2.0，单独目录 + LICENSE）与 Neo23x0/signature-base YARA（DRL 1.1）；本轮未自动下载外部规则，先使用项目自有规则。

> 该 21:24 的 119 条 SSH 登录失败中，大部分是互联网 Invalid-user 扫描；没有成功密码登录。已做管理员凭据轮换（2027-01-01 21:10 左右）并按疑似攻击演练归档证据。

## 5. 权限与安全边界（必须知道）

1. **当前无 root**：EDR 只读 + 仅通过 `sudo -n systemctl` 对白名单业务服务做 start/stop（不直接改 UFW/端口绑定，不读他人内存）；无法写内核/文件完整性；受保护入口服务不可通过 EDR 关闭。
2. **深度 EDR 能力需要 root 侧 `lamio-shield-agent`**（systemd + Unix Socket，固定动作白名单）：
   - 防火墙规则（nftables/ufw）与端口启停、fail2ban/SSH 管控；
   - 全服务日志采集、进程树/文件完整性、内存与内核异常；
   - 只允许固定命令（例如 apply/revert shield profile、ban IP、set allowlist），风险引擎不直接拿 root。
3. **当前 sudo 范围偏大**：`xiaoxiao` 可无密 sudo 使用 `apt/apt-get/dpkg/snap/systemctl/service/ufw/ip/...`，这本身接近 root 等价的攻击面；EDR 薄弱扫描已标 fail。建议 root 侧收窄为最小 helper。
4. **凭据窃取风险**：`risk-engine` 与 `admin-gateway` 均以 `xiaoxiao` 运行，能读 `.env`、`users.json`（含 TOTP 密钥）、`sessions.json`。需把密钥移到 root-only/独立账号，并让服务账号无 sudo；这是 EDR 之后必须补的隔离。
5. **网关真实客户端 IP**：当前 HAProxy TCP 转发到网关后，网关日志/会话显示 127.0.0.1；需 PROXY protocol/可信转发头并对网关接 fail2ban，否则按 IP 限流/封禁失效（弱点已在事件处理记录中）。
6. **自动触发与坚盾**：用户已要求坚盾仅手动；EDR 只提供告警/扫描性视图，不自动改防火墙/不自动进入坚盾。
7. **AC 只是特征码**：签名覆盖已知模式，不能替代行为/异常检测；未加载 hash IOC 文件；扫描日志可能有误报，需要人工复核。
8. **SVM 未接入**：见上表；Attention 低慢模型是合成数据训练，需真实样本校准。
9. **HSTS/HTTPS**：坚盾开启时 HTTP→308、HSTS；正常状态站点已有 HSTS。管理网关是自签证书，浏览器会提示（需核对指纹）。

## 6. 后续路线（建议）

1. **P0**：root 侧最小 `lamio-shield-agent`；校验/接入 nftables/ufw（仅管理员手动确认后执行），收窄 sudo，服务账号去 sudo，密钥移出服务账号。
2. **P1**：读写 EDR 行为：登录会话撤销/密钥轮换按钮、威胁签名更新、文件哈希 IOC 扫描（权限允许范围）、网关卡口真实 IP/fail2ban、管理面 IP 白名单。
3. **P1**：SVM 训练与接入（按旧模型契约），与 Attention/AC/规则组成多模型主防；真实样本评估。
4. **P2**：接入 journald 持久化/远端日志、审计告警（多向量/登录激增/端口变化/异常进程）、基线修复建议与审批流。
5. **P2**：将 EDR 视图与坚盾/紧急关停联动：告警→管理员确认→手动执行；保留 break-glass 管理窗口。
