# 前端实现说明（Admin Console / Appeal Page）

对应契约：[FRONTEND_CONTRACT.md](FRONTEND_CONTRACT.md)；后端实现：[app/admin.py](../app/admin.py)、[app/appeal.py](../app/appeal.py)、[app/main.py](../app/main.py)。

## 1. 交付文件

| 文件 | 大小（约） | 说明 |
| --- | --- | --- |
| `app/static/admin.html` | 16 KB | 管理控制台单页骨架：启动屏、登录遮罩、顶部栏、侧栏导航、视图容器、弹窗/抽屉/toast 挂载点 |
| `app/static/appeal.html` | 23 KB | 面向被拦截用户的申诉单页：品牌头、说明折叠卡、提交/查询标签、表单、成功视图、进度结果区 |
| `app/static/assets/base.css` | 5 KB | 设计变量、reset、字体、无障碍与通用动效 |
| `app/static/assets/admin.css` | 81 KB | 控制台深色主题：布局、表格、指标卡、策略表单、弹窗、抽屉、响应式 |
| `app/static/assets/appeal.css` | 44 KB | 申诉页暖色浅色主题：移动端优先、卡片、步骤条、表单、成功视图、响应式 |
| `app/static/assets/admin.js` | 193 KB | 控制台逻辑（单 IIFE，约 4.8k 行，含中文注释）；无构建、无依赖 |
| `app/static/assets/appeal.js` | 60 KB | 申诉页逻辑（单 IIFE，约 1.5k 行）；无构建、无依赖 |
| `app/static/assets/logo.svg` | 2 KB | 自绘“护盾/水波”品牌图形，同时用作 favicon 与页头 logo |

未引入任何构建链、npm 依赖、CDN、外部字体或外部图标库；`/static` 由 FastAPI 托管。

## 2. 设计方向

- **品牌**：观澜（“观行为之澜，守访问之安”），Admin 与 Appeal 共用 logo 与品牌名，形成内部工具与对外服务的统一感。
- **Admin**：深石板/靛蓝底 + 青绿/琥珀语义色，高信息密度、等宽数字、卡片层级清晰；桌面优先，窄屏（≤1024 / ≤720）折叠侧栏为顶部标签/抽屉式导航，表格可横向滚动。
- **Appeal**：暖白/浅蓝背景、柔和光晕与纸张质感、圆角卡片；移动端优先（360px 起可用），强调安抚、透明与可操作；与后台形成“内部工具 vs 对外服务”的清晰区分。
- **无障碍**：语义化标签、`label` 关联、`aria-live`/`role="alert"`、焦点陷阱与 `Esc` 关闭弹窗/抽屉、键盘可操作的标签页、可见 focus 样式、按钮 busy/disabled 态。
- **无 emoji 堆砌**：图形全部为自绘内联 SVG 或 CSS 图形。

## 3. 关键实现

### 3.1 安全渲染

- 所有 DOM 通过 `h(tag, attrs, ...children)` 构造器创建；文本子节点一律走 `textContent` / 文本节点，**不存在 `innerHTML`、`outerHTML`、`insertAdjacentHTML`、`document.write`、`eval`**。
- 链接通过 `safeHref()` 白名单：仅允许站内 `/` 路径或 `http(s)`；证据下载地址来自后端 `download_url`，`target="_blank"` 且 `rel="noopener"`。
- 所有动态属性值来自接口时经 `String()`；事件通过 `addEventListener` 绑定（`h` 的 `on` 映射），HTML 中无内联事件、无内联 `<script>`/`<style>`、无内联 `style` 属性（进度条/阈值刻度用 CSSOM `element.style.width/left` 设置）。
- 动态错误/审核/申诉/路径/审计 detail 均按不可信文本渲染。
- 无需 `innerHTML` 的骨架屏（`skeletonTable`、`skeleton` 类）由 DOM 构造器生成。

### 3.2 网络层

- `api(path, options)`（admin）与 `httpJson(path, options)`（appeal）：
  - 同源 `fetch`，`credentials: 'same-origin'`，`cache: 'no-store'`；
  - 统一解析统一错误格式 `{request_id, error:{code,message,user_action,retry_after,appeal_url}}`，优先展示 `error.message` + `error.user_action`，并展示 `request_id`（可复制）；
  - 401（非登录接口）→ 管理端触发会话过期遮罩；429 → 展示等待秒数并进入冷却倒计时（提交/登录/查询/放行/审核/策略保存）；
  - 非 JSON 响应 → 通用友好错误 + 响应头 `X-Request-ID`；
  - 网络失败 → 明确“无法连接服务”提示与重试。
- 管理端 Cookie 登录：`POST /admin/login` 后浏览器自动保存 HttpOnly Cookie，后续请求无需手动带 Token；脚本仍可用 Bearer。
- 申诉提交：`FormData`（不手动设置 Content-Type，交给浏览器生成 boundary）；人机校验字段随题目加载动态附带；蜜罐 `website` 随表单提交；失败后自动重新取题。

### 3.3 管理控制台（admin.js）

- **启动/登录**：`GET /admin/api/session` 决定展示启动错误、登录遮罩或进入应用；支持本机免密模式（`login_required=false`，顶部“本机免密模式”标识，隐藏退出按钮）；Token 显示/隐藏切换；登录失败内联错误 + 审计提示；退出带未保存策略确认。
- **导航**：`location.hash` 路由（`#overview`/`#decisions`/`#appeals`/`#policy`/`#audit`），刷新直达；离开未保存策略表单时确认；切换视图会重新拉取数据。
- **概览**：6 张指标卡（判定总量、放行、挑战、限流、拦截、待处理申诉）；动作分布条（按后端 `action_distribution`）；系统状态卡（服务、Redis、模型、数据库、策略版本；展示 warning）；最近 5 条判定与最近 5 条申诉（可跳转对应页）。
- **判定记录**：动作筛选、关键字搜索（防抖）、分页（20/50 每页）、展开行查看行为摘要（鼠标采样点、速度、点击、滚动、间隔、失败率、webdriver/headless、路径序列）与 9 项信号条；每行“手动放行”打开模态框，填写备注（≤300 字）与可选 TTL（60–86400 秒，留空用默认 1800），成功后提示到期时间并刷新。
- **申诉工单**：状态筛选、分页；表格/卡片展示工单号、关联请求、联系方式、状态、时间；点击打开详情抽屉：联系方式复制、申诉说明、关联判定摘要、证据下载、审核记录、审核备注输入（≤1000 字）、三动作按钮（放行/维持原判/升级人工）；终态禁用并展示结果；409 时刷新列表；升级后仍可继续处理。
- **策略与模型**：版本/模型/Redis/加载时间元信息；阈值表单（0–1，校验 `0 < challenge < throttle < block < 1`，实时风险区间预览条）、动作 TTL（0–86400 整数）、失败策略下拉（browse/login/payment）；只读权重表与模型候选/状态；`保存并应用` 仅提交变化的字段组（含备注），成功后更新版本与顶部栏；`从文件重载` 带确认；错误内联显示（不丢表单值）；未保存变更提示。
- **审计日志**：分页（20/50），动作/操作者/对象/时间/request_id，展开查看脱敏 detail JSON（文本渲染）；动作中文映射（登录、登录失败、退出、审核、提交申诉、手动放行、重载/调整策略），未知动作回退显示原 code。
- **错误与空状态**：每个视图有 loading 骨架、空状态、错误面板（message/user_action/request_id + 重试按钮）；toast 成功/失败/提示；`aria-busy`。

### 3.4 申诉页（appeal.js）

- **说明区**：为什么被拦截（高频、自动化、异常网络、指纹不一致等，强调可能误判）、如何申诉、处理时效（1–2 个工作日）；移动端默认折叠。
- **提交**：`request_id`（`?request_id=` 预填）、联系方式（3–128）、说明（5–2000，实时字数与接近上限样式）、证据（最多 3 个；PNG/JPG/WebP/GIF/PDF；单文件 ≤5MB；前端校验并展示可移除列表）、人机校验（加载即取题、换一题、过期自动换题、失败自动换题）、蜜罐。
- **成功视图**：大号工单号 + 复制、查询链接、`?ticket=` 页面链接、时效说明；`history.replaceState` 更新 URL 为 `?ticket=...`；“继续提交新申诉”会重置表单并刷新 challenge。
- **查询进度**：工单号输入（`?ticket=` 自动切标签并查询）、格式校验（`AP-YYYYMMDD-XXXXXX`）、状态卡（状态徽章、说明、工单号、关联请求号、提交/更新时间）、四步进度条（已提交→审核中→已处理；`pending`/`escalated`/`released`/`upheld` 对应高亮与脚注）、错误/404 展示、429 冷却。
- **URL 参数**：`?request_id=` 预填表单；`?ticket=` 自动查询；查询成功后 `replaceState` 更新。
- **移动端**：`viewport-fit=cover`、安全区 padding、触控目标 ≥44px、折叠说明、单列表单布局。

## 4. 与后端的对接假设

严格按 `docs/FRONTEND_CONTRACT.md` 的字段实现；额外兼容：

- `GET /admin/api/policy` 返回的 `policy` 中若含 `rule_version` / `model_version` 则展示（后端已补充）；缺失时回退到 `version` / `—`。
- 模型状态兼容 `loaded / rules_only / degraded / disabled`；`loaded=true` 且 `status=degraded`（推理异常回退）优先显示“降级运行”。
- 申诉提交允许未知 `request_id`（后端人工受理，`decision=null`）；页面不依赖判定存在。
- 概览缺少 `last_24h` 时指标卡脚注回退为占比文字。
- 证据下载：管理端用 `<a href="/admin/api/appeals/.../evidence/...">` 直接下载（Cookie 鉴权、`attachment`、`nosniff`）。
- 管理端写操作使用 Cookie 认证时，同源 `fetch` 会自然携带 `Origin` / `Sec-Fetch-Site`，满足后端 CSRF 校验；无需额外自定义头。
- 手动放行 TTL 留空时后端默认 `MANUAL_RELEASE_TTL_SECONDS=1800`；前端提示 60–86400 秒范围。

## 5. 已执行的自测

1. `node --check admin.js`、`node --check appeal.js`：通过。
2. 静态检查：两个 HTML 无重复 `id`、无内联 `<script>`/`<style>`/`on*`/`style=`；引用的 `/static/assets/*` 全部存在；JS 无 `innerHTML` 赋值、`eval`、`document.write`、外部 `fetch`。
3. CSS 结构检查：三个 CSS 花括号平衡、无 `@import`、无外部 `url(http...)`。
4. 资源可达性（真实 Uvicorn `127.0.0.1:8080`）：`/admin`、`/appeal`、`/`、`base.css`、`admin.css`、`appeal.css`、`admin.js`、`appeal.js`、`logo.svg` 均 200，HTML 带 CSP。
5. JS 静态引用的 DOM id 与 HTML 对照：静态 id 全部命中；未命中的为运行时动态创建（如 `challenge-answer`、`appeal-drawer-body`、`policy-form`、`release-submit` 等），已确认 JS 中生成。
6. 后端契约核对：登录/登出/会话/概览/判定/申诉/详情/审核/手动放行/策略 GET+PUT+reload/审计的字段、方法与错误码逐项对照后端实现与 pytest 用例；后端 41 个测试全部通过（含 Redis 协议、降级、模型、审核、策略、隐私、字段别名、降级兜底限流）。

### 未完成/受环境限制的验证

- **未完成真实浏览器 E2E**：本机沙箱下无头 Edge 启动被命名管道/缓存目录权限拒绝（`platform_channel.cc: Check failed`、`plugin_browser_pipe` 拒绝访问），Playwright/Puppeteer 未安装；因此没有截图与浏览器控制台检查。前端通过上述静态检查 + 契约逐项核对 + 后端真实服务 API 冒烟验证；建议首次部署时按第 6 节手动过一遍鼠标流程。
- **未做视觉回归/跨浏览器测试**（Chrome/Edge/Safari/Firefox）；仅做 CSS 结构与响应式规则静态审查。
- **未做真实设备触屏测试**；移动端按 360px 宽度与安全区 CSS 设计。

## 6. 人工验收清单（首次部署时建议执行）

1. 启动服务（带 `ADMIN_TOKEN`），打开 `http://127.0.0.1:8080/admin`：
   - 登录遮罩显示；错误 Token → 中文错误 + request_id；正确 Token → 进入概览。
   - 概览卡片/动作分布/状态卡与 `/admin/api/overview` 一致；Redis 关闭时显示“未启用”，停掉 Redis 后刷新显示“降级运行”。
   - 判定记录：筛选 challenge、搜索 session、翻页、展开信号、手动放行（填 TTL 与备注）→ toast + 刷新。
   - 申诉工单：提交几条申诉后查看待处理；打开详情、下载证据、填写备注并分别试放行/维持/升级；终态按钮禁用。
   - 策略与模型：改阈值保存 → 版本递增、顶部栏更新；非法阈值（挑战≥限流）→ 前端拦截/后端 400；从文件重载。
   - 审计日志：能看到登录、审核、放行、策略操作，detail 可展开。
   - 退出登录 → 遮罩；刷新页面仍为未登录。
2. 打开 `http://127.0.0.1:8080/appeal`（建议手机/360px 宽）：
   - 说明区、两标签、移动端折叠；填写表单、尝试 4 个文件/超大文件/错误类型 → 前端提示；选择合法 PNG/PDF → 列表可移除。
   - 获取人机校验题、答错 → 错误 + 自动换题；答对 → 成功视图显示工单号；点查询 → 进度卡。
   - 带 `?request_id=req-...` 打开 → 自动预填；带 `?ticket=AP-...` 打开 → 自动查询；未知工单 → 友好 404。
   - 连续提交触发 429 → 显示等待秒数并倒计时禁用。
3. 安全冒烟：浏览器控制台无 CSP 违规；Network 中无外部域名请求；页面源码无内联脚本/样式。

## 7. 已知限制与后续可改进

1. 判定分数的语义配色（0.35/0.65/0.85）为前端展示阈值；策略调整阈值后，颜色分段不会自动跟随（文案仍显示后端分数与动作徽章，不误导动作）。后续可把 `thresholds` 注入页面。
2. 证据仅支持下载，无图片内联预览（安全上更保守：强制 `attachment` + `nosniff`）。
3. 策略页只读展示权重；按契约仅支持编辑阈值/TTL/失败策略，权重通过策略文件 + reload 修改。
4. 单管理员 Token 模型，无多账号/RBAC、无操作二次确认（仅破坏性/离开未保存场景有确认）。
5. 申诉页在题目已加载时要求作答（即使服务端未开启强制校验），这样能同时覆盖两种服务端配置；题目接口不可用时不阻塞提交。
6. 管理端为深色单主题、申诉页为浅色单主题，无主题切换。
7. 流程图/图标为内联 SVG，无图表库；动作分布用 CSS 条而非环形图，避免引入重依赖。
8. 未做 i18n；全部中文文案，代码/接口字段保留英文。

## 8. 维护提示

- 修改样式优先改 `base.css` 变量与对应视图 CSS；`admin.css`/`appeal.css` 类名与 JS 中的 `class` 字符串一一对应。
- 新增接口字段时：先更新 `docs/FRONTEND_CONTRACT.md` 与后端测试，再改 JS 渲染；保持“DOM API + textContent + safeHref”约定，禁止引入 `innerHTML`。
- 若后续引入构建链，可把 `admin.js`/`appeal.js` 的 `h()`、`api()`、格式化函数抽为共享模块；当前刻意保持零构建以简化部署与 CSP。
