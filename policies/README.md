# 策略配置说明

`policies/rules.json` 是规则与模型编排的唯一配置源，支持：

- 修改文件后调用 `POST /admin/policy/reload` 热重载；
- 在管理后台「策略与模型」中调整阈值 / 动作 TTL / 失败策略并保存（原子写盘 + 自动递增版本）；
- 启动时若文件缺失或校验失败，服务回退内置基线策略并明确告警，`/healthz` 标记 degraded；
  管理端重载/保存失败时旧策略保持生效。

## 字段

| 字段 | 说明 | 约束 |
| --- | --- | --- |
| `version` | 策略/规则版本，随评分响应返回 | 字母数字 `. _ -`，1–64 字符；后台保存自动递增 |
| `thresholds.challenge/throttle/block` | 风险分动作阈值 | `0 < challenge < throttle < block < 1` |
| `action_ttl_seconds` | 各动作建议 TTL（秒），随响应 `ttl_seconds` 返回；`allow` 常为 0 | 0–86400 整数 |
| `fail_mode` | 评分链路异常时：`browse` 默认 `fail_open`（放行 + 兜底限流），`login`/`payment` 默认 `fail_closed`（503） | `fail_open` 或 `fail_closed`；将登录/支付改为 fail_open 需自行评估风险 |
| `degraded_fallback.rate_limit` | fail-open 时返回给网关的兜底限流建议（`max_requests` / `window_seconds`） | 1–100000 / 1–3600 |
| `weights` | 9 个核心规则权重（按核心总和归一化，建议 1.0）+ `dos_flood/cc_attack/nping_attack` 3 个额外攻击信号权重（直接叠加） | 各项 0–1；核心权重总和 0.9–1.1 |
| `rate` | IP/UA 的突发（默认 10s）与分钟（默认 60s）频率告警/饱和阈值 | warn < max |
| `attack` | DoS / CC / NPING 阈值（`dos_*`、`cc_*`、`nping_*`，各 warn/max 成对） | 数值范围合法；warn < max |
| `model.enabled` | 是否启用 ONNX 模型（缺失时仍自动回退规则） | 布尔 |
| `model.weight` | 模型分在最终分中的权重：`final = rule*(1-w) + model*w` | 0–1 |
| `model.candidates` | 候选模型（顺序探测）；`file` 仅允许 `models/` 下 `.onnx` 文件名 | 最多 5 个 |
| `model.input_name/output_name` | ONNX 输入/输出名 | 合法标识符 |
| `model.seq_len/feature_dim` | 序列长度 / 特征维度 | `feature_dim` 必须为 8；`seq_len` 1–64 |
| `model.timeout_ms` | 模型软超时预算；超时结果被丢弃并回退规则 | 1–5000 |
| `model.reason_threshold` | 模型分达到该值时追加 `model_anomaly` 原因 | 0–1 |

## 评分公式

```
core_score = Σ_{9 核心} (weight_i / Σweight_core) × signal_i
rule_score = clamp(core_score + Σ_{3 攻击} weight_j × signal_j)
final_score = rule_score                             # 模型未加载/回退
            = rule_score×(1-w) + model_score×w        # 模型可用
action = allow | challenge | throttle | block         # 按 thresholds 映射
```

9 个核心信号：`ip_frequency`、`ua_frequency`、`request_interval`、`behavior_anomaly`、
`path_sequence`、`fingerprint_consistency`、`failure_rate`、`proxy_signals`、`automation`；
3 个攻击信号：`dos_flood`、`cc_attack`、`nping_attack`（输入可选 `aggregate_signals` / `network_signals`）。
默认模型候选：`attention.onnx` → `gru.onnx` → `transformer.onnx`。
原因码与中文文案见 `app/constants.py` 与 README。

## 安全

- `model.candidates[].file` 只允许模型目录下的 `.onnx` 文件名，拒绝路径穿越；
- HTTP 管理接口不能修改模型文件/路径，只能修改阈值、TTL、失败策略与权重；
- 每次策略更新/重载写入审计日志（旧/新版本、变更字段、操作者、request_id）。
