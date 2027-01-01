# 低慢攻击 Attention 模型（attention-v1）

> 目标：补充规则引擎对**低频、慢速、低单点强度**攻击的识别能力（慢速爬虫、慢速撞库/探测、低频自动化会话）。
> 在线只运行轻量 ONNX；模型缺失/异常自动回退规则分。模型文件：`models/attention.onnx`（约 4.4 KB）。

## 1. 为什么用 Attention

- DoS/CC/NPING 等高频/聚合攻击已由规则与聚合遥测处理；低慢攻击的单个请求往往完全“正常”：
  间隔很长（1.8–20 秒）、频率不高、没有明显错误。
- 但跨 10 个请求的序列存在时间模式：持续无真实交互、API 路径集中、尾巴段集中出现指纹变化/失败/自动化特征。
- 自注意力可以学习“哪些时间步重要、哪些步组合在一起可疑”，比只看单步或短窗口频率更适合低慢攻击；同时序列长度短（10×8），推理延迟低。

## 2. 特征与 ONNX 契约

沿用 `app/features.py` 的 8 维特征、`seq_len=10`，不改变在线契约：

| 序号 | 特征 | 含义 |
| --- | --- | --- |
| 0 | `interval_pressure` | `clamp(1 - interval_ms/1000)`；间隔越长越接近 0 |
| 1 | `mouse_absence` | `mouse_points < 5` |
| 2 | `speed_anomaly` | 有鼠标时 `clamp(abs(avg_speed-0.8)/8)` |
| 3 | `interaction_missing` | `click_count==0 and scroll_events==0` |
| 4 | `is_api` | 当前路径是否 API |
| 5 | `fp_changed` | 指纹相对上一步是否变化 |
| 6 | `failure` | 状态码 ≥ 400 |
| 7 | `automation` | 自动化 UA / webdriver / headless |

- 输入：`input`，float32，`[batch, 10, 8]`；在线 batch=1。
- 输出：`score`，float32，`[batch, 1]`，异常 logit；在线做 sigmoid 得到 0–1 模型分。
- 输出 ≥ `model.reason_threshold`（默认 0.75）时追加 `model_anomaly` 原因；与规则分按 `model.weight`（默认 0.35）融合。
- 候选顺序：`attention.onnx` → `gru.onnx` → `transformer.onnx`；缺失/加载失败自动尝试下一个或回退规则。

## 3. 模型结构

`scripts/train_attention.py`：

```
input (B,10,8)
  → Linear(8→16) + bias
  → 单头自注意力：Q,K,V = H·Wq/Wk/Wv；A = softmax(QKᵀ/√d)
  → 残差：C = A·V + H
  → 时间维 mean pooling (B,16)
  → Linear(16→1) → logit
```

- 训练：纯 NumPy 手写前向/反向 + Adam，加权 BCE（正样本权重），L2；不依赖 PyTorch。
- 导出：`onnx.helper` 构图，`onnx.checker` 校验，`onnxruntime` 与 NumPy 输出比对（最大误差 < 1e-4）。
- 参数量 929，ONNX 4,441 字节；CPU 单线程推理在毫秒级。

## 4. 训练数据（重要限制）

- 当前训练数据由 `scripts/generate_low_freq_data.py` **合成**：6000 条（2520 攻击 / 3480 正常），随机种子 42；80/20 分层切分（4800 训练 / 1200 验证）。
- 正常样本包含两类**难负例**：普通浏览器会话，以及“无鼠标但低异常”的合法 API 客户端/监控；避免模型把“无鼠标+API”简单等同于攻击。
- 低慢攻击样本：长间隔（≥1.7s）、无真实交互、API 为主，并在序列后段集中出现指纹变化/失败/自动化；含 35% 更隐蔽子集（异常更稀疏）。
- **这是合成数据**，不代表真实业务分布；上线前必须用脱敏、经人工复核的真实样本重新训练/校准，并持续监控误伤与申诉率。

### 复现命令

```bash
# 运行依赖：Python 3.12 + requirements.txt + requirements-ml.txt（onnx、numpy；onnxruntime 已在运行依赖）
python scripts/generate_low_freq_data.py --out data/low_freq_samples.jsonl --n 6000 --seed 42
python scripts/train_attention.py --data data/low_freq_samples.jsonl \
    --epochs 60 --out models/attention.onnx --metrics-out models/attention_metrics.json
```

## 5. 本次训练与验证结果（2027-01-01，seed=42）

| 指标 | 值 |
| --- | --- |
| 验证集 AUC | **1.0000** |
| 训练集 AUC | 1.0000 |
| 选定的验证阈值（目标 FPR ≤ 2%） | 0.05 |
| 该阈值下 recall / precision / FPR | 1.000 / 0.978 / 0.015 |
| 阈值 0.75 下（用于 `model_anomaly`） | recall 0.996 / precision 1.000 / FPR 0.000 |
| ONNX 大小 | 4,441 bytes |
| ONNX 与 NumPy 最大误差 | 4e-06 |
| 在线加载 | `model.name=attention`, `version=attention-v1`, `status=loaded` |

> 1.0 AUC 是合成数据高度可分的结果，**不应**当作真实场景效果；真实效果需用真实样本评估。

完整指标见 [models/attention_metrics.json](../models/attention_metrics.json)。

## 6. 接入、灰度与回滚

1. `policies/rules.json` 的 `model.candidates` 已将 `attention` 放在首位（`attention.onnx` / `attention-v1`）；默认也随之加载。
2. 模型文件缺失或损坏时：自动尝试后续候选；全部失败则回退规则分，`/healthz` 显示 `degraded`/`rules_only`。
3. 灰度：先降低 `model.weight`（如 0.15–0.25），观察命中 `model_anomaly` 的判定、申诉与人工复核结果，再逐步提高。
4. 阈值：`reason_threshold` 默认 0.75；如误伤偏高可提高，或把 `model.weight` 调低。
5. 回滚：移除/绕过 `attention` 候选并 `POST /admin/policy/reload`；旧 `gru.onnx`/`transformer.onnx` 仍可按候选顺序启用；策略与模型版本随响应/审计可追溯。
6. 模型文件随仓库提供（`!models/attention.onnx` 例外）；部署时直接拷贝 `models/attention.onnx` 即可，无需 torch。

## 7. 已知限制

- 仅基于 8 维行为摘要与 10 步序列；不读取原始轨迹、Cookie、请求体。
- 合成数据存在分布偏差；真实低慢攻击可能使用更像人的交互（鼠标/点击），需要真实样本增强。
- 单头自注意力容量有限；更大模型只建议离线评估/蒸馏，不进入在线热路径。
- `attention.onnx` 的权重未加密；模型文件不属于秘密，但应与策略/服务一起做版本与完整性校验。
