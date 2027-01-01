# 模型目录

本目录用于放置可选的 ONNX 行为序列模型。仓库自带一个已训练的轻量 **Attention 低慢攻击模型**
`attention.onnx`（约 4.4 KB，`attention-v1`），默认被策略优先加载；模型缺失/加载失败时服务自动回退规则评分
（`model.version = "rules-fallback"`、`model_used = false`）。

> Attention 模型说明、合成数据假设、指标与灰度/回滚步骤见 [docs/ATTENTION_MODEL.md](../docs/ATTENTION_MODEL.md)。

## 支持的文件

策略 `policies/rules.json` 的 `model.candidates` 默认按顺序探测：

1. `models/attention.onnx`（版本 `attention-v1`，**默认已随仓库提供**；低慢攻击序列）
2. `models/gru.onnx`（版本 `gru-v1`；可用演示导出或 `scripts/train_gru.py` 训练）
3. `models/transformer.onnx`（版本 `transformer-v1`）

只加载第一个成功通过校验的候选；模型文件缺失/加载失败/推理异常时自动回退规则分，
不会导致请求失败。模型路径不会出现在任何 API 响应中。

## I/O 契约

- 输入名：`input`（可用策略 `model.input_name` 覆盖），`float32`，形状 `[1, seq_len, 8]`；
  `seq_len` 默认 10，特征维度固定 8；序列按时间旧→新，不足时左侧补零。
- 输出名：`score`（可用 `model.output_name` 覆盖），`float32`：
  - `[1, 1]`：异常 logit，在线做 sigmoid；
  - `[1, 2]`：二分类 logits，在线做 softmax 取异常类概率。
- 8 维特征见 `app/features.py` / `scripts/train_gru.py`：
  `interval_pressure, mouse_absence, speed_anomaly, interaction_missing, is_api, fp_changed, failure, automation`。
- 在线推理受策略 `model.timeout_ms` 软预算保护；单线程 CPU 推理，不阻塞管理/申诉接口。

## 低慢攻击 Attention（默认模型，已训练）

```bash
# 训练依赖：requirements.txt + requirements-ml.txt（纯 NumPy 训练 + onnx/onnxruntime）
python scripts/generate_low_freq_data.py --out data/low_freq_samples.jsonl --n 6000 --seed 42
python scripts/train_attention.py --data data/low_freq_samples.jsonl \
    --epochs 60 --out models/attention.onnx --metrics-out models/attention_metrics.json
```

当前模型验证集 AUC 1.0000、阈值 0.75 时 recall 0.996 / FPR 0.000（**合成数据**，仅用于启动与回归；
上线前须用脱敏真实样本重新校准）。模型文件已加入仓库（`.gitignore` 对 `models/attention.onnx` 例外）。

## 生成演示模型（仅验证契约，权重未训练）

```bash
# 开发依赖包含 onnx；生产镜像不需要 onnx
pip install -r requirements-dev.txt

python scripts/export_onnx.py --arch both --out-dir models
# 或单独生成
python scripts/export_onnx.py --arch gru
python scripts/export_onnx.py --arch transformer
```

演示模型采样输出：
- `gru.onnx`：零输入约 0.17，全 1 输入约 0.77；
- `transformer.onnx`：零输入约 0.10，全 1 输入约 0.996。

导出后调用 `POST /admin/policy/reload`（或重启服务）即可加载；`/healthz` 中
`model.status=loaded`，评分响应 `model_used=true`、`model_version=gru-v1`。

## 训练真实模型

参考 `scripts/train_gru.py`：

```bash
python scripts/train_gru.py --data data/samples.jsonl --epochs 8 --out models/gru.onnx
```

样本来自离线样本挖掘、确认拦截日志与申诉审核结果（放行/维持）。训练后请：
1. 用时间切分的验证集评估 AUC、召回率与误伤率，确定阈值与 `model.weight`（默认 0.35）；
2. 使用 `scripts/export_onnx.py` 的 I/O 契约导出，并用 onnxruntime 自检；
3. 灰度上线：先调低 `model.weight`，观察管理端判定与申诉反馈；
4. 通过策略版本号与模型版本号（`gru-v1`、`gru-v2`…）支持回滚。

> 大 Transformer / 本地 LLM 不放在在线链路：留作离线复核、申诉辅助研判与样本挖掘。
> 在线只运行轻量 GRU / 小 Transformer / TCN（ONNX），并保留规则回退。
