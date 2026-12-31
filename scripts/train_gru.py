#!/usr/bin/env python3
"""离线 GRU 训练脚本（占位 + 可运行骨架）。

定位：在线侧只加载轻量 ONNX 做推理；本脚本用于离线用确认样本训练 GRU 并导出
ONNX，属于模型迭代的起点，不参与在线服务启动。

数据契约（JSONL，每行一个样本）：
    {"feature_sequence": [[f0..f7], ...], "label": 1}
- feature_sequence：长度 <= 10 的 8 维特征序列（旧→新），由 app/features.py 的
  FEATURE_NAMES 定义；不足 10 步时脚本会在左侧补零；
- label：1 = 确认自动化/恶意，0 = 正常（来源：人工审核放行/维持、申诉结果、
  离线样本挖掘与标注）；
- 建议按时间切分训练/验证，避免同会话泄漏；上线前做阈值校准与误伤评估。

运行：
    python scripts/train_gru.py --data data/samples.jsonl --epochs 8 --out models/gru.onnx
    python scripts/train_gru.py --data data/samples.jsonl --check-only

说明：
- 本环境不强制依赖 PyTorch；未安装 torch 时脚本会完成数据集体检并打印安装/导出
  指引，退出码为 0（占位用途）。
- 已安装 torch 时执行一个小型 GRU 二分类训练，并通过 ONNX 导出（需要 onnx）。
- 也可以直接参考 scripts/export_onnx.py 的输出契约，用任意框架训练后导出。

导出 I/O 契约（必须与 app/scorer.py 一致）：
    输入  "input" float32 [1, 10, 8]
    输出  "score" float32 [1, 1] 异常 logit（在线做 sigmoid；或 [1,2] logits）
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

FEATURE_DIM = 8
SEQ_LEN = 10
FEATURE_NAMES = [
    "interval_pressure",
    "mouse_absence",
    "speed_anomaly",
    "interaction_missing",
    "is_api",
    "fp_changed",
    "failure",
    "automation",
]


def load_jsonl(path: Path) -> list[dict]:
    rows: list[dict] = []
    # utf-8-sig：兼容 Windows 工具写入的 UTF-8 BOM
    with path.open("r", encoding="utf-8-sig") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"第 {lineno} 行不是合法 JSON：{exc}") from exc
            if not isinstance(item, dict):
                raise SystemExit(f"第 {lineno} 行必须是 JSON 对象")
            seq = item.get("feature_sequence")
            label = item.get("label")
            if not isinstance(seq, list) or not seq or len(seq) > SEQ_LEN:
                raise SystemExit(f"第 {lineno} 行 feature_sequence 必须为长度 1–{SEQ_LEN} 的数组")
            for row in seq:
                if not isinstance(row, list) or len(row) != FEATURE_DIM:
                    raise SystemExit(f"第 {lineno} 行每步特征必须为 {FEATURE_DIM} 维")
            if label not in (0, 1):
                raise SystemExit(f"第 {lineno} 行 label 必须为 0 或 1")
            rows.append(item)
    if not rows:
        raise SystemExit("数据集为空")
    return rows


def _pad(seq: list[list[float]], seq_len: int = SEQ_LEN) -> list[list[float]]:
    padded = [list(map(float, row)) for row in seq][-seq_len:]
    while len(padded) < seq_len:
        padded.insert(0, [0.0] * FEATURE_DIM)
    return padded


def summarize(rows: list[dict]) -> None:
    positives = sum(1 for row in rows if row["label"] == 1)
    negatives = len(rows) - positives
    print(f"样本数：{len(rows)}（正样本 {positives} / 负样本 {negatives}）")
    if positives == 0 or negatives == 0:
        print("警告：仅包含单一类别，无法训练有效分类器。", file=sys.stderr)
    avg_len = sum(len(row["feature_sequence"]) for row in rows) / len(rows)
    print(f"平均序列长度：{avg_len:.1f}；特征维度：{FEATURE_DIM}")
    print("特征顺序：" + ", ".join(FEATURE_NAMES))


def train_and_export(rows: list[dict], *, epochs: int, hidden: int, out: Path, seed: int) -> int:
    try:
        import numpy as np
        import torch
        import torch.nn as nn
        from torch.utils.data import DataLoader, TensorDataset
    except Exception as exc:
        print("未安装 PyTorch/NumPy，跳过训练（占位模式）。")
        print("安装示例：pip install torch --index-url https://download.pytorch.org/whl/cpu")
        print("然后重新运行本脚本；或直接使用 scripts/export_onnx.py 生成演示模型验证加载链路。")
        print(f"（缺少依赖：{type(exc).__name__}）")
        return 0

    torch.manual_seed(seed)
    np.random.seed(seed)

    x = np.asarray([_pad(row["feature_sequence"]) for row in rows], dtype=np.float32)
    y = np.asarray([row["label"] for row in rows], dtype=np.float32)
    split = max(1, int(len(rows) * 0.8))
    x_train, y_train = x[:split], y[:split]
    x_val, y_val = x[split:], y[split:]

    class GRUClassifier(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.gru = nn.GRU(input_size=FEATURE_DIM, hidden_size=hidden, batch_first=True)
            self.head = nn.Linear(hidden, 1)

        def forward(self, inputs: "torch.Tensor") -> "torch.Tensor":
            output, _ = self.gru(inputs)
            # 取最后一步隐状态；输出异常 logit
            return self.head(output[:, -1, :]).squeeze(-1)

    model = GRUClassifier()
    optimizer = torch.optim.Adam(model.parameters(), lr=2e-3)
    # 类别不均衡时按正负样本比例加权
    pos = max(1.0, float(y_train.sum()))
    neg = max(1.0, float(len(y_train) - pos))
    criterion = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([neg / pos]))
    loader = DataLoader(TensorDataset(torch.from_numpy(x_train), torch.from_numpy(y_train)), batch_size=32, shuffle=True)

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for batch_x, batch_y in loader:
            optimizer.zero_grad()
            logits = model(batch_x)
            loss = criterion(logits, batch_y)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item()) * len(batch_x)
        model.eval()
        with torch.no_grad():
            if len(x_val):
                val_logits = model(torch.from_numpy(x_val))
                val_prob = torch.sigmoid(val_logits)
                val_pred = (val_prob >= 0.5).float()
                acc = float((val_pred == torch.from_numpy(y_val)).float().mean().item())
                print(f"epoch {epoch:02d} loss={total_loss / max(1, len(x_train)):.4f} val_acc={acc:.3f}")
            else:
                print(f"epoch {epoch:02d} loss={total_loss / max(1, len(x_train)):.4f}（无验证集）")

    out.parent.mkdir(parents=True, exist_ok=True)
    # 导出为与在线契约一致的 ONNX：输出 [1,1] logit。
    # 注意：torch.onnx.export 的动态 batch 与固定 seq 形状需与策略一致；
    # 导出后请用 onnxruntime 自检输出范围。
    dummy = torch.zeros(1, SEQ_LEN, FEATURE_DIM)
    try:
        torch.onnx.export(
            model,
            dummy,
            str(out),
            input_names=["input"],
            output_names=["score"],
            opset_version=17,
            dynamic_axes={"input": {0: "batch"}, "score": {0: "batch"}},
            do_constant_folding=True,
        )
    except Exception as exc:
        print(f"ONNX 导出失败：{type(exc).__name__}: {exc}")
        print("请检查 torch/onnx 版本，或参考 scripts/export_onnx.py 的手工构图方式。")
        return 1
    print(f"已导出：{out}（输入 input [batch,{SEQ_LEN},{FEATURE_DIM}]，输出 score [batch,1] logit）")
    print("请用 onnxruntime 在验证集上复核 AUC/误伤率，并更新策略 model.candidates 后调用 /admin/policy/reload。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="离线训练 GRU 并导出 ONNX（占位脚本）")
    parser.add_argument("--data", default="data/samples.jsonl", help="训练数据 JSONL 路径")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--hidden", type=int, default=16)
    parser.add_argument("--out", default="models/gru.onnx")
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--check-only", action="store_true", help="仅做数据集体检，不训练")
    args = parser.parse_args()

    data_path = Path(args.data)
    if not data_path.is_file():
        print(f"未找到数据集：{data_path}", file=sys.stderr)
        print("请准备 JSONL 样本，格式见脚本头部说明；离线样本可来自申诉审核结果、确认拦截日志与人工标注。", file=sys.stderr)
        print("若只想验证在线模型加载链路，请运行：python scripts/export_onnx.py --arch gru", file=sys.stderr)
        return 2

    rows = load_jsonl(data_path)
    summarize(rows)
    if args.check_only:
        print("数据集体检通过（--check-only，未训练）。")
        return 0
    return train_and_export(rows, epochs=args.epochs, hidden=args.hidden, out=Path(args.out), seed=args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
