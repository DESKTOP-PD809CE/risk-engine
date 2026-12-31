#!/usr/bin/env python3
"""导出演示用 ONNX 序列模型（GRU / 小 Transformer），用于验证在线加载与推理契约。

重要说明：
- 本脚本生成的是**未经训练的演示权重**，仅用于验证 models/ 目录探测、ONNX 加载、
  输入/输出形状与回退逻辑；不要直接用于生产判定。
- 生产模型请用真实样本训练后导出，并保持以下 I/O 契约：
    * 输入：名称 "input"（可由策略 model.input_name 覆盖），float32，形状
      [1, seq_len, 8]；序列从旧到新，左侧补零；8 维特征见 app/features.py。
    * 输出：名称 "score"（可由策略 model.output_name 覆盖），float32：
        - [1, 1]：异常 logit，在线做 sigmoid；
        - [1, 2]：二分类 logits，在线做 softmax 取异常类概率。
- 在线侧对模型输出做 sigmoid/softmax、软超时回退与异常回退，见 app/scorer.py。

用法：
    python scripts/export_onnx.py --arch gru
    python scripts/export_onnx.py --arch transformer
    python scripts/export_onnx.py --arch both --out-dir models
    python scripts/export_onnx.py --arch gru --out /tmp/gru.onnx --seq-len 10

依赖：onnx（开发依赖，见 requirements-dev.txt）；若已安装 onnxruntime 会顺带打印
零输入与全 1 输入下的模型分，便于确认输出范围。
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path
from typing import Any

try:
    import numpy as np
    import onnx
    from onnx import TensorProto, helper, numpy_helper
except ImportError as exc:  # pragma: no cover
    print("缺少依赖：请先安装 requirements-dev.txt（onnx、numpy）。", file=sys.stderr)
    raise SystemExit(2) from exc

# 默认特征维度与在线契约保持一致（app/features.py: FEATURE_DIM = 8）
DEFAULT_FEATURE_DIM = 8
DEFAULT_SEQ_LEN = 10

# 小 Transformer 输出头的演示权重：让“异常特征越强、模型分越高”有直观表现。
# 对应 8 维特征：interval_pressure, mouse_absence, speed_anomaly,
# interaction_missing, is_api, fp_changed, failure, automation
_TRANSFORMER_HEAD_WEIGHTS = [1.6, 1.4, 0.7, 1.0, 0.3, 1.2, 1.4, 1.7]
_TRANSFORMER_HEAD_BIAS = -2.2


def _initializer(name: str, array: Any) -> Any:
    arr = np.asarray(array)
    if arr.dtype not in (np.float32, np.int64, np.int32):
        arr = arr.astype(np.float32)
    return numpy_helper.from_array(arr, name=name)


def _make_io(seq_len: int, feature_dim: int) -> tuple[Any, Any]:
    inp = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, seq_len, feature_dim])
    out = helper.make_tensor_value_info("score", TensorProto.FLOAT, [1, 1])
    return inp, out


def build_gru(seq_len: int = DEFAULT_SEQ_LEN, feature_dim: int = DEFAULT_FEATURE_DIM, *, seed: int = 20261230, hidden: int = 8) -> Any:
    """构造一个小型 GRU 序列模型（演示权重），输出异常 logit。

    为了让演示模型对异常特征有直观响应，这里手动设置门控权重：
    - 更新门偏置取大负数（z≈0），使隐藏状态近似当前步候选值；
    - 候选隐状态对 8 维特征做对角映射（tanh(2*x)）；
    - 输出头对可疑特征加权求和并加负偏置，零输入约 0.17，全 1 输入约 0.77。
    该权重仅用于契约验证，不代表真实训练效果。
    """
    rng = np.random.default_rng(seed)
    inp, out = _make_io(seq_len, feature_dim)

    # ONNX GRU 期望 [seq, batch, feat]；把 [batch, seq, feat] 转置。
    transpose_in = helper.make_node("Transpose", ["input"], ["x_seq"], perm=[1, 0, 2], name="transpose_in")

    # 门顺序为 z, r, h；仅 h 门使用特征映射，z 门被强负偏置压到接近 0。
    if hidden != feature_dim:
        raise ValueError("演示 GRU 要求 hidden == feature_dim")
    w = np.zeros((1, 3 * hidden, feature_dim), dtype=np.float32)
    w[0, 2 * hidden : 3 * hidden, :] = np.eye(hidden, feature_dim, dtype=np.float32) * 2.0
    r = np.zeros((1, 3 * hidden, hidden), dtype=np.float32)
    b = np.zeros((1, 6 * hidden), dtype=np.float32)
    b[0, :hidden] = -6.0  # z 门偏置：隐藏状态几乎完全采用当前候选
    gru = helper.make_node(
        "GRU",
        ["x_seq", "W", "R", "B"],
        ["Y", "Y_h"],
        hidden_size=hidden,
        direction="forward",
        layout=0,
        name="gru",
    )
    reshape = helper.make_node("Reshape", ["Y_h", "shape_1_hidden"], ["h_flat"], name="reshape_h")
    # 输出头：可疑特征加权 + 负偏置（零输入 logit ≈ -1.6，sigmoid ≈ 0.17）。
    head = np.array([0.45, 0.40, 0.25, 0.35, 0.15, 0.35, 0.45, 0.50], dtype=np.float32)[:feature_dim]
    w_out = head.reshape(feature_dim, 1).astype(np.float32)
    b_out = np.array([-1.6], dtype=np.float32)
    matmul = helper.make_node("MatMul", ["h_flat", "W_out"], ["logit_raw"], name="head_matmul")
    add = helper.make_node("Add", ["logit_raw", "B_out"], ["score"], name="head_bias")

    graph = helper.make_graph(
        [transpose_in, gru, reshape, matmul, add],
        "demo_gru",
        [inp],
        [out],
        initializer=[
            _initializer("W", w),
            _initializer("R", r),
            _initializer("B", b),
            _initializer("shape_1_hidden", np.array([1, hidden], dtype=np.int64)),
            _initializer("W_out", w_out),
            _initializer("B_out", b_out),
        ],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)], producer_name="risk-engine-demo")
    model.ir_version = 9
    onnx.checker.check_model(model)
    return model


def build_transformer(seq_len: int = DEFAULT_SEQ_LEN, feature_dim: int = DEFAULT_FEATURE_DIM, *, seed: int = 20261230, d_model: int = 8) -> Any:
    """构造一个单头自注意力 + 均值池化 + 线性头的小 Transformer 风格模型（未训练演示权重）。"""
    if d_model != feature_dim:
        raise ValueError("演示 Transformer 要求 d_model == feature_dim")
    rng = np.random.default_rng(seed)
    inp, out = _make_io(seq_len, feature_dim)

    # 小随机投影；V 用接近恒等的映射，保证特征语义可解释。
    wq = rng.normal(0.0, 0.3, size=(feature_dim, d_model)).astype(np.float32)
    wk = rng.normal(0.0, 0.3, size=(feature_dim, d_model)).astype(np.float32)
    wv = np.eye(feature_dim, d_model, dtype=np.float32) * 0.8 + rng.normal(0.0, 0.03, size=(feature_dim, d_model)).astype(np.float32)

    nodes = [
        helper.make_node("MatMul", ["input", "Wq"], ["q"], name="q_proj"),
        helper.make_node("MatMul", ["input", "Wk"], ["k"], name="k_proj"),
        helper.make_node("MatMul", ["input", "Wv"], ["v"], name="v_proj"),
        helper.make_node("Transpose", ["k"], ["k_t"], perm=[0, 2, 1], name="k_transpose"),
        helper.make_node("MatMul", ["q", "k_t"], ["qk"], name="qk"),
        helper.make_node("Div", ["qk", "scale"], ["qk_scaled"], name="scale"),
        helper.make_node("Softmax", ["qk_scaled"], ["attn"], axis=-1, name="attn_softmax"),
        helper.make_node("MatMul", ["attn", "v"], ["context"], name="context"),
        helper.make_node("ReduceMean", ["context"], ["pooled"], axes=[1], keepdims=0, name="mean_pool"),
        helper.make_node("Gemm", ["pooled", "W_out", "B_out"], ["score"], name="head"),
    ]
    head_w = np.asarray(_TRANSFORMER_HEAD_WEIGHTS[:feature_dim], dtype=np.float32).reshape(feature_dim, 1)
    head_b = np.asarray([_TRANSFORMER_HEAD_BIAS], dtype=np.float32)
    graph = helper.make_graph(
        nodes,
        "demo_transformer",
        [inp],
        [out],
        initializer=[
            _initializer("Wq", wq),
            _initializer("Wk", wk),
            _initializer("Wv", wv),
            _initializer("scale", np.array([math.sqrt(d_model)], dtype=np.float32)),
            _initializer("W_out", head_w),
            _initializer("B_out", head_b),
        ],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)], producer_name="risk-engine-demo")
    model.ir_version = 9
    onnx.checker.check_model(model)
    return model


def _probe(model_path: Path, seq_len: int, feature_dim: int) -> None:
    """若安装了 onnxruntime，打印零输入/全 1 输入的模型分（sigmoid/logit 说明）。"""
    try:
        import onnxruntime as ort  # type: ignore
    except Exception:
        print("  （未安装 onnxruntime，跳过推理自检）")
        return
    sess = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    for label, value in (("零输入", 0.0), ("全 1 输入", 1.0)):
        arr = np.full((1, seq_len, feature_dim), value, dtype=np.float32)
        raw = float(sess.run(None, {sess.get_inputs()[0].name: arr})[0].reshape(-1)[0])
        score = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, raw))))
        print(f"  {label}: logit={raw:+.3f} -> sigmoid={score:.3f}")


def main() -> int:
    parser = argparse.ArgumentParser(description="导出演示 ONNX 行为序列模型（未训练权重，仅验证契约）")
    parser.add_argument("--arch", choices=["gru", "transformer", "both"], default="gru", help="模型结构")
    parser.add_argument("--out", default=None, help="单模型输出文件路径（仅 --arch 为单一结构时可用）")
    parser.add_argument("--out-dir", default="models", help="输出目录（默认 models/）")
    parser.add_argument("--seq-len", type=int, default=DEFAULT_SEQ_LEN, help="序列长度（需与策略 model.seq_len 一致）")
    parser.add_argument("--feature-dim", type=int, default=DEFAULT_FEATURE_DIM, help="特征维度（在线契约为 8）")
    parser.add_argument("--seed", type=int, default=20261230, help="随机种子")
    args = parser.parse_args()

    if args.feature_dim != DEFAULT_FEATURE_DIM:
        print(f"注意：在线特征契约固定为 {DEFAULT_FEATURE_DIM} 维；自定义维度需同步修改 app/features.py 与策略。", file=sys.stderr)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    targets: list[tuple[str, Path]] = []
    if args.arch == "both":
        if args.out:
            print("--arch both 时不能指定 --out，请使用 --out-dir。", file=sys.stderr)
            return 2
        targets = [("gru", out_dir / "gru.onnx"), ("transformer", out_dir / "transformer.onnx")]
    else:
        target_path = Path(args.out) if args.out else out_dir / f"{args.arch}.onnx"
        target_path.parent.mkdir(parents=True, exist_ok=True)
        targets = [(args.arch, target_path)]

    for arch, path in targets:
        model = build_gru(args.seq_len, args.feature_dim, seed=args.seed) if arch == "gru" else build_transformer(args.seq_len, args.feature_dim, seed=args.seed)
        onnx.save(model, str(path))
        print(f"已导出 {arch}: {path}（seq_len={args.seq_len}, feature_dim={args.feature_dim}）")
        print("  输入 input [1, seq_len, feature_dim] float32 -> 输出 score [1,1] 异常 logit")
        _probe(path, args.seq_len, args.feature_dim)

    print("提示：演示权重未训练，仅用于验证模型加载/推理/回退；生产请使用 scripts/train_gru.py 流程。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
