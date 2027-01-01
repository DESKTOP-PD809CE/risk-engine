#!/usr/bin/env python3
"""Train the low-frequency Attack Attention model and export ONNX.

Architecture: trainable input projection -> single-head self-attention -> residual ->
mean pooling -> linear classifier. Pure NumPy training (deterministic, CPU only, no torch),
exported with `onnx` and verified with `onnxruntime`.

ONNX contract matches app/features.py / app/scorer.py:
  input  "input"  float32 [batch, 10, 8]
  output "score"  float32 [batch, 1]   anomaly logit (online applies sigmoid)

Usage:
  python scripts/generate_low_freq_data.py --out data/low_freq_samples.jsonl
  python scripts/train_attention.py --data data/low_freq_samples.jsonl \
      --out models/attention.onnx --metrics-out models/attention_metrics.json
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from generate_low_freq_data import (  # noqa: E402
    FEATURE_DIM,
    FEATURE_NAMES,
    SEQ_LEN,
    generate_dataset,
    write_jsonl,
)

D_MODEL = 16


def sigmoid(x: np.ndarray) -> np.ndarray:
    x = np.clip(x, -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-x))


def load_jsonl(path: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    xs: list[list[list[float]]] = []
    ys: list[int] = []
    kinds: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        seq = row.get("seq") or row.get("features")
        if seq is None or len(seq) != SEQ_LEN or any(len(r) != FEATURE_DIM for r in seq):
            raise ValueError("每条样本必须包含 10x8 的 seq")
        xs.append(seq)
        ys.append(int(row.get("label", 0)))
        kinds.append(str(row.get("kind", "unknown")))
    x = np.asarray(xs, dtype=np.float64)
    y = np.asarray(ys, dtype=np.float64).reshape(-1, 1)
    return x, y, kinds


class AttentionModel:
    """Single-head self-attention + mean pooling + linear head, with manual backprop."""

    def __init__(self, seed: int = 42, d_model: int = D_MODEL) -> None:
        rng = np.random.default_rng(seed)
        self.d = d_model
        self.params: dict[str, np.ndarray] = {
            "Wp": rng.normal(0, math.sqrt(2.0 / (FEATURE_DIM + d_model)), (FEATURE_DIM, d_model)),
            "bp": np.zeros(d_model),
            "Wq": rng.normal(0, math.sqrt(1.0 / d_model), (d_model, d_model)),
            "Wk": rng.normal(0, math.sqrt(1.0 / d_model), (d_model, d_model)),
            "Wv": rng.normal(0, math.sqrt(1.0 / d_model), (d_model, d_model)),
            "Wc": rng.normal(0, 0.1, (d_model, 1)),
            "bc": np.array([-1.2]),
        }
        self.m: dict[str, np.ndarray] = {k: np.zeros_like(v) for k, v in self.params.items()}
        self.v: dict[str, np.ndarray] = {k: np.zeros_like(v) for k, v in self.params.items()}
        self.t = 0

    def forward(self, x: np.ndarray, cache: bool = False) -> tuple[np.ndarray, dict[str, np.ndarray]]:
        p = self.params
        h = x @ p["Wp"] + p["bp"]                 # (B,T,d)
        q = h @ p["Wq"]                            # (B,T,d)
        k = h @ p["Wk"]
        v = h @ p["Wv"]
        scale = 1.0 / math.sqrt(self.d)
        s = (q @ k.transpose(0, 2, 1)) * scale    # (B,T,T)
        s = s - s.max(axis=-1, keepdims=True)
        a = np.exp(s)
        a = a / a.sum(axis=-1, keepdims=True)
        c = a @ v + h                              # residual attention
        pooled = c.mean(axis=1)                    # (B,d)
        logit = pooled @ p["Wc"] + p["bc"]         # (B,1)
        if not cache:
            return logit, {}
        return logit, {"x": x, "h": h, "q": q, "k": k, "v": v, "a": a, "c": c, "pooled": pooled}

    def backward(self, cache: dict[str, np.ndarray], dlogit: np.ndarray, reg: float = 1e-4) -> dict[str, np.ndarray]:
        p = self.params
        x, h, q, k, v, a, pooled = cache["x"], cache["h"], cache["q"], cache["k"], cache["v"], cache["a"], cache["pooled"]
        b, t, d = h.shape
        grads: dict[str, np.ndarray] = {}
        grads["Wc"] = pooled.T @ dlogit + reg * p["Wc"]
        grads["bc"] = dlogit.sum(axis=0)
        dpooled = dlogit @ p["Wc"].T               # (B,d)
        dc = np.repeat(dpooled[:, None, :] / t, t, axis=1)  # (B,T,d)
        dh = dc.copy()                             # residual path
        da = dc @ v.transpose(0, 2, 1)             # (B,T,T)
        dv = a.transpose(0, 2, 1) @ dc             # (B,T,d)
        # softmax backward
        ds = a * (da - (da * a).sum(axis=-1, keepdims=True))
        scale = 1.0 / math.sqrt(d)
        dq = (ds @ k) * scale
        dk = (ds.transpose(0, 2, 1) @ q) * scale
        dh += dq @ p["Wq"].T + dk @ p["Wk"].T + dv @ p["Wv"].T
        grads["Wq"] = h.reshape(-1, d).T @ dq.reshape(-1, d) + reg * p["Wq"]
        grads["Wk"] = h.reshape(-1, d).T @ dk.reshape(-1, d) + reg * p["Wk"]
        grads["Wv"] = h.reshape(-1, d).T @ dv.reshape(-1, d) + reg * p["Wv"]
        grads["Wp"] = x.reshape(-1, FEATURE_DIM).T @ dh.reshape(-1, d) + reg * p["Wp"]
        grads["bp"] = dh.sum(axis=(0, 1))
        return grads

    def adam_step(self, grads: dict[str, np.ndarray], lr: float = 0.01, beta1: float = 0.9, beta2: float = 0.999, eps: float = 1e-8) -> None:
        self.t += 1
        for key in self.params:
            g = grads[key]
            self.m[key] = beta1 * self.m[key] + (1 - beta1) * g
            self.v[key] = beta2 * self.v[key] + (1 - beta2) * (g * g)
            mhat = self.m[key] / (1 - beta1 ** self.t)
            vhat = self.v[key] / (1 - beta2 ** self.t)
            self.params[key] -= lr * mhat / (np.sqrt(vhat) + eps)


def roc_auc(y_true: np.ndarray, scores: np.ndarray) -> float:
    y = y_true.reshape(-1)
    s = scores.reshape(-1)
    pos = s[y == 1]
    neg = s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return 0.5
    # rank-based AUC (Mann-Whitney U)
    order = np.argsort(s, kind="mergesort")
    ranks = np.empty(len(s), dtype=np.float64)
    ranks[order] = np.arange(1, len(s) + 1)
    # average ranks for ties
    sorted_s = s[order]
    i = 0
    while i < len(s):
        j = i
        while j + 1 < len(s) and sorted_s[j + 1] == sorted_s[i]:
            j += 1
        if j > i:
            ranks[order[i : j + 1]] = (i + 1 + j + 1) / 2.0
        i = j + 1
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    rank_sum = ranks[y == 1].sum()
    return float((rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def metrics_at(y: np.ndarray, prob: np.ndarray, threshold: float) -> dict[str, float]:
    pred = (prob >= threshold).astype(np.int64).reshape(-1)
    truth = y.astype(np.int64).reshape(-1)
    tp = int(((pred == 1) & (truth == 1)).sum())
    fp = int(((pred == 1) & (truth == 0)).sum())
    fn = int(((pred == 0) & (truth == 1)).sum())
    tn = int(((pred == 0) & (truth == 0)).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    acc = (tp + tn) / max(1, len(truth))
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(acc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def choose_threshold(y: np.ndarray, prob: np.ndarray, max_fpr: float) -> float:
    """Choose the lowest threshold whose FPR <= max_fpr (maximises recall)."""
    best = 1.0
    for th in np.linspace(0.05, 0.95, 181):
        m = metrics_at(y, prob, float(th))
        if m["fpr"] <= max_fpr:
            best = float(th)
            break
    return best


def export_onnx(model: AttentionModel, out_path: Path) -> None:
    import onnx
    from onnx import TensorProto, helper, numpy_helper

    p = model.params
    out_path.parent.mkdir(parents=True, exist_ok=True)
    inits = [
        numpy_helper.from_array(np.asarray(p["Wp"], dtype=np.float32), "Wp"),
        numpy_helper.from_array(np.asarray(p["bp"], dtype=np.float32), "bp"),
        numpy_helper.from_array(np.asarray(p["Wq"], dtype=np.float32), "Wq"),
        numpy_helper.from_array(np.asarray(p["Wk"], dtype=np.float32), "Wk"),
        numpy_helper.from_array(np.asarray(p["Wv"], dtype=np.float32), "Wv"),
        numpy_helper.from_array(np.asarray(p["Wc"], dtype=np.float32), "Wc"),
        numpy_helper.from_array(np.asarray(p["bc"], dtype=np.float32), "bc"),
        numpy_helper.from_array(np.asarray([1.0 / math.sqrt(model.d)], dtype=np.float32), "attn_scale"),
    ]
    nodes = [
        helper.make_node("MatMul", ["input", "Wp"], ["h0"], name="proj_matmul"),
        helper.make_node("Add", ["h0", "bp"], ["h"], name="proj_bias"),
        helper.make_node("MatMul", ["h", "Wq"], ["q"], name="q"),
        helper.make_node("MatMul", ["h", "Wk"], ["k"], name="k"),
        helper.make_node("MatMul", ["h", "Wv"], ["v"], name="v"),
        helper.make_node("Transpose", ["k"], ["kt"], perm=[0, 2, 1], name="k_transpose"),
        helper.make_node("MatMul", ["q", "kt"], ["qk"], name="qk"),
        helper.make_node("Mul", ["qk", "attn_scale"], ["s"], name="scale"),
        helper.make_node("Softmax", ["s"], ["a"], axis=-1, name="attention"),
        helper.make_node("MatMul", ["a", "v"], ["av"], name="attention_value"),
        helper.make_node("Add", ["av", "h"], ["c"], name="residual"),
        helper.make_node("ReduceMean", ["c"], ["pooled"], axes=[1], keepdims=0, name="mean_pool"),
        helper.make_node("MatMul", ["pooled", "Wc"], ["logit0"], name="classifier"),
        helper.make_node("Add", ["logit0", "bc"], ["score"], name="logit_bias"),
    ]
    graph = helper.make_graph(
        nodes,
        "low_freq_attention",
        [helper.make_tensor_value_info("input", TensorProto.FLOAT, ["batch", SEQ_LEN, FEATURE_DIM])],
        [helper.make_tensor_value_info("score", TensorProto.FLOAT, ["batch", 1])],
        initializer=inits,
    )
    onnx_model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)])
    onnx_model.ir_version = 9
    onnx.checker.check_model(onnx_model)
    onnx.save(onnx_model, str(out_path))


def verify_onnx(out_path: Path, x_test: np.ndarray, torch_logits: np.ndarray) -> dict[str, Any]:
    import onnxruntime as ort

    opt = ort.SessionOptions()
    opt.intra_op_num_threads = 1
    opt.inter_op_num_threads = 1
    session = ort.InferenceSession(str(out_path), sess_options=opt, providers=["CPUExecutionProvider"])
    in_name = session.get_inputs()[0].name
    out_name = session.get_outputs()[0].name
    sample = x_test[: min(64, len(x_test))].astype(np.float32)
    raw = session.run([out_name], {in_name: sample})[0]
    diff = float(np.max(np.abs(raw - torch_logits[: len(sample)])))
    return {
        "input_name": in_name,
        "output_name": out_name,
        "input_shape": list(session.get_inputs()[0].shape),
        "output_shape": list(session.get_outputs()[0].shape),
        "max_abs_diff_vs_numpy": round(diff, 6),
        "verified": bool(diff < 1e-4),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Train low-frequency attack attention model and export ONNX")
    ap.add_argument("--data", default="")
    ap.add_argument("--n", type=int, default=6000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--batch-size", type=int, default=64)
    ap.add_argument("--lr", type=float, default=0.01)
    ap.add_argument("--attack-ratio", type=float, default=0.42)
    ap.add_argument("--max-fpr", type=float, default=0.02)
    ap.add_argument("--out", default="models/attention.onnx")
    ap.add_argument("--metrics-out", default="models/attention_metrics.json")
    args = ap.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    if args.data:
        x, y, kinds = load_jsonl(Path(args.data))
        rows = None
    else:
        rows = generate_dataset(args.n, seed=args.seed, attack_ratio=args.attack_ratio)
        x = np.asarray([r["seq"] for r in rows], dtype=np.float64)
        y = np.asarray([r["label"] for r in rows], dtype=np.float64).reshape(-1, 1)
        kinds = [r["kind"] for r in rows]

    rng = np.random.default_rng(args.seed)
    idx = np.arange(len(x))
    rng.shuffle(idx)
    split = int(len(idx) * 0.8)
    tr_idx, va_idx = idx[:split], idx[split:]
    x_tr, y_tr = x[tr_idx], y[tr_idx]
    x_va, y_va = x[va_idx], y[va_idx]
    pos = max(1.0, float(y_tr.sum()))
    neg = max(1.0, float(len(y_tr) - y_tr.sum()))
    pos_weight = float(min(5.0, max(1.0, neg / pos)))
    print(f"train={len(x_tr)} val={len(x_va)} attack_ratio={float(y.mean()):.3f} pos_weight={pos_weight:.2f}")

    model = AttentionModel(seed=args.seed)
    best_auc = -1.0
    best_params: dict[str, np.ndarray] | None = None
    best_epoch = 0
    history: list[dict[str, Any]] = []
    batch_size = max(8, args.batch_size)
    for epoch in range(1, args.epochs + 1):
        perm = np.random.permutation(len(x_tr))
        for start in range(0, len(x_tr), batch_size):
            b = perm[start : start + batch_size]
            xb, yb = x_tr[b], y_tr[b]
            logits, cache = model.forward(xb, cache=True)
            prob = sigmoid(logits)
            weights = np.where(yb > 0.5, pos_weight, 1.0)
            dlogit = (prob - yb) * weights / len(xb)
            grads = model.backward(cache, dlogit)
            model.adam_step(grads, lr=args.lr)
        logits_va, _ = model.forward(x_va)
        prob_va = sigmoid(logits_va)
        auc = roc_auc(y_va, prob_va)
        if auc > best_auc:
            best_auc = auc
            best_params = {k: v.copy() for k, v in model.params.items()}
            best_epoch = epoch
        history.append({"epoch": epoch, "val_auc": round(auc, 4)})
        if epoch % 10 == 0 or epoch == 1:
            print(f"epoch {epoch:02d} val_auc={auc:.4f} best={best_auc:.4f}@{best_epoch}")
    if best_params is not None:
        model.params = best_params
    logits_va, _ = model.forward(x_va)
    prob_va = sigmoid(logits_va)
    logits_tr, _ = model.forward(x_tr)
    prob_tr = sigmoid(logits_tr)
    auc_val = roc_auc(y_va, prob_va)
    threshold = choose_threshold(y_va, prob_va, args.max_fpr)
    m_selected = metrics_at(y_va, prob_va, threshold)
    m_075 = metrics_at(y_va, prob_va, 0.75)

    out_path = Path(args.out)
    export_onnx(model, out_path)
    onnx_check = verify_onnx(out_path, x_va, logits_va)
    size = out_path.stat().st_size

    metrics = {
        "model": "low-frequency-attention",
        "version": "attention-v1",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "data": {
            "source": args.data if args.data else "synthetic(generate_low_freq_data.py)",
            "synthetic": (not bool(args.data)) or ("low_freq_samples" in Path(args.data).name),
            "n_total": int(len(x)),
            "n_train": int(len(x_tr)),
            "n_val": int(len(x_va)),
            "attack_ratio": round(float(y.mean()), 4),
            "seed": args.seed,
        },
        "architecture": {
            "type": "single-head self-attention + residual + mean pooling + linear head",
            "seq_len": SEQ_LEN,
            "feature_dim": FEATURE_DIM,
            "features": FEATURE_NAMES,
            "d_model": model.d,
            "params": int(sum(v.size for v in model.params.values())),
            "objective": "weighted BCE with logits",
            "pos_weight": round(pos_weight, 4),
        },
        "training": {
            "epochs": args.epochs,
            "batch_size": batch_size,
            "lr": args.lr,
            "best_epoch": best_epoch,
            "history_tail": history[-10:],
        },
        "validation": {
            "auc": round(auc_val, 4),
            "train_auc": round(roc_auc(y_tr, prob_tr), 4),
            "selected_threshold": threshold,
            "at_selected_threshold": m_selected,
            "at_0_75": m_075,
            "max_fpr_target": args.max_fpr,
        },
        "onnx": {
            "path": str(out_path),
            "size_bytes": int(size),
            **onnx_check,
        },
        "integration": {
            "policy_candidate": {"name": "attention", "file": out_path.name, "version": "attention-v1"},
            "recommended_weight": 0.35,
            "recommended_reason_threshold": 0.75,
            "online_output": "sigmoid(logit) -> model score 0..1",
            "fallback": "if missing/failed -> rules-only / next candidate",
        },
        "limitations": [
            "Training data is synthetic; recalibrate with anonymized, reviewed real samples before production.",
            "Labels are synthetic attack semantics; validate against real slow-bot / credential-stuffing cases.",
            "Model is a lightweight single-head attention; use as a supplementary score, not sole blocking reason.",
            "Model file is gitignored by default in this repo; deploy it explicitly and track its checksum.",
        ],
    }
    metrics_path = Path(args.metrics_out)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"val_auc={auc_val:.4f} threshold={threshold:.2f} recall={m_selected['recall']:.3f} fpr={m_selected['fpr']:.3f}")
    print(f"onnx={out_path} size={size} bytes verified={onnx_check['verified']} diff={onnx_check['max_abs_diff_vs_numpy']}")
    print(f"metrics={metrics_path}")
    return 0 if onnx_check["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
