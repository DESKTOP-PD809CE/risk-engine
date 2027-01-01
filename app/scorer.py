"""模型推理与综合评分。

- ModelManager：启动/重载时探测 models/ 下配置的 ONNX 文件（优先 gru.onnx，
  其次 transformer.onnx），校验 I/O 契约并用 dummy 输入预热；缺失/加载失败/推理异常
  均自动回退规则分，绝不阻塞在线请求。
- RiskScorer：规则分 + 模型分加权融合，按阈值映射为 allow/challenge/throttle/block。
"""

from __future__ import annotations

import logging
import math
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .features import build_model_sequence
from .metrics import Metrics
from .rules import RuleEngine, RuleResult
from .schemas import RiskScoreInput
from .shield import (
    SHIELD_MODEL_REASON_THRESHOLD,
    SHIELD_MODEL_SUSPICION,
    SHIELD_SUSPICION_SIGNAL,
    SHIELD_THRESHOLDS,
)

logger = logging.getLogger("risk.scorer")

_FALLBACK_MODEL_VERSION = "rules-fallback"


@dataclass
class ScoredDecision:
    """综合评分结果（内部对象，由 risk 服务转成响应与落库数据）。"""

    score: float
    action: str
    reasons: list[str]
    ttl_seconds: int
    rule_score: float
    model_score: float | None
    model_used: bool
    rule_version: str
    policy_version: str
    model_version: str
    signals: dict[str, float] = field(default_factory=dict)
    reason_contributions: dict[str, float] = field(default_factory=dict)


class ModelManager:
    """ONNX 模型生命周期管理（探测、加载、推理、回退、状态）。"""

    def __init__(self, model_dir: Path, metrics: Metrics | None = None) -> None:
        self.model_dir = Path(model_dir)
        self.metrics = metrics
        self._lock = threading.RLock()
        self._config: dict[str, Any] = {}
        self._enabled = False
        self._active: dict[str, Any] | None = None
        self._status = "rules_only"
        self._reason: str | None = "no_model_file"
        self._warning: str | None = None
        self._last_error_at: float | None = None
        self._load_attempts = 0

    # -- 生命周期 -----------------------------------------------------------
    def load(self, model_config: dict[str, Any]) -> None:
        """按当前策略重新探测/加载模型。失败不抛出，转为 rules_only/degraded。"""
        with self._lock:
            self._load_attempts += 1
            self._config = dict(model_config or {})
            self._enabled = bool(self._config.get("enabled", False))
            self._active = None
            self._last_error_at = None

            if not self._enabled:
                self._status = "disabled"
                self._reason = "disabled"
                self._warning = None
                self._publish_gauges(loaded=False, degraded=False)
                logger.info("模型推理已在策略中关闭，使用规则评分。")
                return

            candidates = list(self._config.get("candidates") or [])
            present = [c for c in candidates if self._candidate_path(c).is_file()]
            if not present:
                self._status = "rules_only"
                self._reason = "no_model_file"
                self._warning = "未发现可用模型文件，当前使用规则评分。"
                self._publish_gauges(loaded=False, degraded=False)
                logger.info("模型目录未发现配置的 ONNX 文件，使用规则评分（rules_only）。")
                return

            try:
                import numpy as np  # type: ignore
                import onnxruntime as ort  # type: ignore
            except Exception as exc:
                self._status = "degraded"
                self._reason = "runtime_missing"
                self._warning = "ONNX Runtime 不可用，已回退规则评分。"
                self._publish_gauges(loaded=False, degraded=True)
                logger.warning("ONNX Runtime/numpy 不可用（%s），模型文件存在但回退规则评分。", type(exc).__name__)
                return

            failure_reasons: list[str] = []
            for candidate in present:
                name = str(candidate.get("name", "model"))
                version = str(candidate.get("version", "model-v1"))
                path = self._candidate_path(candidate)
                try:
                    active = self._create_session(ort, np, path, candidate)
                except Exception as exc:
                    failure_reasons.append(f"{name}:{type(exc).__name__}")
                    logger.warning(
                        "模型候选加载失败 name=%s version=%s（原因：%s: %s），尝试下一个候选。",
                        name, version, type(exc).__name__, str(exc)[:160],
                    )
                    continue
                active["name"] = name
                active["version"] = version
                self._active = active
                self._status = "loaded"
                self._reason = "loaded"
                self._warning = None
                self._publish_gauges(loaded=True, degraded=False)
                logger.info("模型加载成功 name=%s version=%s", name, version)
                return

            self._status = "degraded"
            self._reason = "load_failed"
            self._warning = "模型加载失败，已回退规则评分。"
            self._publish_gauges(loaded=False, degraded=True)
            logger.warning("所有模型候选均加载失败（%s），回退规则评分。", ",".join(failure_reasons)[:200])

    def _candidate_path(self, candidate: dict[str, Any]) -> Path:
        # 策略校验已禁止路径穿越；这里再做一次 basename 防御。
        file_name = Path(str(candidate.get("file", ""))).name
        return self.model_dir / file_name

    def _create_session(self, ort: Any, np: Any, path: Path, candidate: dict[str, Any]) -> dict[str, Any]:
        cfg = self._config
        seq_len = int(cfg.get("seq_len", 10))
        feature_dim = int(cfg.get("feature_dim", 8))
        input_name_cfg = str(cfg.get("input_name", "input"))
        output_name_cfg = str(cfg.get("output_name", "score"))

        options = ort.SessionOptions()
        options.intra_op_num_threads = 1
        options.inter_op_num_threads = 1
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        options.log_severity_level = 3
        session = ort.InferenceSession(str(path), sess_options=options, providers=["CPUExecutionProvider"])

        inputs = session.get_inputs()
        outputs = session.get_outputs()
        if not inputs or not outputs:
            raise RuntimeError("模型缺少输入或输出")
        input_meta = next((item for item in inputs if item.name == input_name_cfg), None)
        if input_meta is None and len(inputs) == 1:
            input_meta = inputs[0]
        if input_meta is None:
            raise RuntimeError("未找到配置的模型输入名")
        output_meta = next((item for item in outputs if item.name == output_name_cfg), None)
        if output_meta is None and len(outputs) == 1:
            output_meta = outputs[0]
        if output_meta is None:
            raise RuntimeError("未找到配置的模型输出名")

        if "float" not in str(input_meta.type).lower():
            raise RuntimeError("模型输入必须为 float32")
        shape = list(input_meta.shape or [])
        if len(shape) != 3:
            raise RuntimeError("模型输入必须为三维 [batch, seq_len, feature_dim]")
        if isinstance(shape[1], int) and shape[1] not in (seq_len,):
            raise RuntimeError("模型序列长度与策略 seq_len 不一致")
        if isinstance(shape[2], int) and shape[2] != feature_dim:
            raise RuntimeError("模型特征维度与策略 feature_dim 不一致")

        dummy = np.zeros((1, seq_len, feature_dim), dtype=np.float32)
        result = session.run([output_meta.name], {input_meta.name: dummy})
        self._postprocess(result[0])
        return {
            "session": session,
            "input_name": input_meta.name,
            "output_name": output_meta.name,
            "seq_len": seq_len,
            "feature_dim": feature_dim,
            "path": path.name,
        }

    @staticmethod
    def _postprocess(raw: Any) -> float:
        """把模型输出转成 0–1 异常分：单值 logit -> sigmoid；双值 -> softmax 异常类。"""
        import numpy as np  # type: ignore

        arr = np.asarray(raw, dtype=np.float64).reshape(-1)
        if arr.size == 1:
            logit = float(arr[0])
            if not math.isfinite(logit):
                raise ValueError("模型输出非有限值")
            logit = max(-30.0, min(30.0, logit))
            return 1.0 / (1.0 + math.exp(-logit))
        if arr.size == 2:
            values = arr - float(arr.max())
            exps = np.exp(values)
            probs = exps / float(exps.sum())
            score = float(probs[1])
            if not math.isfinite(score):
                raise ValueError("模型输出非有限值")
            return max(0.0, min(1.0, score))
        raise ValueError("模型输出维度必须为 1 或 2")

    def _publish_gauges(self, *, loaded: bool, degraded: bool) -> None:
        if self.metrics is None:
            return
        self.metrics.gauge("model_loaded", 1 if loaded else 0)
        self.metrics.gauge("model_degraded", 1 if degraded else 0)

    def _recent_error(self) -> bool:
        return self._last_error_at is not None and (time.time() - self._last_error_at) < 30.0

    def status(self) -> dict[str, Any]:
        """健康/管理端模型状态（不含模型路径）。"""
        with self._lock:
            active = self._active
            if self._status == "loaded" and active is not None:
                if self._recent_error():
                    status = "degraded"
                    warning = "模型推理出现异常，已临时回退规则评分。"
                    mode = "rules_only"
                else:
                    status = "loaded"
                    warning = None
                    mode = "model"
                return {
                    "enabled": self._enabled,
                    "loaded": True,
                    "name": active.get("name"),
                    "version": active.get("version", _FALLBACK_MODEL_VERSION),
                    "mode": mode,
                    "status": status,
                    "warning": warning,
                    "reason": self._reason,
                }
            return {
                "enabled": self._enabled,
                "loaded": False,
                "name": None,
                "version": _FALLBACK_MODEL_VERSION,
                "mode": "rules_only",
                "status": self._status,
                "warning": self._warning,
                "reason": self._reason,
            }

    def candidates(self) -> list[dict[str, Any]]:
        """候选模型及其文件是否存在（只返回文件名）。"""
        with self._lock:
            configs = list(self._config.get("candidates") or [])
            result = []
            for item in configs:
                file_name = Path(str(item.get("file", ""))).name
                result.append(
                    {
                        "name": item.get("name"),
                        "file": file_name,
                        "version": item.get("version"),
                        "present": (self.model_dir / file_name).is_file(),
                    }
                )
            return result

    def predict(self, sequence: list[list[float]]) -> float | None:
        """执行一次推理；未加载或失败返回 None（由调用方回退规则分）。"""
        with self._lock:
            active = self._active
            config = self._config
            enabled = self._enabled
        if not enabled or active is None:
            return None
        attempt_started = time.perf_counter()
        if self.metrics is not None:
            self.metrics.inc("model_inference_total")
        try:
            import numpy as np  # type: ignore

            arr = np.asarray([sequence], dtype=np.float32)
            expected = (1, int(active["seq_len"]), int(active["feature_dim"]))
            if tuple(arr.shape) != expected:
                raise ValueError("输入序列形状不符合契约")
            raw = active["session"].run([active["output_name"]], {active["input_name"]: arr})
            elapsed = time.perf_counter() - attempt_started
            if self.metrics is not None:
                self.metrics.observe("model_inference_seconds", elapsed)
            timeout_s = max(1, int(config.get("timeout_ms", 50))) / 1000.0
            if elapsed > timeout_s:
                # 模型已经执行完，但超过软预算：丢弃结果并回退，避免慢模型拖累在线链路。
                self._mark_error()
                if self.metrics is not None:
                    self.metrics.inc("model_fallbacks_total")
                logger.warning("模型推理超过软超时预算（%.1fms > %dms），本次回退规则评分。", elapsed * 1000, timeout_s * 1000)
                return None
            score = self._postprocess(raw[0])
            with self._lock:
                self._last_error_at = None
            return score
        except Exception as exc:
            self._mark_error()
            if self.metrics is not None:
                self.metrics.inc("model_fallbacks_total")
            logger.warning("模型推理异常（%s），本次回退规则评分。", type(exc).__name__)
            return None

    def _mark_error(self) -> None:
        with self._lock:
            self._last_error_at = time.time()


class RiskScorer:
    """融合规则分与模型分，输出动作与可解释原因。"""

    def __init__(
        self,
        policy_manager: Any,
        rule_engine: RuleEngine,
        model_manager: ModelManager,
        metrics: Metrics | None = None,
    ) -> None:
        self.policy_manager = policy_manager
        self.rule_engine = rule_engine
        self.model_manager = model_manager
        self.metrics = metrics

    def reload_model(self) -> None:
        self.model_manager.load(self.policy_manager.current["model"])

    def evaluate(
        self,
        payload: RiskScoreInput,
        *,
        history: list[dict[str, Any]],
        counts: dict[str, int],
        effective_interval_ms: int | None,
        ua_hash: str,
        current_event: dict[str, Any],
        scene: str = "browse",
        shield: bool = False,
    ) -> ScoredDecision:
        policy = self.policy_manager.current
        rule_result: RuleResult = self.rule_engine.evaluate(
            payload,
            history=history,
            counts=counts,
            effective_interval_ms=effective_interval_ms,
            ua_hash=ua_hash,
            scene=scene,
            shield=shield,
        )

        model_cfg = policy["model"]
        model_score: float | None = None
        model_version = _FALLBACK_MODEL_VERSION
        if model_cfg.get("enabled"):
            status = self.model_manager.status()
            if status.get("loaded") and status.get("mode") == "model":
                sequence = build_model_sequence(
                    history,
                    current_event,
                    seq_len=int(model_cfg["seq_len"]),
                    feature_dim=int(model_cfg["feature_dim"]),
                )
                model_score = self.model_manager.predict(sequence)
                if model_score is not None:
                    model_version = str(status.get("version") or _FALLBACK_MODEL_VERSION)

        if model_score is not None:
            model_weight = float(model_cfg.get("weight", 0.0))
            final_score = rule_result.rule_score * (1.0 - model_weight) + model_score * model_weight
        else:
            final_score = rule_result.rule_score
        final_score = round(max(0.0, min(1.0, final_score)), 4)

        thresholds = policy["thresholds"]
        if shield:
            thresholds = SHIELD_THRESHOLDS
        if final_score >= float(thresholds["block"]):
            action = "block"
        elif final_score >= float(thresholds["throttle"]):
            action = "throttle"
        elif final_score >= float(thresholds["challenge"]):
            action = "challenge"
        else:
            action = "allow"

        reasons = list(rule_result.reasons)
        reason_threshold = float(model_cfg.get("reason_threshold", 0.75))
        if shield:
            reason_threshold = min(reason_threshold, SHIELD_MODEL_REASON_THRESHOLD)
        if model_score is not None and model_score >= reason_threshold:
            if "model_anomaly" not in reasons:
                reasons.append("model_anomaly")
        if shield:
            attack_names = {"dos_flood", "cc_attack", "nping_attack"}
            suspicious = bool(rule_result.reasons)
            if not suspicious:
                suspicious = any(
                    (float(v) >= SHIELD_SUSPICION_SIGNAL if k in attack_names else float(v) >= 0.6)
                    for k, v in (rule_result.signals or {}).items()
                )
            if model_score is not None and model_score >= SHIELD_MODEL_SUSPICION:
                suspicious = True
            if suspicious:
                action = "block"
                if "shield_mode" not in reasons:
                    reasons.append("shield_mode")

        ttl_seconds = int(policy["action_ttl_seconds"].get(action, 0))
        rule_version = str(policy["version"])
        return ScoredDecision(
            score=final_score,
            action=action,
            reasons=reasons,
            ttl_seconds=ttl_seconds,
            rule_score=round(rule_result.rule_score, 4),
            model_score=None if model_score is None else round(model_score, 4),
            model_used=model_score is not None,
            rule_version=rule_version,
            policy_version=rule_version,
            model_version=model_version,
            signals=rule_result.signals,
            reason_contributions=rule_result.reason_contributions,
        )
