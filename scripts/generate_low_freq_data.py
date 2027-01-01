#!/usr/bin/env python3
"""Generate synthetic normal / low-frequency attack sequences for the attention model.

The features follow the online contract in app/features.py exactly (8 dims, 10 steps):
  0 interval_pressure   = clamp(1 - interval_ms / 1000)
  1 mouse_absence       = mouse_points < 5
  2 speed_anomaly       = clamp(|avg_speed - 0.8| / 8) when mouse present, else 0
  3 interaction_missing = clicks == 0 and scrolls == 0
  4 is_api              = path is an API path
  5 fp_changed          = fingerprint differs from previous step
  6 failure             = status >= 400
  7 automation          = automation UA / webdriver / headless

Low-frequency attacks deliberately use long intervals (>= 1.8s) and sparse anomalies:
a slow crawler / slow credential-stuffing / probing session may look almost human on any
single request, but across 10 steps it shows persistent non-interaction, API probing and
clustered fingerprint/failure/automation anomalies. Attention over the sequence can learn
that temporal pattern, unlike per-request thresholds or short-window frequency rules.

These samples are SYNTHETIC and only for bootstrapping / regression testing. Replace or
augment with anonymized, reviewed real samples before relying on the model in production.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any, Iterable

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
SEQ_LEN = 10
FEATURE_DIM = len(FEATURE_NAMES)


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def feature_row(
    *,
    interval_ms: float,
    mouse_points: int,
    avg_speed: float,
    clicks: int,
    scrolls: int,
    is_api: bool,
    fp_changed: bool,
    failure: bool,
    automation: bool,
) -> list[float]:
    """Build one feature row using the same formulas as app/features.py."""
    return [
        _clamp(1.0 - float(interval_ms) / 1000.0),
        1.0 if mouse_points < 5 else 0.0,
        _clamp(abs(float(avg_speed) - 0.8) / 8.0) if mouse_points > 0 else 0.0,
        1.0 if (clicks == 0 and scrolls == 0) else 0.0,
        1.0 if is_api else 0.0,
        1.0 if fp_changed else 0.0,
        1.0 if failure else 0.0,
        1.0 if automation else 0.0,
    ]


def row_from_event(event: dict[str, Any], prev: dict[str, Any] | None) -> list[float]:
    """Convert a session-history event dict (see app/features.py::build_event) to features."""
    interval = event.get("interval_ms")
    return feature_row(
        interval_ms=float(interval) if interval is not None else 0.0,
        mouse_points=int(event.get("mouse_points") or 0),
        avg_speed=float(event.get("avg_speed") or 0.0),
        clicks=int(event.get("click_count") or 0),
        scrolls=int(event.get("scroll_events") or 0),
        is_api=bool(event.get("is_api", str(event.get("path") or "").startswith("/api"))),
        fp_changed=bool(prev is not None and event.get("fp") != prev.get("fp")),
        failure=bool(isinstance(event.get("status"), int) and event["status"] >= 400),
        automation=bool(event.get("auto")),
    )


def sequence_from_events(events: Iterable[dict[str, Any]], seq_len: int = SEQ_LEN) -> list[list[float]]:
    """Build a fixed-length (left-padded) sequence from ordered event dicts."""
    rows: list[list[float]] = []
    prev: dict[str, Any] | None = None
    for event in events:
        rows.append(row_from_event(event, prev))
        prev = event
    pad = [0.0] * FEATURE_DIM
    while len(rows) < seq_len:
        rows.insert(0, list(pad))
    return rows[-seq_len:]


def _normal_browser(rng: random.Random) -> list[list[float]]:
    """Ordinary human browsing session: interaction present, mostly HTML, low failure."""
    rows: list[list[float]] = []
    for i in range(SEQ_LEN):
        interval = rng.uniform(650, 7000)
        mouse = rng.randint(12, 240)
        speed = rng.uniform(0.35, 1.7)
        clicks = rng.choices([0, 1, 2, 3, 4], weights=[25, 30, 22, 15, 8])[0]
        scrolls = rng.choices([0, 1, 2, 3, 5], weights=[25, 30, 20, 15, 10])[0]
        if i == 0 and rng.random() < 0.5:
            clicks = 0
            scrolls = 0
        is_api = rng.random() < 0.15
        if is_api:
            mouse = rng.randint(0, 30)
        rows.append(
            feature_row(
                interval_ms=interval,
                mouse_points=mouse,
                avg_speed=speed,
                clicks=clicks,
                scrolls=scrolls,
                is_api=is_api,
                fp_changed=rng.random() < 0.01,
                failure=rng.random() < 0.03,
                automation=False,
            )
        )
    return rows


def _normal_api_client(rng: random.Random) -> list[list[float]]:
    """Legitimate API integration / monitoring: no mouse, steady interval, low anomalies.

    This is an important hard negative: interaction is missing and is_api is high, so the
    model must not simply equate 'no mouse + API' with an attack.
    """
    rows: list[list[float]] = []
    base_interval = rng.uniform(500, 5000)
    for _ in range(SEQ_LEN):
        interval = max(120.0, base_interval * rng.uniform(0.7, 1.4))
        rows.append(
            feature_row(
                interval_ms=interval,
                mouse_points=0,
                avg_speed=0.0,
                clicks=0,
                scrolls=0,
                is_api=True,
                fp_changed=rng.random() < 0.005,
                failure=rng.random() < 0.02,
                automation=False,
            )
        )
    return rows


def _low_freq_attack(rng: random.Random) -> list[list[float]]:
    """Slow crawler / slow credential-stuffing / probing session.

    Long intervals (low interval_pressure), no real interaction, API-heavy, and a
    *clustered* tail of fingerprint changes / failures / automation flags that spans
    multiple steps. A per-request rule sees weak evidence; attention over the sequence
    sees the temporal concentration.
    """
    rows: list[list[float]] = []
    stealth = rng.random() < 0.35  # harder, lower-anomaly subset
    automation_ratio = rng.uniform(0.15, 0.45) if stealth else rng.uniform(0.3, 0.65)
    failure_tail = rng.uniform(0.35, 0.7) if not stealth else rng.uniform(0.2, 0.4)
    fp_tail = rng.uniform(0.35, 0.65) if not stealth else rng.uniform(0.2, 0.45)
    tail_start = rng.choice([6, 7, 8])
    base_interval = rng.uniform(1800, 9000)
    for i in range(SEQ_LEN):
        interval = max(1700.0, base_interval * rng.uniform(0.65, 2.4))
        in_tail = i >= tail_start
        automation = rng.random() < (automation_ratio + (0.2 if in_tail else 0.0))
        failure = rng.random() < (failure_tail if in_tail else rng.uniform(0.02, 0.08))
        fp_changed = rng.random() < (fp_tail if in_tail else rng.uniform(0.01, 0.05))
        # Slow bots occasionally emit a few low-quality mouse points, still < 5 -> absence.
        mouse = rng.choice([0, 0, 0, 1, 2, 3])
        is_api = rng.random() < 0.88
        rows.append(
            feature_row(
                interval_ms=interval,
                mouse_points=mouse,
                avg_speed=rng.uniform(0.2, 1.8),
                clicks=0,
                scrolls=0,
                is_api=is_api,
                fp_changed=fp_changed,
                failure=failure,
                automation=automation,
            )
        )
    return rows


def generate_dataset(
    n: int = 6000,
    *,
    seed: int = 42,
    attack_ratio: float = 0.42,
) -> list[dict[str, Any]]:
    """Return deterministic shuffled rows: {"seq": 10x8, "label": 0/1, "kind": str}."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []
    n_attack = int(round(n * attack_ratio))
    n_normal = n - n_attack
    for i in range(n_normal):
        if rng.random() < 0.38:
            seq = _normal_api_client(rng)
            kind = "normal_api"
        else:
            seq = _normal_browser(rng)
            kind = "normal_browser"
        rows.append({"seq": seq, "label": 0, "kind": kind})
    for _ in range(n_attack):
        rows.append({"seq": _low_freq_attack(rng), "label": 1, "kind": "low_freq_attack"})
    rng.shuffle(rows)
    return rows


def write_jsonl(rows: Iterable[dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> int:
    p = argparse.ArgumentParser(description="Generate synthetic low-frequency attack sequences")
    p.add_argument("--out", default="data/low_freq_samples.jsonl")
    p.add_argument("--n", type=int, default=6000)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--attack-ratio", type=float, default=0.42)
    args = p.parse_args()
    rows = generate_dataset(args.n, seed=args.seed, attack_ratio=args.attack_ratio)
    write_jsonl(rows, Path(args.out))
    attacks = sum(1 for r in rows if r["label"] == 1)
    print(f"wrote {len(rows)} rows ({attacks} attack / {len(rows)-attacks} normal) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
