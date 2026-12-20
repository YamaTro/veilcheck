#!/usr/bin/env python3
"""
VeilCheck Holdout Evaluation Script (Session 2 / T-08).

Evaluates 3 methods on the strictly held-out evaluation split (192 samples:
96 malicious [36 regular + 60 zero-shot adversarial] + 96 benign [80 hard negatives]):
  1. Keyword Baseline   — raw-text dictionary matching only (threshold tuned on Train ONLY)
  2. Deterministic Only — Layer 1 forensic heuristics only (no ML / no Bayesian chain)
  3. VeilCheck Hybrid   — Layer 1 + Layer 2A (ONNX Runtime verified against R3 JSON weights)
                          + Layer 3 (Attack Chain interaction log-odds, L2B=0 in Session 2 CPU eval)

Runs fail-closed anti-leakage assertions before evaluating.
Outputs metrics to data/metrics.json.
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from sklearn.metrics import f1_score, precision_score, recall_score

# Reuse anti-leakage assertions and chain math from train.py
sys.path.insert(0, str(Path(__file__).resolve().parent))
from train import (  # noqa: E402
    HOLDOUT_ONLY_BRANDS,
    assert_no_data_leakage,
    compute_attack_chain_logit_from_vector,
    load_jsonl,
    sigmoid,
)


def parse_keywords_from_ts(keywords_ts_path: Path) -> list[str]:
    """Extracts the 4-group EN/JA keyword dictionary directly from src/data/keywords.ts."""
    src = keywords_ts_path.read_text(encoding="utf-8")
    start = src.index("export const KEYWORD_GROUPS")
    end = src.index("export const NEGATION_CONTEXT_PATTERNS")
    block = src[start:end]
    terms = re.findall(r"'([^']+)'", block)
    # Deduplicate preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for t in terms:
        tl = t.lower()
        if tl not in seen:
            seen.add(tl)
            unique.append(t)
    assert len(unique) >= 80, f"Unexpectedly few keywords parsed: {len(unique)}"
    return unique


def count_raw_keyword_hits(text: str, keywords: list[str]) -> int:
    """Naive raw-text keyword matching: NO Unicode normalization, NO de-obfuscation, NO negation suppression, NO QR/OCR decoding."""
    if not text:
        return 0
    low = text.lower()
    hits = 0
    for kw in keywords:
        kl = kw.lower()
        if all(ord(c) < 128 for c in kl):
            if re.search(rf"(?<![a-z0-9]){re.escape(kl)}(?![a-z0-9])", low):
                hits += 1
        else:
            if kl in low:
                hits += 1
    return hits


def tune_keyword_baseline_threshold_on_train(
    train_records: list[dict[str, Any]],
    keywords: list[str],
) -> tuple[int, dict[str, float]]:
    """Selects keyword hit-count cutoff strictly on Train split (no Holdout peeking)."""
    y_train = np.array([int(r["label"]) for r in train_records])
    raw_counts = np.array([count_raw_keyword_hits(r.get("text", ""), keywords) for r in train_records])

    best_k = 1
    best_f1 = -1.0
    for k in (1, 2, 3, 4):
        preds = (raw_counts >= k).astype(int)
        f1 = float(f1_score(y_train, preds, zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_k = k

    preds = (raw_counts >= best_k).astype(int)
    fpr = float(np.sum((preds == 1) & (y_train == 0)) / np.sum(y_train == 0))
    return best_k, {
        "train_threshold_hits": best_k,
        "train_f1": round(best_f1, 4),
        "train_fpr": round(fpr, 4),
    }


def deterministic_only_score(vec: np.ndarray, fi: dict[str, int]) -> float:
    """
    Layer 1 Deterministic-Only heuristic score in [0, 100] (no ML model, no Bayesian chain).
    Uses de-obfuscated signal counts, URL forensics, and QR forensics directly.
    """
    def g(name: str) -> float:
        return float(vec[fi[name]])

    score = 0.0
    score += 28.0 * g("max_url_risk")
    score += 22.0 * g("qr_url_risk")
    score += 18.0 * g("has_brand_impersonation")
    score += 12.0 * min(2.0, g("homoglyph_count") + g("zero_width_count") + g("bidi_control_count") + g("obfuscation_count"))
    score += 11.0 * min(3.0, g("urgency_hits"))
    score += 11.0 * min(3.0, g("excessive_reward_hits"))
    score += 13.0 * min(3.0, g("external_app_hits"))
    score += 15.0 * min(3.0, g("personal_info_hits"))
    score -= 12.0 * min(2.0, g("negation_context_count"))
    return float(max(0.0, min(100.0, score)))


def logit_from_prob(p: float) -> float:
    eps = 1e-6
    pc = max(eps, min(1.0 - eps, float(p)))
    return math.log(pc / (1.0 - pc))


def evaluate_predictions(
    records: list[dict[str, Any]],
    preds: np.ndarray,
    scores: np.ndarray | None = None,
) -> dict[str, Any]:
    y_true = np.array([int(r["label"]) for r in records])
    prec = float(precision_score(y_true, preds, zero_division=0))
    rec = float(recall_score(y_true, preds, zero_division=0))
    f1 = float(f1_score(y_true, preds, zero_division=0))

    ben_mask = y_true == 0
    mal_mask = y_true == 1
    fp = int(np.sum((preds == 1) & ben_mask))
    tn = int(np.sum((preds == 0) & ben_mask))
    tp = int(np.sum((preds == 1) & mal_mask))
    fn = int(np.sum((preds == 0) & mal_mask))
    fpr = float(fp / max(1, int(np.sum(ben_mask))))

    hard_neg_mask = np.array([bool(r.get("hard_negative")) for r in records])
    hard_neg_fpr = float(
        np.sum((preds == 1) & hard_neg_mask) / max(1, int(np.sum(hard_neg_mask)))
    )

    # Regular malicious recall
    reg_mal_mask = np.array([int(r["label"]) == 1 and not bool(r.get("adversarial")) for r in records])
    reg_mal_recall = float(
        np.sum((preds == 1) & reg_mal_mask) / max(1, int(np.sum(reg_mal_mask)))
    )

    # Adversarial recall overall & by type
    adv_mask = np.array([bool(r.get("adversarial")) for r in records])
    adv_recall = float(np.sum((preds == 1) & adv_mask) / max(1, int(np.sum(adv_mask))))

    adv_by_type: dict[str, dict[str, Any]] = {}
    for adv_type in [
        "homoglyph",
        "zero_width_bidi",
        "leetspeak_mask",
        "paraphrase_no_kw",
        "url_evasion",
        "image_qr_ocr",
    ]:
        t_mask = np.array([r.get("adversarial_type") == adv_type for r in records])
        n_t = int(np.sum(t_mask))
        det_t = int(np.sum((preds == 1) & t_mask))
        adv_by_type[adv_type] = {
            "detected": det_t,
            "total": n_t,
            "recall": round(det_t / max(1, n_t), 4),
        }

    # Holdout-only unseen brands recall
    ho_brand_mask = np.array(
        [int(r["label"]) == 1 and r.get("brand_id") in HOLDOUT_ONLY_BRANDS for r in records]
    )
    ho_brand_recall = float(
        np.sum((preds == 1) & ho_brand_mask) / max(1, int(np.sum(ho_brand_mask)))
    )

    out: dict[str, Any] = {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "benign_fpr": round(fpr, 4),
        "hard_negative_fpr": round(hard_neg_fpr, 4),
        "regular_malicious_recall": round(reg_mal_recall, 4),
        "adversarial_recall": round(adv_recall, 4),
        "holdout_only_brand_recall": round(ho_brand_recall, 4),
        "holdout_only_brand_count": int(np.sum(ho_brand_mask)),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "adversarial_by_type": adv_by_type,
    }
    if scores is not None:
        out["mean_score_malicious"] = round(float(np.mean(scores[mal_mask])), 2)
        out["mean_score_benign"] = round(float(np.mean(scores[ben_mask])), 2)
    return out


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    dataset_path = repo_root / "data" / "dataset.jsonl"
    features_path = repo_root / "data" / "features.jsonl"
    keywords_ts_path = repo_root / "src" / "data" / "keywords.ts"
    models_dir = repo_root / "public" / "models"
    metrics_path = repo_root / "data" / "metrics.json"

    dataset_rows = load_jsonl(dataset_path)
    feature_rows = load_jsonl(features_path)

    # Fail-closed anti-leakage assertions at top of evaluation
    train_records, holdout_records = assert_no_data_leakage(dataset_rows, feature_rows)
    feature_names: list[str] = list(holdout_records[0]["feature_names"])
    fi = {name: idx for idx, name in enumerate(feature_names)}

    weights = json.loads((models_dir / "l2a_weights.json").read_text(encoding="utf-8"))
    bootstrap = json.loads((models_dir / "l2a_bootstrap.json").read_text(encoding="utf-8"))
    onnx_path = models_dir / "l2a_model.onnx"
    assert onnx_path.exists(), f"Missing ONNX model: {onnx_path}"

    X_holdout = np.array([r["vector"] for r in holdout_records], dtype=np.float64)

    # 1. Keyword Baseline (threshold tuned on Train ONLY)
    keywords = parse_keywords_from_ts(keywords_ts_path)
    kw_thresh, kw_train_info = tune_keyword_baseline_threshold_on_train(train_records, keywords)
    t0 = time.perf_counter()
    kw_hits_ho = np.array([count_raw_keyword_hits(r.get("text", ""), keywords) for r in holdout_records])
    kw_preds = (kw_hits_ho >= kw_thresh).astype(int)
    kw_ms = (time.perf_counter() - t0) * 1000.0 / len(holdout_records)
    kw_metrics = evaluate_predictions(holdout_records, kw_preds)
    kw_metrics["avg_inference_ms"] = round(kw_ms, 4)
    kw_metrics["train_tuning"] = kw_train_info

    # 2. Deterministic Only (Layer 1 only, fixed threshold >= 70)
    t0 = time.perf_counter()
    det_scores = np.array([deterministic_only_score(X_holdout[i], fi) for i in range(len(holdout_records))])
    det_preds = (det_scores >= 70.0).astype(int)
    det_ms = (time.perf_counter() - t0) * 1000.0 / len(holdout_records)
    det_metrics = evaluate_predictions(holdout_records, det_preds, det_scores)
    det_metrics["avg_inference_ms"] = round(det_ms, 4)

    # 3. VeilCheck Hybrid (Layer 1 + Layer 2A ONNX + Layer 3 Chain, L2B = 0)
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    t0 = time.perf_counter()
    ort_probs = sess.run(None, {input_name: X_holdout.astype(np.float32)})[1][:, 1]

    platt_a = float(weights["platt_a"])
    platt_b = float(weights["platt_b"])
    logit_prior = float(weights["logit_prior"])
    logit_clip = float(weights.get("logit_clip", 8.0))
    chain_cfg = weights["chain_config"]
    high_thresh = float(weights["thresholds"]["high"])

    # Also verify pure-TS fallback (R3) parity on Holdout
    mean_arr = np.array(weights["scaler_mean"], dtype=np.float64)
    scale_arr = np.array(weights["scaler_scale"], dtype=np.float64)
    coef_arr = np.array(weights["coef"], dtype=np.float64)
    intercept_val = float(weights["intercept"])

    hybrid_scores = np.zeros(len(holdout_records), dtype=np.float64)
    ts_fallback_scores = np.zeros(len(holdout_records), dtype=np.float64)
    uncertainties = np.zeros(len(holdout_records), dtype=np.float64)

    boot_coefs = np.array([m["coef"] for m in bootstrap["models"]], dtype=np.float64)
    boot_intercepts = np.array([m["intercept"] for m in bootstrap["models"]], dtype=np.float64)

    for i in range(len(holdout_records)):
        vec = X_holdout[i]
        # ONNX path
        raw_logit_onnx = logit_from_prob(ort_probs[i])
        cal_l2a_onnx = float(np.clip(platt_a * raw_logit_onnx + platt_b, -logit_clip, logit_clip))
        chain_logit = compute_attack_chain_logit_from_vector(vec, fi, chain_cfg)
        tot_onnx = logit_prior + cal_l2a_onnx + chain_logit  # logit_L2B = 0
        hybrid_scores[i] = round(100.0 * float(sigmoid(tot_onnx)), 1)

        # Pure-TS fallback path (R3)
        raw_logit_ts = intercept_val + float(np.dot(coef_arr, (vec - mean_arr) / scale_arr))
        cal_l2a_ts = float(np.clip(platt_a * raw_logit_ts + platt_b, -logit_clip, logit_clip))
        tot_ts = logit_prior + cal_l2a_ts + chain_logit
        ts_fallback_scores[i] = round(100.0 * float(sigmoid(tot_ts)), 1)

        # Bootstrap uncertainty (1.96 * std + L2B unloaded penalty + short-text penalty)
        boot_raw = boot_coefs @ vec + boot_intercepts
        boot_cal = np.clip(platt_a * boot_raw + platt_b, -logit_clip, logit_clip)
        boot_sc = 100.0 * sigmoid(logit_prior + boot_cal + chain_logit)
        boot_std = float(np.std(boot_sc, ddof=1))
        text_len = len((holdout_records[i].get("text") or "") + (holdout_records[i].get("ocr_text") or ""))
        short_pen = max(0.0, 20 - text_len) * 0.35
        hw = max(1.5, 1.96 * boot_std) + 4.0 + short_pen
        uncertainties[i] = round(min(35.0, hw), 1)

    hybrid_ms = (time.perf_counter() - t0) * 1000.0 / len(holdout_records)
    max_onnx_vs_ts_score_diff = float(np.max(np.abs(hybrid_scores - ts_fallback_scores)))
    assert max_onnx_vs_ts_score_diff <= 0.2, (
        f"ONNX vs pure-TS fallback score divergence too high: {max_onnx_vs_ts_score_diff}"
    )

    hybrid_preds = (hybrid_scores >= high_thresh).astype(int)
    hybrid_metrics = evaluate_predictions(holdout_records, hybrid_preds, hybrid_scores)
    hybrid_metrics["avg_inference_ms"] = round(hybrid_ms, 4)
    hybrid_metrics["onnx_vs_ts_max_score_diff"] = round(max_onnx_vs_ts_score_diff, 4)
    hybrid_metrics["mean_uncertainty_half_width"] = round(float(np.mean(uncertainties)), 2)

    # Identify any false negatives or false positives on Holdout for transparent analysis
    fn_samples = [
        {
            "id": holdout_records[i]["id"],
            "category": holdout_records[i]["category"],
            "adversarial_type": holdout_records[i]["adversarial_type"],
            "score": float(hybrid_scores[i]),
        }
        for i in range(len(holdout_records))
        if int(holdout_records[i]["label"]) == 1 and hybrid_preds[i] == 0
    ]
    fp_samples = [
        {
            "id": holdout_records[i]["id"],
            "category": holdout_records[i]["category"],
            "score": float(hybrid_scores[i]),
        }
        for i in range(len(holdout_records))
        if int(holdout_records[i]["label"]) == 0 and hybrid_preds[i] == 1
    ]

    # Gate checks
    f1_gain = round(hybrid_metrics["f1"] - kw_metrics["f1"], 4)
    gates = {
        "hybrid_beats_baseline_f1_by_0_15": {
            "target": ">= 0.15",
            "actual": f1_gain,
            "passed": f1_gain >= 0.15,
        },
        "adversarial_recall_ge_0_80": {
            "target": ">= 0.80",
            "actual": hybrid_metrics["adversarial_recall"],
            "passed": hybrid_metrics["adversarial_recall"] >= 0.80,
        },
        "benign_fpr_le_0_05": {
            "target": "<= 0.05",
            "actual": hybrid_metrics["benign_fpr"],
            "passed": hybrid_metrics["benign_fpr"] <= 0.05,
        },
    }
    all_gates_passed = all(g["passed"] for g in gates.values())

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "schema_version": weights["schema_version"],
        "leak_assertions_passed": True,
        "dataset": {
            "total": len(dataset_rows),
            "train": len(train_records),
            "holdout": len(holdout_records),
            "holdout_malicious": int(sum(1 for r in holdout_records if int(r["label"]) == 1)),
            "holdout_benign": int(sum(1 for r in holdout_records if int(r["label"]) == 0)),
            "holdout_hard_negatives": int(sum(1 for r in holdout_records if r.get("hard_negative"))),
            "holdout_adversarial": int(sum(1 for r in holdout_records if r.get("adversarial"))),
        },
        "methods": {
            "keyword_baseline": kw_metrics,
            "deterministic_only": det_metrics,
            "veilcheck_hybrid_l1_l2a_l3": hybrid_metrics,
        },
        "gates": gates,
        "all_gates_passed": all_gates_passed,
        "hybrid_error_analysis": {
            "false_negatives": fn_samples,
            "false_positives": fp_samples,
        },
    }

    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Pretty console summary
    print("\n=== VeilCheck Holdout Evaluation (192 samples, Leak Assertions PASSED) ===")
    print(f"{'Method':<30} {'Prec':>7} {'Rec':>7} {'F1':>7} {'AdvRec':>7} {'FPR':>7}")
    print("-" * 70)
    for label, m in [
        ("Keyword Baseline", kw_metrics),
        ("Deterministic Only (L1)", det_metrics),
        ("VeilCheck Hybrid (L1+2A+3)", hybrid_metrics),
    ]:
        print(
            f"{label:<30} {m['precision']:>7.4f} {m['recall']:>7.4f} "
            f"{m['f1']:>7.4f} {m['adversarial_recall']:>7.4f} {m['benign_fpr']:>7.4f}"
        )
    print("-" * 70)
    print(f"F1 gain vs Keyword Baseline : +{f1_gain:.4f} (gate >= +0.15) -> {'PASS' if gates['hybrid_beats_baseline_f1_by_0_15']['passed'] else 'FAIL'}")
    print(f"Adversarial Recall (60)     : {hybrid_metrics['adversarial_recall']:.4f} (gate >= 0.80) -> {'PASS' if gates['adversarial_recall_ge_0_80']['passed'] else 'FAIL'}")
    print(f"Benign FPR (96)             : {hybrid_metrics['benign_fpr']:.4f} (gate <= 0.05) -> {'PASS' if gates['benign_fpr_le_0_05']['passed'] else 'FAIL'}")
    print(f"Holdout-only Brand Recall   : {hybrid_metrics['holdout_only_brand_recall']:.4f} ({hybrid_metrics['holdout_only_brand_count']} samples)")
    print(f"ONNX vs Pure-TS max diff    : {max_onnx_vs_ts_score_diff:.4f} pts")
    print("\nAdversarial Recall Breakdown (VeilCheck Hybrid vs Keyword Baseline):")
    for adv_type in [
        "homoglyph",
        "zero_width_bidi",
        "leetspeak_mask",
        "paraphrase_no_kw",
        "url_evasion",
        "image_qr_ocr",
    ]:
        hm = hybrid_metrics["adversarial_by_type"][adv_type]
        km = kw_metrics["adversarial_by_type"][adv_type]
        print(
            f"  {adv_type:<18}: Hybrid {hm['detected']:>2}/{hm['total']} ({hm['recall']:.2f})  |  "
            f"Baseline {km['detected']:>2}/{km['total']} ({km['recall']:.2f})"
        )
    print(f"\nSaved metrics to {metrics_path}")

    if not all_gates_passed:
        print("\n[WARN] One or more quality gates did NOT pass.")
        sys.exit(2)


if __name__ == "__main__":
    main()
