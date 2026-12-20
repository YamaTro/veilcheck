#!/usr/bin/env python3
"""
VeilCheck Layer 2A CPU Training Pipeline (Session 2 / T-08).

Reads single-source numerical feature matrices extracted by `scripts/extract-features.ts`
from `src/core/features.ts` (zero Python feature re-implementation — R1 compliance).

Strict anti-leakage protocol:
- Verifies template_family disjointness between Train and Holdout
- Verifies zero adversarial samples in Train
- Verifies zero holdoutOnly brand malicious samples in Train
- Verifies zero duplicate text hashes across Train/Holdout
- Performs ALL hyperparameter selection (5-fold StratifiedGroupKFold on template_family),
  Platt calibration (on out-of-fold logits), prior/chain calibration, and 20-model
  cluster bootstrap EXCLUSIVELY on the Train split (288 samples). Holdout is NEVER touched
  for fitting, scaling, calibrating, or selecting hyperparameters.

Outputs (written to public/models/):
- l2a_model.onnx      : StandardScaler + LogisticRegression ONNX model (verified via onnxruntime)
- l2a_weights.json    : Pure-TS R3 fallback weights + scaler + Platt + prior + chain config
- l2a_bootstrap.json  : 20 cluster-bootstrap Logistic Regression models (raw-space folded coefs)
- l2a_metadata.json   : Feature schema, calibration parameters, Train CV summary, artifact sizes
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=UserWarning)

import numpy as np
import onnxruntime as ort
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, log_loss, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

SEED = 20261221
N_BOOTSTRAP = 20
HOLDOUT_ONLY_BRANDS = {"dhl", "netflix", "rakuten", "fedex"}
HOLDOUT_BRAND_RE = re.compile(
    r"\b(?:dhl|netflix|rakuten|fedex)\b|フェデックス|ネットフリックス|楽天",
    re.IGNORECASE,
)
EXPECTED_SCHEMA_VERSION = "1.0.0"
EXPECTED_FEATURE_COUNT = 34

# Default Layer 3 Attack Chain interaction config (bounded, anti-double-counting per R2)
CHAIN_CONFIG: dict[str, Any] = {
    "stage_threshold": 0.45,
    "two_stage_weight": 0.65,
    "three_stage_weight": 1.15,
    "four_stage_weight": 1.65,
    "ordered_transition_bonus": 0.22,
    "max_chain_logit": 2.2,
}


def sigmoid(x: np.ndarray | float) -> np.ndarray | float:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -30.0, 30.0)))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def assert_no_data_leakage(
    dataset_rows: list[dict[str, Any]],
    feature_rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Fail-closed anti-leakage assertions executed before any training."""
    assert len(dataset_rows) == len(feature_rows), (
        f"Row count mismatch: dataset={len(dataset_rows)} vs features={len(feature_rows)}"
    )
    dataset_by_id = {r["id"]: r for r in dataset_rows}
    assert len(dataset_by_id) == len(dataset_rows), "Duplicate IDs found in dataset.jsonl"

    train_records: list[dict[str, Any]] = []
    holdout_records: list[dict[str, Any]] = []

    for frow in feature_rows:
        rid = frow["id"]
        assert rid in dataset_by_id, f"Feature row ID '{rid}' missing from dataset.jsonl"
        drow = dataset_by_id[rid]
        assert frow["schema_version"] == EXPECTED_SCHEMA_VERSION, (
            f"Unexpected schema_version '{frow['schema_version']}' for {rid}"
        )
        vec = frow["vector"]
        assert len(vec) == EXPECTED_FEATURE_COUNT, (
            f"Expected {EXPECTED_FEATURE_COUNT} features, got {len(vec)} for {rid}"
        )
        assert all(math.isfinite(float(v)) for v in vec), f"Non-finite feature value in {rid}"

        merged = {
            **drow,
            "vector": [float(v) for v in vec],
            "feature_names": frow["feature_names"],
            "schema_version": frow["schema_version"],
        }
        if merged["split"] == "train":
            train_records.append(merged)
        elif merged["split"] == "holdout":
            holdout_records.append(merged)
        else:
            raise AssertionError(f"Unknown split '{merged['split']}' for {rid}")

    # 1. Template-family disjointness
    train_families = {r["template_family"] for r in train_records}
    holdout_families = {r["template_family"] for r in holdout_records}
    overlap = train_families & holdout_families
    assert len(overlap) == 0, f"LEAK DETECTED: template_family overlap: {sorted(overlap)}"

    # 2. Zero adversarial samples in Train
    train_adv = [
        r["id"]
        for r in train_records
        if r.get("adversarial") or r.get("adversarial_type") is not None
    ]
    assert len(train_adv) == 0, f"LEAK DETECTED: adversarial samples in train: {train_adv[:5]}"

    # 3. Zero holdoutOnly brand malicious samples in Train
    for r in train_records:
        if r.get("brand_id") in HOLDOUT_ONLY_BRANDS:
            raise AssertionError(
                f"LEAK DETECTED: holdoutOnly brand '{r['brand_id']}' in train ({r['id']})"
            )
        if int(r["label"]) == 1:
            blob = f"{r.get('text', '')} {r.get('qr_payload') or ''} {r.get('ocr_text') or ''}"
            if HOLDOUT_BRAND_RE.search(blob):
                raise AssertionError(
                    f"LEAK DETECTED: holdoutOnly brand string in train malicious sample {r['id']}"
                )

    # 4. Zero duplicate text hashes between Train and Holdout
    def rec_hash(r: dict[str, Any]) -> str:
        raw = f"{r.get('text', '')}||{r.get('qr_payload') or ''}||{r.get('ocr_text') or ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    train_hashes = {rec_hash(r) for r in train_records}
    holdout_hashes = {rec_hash(r) for r in holdout_records}
    hash_overlap = train_hashes & holdout_hashes
    assert len(hash_overlap) == 0, f"LEAK DETECTED: {len(hash_overlap)} duplicate text hashes"

    return train_records, holdout_records


def compute_attack_chain_logit_from_vector(
    vec: np.ndarray,
    feature_index: dict[str, int],
    cfg: dict[str, Any],
) -> float:
    """
    Mirrors src/core/scoring.ts evaluateAttackChain() deterministically from Layer 1
    structural features (with Layer 2B = 0) so Train CV calibration matches Layer 3 exactly.
    """
    def g(name: str) -> float:
        return float(vec[feature_index[name]])

    urgency = g("urgency_hits")
    reward = g("excessive_reward_hits")
    ext_app = g("external_app_hits")
    pii = g("personal_info_hits")
    active_groups = g("active_signal_groups")
    negation = g("negation_context_count")
    max_url_risk = g("max_url_risk")
    shortener_ratio = g("shortener_ratio")
    has_qr = g("has_qr")
    qr_url_risk = g("qr_url_risk")
    has_brand_imp = g("has_brand_impersonation")
    evasion = (
        g("homoglyph_count")
        + g("zero_width_count")
        + g("bidi_control_count")
        + g("obfuscation_count")
    )
    phone_count = g("phone_count")
    account_pat = g("account_pattern_count")
    currency_amt = g("currency_amount_count")

    # Guard: purely defensive/negated notice with zero risky URLs and zero active signal groups
    if negation > 0 and max_url_risk < 0.2 and active_groups == 0 and evasion == 0:
        return 0.0

    # Stage confidences in [0, 1]
    lure_raw = (
        0.55 * min(1.0, reward)
        + 0.20 * min(1.0, max(0.0, reward - 1.0))
        + (0.35 if (currency_amt > 0 and (max_url_risk >= 0.25 or ext_app > 0 or has_qr > 0)) else 0.0)
        + (0.25 if (has_qr > 0 and qr_url_risk >= 0.25) else 0.0)
    )
    lure_conf = min(1.0, lure_raw)

    iso_raw = (
        0.60 * min(1.0, ext_app)
        + (0.50 if max_url_risk >= 0.25 else 0.0)
        + (0.45 if (has_qr > 0 and qr_url_risk >= 0.25) else 0.0)
        + (0.35 if shortener_ratio > 0 else 0.0)
        + (0.35 if (phone_count > 0 and (urgency > 0 or pii > 0)) else 0.0)
        + (0.30 if (account_pat > 0 and (urgency > 0 or reward > 0 or ext_app > 0)) else 0.0)
    )
    iso_conf = min(1.0, iso_raw)

    press_raw = (
        0.55 * min(1.0, urgency)
        + 0.20 * min(1.0, max(0.0, urgency - 1.0))
        + (0.40 if has_brand_imp > 0 else 0.0)
        + (0.35 if evasion > 0 else 0.0)
    )
    press_conf = min(1.0, press_raw)

    harv_raw = (
        0.65 * min(1.0, pii)
        + 0.20 * min(1.0, max(0.0, pii - 1.0))
        + (0.30 if (currency_amt > 0 and (urgency > 0 or max_url_risk >= 0.25 or ext_app > 0)) else 0.0)
        + (0.25 if (account_pat > 0 and (pii > 0 or ext_app > 0 or urgency > 0)) else 0.0)
    )
    harv_conf = min(1.0, harv_raw)

    thresh = float(cfg["stage_threshold"])
    confs = [lure_conf, iso_conf, press_conf, harv_conf]
    actives = [c >= thresh for c in confs]
    active_count = sum(1 for a in actives if a)

    # Anti-double-counting (R2): single isolated stage adds ZERO interaction bonus
    if active_count < 2:
        return 0.0

    mean_active_conf = sum(c for c, a in zip(confs, actives) if a) / active_count
    ordered_transitions = sum(1 for i in range(3) if actives[i] and actives[i + 1])

    if active_count == 2:
        base_w = float(cfg["two_stage_weight"])
    elif active_count == 3:
        base_w = float(cfg["three_stage_weight"])
    else:
        base_w = float(cfg["four_stage_weight"])

    bonus = base_w * mean_active_conf + float(cfg["ordered_transition_bonus"]) * ordered_transitions
    return float(min(float(cfg["max_chain_logit"]), max(0.0, bonus)))


def fold_pipeline_to_raw_space(pipe: Pipeline) -> tuple[np.ndarray, float]:
    """Algebraically folds StandardScaler + LogisticRegression into raw feature weights."""
    scaler: StandardScaler = pipe.named_steps["scaler"]
    clf: LogisticRegression = pipe.named_steps["clf"]
    scale = np.where(scaler.scale_ == 0.0, 1.0, scaler.scale_)
    coef_std = clf.coef_[0]
    intercept_std = float(clf.intercept_[0])
    w_raw = coef_std / scale
    b_raw = intercept_std - float(np.dot(coef_std, scaler.mean_ / scale))
    return w_raw, b_raw


def main() -> None:
    t_start = time.perf_counter()
    repo_root = Path(__file__).resolve().parent.parent
    dataset_path = repo_root / "data" / "dataset.jsonl"
    features_path = repo_root / "data" / "features.jsonl"
    models_dir = repo_root / "public" / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    dataset_rows = load_jsonl(dataset_path)
    feature_rows = load_jsonl(features_path)

    # Fail-closed anti-leakage assertions
    train_records, holdout_records = assert_no_data_leakage(dataset_rows, feature_rows)
    feature_names: list[str] = list(train_records[0]["feature_names"])
    feature_index = {name: i for i, name in enumerate(feature_names)}

    X_train = np.array([r["vector"] for r in train_records], dtype=np.float64)
    y_train = np.array([int(r["label"]) for r in train_records], dtype=np.int64)
    groups_train = np.array([r["template_family"] for r in train_records])

    print(
        f"[train] Leak assertions PASSED. Train={len(train_records)} "
        f"(mal={int(y_train.sum())}, ben={int((y_train == 0).sum())}), "
        f"Holdout={len(holdout_records)} (untouched during training)."
    )

    # 1. Select L2 regularization C via 5-fold StratifiedGroupKFold on Train ONLY
    cv = StratifiedGroupKFold(n_splits=5)
    c_grid = [0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0]
    best_c = 0.25
    best_score = -1.0
    best_oof_logits = np.zeros(len(y_train), dtype=np.float64)
    cv_grid_summary: list[dict[str, float]] = []

    for c_val in c_grid:
        oof_logits = np.zeros(len(y_train), dtype=np.float64)
        for tr_idx, va_idx in cv.split(X_train, y_train, groups_train):
            pipe = Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(C=c_val, max_iter=1000, random_state=SEED)),
            ])
            pipe.fit(X_train[tr_idx], y_train[tr_idx])
            oof_logits[va_idx] = pipe.decision_function(X_train[va_idx])

        oof_probs = sigmoid(oof_logits)
        ll = float(log_loss(y_train, oof_probs))
        auc = float(roc_auc_score(y_train, oof_probs))
        preds_05 = (oof_probs >= 0.5).astype(int)
        f1 = float(f1_score(y_train, preds_05))
        fpr = float(np.sum((preds_05 == 1) & (y_train == 0)) / np.sum(y_train == 0))
        # Prefer strong F1 + low log-loss + mild regularization to avoid logit saturation
        composite = f1 - 0.15 * ll - 0.25 * max(0.0, fpr - 0.03)
        cv_grid_summary.append({
            "C": c_val,
            "oof_f1_at_05": round(f1, 4),
            "oof_fpr_at_05": round(fpr, 4),
            "oof_logloss": round(ll, 4),
            "oof_auc": round(auc, 4),
        })
        if composite > best_score:
            best_score = composite
            best_c = c_val
            best_oof_logits = oof_logits.copy()

    # 2. Fit regularized Platt calibration on Train OOF logits ONLY
    # Regularized LogisticRegression prevents slope blow-up when classes are well-separated,
    # preserving smooth, calibrated logits for Layer 3 integration.
    platt_clf = LogisticRegression(C=1.0, max_iter=1000, random_state=SEED)
    platt_clf.fit(best_oof_logits.reshape(-1, 1), y_train)
    platt_a = float(np.clip(platt_clf.coef_[0][0], 0.35, 1.5))
    platt_b = float(np.clip(platt_clf.intercept_[0], -2.0, 2.0))

    # Compute Train OOF calibrated L2A logits and Layer 3 chain logits (L2B = 0)
    oof_l2a_cal = np.clip(platt_a * best_oof_logits + platt_b, -8.0, 8.0)
    oof_chain = np.array(
        [compute_attack_chain_logit_from_vector(X_train[i], feature_index, CHAIN_CONFIG) for i in range(len(X_train))],
        dtype=np.float64,
    )

    # 3. Calibrate logit_prior on Train OOF ONLY for fixed UI threshold score >= 70
    # Objective: maximize F1 subject to FPR <= 5% (preferring lowest FPR with strong margin)
    best_prior = -0.3
    best_prior_obj = -1e9
    best_cv_metrics: dict[str, float] = {}

    for prior_cand in np.linspace(-2.0, 1.5, 141):
        tot_logit = prior_cand + oof_l2a_cal + oof_chain
        scores = 100.0 * sigmoid(tot_logit)
        preds = (scores >= 70.0).astype(int)
        f1 = float(f1_score(y_train, preds))
        prec = float(precision_score(y_train, preds, zero_division=0))
        rec = float(recall_score(y_train, preds, zero_division=0))
        fpr = float(np.sum((preds == 1) & (y_train == 0)) / np.sum(y_train == 0))
        ben_max = float(np.max(scores[y_train == 0]))
        ben_mean = float(np.mean(scores[y_train == 0]))
        mal_mean = float(np.mean(scores[y_train == 1]))
        # Keep benign scores comfortably < 40 and FPR strictly <= 5%
        fpr_penalty = 5.0 * max(0.0, fpr - 0.03)
        caution_ben_frac = float(np.mean(scores[y_train == 0] >= 40.0))
        obj = f1 - fpr_penalty - 0.15 * caution_ben_frac - 0.02 * abs(prior_cand)
        if obj > best_prior_obj:
            best_prior_obj = obj
            best_prior = float(round(prior_cand, 4))
            best_cv_metrics = {
                "train_oof_f1_at_70": round(f1, 4),
                "train_oof_precision_at_70": round(prec, 4),
                "train_oof_recall_at_70": round(rec, 4),
                "train_oof_fpr_at_70": round(fpr, 4),
                "train_oof_benign_ge_40_rate": round(caution_ben_frac, 4),
                "train_oof_benign_mean_score": round(ben_mean, 2),
                "train_oof_benign_max_score": round(ben_max, 2),
                "train_oof_malicious_mean_score": round(mal_mean, 2),
            }

    print(
        f"[train] Selected C={best_c}, platt_a={platt_a:.4f}, platt_b={platt_b:.4f}, "
        f"logit_prior={best_prior:.4f} | Train 5-fold GroupKFold CV (@70, L2B=0): {best_cv_metrics}"
    )

    # 4. Fit final Layer 2A model on full Train split (288 samples)
    final_pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(C=best_c, max_iter=1000, random_state=SEED)),
    ])
    final_pipe.fit(X_train, y_train)
    scaler: StandardScaler = final_pipe.named_steps["scaler"]
    clf: LogisticRegression = final_pipe.named_steps["clf"]
    folded_coef, folded_intercept = fold_pipeline_to_raw_space(final_pipe)

    # Verify algebraic folding equivalence (< 1e-10)
    sklearn_logits = final_pipe.decision_function(X_train)
    folded_logits = X_train @ folded_coef + folded_intercept
    max_fold_diff = float(np.max(np.abs(sklearn_logits - folded_logits)))
    assert max_fold_diff < 1e-8, f"Folded weight mismatch: {max_fold_diff}"

    # 5. Export primary model to ONNX & verify via onnxruntime
    onnx_path = models_dir / "l2a_model.onnx"
    initial_type = [("float_input", FloatTensorType([None, EXPECTED_FEATURE_COUNT]))]
    onnx_model = convert_sklearn(
        final_pipe,
        initial_types=initial_type,
        options={id(clf): {"zipmap": False}},
        target_opset=15,
    )
    onnx_path.write_bytes(onnx_model.SerializeToString())

    # Verify ONNX Runtime outputs match scikit-learn probabilities
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    ort_outputs = sess.run(None, {input_name: X_train.astype(np.float32)})
    ort_probs = ort_outputs[1][:, 1]
    sk_probs = final_pipe.predict_proba(X_train)[:, 1]
    max_onnx_diff = float(np.max(np.abs(ort_probs - sk_probs)))
    assert max_onnx_diff < 1e-5, f"ONNX parity check failed: max diff={max_onnx_diff}"
    print(f"[train] Exported ONNX ({onnx_path.stat().st_size} bytes), max_prob_diff={max_onnx_diff:.2e}")

    # 6. Train 20 Cluster-Bootstrap Logistic Regression models (resampled by template_family inside Train ONLY)
    rng = np.random.default_rng(SEED)
    mal_families = sorted({r["template_family"] for r in train_records if int(r["label"]) == 1})
    ben_families = sorted({r["template_family"] for r in train_records if int(r["label"]) == 0})
    fam_to_indices: dict[str, list[int]] = {}
    for idx, r in enumerate(train_records):
        fam_to_indices.setdefault(r["template_family"], []).append(idx)

    bootstrap_models: list[dict[str, Any]] = []
    for b in range(N_BOOTSTRAP):
        sampled_mal = rng.choice(mal_families, size=len(mal_families), replace=True)
        sampled_ben = rng.choice(ben_families, size=len(ben_families), replace=True)
        boot_indices: list[int] = []
        for fam in list(sampled_mal) + list(sampled_ben):
            boot_indices.extend(fam_to_indices[str(fam)])
        b_idx = np.array(boot_indices, dtype=np.int64)

        b_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(C=best_c, max_iter=1000, random_state=SEED + 1 + b)),
        ])
        b_pipe.fit(X_train[b_idx], y_train[b_idx])
        bw, bb = fold_pipeline_to_raw_space(b_pipe)
        bootstrap_models.append({
            "coef": [round(float(v), 6) for v in bw],
            "intercept": round(float(bb), 6),
        })

    # 7. Write JSON model artifacts (R3 fallback weights, Bootstrap 20 models, Metadata)
    trained_at = datetime.now(timezone.utc).isoformat()
    weights_payload = {
        "model_version": "1.0.0",
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "feature_names": feature_names,
        "scaler_mean": [round(float(v), 6) for v in scaler.mean_],
        "scaler_scale": [round(float(v if v != 0.0 else 1.0), 6) for v in scaler.scale_],
        "coef": [round(float(v), 6) for v in clf.coef_[0]],
        "intercept": round(float(clf.intercept_[0]), 6),
        "folded_coef": [round(float(v), 6) for v in folded_coef],
        "folded_intercept": round(float(folded_intercept), 6),
        "platt_a": round(platt_a, 6),
        "platt_b": round(platt_b, 6),
        "logit_prior": round(best_prior, 6),
        "logit_clip": 8.0,
        "thresholds": {"high": 70, "caution": 40},
        "chain_config": CHAIN_CONFIG,
        "regularization_C": best_c,
        "trained_at": trained_at,
    }
    weights_path = models_dir / "l2a_weights.json"
    weights_path.write_text(json.dumps(weights_payload, indent=2) + "\n", encoding="utf-8")

    bootstrap_payload = {
        "model_version": "1.0.0",
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "n_models": N_BOOTSTRAP,
        "resampling": "stratified_template_family_cluster_bootstrap",
        "seed": SEED,
        "platt_a": round(platt_a, 6),
        "platt_b": round(platt_b, 6),
        "logit_clip": 8.0,
        "models": bootstrap_models,
    }
    bootstrap_path = models_dir / "l2a_bootstrap.json"
    bootstrap_path.write_text(json.dumps(bootstrap_payload, separators=(",", ":")) + "\n", encoding="utf-8")

    elapsed_sec = round(time.perf_counter() - t_start, 3)

    metadata_payload = {
        "model_version": "1.0.0",
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "n_features": EXPECTED_FEATURE_COUNT,
        "feature_names": feature_names,
        "train_samples": len(train_records),
        "train_template_families": len(mal_families) + len(ben_families),
        "calibration": {
            "method": "regularized_oof_platt_scaling",
            "regularization_C": best_c,
            "platt_a": round(platt_a, 6),
            "platt_b": round(platt_b, 6),
            "logit_prior": round(best_prior, 6),
            "thresholds": {"high": 70, "caution": 40},
        },
        "chain_config": CHAIN_CONFIG,
        "uncertainty": {
            "n_bootstrap_models": N_BOOTSTRAP,
            "confidence_multiplier": 1.96,
            "l2b_unloaded_penalty": 4.0,
            "short_text_threshold_chars": 20,
            "short_text_max_penalty": 7.0,
        },
        "train_cv_summary": best_cv_metrics,
        "cv_grid": cv_grid_summary,
        "verification": {
            "leak_assertions_passed": True,
            "onnx_max_prob_diff": round(max_onnx_diff, 8),
            "folded_max_logit_diff": round(max_fold_diff, 12),
            "training_seconds": elapsed_sec,
        },
        "artifacts": {
            "l2a_model.onnx": onnx_path.stat().st_size,
            "l2a_weights.json": weights_path.stat().st_size,
            "l2a_bootstrap.json": bootstrap_path.stat().st_size,
        },
        "trained_at": trained_at,
    }
    metadata_path = models_dir / "l2a_metadata.json"
    metadata_path.write_text(json.dumps(metadata_payload, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "status": "ok",
                "training_seconds": elapsed_sec,
                "best_C": best_c,
                "train_cv": best_cv_metrics,
                "artifacts_bytes": metadata_payload["artifacts"],
            }
        )
    )


if __name__ == "__main__":
    main()
