"""Reproducible Phase 2 ML retraining pipeline (preserves Phase 1 models untouched).

Usage once CIC-IDS2017 CSV splits are available locally:
  py -3.13 src/training/train_phase2_improved.py \
      --train-csv datasets/splits/cicids2017_v2/binary/train.csv \
      --test-csv datasets/splits/cicids2017_v2/binary/test.csv
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.evaluation.evaluate_phase2 import compute_binary_metrics, write_evaluation_bundle

FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Down/Up Ratio",
]
TARGET = "binary_label"
RANDOM_STATE = 42


def _encode_target(series: pd.Series) -> np.ndarray:
    if pd.api.types.is_numeric_dtype(series):
        return (series.to_numpy(dtype=int) != 0).astype(int)
    lower = series.astype(str).str.strip().str.lower()
    return (~lower.isin({"0", "benign", "normal"})).astype(int)


def _clean_frame(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    work = df[FEATURES + [TARGET]].copy()
    for col in FEATURES:
        work[col] = pd.to_numeric(work[col], errors="coerce")
    mask_finite = np.isfinite(work[FEATURES].to_numpy(dtype=float)).all(axis=1)
    mask_nonneg = (work[FEATURES].to_numpy(dtype=float) >= 0.0).all(axis=1)
    valid_mask = mask_finite & mask_nonneg & work[TARGET].notna().to_numpy()
    removed = int((~valid_mask).sum())
    return work.loc[valid_mask].reset_index(drop=True), removed


def _leakage_overlap_count(X_train: pd.DataFrame, X_test: pd.DataFrame, sample_limit: int = 200_000) -> int:
    tr = X_train if len(X_train) <= sample_limit else X_train.iloc[:sample_limit]
    te = X_test if len(X_test) <= sample_limit else X_test.iloc[:sample_limit]
    tr_hashes = set(pd.util.hash_pandas_object(tr, index=False).to_numpy())
    te_hashes = pd.util.hash_pandas_object(te, index=False).to_numpy()
    return int(sum(1 for h in te_hashes if h in tr_hashes))


def _load_phase1_baseline() -> dict[str, float]:
    p1_path = ROOT / "ml" / "reports" / "binary" / "ensemble" / "binary_soft_voting_ensemble_metrics.json"
    if not p1_path.is_file():
        return {}
    raw = json.loads(p1_path.read_text(encoding="utf-8"))
    return {
        "accuracy": float(raw.get("accuracy", 0.0)),
        "precision": float(raw.get("attack_precision", 0.0)),
        "recall": float(raw.get("attack_recall", 0.0)),
        "f1": float(raw.get("attack_f1_score", 0.0)),
    }


def _tune_threshold(y_val: np.ndarray, val_probs: np.ndarray) -> float:
    best_thr = 0.5
    best_f1 = -1.0
    for thr in np.linspace(0.30, 0.70, 41):
        score = f1_score(y_val, (val_probs >= thr).astype(int), zero_division=0)
        if score > best_f1:
            best_f1 = score
            best_thr = float(thr)
    return round(best_thr, 4)


def run_training(
    *,
    train_csv: Path,
    test_csv: Path,
    eval_root: Path,
    model_root: Path,
    update_latest: bool = True,
    xgb_estimators: int = 300,
    rf_estimators: int = 100,
) -> dict:
    if not train_csv.is_file() or not test_csv.is_file():
        raise FileNotFoundError(f"Dataset CSV not found: train={train_csv}, test={test_csv}")

    raw_train = pd.read_csv(train_csv)
    raw_test = pd.read_csv(test_csv)
    clean_train, removed_train = _clean_frame(raw_train)
    clean_test, removed_test = _clean_frame(raw_test)

    dup_train = int(clean_train.duplicated(subset=FEATURES).sum())
    X_all = clean_train[FEATURES].astype("float32")
    y_all = _encode_target(clean_train[TARGET])
    X_test = clean_test[FEATURES].astype("float32")
    y_test = _encode_target(clean_test[TARGET])

    overlap = _leakage_overlap_count(X_all, X_test)
    pos_count = int(y_all.sum())
    neg_count = int(len(y_all) - pos_count)
    scale_pos_weight = float(neg_count / max(1, pos_count))

    X_tr, X_val, y_tr, y_val = train_test_split(
        X_all, y_all, test_size=0.15, stratify=y_all, random_state=RANDOM_STATE
    )

    started = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=rf_estimators,
        max_depth=16,
        min_samples_leaf=4,
        class_weight="balanced_subsample",
        random_state=RANDOM_STATE,
        n_jobs=2,
    )
    rf.fit(X_tr, y_tr)

    xgb = XGBClassifier(
        n_estimators=xgb_estimators,
        max_depth=8,
        min_child_weight=3,
        learning_rate=0.07,
        subsample=0.85,
        colsample_bytree=0.85,
        reg_alpha=0.1,
        reg_lambda=1.5,
        scale_pos_weight=scale_pos_weight,
        objective="binary:logistic",
        eval_metric="logloss",
        early_stopping_rounds=25,
        tree_method="hist",
        max_bin=256,
        random_state=RANDOM_STATE,
        n_jobs=2,
    )
    xgb.fit(X_tr, y_tr, eval_set=[(X_tr, y_tr), (X_val, y_val)], verbose=False)
    train_seconds = round(time.perf_counter() - started, 2)

    eval_res = xgb.evals_result()
    eval_history = {
        "train_logloss": list(eval_res.get("validation_0", {}).get("logloss", [])),
        "val_logloss": list(eval_res.get("validation_1", {}).get("logloss", [])),
    }

    rf_val_p = rf.predict_proba(X_val)[:, 1]
    xgb_val_p = xgb.predict_proba(X_val)[:, 1]
    ens_val_p = 0.4 * rf_val_p + 0.6 * xgb_val_p
    best_thr = _tune_threshold(y_val, ens_val_p)

    rf_test_p = rf.predict_proba(X_test)[:, 1]
    xgb_test_p = xgb.predict_proba(X_test)[:, 1]
    ens_test_p = 0.4 * rf_test_p + 0.6 * xgb_test_p

    rf_metrics = compute_binary_metrics(y_test, rf_test_p, threshold=0.5)
    xgb_metrics = compute_binary_metrics(y_test, xgb_test_p, threshold=0.5)
    ens_metrics = compute_binary_metrics(y_test, ens_test_p, threshold=best_thr)

    comparison: dict[str, dict[str, float]] = {}
    p1 = _load_phase1_baseline()
    if p1:
        comparison["Phase 1 Ensemble"] = p1
    comparison["Phase 2 RF"] = {k: rf_metrics[k] for k in ("accuracy", "precision", "recall", "f1")}
    comparison["Phase 2 XGB"] = {k: xgb_metrics[k] for k in ("accuracy", "precision", "recall", "f1")}
    comparison["Phase 2 Ensemble"] = {k: ens_metrics[k] for k in ("accuracy", "precision", "recall", "f1")}

    promote = True if not p1 else (ens_metrics["f1"] >= p1["f1"] and ens_metrics["recall"] >= p1["recall"] - 0.002)

    run_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = eval_root / "runs" / run_ts
    data_audit = {
        "train_csv": str(train_csv),
        "test_csv": str(test_csv),
        "train_rows": int(len(clean_train)),
        "test_rows": int(len(clean_test)),
        "invalid_rows_removed": int(removed_train + removed_test),
        "duplicate_train_rows": dup_train,
        "leakage_overlap_rows": overlap,
        "class_balance_attack_ratio": round(pos_count / max(1, len(y_all)), 6),
        "training_time_seconds": train_seconds,
    }

    combined_imp = 0.4 * rf.feature_importances_ + 0.6 * xgb.feature_importances_
    payload = write_evaluation_bundle(
        output_dir=run_dir,
        y_test=y_test,
        model_probs={
            "Phase 2 RF": rf_test_p,
            "Phase 2 XGB": xgb_test_p,
            "Phase 2 Ensemble": ens_test_p,
        },
        primary_model_name="Phase 2 Ensemble",
        features=FEATURES,
        feature_importances=combined_imp,
        comparison=comparison,
        data_audit=data_audit,
        threshold=best_thr,
        eval_history=eval_history,
        model_version="2.0",
        promoted=promote,
    )

    if promote:
        model_root.mkdir(parents=True, exist_ok=True)
        joblib.dump(rf, model_root / "phase2_binary_rf.joblib")
        xgb.save_model(str(model_root / "phase2_binary_xgb.json"))
        manifest = {
            "model_version": "2.0",
            "created_utc": payload["created_utc"],
            "features": FEATURES,
            "rf_weight": 0.4,
            "xgb_weight": 0.6,
            "threshold": best_thr,
            "rf_sha256": hashlib.sha256((model_root / "phase2_binary_rf.joblib").read_bytes()).hexdigest(),
            "xgb_sha256": hashlib.sha256((model_root / "phase2_binary_xgb.json").read_bytes()).hexdigest(),
        }
        (model_root / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if update_latest:
        latest_dir = eval_root / "latest"
        if latest_dir.exists():
            shutil.rmtree(latest_dir)
        shutil.copytree(run_dir, latest_dir)

    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate Phase 2 binary IPS models.")
    parser.add_argument("--train-csv", type=Path, default=ROOT / "datasets/splits/cicids2017_v2/binary/train.csv")
    parser.add_argument("--test-csv", type=Path, default=ROOT / "datasets/splits/cicids2017_v2/binary/test.csv")
    parser.add_argument("--eval-root", type=Path, default=ROOT / "ml/evaluation")
    parser.add_argument("--model-root", type=Path, default=ROOT / "ml/models/phase2")
    args = parser.parse_args()
    result = run_training(
        train_csv=args.train_csv,
        test_csv=args.test_csv,
        eval_root=args.eval_root,
        model_root=args.model_root,
    )
    print(json.dumps({"status": "ok", "promoted": result["promoted_to_phase2"], "metrics": result["primary_metrics"]["f1"]}, indent=2))


if __name__ == "__main__":
    main()
