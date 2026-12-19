"""Phase 2 ML evaluation, data-audit, and real-figure generator.

Generates ONLY plots supported by actual model predictions and evaluation data:
  1. confusion_matrix.png
  2. train_vs_val_performance.png (when eval_history is supplied)
  3. roc_curve.png (when binary probabilities are supplied)
  4. precision_recall_curve.png (when binary probabilities are supplied)
  5. feature_importance.png
  6. model_comparison.png
  7. classification_report.png
  + metrics.json and evaluation_summary.md
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def compute_binary_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else None
    ap = float(average_precision_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else None
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
        "roc_auc": auc,
        "average_precision": ap,
        "confusion_matrix": {"labels": ["Normal", "Attack"], "matrix": cm.tolist()},
        "classification_report": classification_report(
            y_true, y_pred, target_names=["Normal", "Attack"], output_dict=True, zero_division=0
        ),
    }


def _save_confusion_matrix(cm: np.ndarray, labels: list[str], out_path: Path, title: str) -> None:
    fig, ax = plt.subplots(figsize=(6.2, 5.2), dpi=160)
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_yticklabels(labels)
    thresh = cm.max() / 2.0 if cm.size else 0.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", color="white" if cm[i, j] > thresh else "#0f172a", fontsize=9)
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title(title)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_train_val_curve(eval_history: dict[str, list[float]], out_path: Path) -> bool:
    train_vals = eval_history.get("train_logloss") or []
    val_vals = eval_history.get("val_logloss") or []
    if not train_vals and not val_vals:
        return False
    fig, ax = plt.subplots(figsize=(7.0, 4.4), dpi=160)
    if train_vals:
        ax.plot(range(1, len(train_vals) + 1), train_vals, label="Train LogLoss", linewidth=2)
    if val_vals:
        ax.plot(range(1, len(val_vals) + 1), val_vals, label="Validation LogLoss", linewidth=2)
    ax.set_xlabel("Boosting Round")
    ax.set_ylabel("LogLoss")
    ax.set_title("Phase 2 XGBoost Training vs Validation Loss")
    ax.grid(alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)
    return True


def _save_roc_curve(y_true: np.ndarray, model_probs: dict[str, np.ndarray], out_path: Path) -> bool:
    if len(np.unique(y_true)) != 2:
        return False
    fig, ax = plt.subplots(figsize=(6.4, 5.0), dpi=160)
    for name, probs in model_probs.items():
        fpr, tpr, _ = roc_curve(y_true, probs)
        auc = roc_auc_score(y_true, probs)
        ax.plot(fpr, tpr, linewidth=2, label=f"{name} (AUC={auc:.4f})")
    ax.plot([0, 1], [0, 1], linestyle="--", color="#64748b", linewidth=1)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate (Recall)")
    ax.set_title("ROC Curve — Held-Out Test Set")
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)
    return True


def _save_pr_curve(y_true: np.ndarray, model_probs: dict[str, np.ndarray], out_path: Path) -> bool:
    if len(np.unique(y_true)) != 2:
        return False
    fig, ax = plt.subplots(figsize=(6.4, 5.0), dpi=160)
    for name, probs in model_probs.items():
        prec, rec, _ = precision_recall_curve(y_true, probs)
        ap = average_precision_score(y_true, probs)
        ax.plot(rec, prec, linewidth=2, label=f"{name} (AP={ap:.4f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curve — Held-Out Test Set")
    ax.grid(alpha=0.3)
    ax.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)
    return True


def _save_feature_importance(features: list[str], importances: np.ndarray, out_path: Path) -> None:
    order = np.argsort(importances)
    fig, ax = plt.subplots(figsize=(7.5, 4.8), dpi=160)
    ax.barh([features[i] for i in order], importances[order], color="#2563eb")
    ax.set_xlabel("Normalized Importance")
    ax.set_title("Feature Importance (Phase 2 Ensemble)")
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_model_comparison(comparison: dict[str, dict[str, float]], out_path: Path) -> None:
    metric_keys = ["accuracy", "precision", "recall", "f1"]
    names = list(comparison.keys())
    x = np.arange(len(metric_keys))
    width = 0.8 / max(1, len(names))
    fig, ax = plt.subplots(figsize=(8.0, 4.8), dpi=160)
    for idx, name in enumerate(names):
        vals = [comparison[name].get(k, 0.0) * 100.0 for k in metric_keys]
        bars = ax.bar(x + (idx - (len(names) - 1) / 2.0) * width, vals, width, label=name)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2.0, v + 0.3, f"{v:.2f}%", ha="center", va="bottom", fontsize=7.5, rotation=0)
    ax.set_xticks(x)
    ax.set_xticklabels(["Accuracy", "Precision", "Recall", "F1-Score"])
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 108)
    ax.set_title("Model Comparison — Phase 1 Baseline vs Phase 2")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_classification_report_plot(report: dict[str, Any], out_path: Path) -> None:
    rows = []
    labels = []
    for key, val in report.items():
        if key in {"accuracy", "macro avg", "weighted avg"} or not isinstance(val, dict):
            continue
        labels.append(key)
        rows.append([val.get("precision", 0.0), val.get("recall", 0.0), val.get("f1-score", 0.0)])
    if not rows:
        return
    arr = np.array(rows, dtype=float)
    fig, ax = plt.subplots(figsize=(6.2, max(2.8, 0.65 * len(labels) + 1.5)), dpi=160)
    im = ax.imshow(arr, vmin=0.0, vmax=1.0, cmap="YlGnBu", aspect="auto")
    ax.set_xticks([0, 1, 2])
    ax.set_xticklabels(["Precision", "Recall", "F1-Score"])
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels)
    for i in range(arr.shape[0]):
        for j in range(arr.shape[1]):
            ax.text(j, i, f"{arr[i, j]:.4f}", ha="center", va="center", color="white" if arr[i, j] > 0.6 else "#0f172a", fontsize=9)
    ax.set_title("Classification Report Heatmap — Held-Out Test Set")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def write_evaluation_bundle(
    *,
    output_dir: Path,
    y_test: np.ndarray,
    model_probs: dict[str, np.ndarray],
    primary_model_name: str,
    features: list[str],
    feature_importances: np.ndarray,
    comparison: dict[str, dict[str, float]],
    data_audit: dict[str, Any],
    threshold: float = 0.5,
    eval_history: dict[str, list[float]] | None = None,
    model_version: str = "2.0",
    promoted: bool = False,
) -> dict[str, Any]:
    """Generate metrics.json, evaluation_summary.md, and all supported PNG figures."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    primary_probs = model_probs[primary_model_name]
    primary_metrics = compute_binary_metrics(y_test, primary_probs, threshold=threshold)
    cm = np.array(primary_metrics["confusion_matrix"]["matrix"], dtype=int)

    generated_images: list[str] = []
    _save_confusion_matrix(cm, ["Normal", "Attack"], output_dir / "confusion_matrix.png", f"Confusion Matrix — {primary_model_name}")
    generated_images.append("confusion_matrix.png")

    if eval_history and _save_train_val_curve(eval_history, output_dir / "train_vs_val_performance.png"):
        generated_images.append("train_vs_val_performance.png")
    if _save_roc_curve(y_test, model_probs, output_dir / "roc_curve.png"):
        generated_images.append("roc_curve.png")
    if _save_pr_curve(y_test, model_probs, output_dir / "precision_recall_curve.png"):
        generated_images.append("precision_recall_curve.png")

    norm_imp = feature_importances / max(float(np.sum(feature_importances)), 1e-12)
    _save_feature_importance(features, norm_imp, output_dir / "feature_importance.png")
    generated_images.append("feature_importance.png")

    _save_model_comparison(comparison, output_dir / "model_comparison.png")
    generated_images.append("model_comparison.png")

    _save_classification_report_plot(primary_metrics["classification_report"], output_dir / "classification_report.png")
    generated_images.append("classification_report.png")

    payload: dict[str, Any] = {
        "model_version": model_version,
        "created_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "primary_model": primary_model_name,
        "promoted_to_phase2": promoted,
        "features": features,
        "data_audit": data_audit,
        "primary_metrics": primary_metrics,
        "comparison": comparison,
        "feature_importance": {feat: float(val) for feat, val in zip(features, norm_imp)},
        "generated_images": generated_images,
    }
    (output_dir / "metrics.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    summary_lines = [
        f"# Phase 2 ML Evaluation Summary (`v{model_version}`)",
        "",
        f"- **Created (UTC):** `{payload['created_utc']}`",
        f"- **Primary Model:** `{primary_model_name}`",
        f"- **Promoted to `ml/models/phase2/`:** `{promoted}`",
        f"- **Decision Threshold:** `{threshold:.4f}`",
        "",
        "## Held-Out Test Metrics",
        "",
        f"- Accuracy: `{primary_metrics['accuracy']*100:.4f}%`",
        f"- Precision: `{primary_metrics['precision']*100:.4f}%`",
        f"- Recall: `{primary_metrics['recall']*100:.4f}%`",
        f"- F1-Score: `{primary_metrics['f1']*100:.4f}%`",
        f"- False Positive Rate: `{primary_metrics['false_positive_rate']*100:.4f}%`",
        f"- False Negative Rate: `{primary_metrics['false_negative_rate']*100:.4f}%`",
        f"- ROC-AUC: `{primary_metrics['roc_auc']:.6f}`" if primary_metrics["roc_auc"] is not None else "- ROC-AUC: `N/A`",
        "",
        "## Data Audit",
        "",
        f"- Train rows: `{data_audit.get('train_rows')}` | Test rows: `{data_audit.get('test_rows')}`",
        f"- Exact train/test feature-row overlap (leakage check): `{data_audit.get('leakage_overlap_rows')}`",
        f"- Invalid/NaN/Inf dropped: `{data_audit.get('invalid_rows_removed')}`",
        f"- Duplicate train rows: `{data_audit.get('duplicate_train_rows')}`",
        "",
        "## Generated Figures",
        "",
        *[f"- `{name}`" for name in generated_images],
    ]
    (output_dir / "evaluation_summary.md").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    return payload
