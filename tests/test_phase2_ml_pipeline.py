"""Smoke test for Phase 2 ML training & evaluation bundle on isolated temporary CSVs.

Uses a TemporaryDirectory so synthetic test fixtures NEVER enter ml/evaluation/latest/
or overwrite production models.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from src.training.train_phase2_improved import FEATURES, TARGET, run_training


def _make_synthetic_frame(n_rows: int, seed: int) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    labels = rng.integers(0, 2, size=n_rows)
    data = {
        "Destination Port": np.where(labels == 1, rng.integers(80, 8096, n_rows), rng.integers(443, 60000, n_rows)),
        "Flow Duration": np.where(labels == 1, rng.uniform(100, 5000, n_rows), rng.uniform(5000, 500000, n_rows)),
        "Total Fwd Packets": np.where(labels == 1, rng.integers(10, 200, n_rows), rng.integers(1, 20, n_rows)),
        "Total Backward Packets": np.where(labels == 1, rng.integers(0, 5, n_rows), rng.integers(1, 25, n_rows)),
        "Total Length of Fwd Packets": np.where(labels == 1, rng.uniform(500, 60000, n_rows), rng.uniform(40, 2000, n_rows)),
        "Total Length of Bwd Packets": np.where(labels == 1, rng.uniform(0, 1000, n_rows), rng.uniform(40, 5000, n_rows)),
        "Flow Bytes/s": np.where(labels == 1, rng.uniform(1000, 50000, n_rows), rng.uniform(10, 1000, n_rows)),
        "Flow Packets/s": np.where(labels == 1, rng.uniform(50, 2000, n_rows), rng.uniform(1, 30, n_rows)),
        "Fwd Packets/s": np.where(labels == 1, rng.uniform(40, 1900, n_rows), rng.uniform(0.5, 20, n_rows)),
        "Bwd Packets/s": np.where(labels == 1, rng.uniform(0, 20, n_rows), rng.uniform(0.5, 20, n_rows)),
        "Down/Up Ratio": np.where(labels == 1, rng.uniform(0.0, 0.4, n_rows), rng.uniform(0.4, 2.0, n_rows)),
        TARGET: labels,
    }
    return pd.DataFrame(data)


class TestPhase2MlPipeline(unittest.TestCase):
    def test_training_and_all_evaluation_artifacts_generated_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            train_csv = root / "train.csv"
            test_csv = root / "test.csv"
            eval_root = root / "eval"
            model_root = root / "models"

            train_df = _make_synthetic_frame(240, seed=1)
            # Inject 1 NaN and 1 negative row to verify data-quality cleaning.
            train_df.loc[0, FEATURES[0]] = np.nan
            train_df.loc[1, FEATURES[1]] = -5.0
            test_df = _make_synthetic_frame(120, seed=2)
            # Inject 1 exact overlap row to verify leakage counter.
            test_df.loc[0] = train_df.loc[2]

            train_df.to_csv(train_csv, index=False)
            test_df.to_csv(test_csv, index=False)

            summary = run_training(
                train_csv=train_csv,
                test_csv=test_csv,
                eval_root=eval_root,
                model_root=model_root,
                update_latest=True,
                xgb_estimators=15,
                rf_estimators=15,
            )
            self.assertEqual(summary["data_audit"]["invalid_rows_removed"], 2)
            self.assertGreaterEqual(summary["data_audit"]["leakage_overlap_rows"], 1)

            latest = eval_root / "latest"
            expected_files = [
                "confusion_matrix.png",
                "train_vs_val_performance.png",
                "roc_curve.png",
                "precision_recall_curve.png",
                "feature_importance.png",
                "model_comparison.png",
                "classification_report.png",
                "metrics.json",
                "evaluation_summary.md",
            ]
            for fname in expected_files:
                fpath = latest / fname
                self.assertTrue(fpath.is_file(), f"Missing artifact: {fname}")
                self.assertGreater(fpath.stat().st_size, 0, f"Empty artifact: {fname}")

            metrics = json.loads((latest / "metrics.json").read_text(encoding="utf-8"))
            self.assertIn("primary_model", metrics)
            self.assertIn("comparison", metrics)
            self.assertIn("primary_metrics", metrics)


if __name__ == "__main__":
    unittest.main()
