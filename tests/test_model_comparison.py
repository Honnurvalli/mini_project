"""Unit and integration tests for Phase 6C.5 Model Comparison & Performance Visualizations.

Validates:
1. Loading of precomputed JSON evaluation reports and benchmark metrics.
2. Construction of overall model comparison table (Accuracy, Macro F1, Weighted F1, Latency).
3. Class-wise performance comparisons across all five classes (Normal, Port Scan, DDoS, Brute Force, Botnet).
4. Identification of Decision Tree as champion over Random Forest.
5. Confusion matrix figure rendering and normalization.
6. Grouped F1 comparison chart rendering.
7. Isolation Forest benchmark extraction and separation from supervised accuracy.
8. Held-out attack family detection rate visualization and operational limitation analysis.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pytest

from dashboard.model_comparison import (
    CLASS_NAMES,
    DEFAULT_REPORTS_DIR,
    get_class_wise_comparison_table,
    get_isolation_forest_benchmark_summary,
    get_overall_model_comparison_table,
    load_model_evaluation_reports,
    render_class_f1_comparison_figure,
    render_confusion_matrix_figure,
    render_heldout_detection_figure,
)


class TestLoadModelEvaluationReports:
    """Validate JSON report loading and structural integrity."""

    def test_load_existing_reports(self):
        reports = load_model_evaluation_reports(DEFAULT_REPORTS_DIR)
        assert reports["status"] == "loaded"
        assert reports["error"] is None
        assert reports["supervised"] is not None
        assert reports["isolation_forest"] is not None

        # Verify champion selection
        assert reports["supervised"]["selected_champion_model"] == "Decision Tree"
        assert "models" in reports["supervised"]
        assert "decision_tree" in reports["supervised"]["models"]
        assert "random_forest" in reports["supervised"]["models"]

    def test_load_missing_directory(self, tmp_path: Path):
        reports = load_model_evaluation_reports(tmp_path)
        assert reports["status"] == "error"
        assert "File not found" in reports["error"]


class TestSupervisedModelComparisonTable:
    """Validate overall metrics comparison table between DT and RF."""

    @pytest.fixture
    def reports(self) -> dict:
        return load_model_evaluation_reports(DEFAULT_REPORTS_DIR)

    def test_test_partition_table_structure(self, reports: dict):
        table = get_overall_model_comparison_table(reports, split="test")
        assert not table.empty
        assert "Performance Metric" in table.columns
        assert "Decision Tree (Champion)" in table.columns
        assert "Random Forest (Benchmark)" in table.columns
        assert "Advantage / Delta" in table.columns

        metrics_list = list(table["Performance Metric"])
        assert "Macro F1-Score (Key Metric)" in metrics_list
        assert "Overall Accuracy" in metrics_list
        assert "Normal False Positive Rate (FPR)" in metrics_list
        assert "Inference Throughput" in metrics_list

    def test_decision_tree_champion_advantages(self, reports: dict):
        """Confirm that Decision Tree empirically outperforms Random Forest."""
        table = get_overall_model_comparison_table(reports, split="test")

        # Extract Macro F1 values
        macro_row = table[table["Performance Metric"] == "Macro F1-Score (Key Metric)"].iloc[0]
        dt_macro = float(macro_row["Decision Tree (Champion)"].replace("%", ""))
        rf_macro = float(macro_row["Random Forest (Benchmark)"].replace("%", ""))
        assert dt_macro > rf_macro
        assert dt_macro >= 94.0  # ~94.33%
        assert rf_macro <= 81.0  # ~80.50%

        # Extract Normal False Alarms
        fpr_row = table[table["Performance Metric"] == "Normal False Positive Rate (FPR)"].iloc[0]
        assert "483" in fpr_row["Advantage / Delta"]  # DT false alarms
        assert "4,207" in fpr_row["Advantage / Delta"]  # RF false alarms (8.7x worse)

    def test_empty_input(self):
        assert get_overall_model_comparison_table({}).empty


class TestClassWiseComparisonTable:
    """Validate per-class metrics across all 5 classes."""

    @pytest.fixture
    def reports(self) -> dict:
        return load_model_evaluation_reports(DEFAULT_REPORTS_DIR)

    def test_five_classes_present(self, reports: dict):
        cw_table = get_class_wise_comparison_table(reports, split="test")
        assert len(cw_table) == 5
        classes_present = list(cw_table["Traffic Class"])
        assert classes_present == CLASS_NAMES
        assert set(classes_present) == {"Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"}

    def test_botnet_performance_gap(self, reports: dict):
        """Verify the documented Botnet class imbalance limitation."""
        cw_table = get_class_wise_comparison_table(reports, split="test")
        botnet_row = cw_table[cw_table["Traffic Class"] == "Botnet"].iloc[0]

        dt_f1 = float(botnet_row["DT F1-Score"].replace("%", ""))
        rf_f1 = float(botnet_row["RF F1-Score"].replace("%", ""))
        dt_prec = float(botnet_row["DT Precision"].replace("%", ""))
        rf_prec = float(botnet_row["RF Precision"].replace("%", ""))

        # DT should have viable Botnet F1, while RF collapsed
        assert dt_f1 > 70.0  # ~75.37%
        assert rf_f1 < 20.0  # ~14.12%
        assert dt_prec > 60.0  # ~62.95%
        assert rf_prec < 10.0  # ~7.61% precision in RF

    def test_empty_input(self):
        assert get_class_wise_comparison_table({}).empty


class TestConfusionMatrixFigureRendering:
    """Validate Matplotlib confusion matrix heatmap generation."""

    def test_render_confusion_matrix(self):
        cm = [
            [340482, 171, 21, 128, 163],
            [4, 23834, 0, 2, 0],
            [9, 0, 19195, 0, 0],
            [6, 0, 0, 2069, 0],
            [18, 0, 0, 0, 277],
        ]
        fig = render_confusion_matrix_figure(cm, title="Test Matrix")
        assert isinstance(fig, plt.Figure)
        plt.close(fig)

    def test_render_class_f1_comparison(self):
        reports = load_model_evaluation_reports(DEFAULT_REPORTS_DIR)
        fig = render_class_f1_comparison_figure(reports, split="test")
        assert isinstance(fig, plt.Figure)
        plt.close(fig)

    def test_render_class_f1_empty(self):
        assert render_class_f1_comparison_figure({}) is None


class TestIsolationForestBenchmarkSummary:
    """Validate anomaly detection telemetry and held-out attack family analysis."""

    @pytest.fixture
    def reports(self) -> dict:
        return load_model_evaluation_reports(DEFAULT_REPORTS_DIR)

    def test_isolation_forest_summary_metrics(self, reports: dict):
        iso_sum = get_isolation_forest_benchmark_summary(reports)
        assert iso_sum["calibrated_threshold"] == pytest.approx(-0.134832, abs=1e-4)
        assert iso_sum["test_normal_records"] == 340965
        assert iso_sum["test_normal_false_alarms"] == 3238
        assert iso_sum["test_normal_fpr_pct"] == pytest.approx(0.9497, abs=1e-2)
        assert iso_sum["heldout_total_flows"] == 254888
        assert iso_sum["heldout_overall_detection_pct"] == pytest.approx(22.88, abs=1e-1)

    def test_heldout_breakdown_families(self, reports: dict):
        iso_sum = get_isolation_forest_benchmark_summary(reports)
        held_df = iso_sum["heldout_df"]
        assert not held_df.empty
        assert "Held-Out Attack Family" in held_df.columns
        assert "Detection Rate" in held_df.columns

        families = set(held_df["Held-Out Attack Family"])
        assert "Heartbleed" in families
        assert "DoS Hulk" in families
        assert "DoS GoldenEye" in families
        assert "Web Attack - Brute Force" in families

        # Heartbleed volumetric anomaly should be 100%
        hb_row = held_df[held_df["Held-Out Attack Family"] == "Heartbleed"].iloc[0]
        assert hb_row["Detection_Rate_Raw"] == 100.0

        # GoldenEye stealth DoS should be < 1%
        ge_row = held_df[held_df["Held-Out Attack Family"] == "DoS GoldenEye"].iloc[0]
        assert ge_row["Detection_Rate_Raw"] < 1.0

    def test_render_heldout_figure(self, reports: dict):
        iso_sum = get_isolation_forest_benchmark_summary(reports)
        fig = render_heldout_detection_figure(iso_sum["heldout_df"])
        assert isinstance(fig, plt.Figure)
        plt.close(fig)

    def test_render_heldout_figure_empty(self):
        assert render_heldout_detection_figure(pd.DataFrame()) is None
