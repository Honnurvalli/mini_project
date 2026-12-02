# XAI-NIDS Figure & Diagram Inventory Index

**Primary Academic Report:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`  
**Authoritative Reference:** `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`  
**Audit Date:** 2026-11-27  

---

## 1. Figures Embedded in the Final Academic Report

| Report ID | Chapter / Section | Asset Type & File Path | Dimensions / Format | Editable Source / Generator | Authoritative Data Source | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Figure 5.1** *(Mermaid)* | Ch. 5, Sec. 5.2 | Inline Mermaid `flowchart TD` | Vector (Markdown) | `results/figures/source/fig_5_1_system_architecture.mmd` | Verified codebase (`src/`, `dashboard/`, `models/`) | **Verified** |
| **Figure 5.1** *(Static PNG)* | Ch. 5, Sec. 5.2 | `results/figures/fig_5_1_system_architecture.png` | `3246x2321` RGBA (`250 DPI`) | `results/figures/source/generate_architecture_diagram.py` | Verified Phase 4–6 architecture & active/offline separation | **Generated & Verified** |
| **Figure 5.2** | Ch. 5, Sec. 5.2 | Inline Mermaid `flowchart LR` | Vector (Markdown) | Inline report source (`FINAL_ACADEMIC_PROJECT_REPORT.md`) | `src/data_loader.py`, `src/preprocessing.py`, split audit | **Verified** |
| **Figure 6.1** | Ch. 6, Sec. 6.5 | Inline Mermaid `flowchart TD` | Vector (Markdown) | Inline report source (`FINAL_ACADEMIC_PROJECT_REPORT.md`) | `dashboard/inference.py` | **Verified** |
| **Figure 7.1** *(Bar & Summary)* | Ch. 7, Sec. 7.5 | `results/shap/global_shap_bar_plot.png`<br>`results/shap/global_shap_summary_plot.png` | `1266x1151` RGBA<br>`1236x1143` RGBA | Precomputed SHAP pipeline (`src/shap_explainability.py`) | `results/shap/shap_execution_audit.json`, `global_feature_importance.csv` | **Verified Existing** |
| **Figure 7.2** *(Local Examples)* | Ch. 7, Sec. 7.5 | `results/shap/local_explanation_ddos.png`<br>`results/shap/local_explanation_botnet.png` | `1391x740` RGBA<br>`1404x740` RGBA | Precomputed SHAP pipeline (`src/shap_explainability.py`) | `results/shap/validation_samples_summary.csv` | **Verified Existing** |
| **Figure 7.3** | Ch. 7, Sec. 7.6 | Inline Mermaid `flowchart LR` | Vector (Markdown) | Inline report source (`FINAL_ACADEMIC_PROJECT_REPORT.md`) | `src/explainability_services.py`, `src/rule_extraction.py` | **Verified** |
| **Figure 8.1** | Ch. 8, Sec. 8.2 | Inline Mermaid `stateDiagram-v2` | Vector (Markdown) | Inline report source (`FINAL_ACADEMIC_PROJECT_REPORT.md`) | `dashboard/alerts.py` (`AlertStore`) | **Verified** |
| **Figure 8.2** | Ch. 8, Sec. 8.3 | Inline Mermaid `flowchart LR` | Vector (Markdown) | Inline report source (`FINAL_ACADEMIC_PROJECT_REPORT.md`) | `dashboard/topology.py`, `dashboard/source_analysis.py` | **Verified** |
| **`[FIGURE PLACEHOLDER 8.3]`** | Ch. 8, Sec. 8.4 | **Unresolved Placeholder** (`01_security_overview_empty.png` – `09_technical_settings_drawer.png`) | Pending (`results/phase5/dashboard_screenshots/`) | Requires Playwright / Selenium headless Chromium/Edge automation | `docs/archive/phase_reports/PHASE5_PROMPT03_VISUAL_VERIFICATION_REPORT.md` | **Pending (Browser Tool Absent)** |
| **Figure 9.1** | Ch. 9, Sec. 9.3 | `results/figures/fig_9_1_supervised_comparison.png` | `3613x1448` RGBA (`250 DPI`) | `results/figures/source/generate_experimental_figures.py` | `results/reports/model_evaluation_metrics.json` | **Generated & Verified** |
| **Figure 9.2** | Ch. 9, Sec. 9.7 | `results/figures/fig_9_2_baseline_vs_h9_comparison.png` | `3581x2534` RGBA (`250 DPI`) | `results/figures/source/generate_experimental_figures.py` | `results/reports/isolation_forest_metrics.json`, `results/experiments/h9_heldout_evaluation.json`, Phase 3 benchmark | **Generated & Verified** |

---

## 2. Supplementary Verified Visual Artifacts in `results/shap/` (Read-Only Preserved)

The following valid precomputed SHAP figures remain preserved in `results/shap/` and are cross-referenced by class tabs on Page 3 (`dashboard/views/ai_explainability.py`) even though only representative examples (`ddos`, `botnet`) are embedded inline in `Figure 7.2`:

| Artifact File | Dimensions | Description |
| :--- | :---: | :--- |
| `results/shap/local_explanation_normal.png` | `1413x740` RGBA | Precomputed Local SHAP Waterfall Explanation — `Normal` Validation Flow |
| `results/shap/local_explanation_port_scan.png` | `1382x740` RGBA | Precomputed Local SHAP Waterfall Explanation — `Port Scan` Validation Flow |
| `results/shap/local_explanation_brute_force.png` | `1407x740` RGBA | Precomputed Local SHAP Waterfall Explanation — `Brute Force` Validation Flow |
| `results/shap/per_class_shap_bar_normal.png` | `1356x827` RGBA | Class-Wise Mean `\|SHAP\|` Bar Plot — `Normal` |
| `results/shap/per_class_shap_bar_port_scan.png` | `1356x827` RGBA | Class-Wise Mean `\|SHAP\|` Bar Plot — `Port Scan` |
| `results/shap/per_class_shap_bar_ddos.png` | `1354x827` RGBA | Class-Wise Mean `\|SHAP\|` Bar Plot — `DDoS` |
| `results/shap/per_class_shap_bar_brute_force.png` | `1331x827` RGBA | Class-Wise Mean `\|SHAP\|` Bar Plot — `Brute Force` |
| `results/shap/per_class_shap_bar_botnet.png` | `1331x827` RGBA | Class-Wise Mean `\|SHAP\|` Bar Plot — `Botnet` |

---

## 3. Reproducibility Commands for Static Exported Figures

All static non-SHAP report figures under `results/figures/` can be cleanly regenerated from repository metrics without touching models or source code:

```powershell
.\.venv\Scripts\python.exe results/figures/source/generate_architecture_diagram.py
.\.venv\Scripts\python.exe results/figures/source/generate_experimental_figures.py
```
