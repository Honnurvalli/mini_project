# Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)
## Final Project Handover & System Operations Manual

**Project Name:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Document Type:** Final Project Handover, Technical Operations & Reproducibility Manual  
**Authoritative Reference:** `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`  
**Synchronized Date:** 2026-11-27  
**Status:** **PROJECT COMPLETED & SYNCHRONIZED (PHASES 1–9C)** *(Functional & regression suites passed: `304 / 304` across `21` modules; desktop browser pixel screenshots `[FIGURE PLACEHOLDER 8.3]` remain pending)*

---

## 1. Project Overview & Executive Summary

**XAI-NIDS** is an offline, CSV-based network-flow intrusion analysis and Security Operations Center (SOC) **decision-support prototype** built over the **CICIDS2017** benchmark (`2,830,743` valid flow records, `76` statistical features). It addresses false-alarm storms and model opacity by pairing two active detection engines with verified multi-perspective explanations:

- **Active Dual-Engine Detection Core (Default Standard Production Mode):**
  - **Engine 1 (Default Supervised Classifier):** A balanced CART **Decision Tree** (`models/decision_tree.joblib`, `max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`) classifying five known operational categories (`Normal`, `Port Scan`, `DDoS`, `Brute Force`, `Botnet`) at **99.8649% test accuracy** and **0.943336 Macro F1**.
  - **Engine 2 (Unsupervised Anomaly Detector — Unchanged):** An **Isolation Forest** (`models/isolation_forest.joblib`, `n_estimators=100`, `max_samples=256`, `max_depth=8`) calibrated at a 1.0% benign validation false-alarm budget ($\tau_{\text{raw}} = -0.134832$, trained on `100,000` benign flows) to surface statistical outliers across **held-out CICIDS2017 attack families** (`Dataset C`, $N = 254,888$ — not a guarantee of arbitrary real-world zero-day detection).
- **Opt-In Experimental Hybrid Cascade Mode (Phase 8B / 9C — Explicit Sidebar Toggle):**
  - **Stage-2 HGBC (`models/experiments/hgbc_regdeep_g0.5.joblib`):** `HistGradientBoostingClassifier` (`max_iter=300`, `n_iter_=85`, `max_leaf_nodes=63`, `min_samples_leaf=30`, `l2=2.0`, `lr=0.06`, `gamma=0.5`), triggered **only** when the user explicitly opts in and Stage-1 Decision Tree `max_prob < 1.0 - 1e-12` (`4.23%` routed on Full Test $\to$ `0.955325` Macro F1, `0.7834` Botnet F1, `0.0874%` Normal FPR). Integer class predictions `[0..4]` decode strictly via `artifact["target_classes"]`.
- **Offline Comparative Benchmark Candidates (Page 6 Only — Not Active Runtime Models):**
  - **Random Forest (`models/random_forest.joblib`):** `30` trees (`max_depth=15`), retained strictly as an offline comparison benchmark (`0.805042` Macro F1, `3,522` false Botnet alarms).
  - **Candidate H9 (`models/experiments/if_candidate_H9.joblib`):** Offline experimental Isolation Forest benchmark (`max_samples=2048`, `max_depth=11`, `max_features=0.50`, split-calibrated $\tau_{\text{raw}} = -0.074220$).
- **Multi-Perspective Local Explainability:** Combines exact Decision Tree root-to-leaf boolean rules (`extract_decision_tree_rules`), Stage-1 interventional SHAP `TreeExplainer` probability attributions ($\Delta P$, `explain_local_prediction`), Stage-2 HGBC raw log-odds SHAP ($\Delta z$, `generate_hgbc_raw_shap_explanation`, strictly separated from $\Delta P$), and Isolation Forest leaf-corrected path deviations (`compute_isolation_forest_path_profile`, $c(256) = 10.24869$). All explanations describe model mechanics cleanly and are **non-causal**.
- **Six-Page Modern Dark SOC UI:** A consolidated Streamlit interface (`dashboard/app.py`, `dashboard/views/*.py`, `dashboard/theme.py`, `.streamlit/config.toml`) plus a collapsible **Technical Settings & Documentation** drawer (`show_tech_docs`), providing UTF-8/`cp1252` CSV batch validation (`<= 50,000` rows) with partial numeric-coercion diagnostics, 1-click 50-flow & 20-flow sample presets, piecewise risk scoring (`0.0–100.0`), deduplicated `AlertStore` triage (`New -> Investigating -> Confirmed Threat / False Positive`) with day-first timeline parsing, RFC 1918 vs. WAN source tracking (`SourceTracker`), and a three-stage logical Sankey topology.

---

## 2. System Architecture & Verified Component Inventory

```mermaid
flowchart TD
    subgraph T1["Tier 1: Offline CSV Ingestion & Hygiene"]
        CSV["Uploaded / Sample CSV (<= 50,000 rows)"] --> VAL["Schema Validation (validate_and_prepare_uploaded_data)"]
        VAL --> META["Quarantined Telemetry (7 cols + Optional Label)"]
        VAL --> IMP["sanitize_infinities + preprocessor.joblib (76 Features)"]
    end

    subgraph T2["Tier 2: Active Dual-Engine Core vs. Offline Benchmarks"]
        IMP --> DT["Active Engine 1: Decision Tree (decision_tree.joblib)"]
        IMP --> IF["Active Engine 2: Baseline IF (isolation_forest.joblib, tau=-0.134832)"]
        IMP -. "Offline Benchmarks (Page 6 Only)" .-> RFH9["30-Tree Random Forest & Candidate H9"]
    end

    subgraph T3["Tier 3: Post-Hoc Multi-Perspective XAI (Non-Causal)"]
        IMP --> SVC["explain_flow_comprehensive() + SHA-256 Cache\n(Rules + SHAP TreeExplainer + IF Path Deviation)"]
    end

    subgraph T4["Tier 4: Six-Page Modern Dark SOC (dashboard/views/*.py)"]
        DT & IF --> RISK["compute_flow_risk() -> 4-State Triage & 5 Severity Bands"]
        META & RISK --> AL["AlertStore (New -> Investigating -> Confirmed / FP)"]
        META & RISK --> SR["SourceTracker (RFC 1918 vs WAN)"]
        META & RISK --> TP["3-Stage Logical Sankey Topology"]
        RISK & AL & SR & TP & SVC & RFH9 --> UI["Pages 1–6 + Technical Settings & Documentation Drawer"]
    end
```

### Verified Module & Symbol Inventory

Every function and class listed below was verified directly in `src/` and `dashboard/`:

| Module Path | Primary Responsibility | Verified Functions / Classes |
| :--- | :--- | :--- |
| `src/data_loader.py` | Chunked CSV ingestion, `cp1252` normalization, header cleanup, schema split | `read_cicids2017_csv`, `normalize_column_names`, `clean_raw_chunk`, `separate_features_and_metadata` |
| `src/preprocessing.py` | Infinity sanitization, training-only median imputer, stratified & Dataset C splits | `sanitize_infinities`, `fit_median_imputer`, `impute_features`, `PreprocessedSplits`, `execute_full_preprocessing_pipeline` |
| `src/model_training.py` | Supervised CART Decision Tree & 30-tree Random Forest training and evaluation | `train_decision_tree`, `train_random_forest`, `compute_evaluation_metrics`, `save_trained_model`, `load_trained_model` |
| `src/anomaly_detection.py` | Isolation Forest training, 1% threshold calibration, `c(n)` & path deviation | `train_isolation_forest`, `calibrate_anomaly_threshold`, `predict_anomaly`, `compute_c_factor`, `compute_isolation_forest_path_profile` |
| `src/shap_explainability.py` | Stage-1 interventional `TreeExplainer` ($\Delta P$), Stage-2 HGBC raw-margin `TreeExplainer` ($\Delta z$), additivity checks | `create_tree_explainer`, `create_hgbc_raw_tree_explainer`, `generate_hgbc_raw_shap_explanation`, `verify_additivity` |
| `src/rule_extraction.py` | Decision Tree root-to-leaf boolean predicate extraction | `validate_single_flow_input`, `extract_decision_tree_rules` |
| `src/explainability_services.py` | Unified JSON-serializable multi-perspective & dual-stage explanation payloads | `explain_flow_comprehensive`, `explain_cascade_flow_comprehensive`, `explain_decision_tree_rule`, `explain_decision_tree_shap`, `explain_isolation_forest_deviation`, `to_serializable_dict` |
| `dashboard/app.py` | 6-page coordinator, artifact/report caching, sidebar `Classification Mode` toggle & drawer | `get_cached_artifacts`, `get_cached_shap_reports`, `get_cached_comparison_reports` |
| `dashboard/theme.py` | Dark SOC styling helpers (`#0B1120` / `#111827` / `#14B8A6`) & dark chart wrappers | `inject_soc_theme`, `render_metric_cards`, `render_empty_state`, `style_dark_matplotlib`, `style_dark_plotly` |
| `dashboard/views/common.py` | Session state (`dt_baseline` default), navigation, mode-isolated batch execution & Tech Docs | `init_session_state`, `navigate_to`, `execute_inference_and_store`, `load_and_run_sample_76_batch`, `render_technical_documentation` |
| `dashboard/views/*.py` | Consolidated 6 operational views (`security_overview.py`, `traffic_analysis.py`, `ai_explainability.py`, `network_intelligence.py`, `security_alerts.py`, `model_performance.py`) | `render_security_overview_page`, `render_traffic_analysis_page`, `render_ai_explainability_page`, `render_network_intelligence_page`, `render_security_alerts_page`, `render_model_performance_page` |
| `dashboard/inference.py` | CSV UTF-8/`cp1252` fallback, coercion diagnostics, SHA-256 cascade loader, chunked dual-engine & opt-in cascade scoring | `load_all_dashboard_artifacts`, `read_csv_with_encoding_fallback`, `analyze_numeric_coercion`, `validate_hgbc_cascade_artifact`, `run_dashboard_inference` |
| `dashboard/risk_scoring.py` | Piecewise continuous threat scoring (`0.0–100.0`) & 5 severity levels | `compute_flow_risk`, `batch_compute_risk`, `get_severity_counts` |
| `dashboard/alerts.py` | Cumulative `AlertStore`, full-batch SHA-256 deduplication, day-first CICIDS2017 timeline parsing | `SecurityAlert`, `AlertStore`, `generate_alerts_from_dataframe`, `parse_alert_timestamps`, `render_alert_timeline_figure` |
| `dashboard/source_analysis.py` | RFC 1918 vs. WAN IP classification, repeated-offender profiling & drill-downs | `SourceProfile`, `SourceTracker`, `classify_ip_address`, `aggregate_sources_from_dataframe`, `get_source_flow_drilldown` |
| `dashboard/topology.py` | 3-stage Sankey data/chart builder (with hover templates), port concentration & connection triples | `build_sankey_topology_data`, `render_sankey_topology_figure`, `build_port_concentration_data`, `render_port_concentration_figure` |
| `dashboard/explainability.py` | Multi-perspective UI bridge, 76-feature descriptions & dual-scale (`ΔP`/`Δz`) SHAP charts | `explain_flow_multiperspective`, `explain_single_flow`, `load_global_shap_reports`, `render_local_attribution_figure` |
| `dashboard/model_comparison.py` | DT/RF/Baseline IF/Candidate H9 benchmark loaders & comparative figures | `load_model_evaluation_reports`, `get_candidate_h9_benchmark_summary`, `get_h9_multi_budget_summary`, `render_h9_comparison_figure` |

---

## 3. Environment Setup, Theme Configuration & Launch Instructions

### 3.1 Prerequisites & Verified Runtime
- **OS & Hardware:** Windows 10/11 (verified on `Windows-10-10.0.19045-SP0` x64, 16 GB RAM).
- **Python Runtime:** Verified inside `.venv` on **Python `3.13.7`**.
- **Streamlit Configuration:** Located at `.streamlit/config.toml` (`base = "dark"`, `primaryColor = "#14B8A6"`, `backgroundColor = "#0B1120"`, `secondaryBackgroundColor = "#111827"`, `textColor = "#F1F5F9"`, `gatherUsageStats = false`).
- **Pinned Dependencies (`requirements.txt`):** Includes all verified exact package pins (`pandas==3.1.0`, `numpy==2.5.4`, `scikit-learn==1.9.1`, `shap==0.54.1`, `streamlit==1.66.1`, `pyarrow==26.0.0`, `matplotlib==3.11.2`, `seaborn==0.13.2`, `plotly==7.1.0`, `joblib==1.6.0`, `jupyter==1.1.1`, `ipykernel==7.4.0`, `pytest==9.2.0`).

### 3.2 Setup & Launch Commands (Windows PowerShell)

```powershell
# 1. Activate existing virtual environment (or create & install pinned requirements.txt)
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Launch the Six-Page Modern Dark SOC Dashboard
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Open `http://localhost:8501` in a desktop browser. For headless startup:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.headless true --server.port 8501
```

---

## 4. Automated Regression & Verification Instructions

The automated regression suite comprises **`304` test cases across `21` test modules** covering data loading, preprocessing, training, anomaly calibration, SHAP additivity, multi-perspective rule/path fidelity, risk scoring, `AlertStore`, `SourceTracker`, Sankey topology, Phase 4 Dark SOC UI, Phase 5 fixes (`M-1`, `M-2`, `L-3`), Post-Phase 5 `F-1` sample-loading resilience, Phase 9A CSV `cp1252`/coercion & enriched sample coverage, Phase 9B usability/timeline/split fixes, and Phase 9C opt-in Hybrid Cascade + dual-scale SHAP integration.

```powershell
# Run complete automated suite (304 tests across 21 modules)
.\.venv\Scripts\python.exe -m pytest -q

# Launch headless Streamlit server (health endpoint: http://127.0.0.1:8501/_stcore/health)
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.headless true --server.port 8501
```

**Expected Verification Outcome:** `304 passed in 106.08s` (`0 failed`, `0 skipped`) and HTTP status `200` on `/_stcore/health` and `/`.  
**Testing Boundary:** UI verification executes via Streamlit's headless `AppTest` harness plus live HTTP `200` server probing; desktop browser pixel screenshots (`[FIGURE PLACEHOLDER 8.3]`) remain pending because `playwright`, `selenium`, and `pyppeteer` are not installed in `.venv`.

---

## 5. Serialized Model Artifacts & Cryptographic Integrity (SHA-256)

All `7` serialized `.joblib` artifacts (6 Phase 3–7 frozen baseline/benchmark files + the Phase 8B Stage-2 opt-in experimental cascade artifact) remain intact with verified SHA-256 checksums:

| Artifact Path | Configuration Summary & Operational Role | Size | Verified SHA-256 Checksum |
| :--- | :--- | :---: | :--- |
| `models/decision_tree.joblib` | **Active Default Engine 1:** CART (`gini`, `max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`) | `35,221 B` | `AF8FAB2FA6B4F0384627AD6A9D7D9232E0607153F92FD2F537765FB013240CC5` |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | **Opt-In Experimental Cascade Stage 2:** `HistGradientBoostingClassifier` (`n_iter_=85`, `max_leaf_nodes=63`, `min_samples_leaf=30`, `l2=2.0`, `lr=0.06`, `gamma=0.5`, routed at `max_prob < 1.0 - 1e-12`) | `1,162,728 B` | `D47529493AF014F8902BD66C56931339A748E132EE345BB5856414ADF1913BF8` |
| `models/isolation_forest.joblib` | **Active Engine 2 (Unchanged):** Baseline IF (`100` trees, `max_samples=256`, depth `8`, $\tau_{\text{raw}} = -0.134832$) | `171,192 B` | `2DC28C0F547D74391F69F56F199CEAA7E4768673DB06278DC94A2B2EA67C5E87` |
| `models/preprocessor.joblib` | **Active Preprocessor:** `SimpleImputer(strategy='median')` fitted on `1,803,098` Train flows | `2,034 B` | `E92C14DEB718C28E2A87DF91D36D672696A7A42271DF4E486E7E842702A04408` |
| `models/shap_explainer.joblib` | **Active DT Explainer:** Interventional `TreeExplainer` (`200` background flows, `shap 0.54.1`) | `111,623 B` | `00DA4DD3310BC632B7CBFB92E0D4205FA22E0BC94BEA18028D370037F43E7683` |
| `models/random_forest.joblib` | **Offline Benchmark Only:** `RandomForestClassifier` (`30` trees, `max_depth=15`, `min_samples_split=10`, `min_samples_leaf=5`) | `794,347 B` | `130D38413C4627606470E419079D343F12A7942292C637490BC1518E5490158A` |
| `models/experiments/if_candidate_H9.joblib` | **Offline Experimental Candidate Only:** `IsolationForest` (`max_samples=2048`, depth `11`, `max_features=0.50`, $\tau_{\text{raw}} = -0.074220$) | `589,899 B` | `A5AF7A872F3C88E5C9BFA82D697553D56D033C6A71209C8CD040B8594A3E2338` |

---

## 6. Dataset Partitions & Preloaded Sample CSV Fixtures

### 6.1 Ready-to-Run Sample CSV Files (`dashboard/`)
1. **`dashboard/sample_flows.csv` (`50 rows × 84 cols`):** Full CICIDS2017 SOC schema (`76` canonical features + `7` quarantined metadata columns + `Label`) containing `40` Dataset A Test flows (`8` per class) and `10` Dataset C Held-Out flows covering **all 9 held-out families** (`2` Infiltration, `1` Heartbleed, `1` DoS GoldenEye, `1` DoS Hulk, `1` DoS Slowhttptest, `1` DoS slowloris, `1` Web Attack - Brute Force, `1` Web Attack - XSS, `1` Web Attack - Sql Injection). Generates **`41` actionable `AlertStore` alerts** (`Critical=4`, `High=12`, `Medium=19`, `Low=6`, `Informational=9`); under Experimental Cascade mode, `11` of `50` flows route to Stage 2.
2. **`dashboard/sample_76features_only.csv` (`20 rows × 76 cols`):** Pure `76`-feature schema (`0` metadata columns, `0` `Label` column) predicting `10` DDoS (`High`) and `10` Port Scan (`Low`, `20` alerts; `5` flows route under Cascade mode), loadable in 1 click via **Load 20-Flow (76-Feature) Sample**.

### 6.2 Canonical Partitions & Metadata Isolation
- **Raw Archives (`dataset/raw/cicids2017/`):** `GeneratedLabelledFlows` (`85` cols, `encoding='cp1252'`) selected over `MachineLearningCSV`.
- **Processed Parquet Splits (`dataset/processed/`, `12` files, ~429.4 MB):**
  - **Dataset A (`2,575,855` flows, 5 modeled classes):** Train **`1,803,098`** (70%) | Validation **`386,378`** (15%) | Untouched Test **`386,379`** (15%).
  - **Dataset C (`254,888` flows, 9 held-out attack families, `0` Normal rows):** Isolated strictly in `heldout_*.parquet` for unsupervised novelty benchmarking.
- **Metadata Isolation:** `7` telemetry columns (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`) and `Label` are excluded from ML inputs. Root Decision Tree split: `min_seg_size_forward <= 22.0`.

---

## 7. Six-Page Modern Dark SOC Operations Guide

The interface (`dashboard/views/*.py`) consolidates all operations into **6 pages** plus the collapsible **Technical Settings & Documentation** drawer (`show_tech_docs` in sidebar):

1. **Page 1 — Security Overview (`security_overview.py`):** 5 KPI cards, 3 dark Matplotlib charts (*Normal vs. Suspicious*, *Known Attack Categories*, *Risk Severity Distribution*), model readiness table, and Recent Alerts summary.
2. **Page 2 — Traffic Analysis (`traffic_analysis.py`):** CSV upload (`<= 50,000` rows, `5,000`-row chunks) with UTF-8 $\to$ `cp1252` fallback and per-column partial numeric-coercion diagnostics + 1-click **Load 50-Flow Sample** and **Load 20-Flow (76-Feature) Sample**, staged dataset diagnostics, **Run Dual-Engine Analysis** (using the sidebar `Classification Mode` toggle), searchable/filterable table, isolated Ground-Truth expander, and annotated CSV export.
   - **Exact Triage Labels (`run_dashboard_inference()`):**
     - `sup_pred != "Normal"` & `Anomaly` $\to$ **`Confirmed Attack ({pred}) [High Severity]`**
     - `sup_pred != "Normal"` & `Normal` $\to$ **`Attack Signature ({pred})`**
     - `sup_pred == "Normal"` & `Anomaly` $\to$ **`Suspicious Anomaly (Potential Zero-Day / Novelty)`** *(UI queue indicator for unmodeled outliers)*
     - `sup_pred == "Normal"` & `Normal` $\to$ **`Benign Traffic`**
   - **Deterministic Risk Scoring (`compute_flow_risk()`):** `CLASS_BASE_RISK` (`Botnet: 80.0`, `DDoS: 80.0`, `Brute Force: 60.0`, `Port Scan: 35.0`, `Normal: 5.0`) + `ANOMALY_NORMALIZATION_SCALE = 0.12`, mapped to **5 severity levels** (`0.0–100.0`):
     - **Critical (`>= 85.0`):** Top analyst triage priority (no automated IP blocking).
     - **High (`70.0–84.9`):** Elevated investigation priority.
     - **Medium (`40.0–69.9`):** Standard triage queue (bounds all anomaly-only flows to `[45.0, 65.0]`).
     - **Low (`15.0–39.9`):** Low-priority reconnaissance alert (`AlertStore` entry cutoff `>= 15.0`).
     - **Informational (`0.0–14.9`):** Baseline normal traffic (excluded from `AlertStore`).
3. **Page 3 — AI Detection & Explainability (`ai_explainability.py`):** On-demand single-flow Multi-Perspective Inspector (auto-computing on cross-page jump) displaying Decision Tree IF-THEN boolean path (labeled as a Stage-1 Routing Trigger when escalated in Cascade mode), Stage-1 probability SHAP (`ΔP`) or Stage-2 HGBC raw log-odds SHAP (`Δz`, never mixed with `ΔP`), Isolation Forest 100-tree path-deviation diagnostics, model disagreement banner, and global DT SHAP tabs.
4. **Page 4 — Network Intelligence (`network_intelligence.py`):** `SourceTracker` RFC 1918 Private LAN (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) vs. Public WAN profiling, repeated-offender thresholds, IP drill-down with direct flow-to-XAI jump, 3-stage Plotly Sankey (`Source Scope -> Destination IP -> Target Port`) with hover metadata, and port concentration chart (no fabricated physical coordinates).
5. **Page 5 — Security Alerts (`security_alerts.py`):** Cumulative full-batch SHA-256 deduplicated `AlertStore` (`ALT-00001`, ...), day-first CICIDS2017 timeline scatter plot, filters, O(1) flow-context lookup, single & bulk status updates across **`New -> Investigating -> Confirmed Threat / False Positive`** with per-alert prior-status audit history (`st.session_state["alert_history"]`), and CSV ledger export.
6. **Page 6 — Model Performance (`model_performance.py`):** Dynamic Validation/Test comparison of Champion DT vs. 30-tree RF, Active Baseline Isolation Forest status + Dataset C breakdown, and cleanly badged **Offline Experimental Benchmark Candidate (Candidate H9)** summary & 4 comparative charts.
- **Drawer — Technical Settings & Documentation (`common.py`):** 5-tab reference covering the 76 features, active/opt-in/offline model configurations, exact risk/IF/SHAP equations, metadata isolation rules, and active runtime versions.

---

## 8. Verified Performance Benchmarks (Authoritative JSON Summary)

### 8.1 Supervised Classifiers & Phase 8B Hybrid Cascade (`results/reports/model_evaluation_metrics.json`, `results/experiments/phase8b_hybrid_cascade_test.json`, Full Test $N = 386,379$)

| Metric | Active Default Decision Tree | Opt-In Hybrid Cascade (`DT -> HGBC g0.5`) | Offline Benchmark RF (`30` Trees) | Paired Statistical Note ($N=386,379$ / Non-Overlap $N=297,293$) |
| :--- | :---: | :---: | :---: | :--- |
| **Test Accuracy** | `99.8649%` | **`99.9117%`** | `98.9037%` | Cascade vs. DT McNemar $\chi^2 = 167.88$ (`p = 1.09e-47`); Non-overlap `99.9432%` vs. `99.8850%` ($\chi^2 = 159.91$) |
| **Test Macro F1-Score** | `0.943336` | **`0.955325`** | `0.805042` | Cascade vs. DT `+1.1989 pp` (95% CI `[+0.9084, +1.4782] pp`, `p < 0.0005`); Non-overlap `0.942085` vs. `0.924070` (`+1.8015 pp`) |
| **Test Weighted F1-Score** | `0.998701` | **`0.999148`** | `0.992976` | Exact test split (`386,379` flows) |
| **Normal FPR (Benign $N=340,965$)** | `0.1417%` (`483` FA) | **`0.0874%`** (`298` FA) | `1.2339%` (`4,207` FA) | Non-overlap: Cascade `0.0456%` (`126`) vs. DT `0.1097%` (`303`) |
| **Rare-Class Botnet F1 ($N=295$)** | `0.753741` (`R=93.90%`) | **`0.7834`** (`R=92.54%`) | `0.141222` (`P=7.61%`) | Cascade `+2.9616 pp` F1 (`p < 0.0005`, `P=67.91%` vs. DT `62.95%`); Non-overlap `0.7297` vs. `0.7005` (`p = 0.001`) |
| **CPU Matrix Batch Latency** | **`0.0794 s`** (`4,863,616 fps`) | `0.9010 s` (`428,821 fps`) | `1.4046 s` (`275,074 fps`) | Cascade routes `4.23%` (`16,352` flows) Full / `1.53%` (`0.2801 s`, `1.06M fps`) Non-Overlap |

### 8.2 Unsupervised Novelty Detection (Active Baseline IF vs. Offline Candidate H9)

| Protocol / Configuration | Calibration Cutoff ($\tau_{\text{raw}}$) | Benign Test Normal FPR ($N=340,965$) | Dataset C Flagged ($N=254,888$) | Notes / Latency |
| :--- | :---: | :---: | :---: | :--- |
| **Baseline IF — Protocol A (Active)** | `-0.134832` (Full `val_normal`) | **`0.9497%`** (`3,238` alarms) | **`22.88%`** (`58,306` flows) | Canonical active threshold in `models/isolation_forest.joblib` |
| **Baseline IF — Protocol B (Parity)** | `-0.134316` ($\mathcal{V}_{\text{cal\_normal}}$) | `0.9643%` (`3,288` alarms) | `22.98%` (`58,566` flows) | Warm CPU Dataset C: `1.7093 s` (`149,116 fps`), `50k`: `0.3483 s` |
| **Candidate H9 — Protocol B (Offline Experimental)** | `-0.074220` ($\mathcal{V}_{\text{cal\_normal}}$) | **`0.9678%`** (`3,300` alarms) | **`55.49%`** (`141,448` flows) | `99.73%` of net gain on `DoS Hulk`; Web SQLi/BF `0.00%`; `2.44x` latency (`4.1704 s` / `61,118 fps`; `50k`: `0.8574 s`) |

---

## 9. Known Operational Limitations & Scope Boundaries

1. **Offline CSV Analysis Only:** Processes tabular flow CSVs (`<= 50,000` rows); performs **no live NIC packet sniffing** or streaming capture.
2. **Human Decision Support Only:** Records analyst alert statuses and CSV exports; issues **no automated IP blocks, TCP resets, or firewall updates**.
3. **Held-Out CICIDS2017 Novelty vs. Zero-Days:** Dataset C evaluates nine historical CICIDS2017 attack families, not guaranteed zero-day detection; Candidate H9's `55.49%` gain concentrates `99.73%` in `DoS Hulk`, while payload-based SQL Injection and Web Brute Force stay at `0.00%` at the 1.0% FPR budget.
4. **Non-Causal Explainability:** Extracted Decision Tree rules, SHAP attributions, and IF path-deviation scores describe internal statistical model behavior, not physical causality.
5. **Cross-Split Duplicate Vectors & Session State:** `23.06%` (`89,086`) of Dataset A test rows mirror training vectors due to burst flow generation (isolated cleanly in $N=297,293$ testing), and `AlertStore` / `SourceTracker` state resides in browser session memory until exported via CSV.

---

## 10. Maintenance Guidelines & Authoritative Documentation Map

- Preserve all `7` `.joblib` files in `models/` (active default + opt-in experimental Stage 2 + offline benchmarks).
- Primary Academic Report: `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`
- Authoritative Technical Source of Truth: `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`
- Figure Inventory & Sources: `docs/FIGURE_INDEX.md` (`results/figures/` & `results/figures/source/`)
- Phase 5–10 Reports: `docs/PHASE8B_FINAL_CLOSURE_REPORT.md`, `docs/PHASE9A_PROMPT01_IMPLEMENTATION_REPORT.md`, `docs/PHASE9B_PROMPT02_IMPLEMENTATION_REPORT.md`, `docs/PHASE9C_PROMPT02_IMPLEMENTATION_REPORT.md` (with intermediate phase audits preserved in `docs/archive/phase_reports/`, e.g. `PHASE5_FINAL_VALIDATION_REPORT.md`, `POST_PHASE5_F1_CORRECTION_REPORT.md`, `PHASE10_PROMPT01_FINAL_SUBMISSION_READINESS_AUDIT.md`)
- Benchmark & Leakage Audits: `docs/PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`, `results/experiments/paired_statistical_performance_validation.md`, `results/experiments/phase8b_hybrid_cascade_test.md`, `results/experiments/cross_split_duplicate_leakage_audit.md`
