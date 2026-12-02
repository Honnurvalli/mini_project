# Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)

## 1. Abstract & Project Overview

**XAI-NIDS** is an offline, CSV-based network-flow intrusion analysis and Security Operations Center (SOC) **decision-support prototype** evaluated on the Canadian Institute for Cybersecurity **CICIDS2017** benchmark (`2,830,743` valid flow records). The system couples a fast supervised **CART Decision Tree** classifier (`99.8649%` test accuracy, `0.943336` Macro F1) for known attack classes with a 1.0%-budget-calibrated unsupervised **Isolation Forest** (`22.88%` canonical held-out detection at `0.9497%` benign test FPR) for surfacing statistical outliers, alongside an **optional opt-in Experimental Hybrid Cascade** (`Decision Tree -> HistGradientBoostingClassifier g0.5`, gated at `max_prob < 1.0 - 1e-12`). Flow predictions are explained on demand through Decision Tree rule extraction, dual-scale SHAP attributions (Stage-1 probability shifts $\Delta P$ and Stage-2 raw log-odds margins $\Delta z$), and Isolation Forest path-deviation profiles inside a consolidated **six-page Modern Dark SOC** Streamlit dashboard.

> [!NOTE]
> **Scope Boundaries:** XAI-NIDS analyzes uploaded or preloaded tabular CSV netflow batches (`<= 50,000` rows). It performs **no live NIC packet capture**, **no continuous streaming monitoring**, and **no automated IP blocking or firewall containment**. **Dataset C** (`254,888` rows across 9 unmodeled CICIDS2017 attack families) measures statistical novelty detection against held-out testbed attacks — not classification accuracy and not guaranteed real-world zero-day detection.

---

## 2. Problem Statement & Core Objectives

Operational SOCs experience severe alert fatigue from black-box intrusion classifiers whose class-imbalance tuning inflates false positives on rare attacks while hiding decision rationale. XAI-NIDS targets six concrete objectives:
1. Build a **leak-free, metadata-isolated 76-feature pipeline** retaining 100% of valid flows via training-median imputation.
2. Decouple **known attack classification** (Decision Tree) from **budget-constrained anomaly detection** (Isolation Forest, $\le 1.0\%$ validation FPR target).
3. Benchmark supervised trade-offs (Decision Tree vs. 30-tree Random Forest and the Phase 8B **DT $\to$ HGBC `g0.5` Hybrid Cascade** via McNemar & non-overlapping subset testing) and unsupervised hyperparameter scaling (**Candidate H9** evaluated strictly offline).
4. Provide **non-causal, multi-perspective local XAI** uniting boolean decision rules, axiomatically verified Stage-1 SHAP probability attributions ($\Delta P$), Stage-2 HGBC raw log-odds SHAP ($\Delta z$, strictly separated from $\Delta P$), and anomaly path lengths.
5. Deliver a **six-page Modern Dark SOC** workflow (`dashboard/views/*.py`) with deterministic triage risk scoring, deduplicated alert management, source profiling, logical Sankey topology, and an explicit opt-in mode toggle (`Standard Production` default vs. `Experimental Cascade`).
6. Verify software invariants, ingestion edge cases (`cp1252` fallback & partial coercion diagnostics), and artifact integrity (`304 / 304` passing pytest tests across `21` modules).

---

## 3. Hybrid Architecture & Data Pipeline

### Six-Tier Architecture
1. **Tier 1 — CSV Ingestion & Hygiene:** Schema enforcement (`dashboard/inference.py`), UTF-8 $\to$ `cp1252` decoding fallback (`read_csv_with_encoding_fallback`), per-column partial numeric-coercion diagnostics (`analyze_numeric_coercion`), duplicate `Fwd Header Length.1` handling, `sanitize_infinities()`, frozen `SimpleImputer(strategy='median')` (`models/preprocessor.joblib`), and quarantine of `7` telemetry columns (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`) plus optional `Label`.
2. **Tier 2 — Canonical Matrix:** Exact `76` `PRIMARY_FEATURE_COLUMNS` (`float32`, processed in `5,000`-row chunks).
3. **Tier 3 — Dual Detection Core, Opt-In Cascade & Offline Benchmarks:** Active default **Decision Tree** + Active **Baseline Isolation Forest**; explicit opt-in **Experimental Hybrid Cascade** (`DT -> hgbc_regdeep_g0.5` when `max_prob < 1.0 - 1e-12`); offline **30-Tree Random Forest** and **Candidate H9** isolated cleanly on Page 6.
4. **Tier 4 — Post-Hoc Multi-Perspective XAI:** On-demand single-flow explanations cached by mode/stage-aware SHA-256 fingerprint (`src/explainability_services.py`), preserving Stage-1 probability SHAP ($\Delta P$) and Stage-2 raw log-odds SHAP ($\Delta z$) on strictly separate scales.
5. **Tier 5 — In-Memory SOC Analytics:** Piecewise risk scoring (`dashboard/risk_scoring.py`), cumulative `AlertStore` (`dashboard/alerts.py`), RFC 1918 vs. WAN `SourceTracker` (`dashboard/source_analysis.py`), and 3-stage Sankey topology (`dashboard/topology.py`).
6. **Tier 6 — Six-Page Dark SOC UI:** Modular views under `dashboard/views/*.py` + collapsible **Technical Settings & Documentation** drawer.

### CICIDS2017 Dataset & Preprocessing Summary
- **Source:** `GeneratedLabelledFlows` (`85` GLF columns, `cp1252`), dropping `288,602` empty padding lines and duplicate header `Fwd Header Length.1` $\to$ **`2,830,743` valid records**.
- **Missing/Infinite Repair:** All `1,358` `NaN` values (`409` Dataset A, `949` Dataset C) occur in `Flow Bytes/s` alongside `2,867` total inf/NaN rows; 100% imputed with training medians (`0` rows dropped).
- **Dataset A (`2,575,855` flows, 5 modeled classes):** Train **`1,803,098`** (70%) | Validation **`386,378`** (15%) | Untouched Test **`386,379`** (15%). Note: random row-wise splitting leaves `89,086` (`23.06%`) exact feature-duplicate vectors across Train/Test (`results/experiments/cross_split_duplicate_leakage_audit.md`), addressed via non-overlapping subset validation ($N = 297,293$).
- **Dataset C (`254,888` flows, 9 held-out families, 0 Normal):** `DoS Hulk` (`231,073`), `DoS GoldenEye` (`10,293`), `DoS slowloris` (`5,796`), `DoS Slowhttptest` (`5,499`), `Web Attack - Brute Force` (`1,507`), `Web Attack - XSS` (`652`), `Infiltration` (`36`), `Web Attack - Sql Injection` (`21`), `Heartbleed` (`11`).

---

## 4. Models, Explainability & SOC Dashboard

### Model Designations
| Artifact | Role | Key Parameters / Calibration |
| :--- | :--- | :--- |
| `models/decision_tree.joblib` | **Active Known-Attack Classifier (Default)** | CART (`gini`, `max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`) |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | **Opt-In Experimental Cascade Stage 2** | `HistGradientBoostingClassifier` (`max_iter=300`, `n_iter_=85`, `max_leaf_nodes=63`, `min_samples_leaf=30`, `l2=2.0`, `lr=0.06`, `gamma=0.5`); routed only if `max_prob < 1.0 - 1e-12` & opt-in selected |
| `models/isolation_forest.joblib` | **Active Baseline Anomaly Detector (Unchanged)** | `n_estimators=100`, `max_samples=256` (depth 8), `100k` benign flows; Protocol A $\tau_{\text{raw}} = -0.134832$ |
| `models/random_forest.joblib` | **Offline Supervised Benchmark Only** | `RandomForestClassifier` (`30` trees, `max_depth=15`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`) |
| `models/experiments/if_candidate_H9.joblib` | **Offline Experimental Candidate Only** | `n_estimators=100`, `max_samples=2048` (depth 11), `max_features=0.50`; Protocol B $\tau_{\text{raw}} = -0.074220$ |
| `models/shap_explainer.joblib` | **Active Stage-1 DT Post-Hoc Explainer** | Interventional `shap.TreeExplainer` (`200` training background flows; additivity $\max \epsilon = 1.4567 \times 10^{-7} < 10^{-4}$) |

### Multi-Perspective Explainability (Non-Causal)
- **Decision Tree Rules (`src/rule_extraction.py`):** Exact boolean predicates along the root-to-leaf path (root node: `min_seg_size_forward <= 22.0`) with leaf sample proportions; explicitly labeled as a Stage-1 routing trigger when escalated to Stage 2 in Cascade mode.
- **SHAP Attributions (`src/shap_explainability.py`, `dashboard/explainability.py`):** Stage-1 Decision Tree uses interventional probability shifts ($\Delta P$); Stage-2 HGBC routed flows use `TreeExplainer(model_output="raw")` (`tree_path_dependent`) in **raw log-odds / margin units ($\Delta z$)**—never mixed with or labeled as $\Delta P$.
- **IF Path Deviations (`src/anomaly_detection.py`):** Normalized 100-tree average isolation depth relative to expected benign path length $c(256) = 10.24869$ (`A(x) = -decision_function(x)`).  
*(All explanations reflect statistical model partitions rather than physical root causality.)*

### Six Consolidated Dark SOC Pages + Technical Settings Drawer
1. **Security Overview (`security_overview.py`):** 5 live `[Current Batch]` / `[Session Queue]` KPI cards, traffic/attack/severity distribution plots, artifact readiness table (including Stage-2 opt-in status), and Recent Alerts summary.
2. **Traffic Analysis (`traffic_analysis.py`):** CSV upload (UTF-8/`cp1252` fallback + partial coercion warnings), **Load 50-Flow Sample** & **Load 20-Flow (76-Feature) Sample**, staged dataset diagnostics, **Run Dual-Engine Analysis** (with sidebar `Classification Mode` selector: Standard Production default vs. Experimental Cascade), searchable/filterable table, isolated Ground-Truth expander, and CSV export.
3. **AI Detection & Explainability (`ai_explainability.py`):** Multi-Perspective Flow Inspector with auto-explain on cross-page jump, stage-aware Decision Rules + Dual-Scale SHAP ($\Delta P$ vs. $\Delta z$) + IF Path Profile, model agreement crosstab, and Global/Class-Wise DT SHAP reference tabs.
4. **Network Intelligence (`network_intelligence.py`):** RFC 1918 vs. Public WAN `SourceTracker`, repeated-offender thresholds, IP drill-down with direct XAI jump, 3-stage Plotly Sankey (`Source Scope -> Destination Host -> Target Port`), and port concentration chart.
5. **Security Alerts (`security_alerts.py`):** Deduplicated `AlertStore` queue (`ALT-00001`, ...), day-first CICIDS2017 timeline plot, O(1) flow-context matching, single & bulk status updates, per-alert prior-status audit history, and CSV export.
6. **Model Performance (`model_performance.py`):** Dynamic Validation/Test DT vs. 30-tree RF benchmarks, Active Baseline IF vs. Dataset C breakdown, and cleanly badged **Offline Experimental Candidate H9** comparisons.
- **Technical Settings & Documentation Drawer (`show_tech_docs` in `common.py`):** 5-tab reference drawer covering the 76 features, model thresholds, exact equations, metadata isolation, and active package versions.

### Exact Triage States, Piecewise Risk Scoring & Alert Lifecycle
- **Analyst Triage Statuses (`dashboard/inference.py`):**
  - Known Attack + `Anomaly` $\to$ **`Confirmed Attack ({pred}) [High Severity]`**
  - Known Attack + `Normal` $\to$ **`Attack Signature ({pred})`**
  - `Normal` + `Anomaly` $\to$ **`Suspicious Anomaly (Potential Zero-Day / Novelty)`** *(UI indicator for unmodeled outliers, not zero-day proof)*
  - `Normal` + `Normal` $\to$ **`Benign Traffic`**
- **Piecewise Risk Score (`dashboard/risk_scoring.py`):** `CLASS_BASE_RISK` (`Botnet: 80.0`, `DDoS: 80.0`, `Brute Force: 60.0`, `Port Scan: 35.0`, `Normal: 5.0`) + normalized outlier scaling (`ANOMALY_NORMALIZATION_SCALE = 0.12`, bounding anomaly-only detections inside `45.0–65.0` Medium):
  - **Critical (`85.0–100.0`):** Highest-priority alert classification for analyst investigation (no automated blocking or containment).
  - **High (`70.0–84.9`):** Elevated investigation priority.
  - **Medium (`40.0–69.9`):** Standard triage queue.
  - **Low (`15.0–39.9`):** Low-priority monitoring (`AlertStore` entry threshold `>= 15.0`).
  - **Informational (`0.0–14.9`):** Routine traffic (excluded from `AlertStore`).
- **Alert Lifecycle (`AlertStore`):** **`New` $\to$ `Investigating` $\to$ `Confirmed Threat` / `False Positive`**.

---

## 5. Verified Empirical Results

### Supervised Models & Phase 8B Hybrid Cascade (`results/reports/model_evaluation_metrics.json`, `results/experiments/phase8b_hybrid_cascade_test.json`)
| Metric (Full Test $N = 386,379$) | Active Default Decision Tree | Opt-In Hybrid Cascade (`DT -> HGBC g0.5`) | Offline Benchmark RF (`30` Trees) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **Accuracy** | `99.8649%` | **`99.9117%`** | `98.9037%` | Cascade routes `4.23%` (`16,352` flows) at `max_prob < 1.0 - 1e-12` |
| **Macro F1-Score** | `0.943336` | **`0.955325`** (`+1.20 pp`) | `0.805042` | Non-overlap ($N=297,293$): DT `0.924070` vs. Cascade **`0.942085`** (`+1.80 pp`) |
| **Weighted F1-Score** | `0.998701` | **`0.999148`** | `0.992976` | Exact test partition |
| **Normal FPR ($N=340,965$)** | `0.1417%` (`483` FA) | **`0.0874%`** (`298` FA) | `1.2339%` (`4,207` FA) | Non-overlap: DT `0.1097%` (`303`) vs. Cascade **`0.0456%`** (`126`) |
| **Botnet F1 ($N=295$)** | `0.7537` (`R=93.90%`) | **`0.7834`** (`R=92.54%`) | `0.1412` (`P=7.61%`) | Cascade lifts precision (`67.91%` vs. DT `62.95%`); `p < 0.0005` F1 gain |
| **CPU Batch Latency** | **`0.0794 s`** (`4.86M fps`) | `0.9010 s` (`429k fps`) | `1.4046 s` (`275k fps`) | Memory-resident `float32` CPU timing (`!= 10 Gbps` wire speed) |

### Unsupervised Anomaly Detection & Candidate H9 Benchmark
Calibration Protocols **A** and **B** are reported separately and never conflated:
- **Baseline IF — Protocol A (Active Operational, full `val_normal`, $\tau_{\text{raw}} = -0.134832$):** `0.9497%` Test Normal FPR (`3,238 / 340,965`); flags **`22.88%`** (`58,306 / 254,888`) of Dataset C held-out attack flows (`Heartbleed` `100.0%`, `Infiltration` `27.78%`, `DoS Hulk` `24.25%`, `DoS slowloris` `20.55%`, `DoS Slowhttptest` `19.28%`, `Web Attacks` `0.00%`).
- **Baseline IF — Protocol B (Split-Cal Parity, $\mathcal{V}_{\text{cal}}$, $\tau_{\text{raw}} = -0.134316$):** `0.9643%` Test Normal FPR (`3,288 / 340,965`); flags **`22.98%`** (`58,566 / 254,888`) of Dataset C (`+260` flows strictly in `[0.134316, 0.134832)`). Warm CPU latency: `1.7093 s` (`149,116 fps`) on Dataset C, `0.3483 s` on `50k` rows.
- **Candidate H9 — Protocol B (Offline Experimental Candidate Only, $\tau_{\text{raw}} = -0.074220$):** Raises Dataset C detection to **`55.49%`** (`141,448 / 254,888`) at `0.9678%` Test Normal FPR (`3,300 / 340,965`). Crucially, **`DoS Hulk` accounts for `99.73%` (`+82,658 / +82,882`) of H9's gain**, `Web Attack - Sql Injection` and `Web Attack - Brute Force` remain at `0.00%` (`Web Attack - XSS`: `1.53%`), and warm CPU latency increases `2.44x` (`4.1704 s` / `61,118 fps` on Dataset C; `0.8574 s` on `50k` rows).

---

## 6. Sample CSV Fixtures & Repository Structure

- **`dashboard/sample_flows.csv` (`50 × 84`):** Full CICIDS2017 schema (`76` features + `7` telemetry columns + `Label`) covering all 5 Dataset A classes (`40` flows) and all 9 Dataset C families (`10` flows), generating `41` actionable alerts under `min_severity="Low"` (`Critical=4`, `High=12`, `Medium=19`, `Low=6`, `Informational=9`).
- **`dashboard/sample_76features_only.csv` (`20 × 76`):** Minimal metadata-free baseline fixture (`10` DDoS High, `10` Port Scan Low; `20` alerts), accessible via **Load 20-Flow (76-Feature) Sample**.

```text
Explainable_AI_NIDS/
|-- .streamlit/config.toml            # Dark SOC Streamlit theme configuration
|-- dataset/
|   |-- raw/cicids2017/               # Original CICIDS2017 ZIP archives
|   `-- processed/                    # 12 Parquet splits (Dataset A + Dataset C held-out)
|-- models/
|   |-- decision_tree.joblib          # Active Engine 1 (CART, depth=20)
|   |-- isolation_forest.joblib       # Active Engine 2 (Baseline IF, tau=-0.134832)
|   |-- preprocessor.joblib           # Training-fitted median imputer (76 features)
|   |-- shap_explainer.joblib         # Interventional TreeExplainer + 200 background flows
|   |-- random_forest.joblib          # Offline supervised benchmark (30 trees, depth=15)
|   |-- experiments/
|   |   |-- if_candidate_H9.joblib     # Offline experimental Candidate H9 benchmark
|   |   `-- hgbc_regdeep_g0.5.joblib   # Opt-in Experimental Cascade Stage-2 HGBC model
|-- src/                              # Core pipeline & XAI modules (data_loader, preprocessing, model_training, anomaly_detection, shap_explainability, rule_extraction, explainability_services)
|-- dashboard/
|   |-- app.py                        # 6-page Dark SOC Streamlit entrypoint + Classification Mode selector
|   |-- theme.py                      # Unified Dark SOC styles & chart wrappers
|   |-- views/                        # 6 modular views + common.py (Tech Docs drawer)
|   |-- inference.py, risk_scoring.py, alerts.py, source_analysis.py, topology.py, explainability.py, model_comparison.py
|   |-- sample_flows.csv              # Preloaded 50 x 84 demonstration fixture (5 Dataset A + 9 Dataset C families)
|   `-- sample_76features_only.csv    # Minimal 20 x 76 schema fixture
|-- results/
|   |-- figures/                      # Static exported architecture & benchmark PNGs + source/ scripts
|   |-- shap/                         # Verified global/local SHAP PNGs & additivity audit
|   |-- reports/                      # Canonical supervised & Isolation Forest JSON/CSV metrics
|   `-- experiments/                  # H9, Phase 8B cascade, statistical validation & leakage audits
|-- tests/                            # 304 automated pytest tests across 21 modules
|-- docs/                             # Final Academic Report, Source of Truth, active guides & archive/
|-- archive/                          # Preserved scratch/ scripts & Stage-2 screening binaries
|-- release/                          # Phase 7 submission snapshot (.zip & unpacked folder)
`-- requirements.txt                  # Exact pinned dependencies (incl. pyarrow==26.0.0)
```

---

## 7. Installation, Execution & Testing

```powershell
# 1. Activate environment (Python 3.13.7 verified) & install pinned dependencies
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Launch the 6-Page Modern Dark SOC Dashboard (http://localhost:8501)
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py

# 3. Run the automated regression test suite (304 tests across 21 modules)
.\.venv\Scripts\python.exe -m pytest -q

# 4. Run a headless Streamlit startup & /_stcore/health HTTP 200 verification
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.headless true --server.port 8501
```

**Verification Scope:** All **`304 / 304` tests across `21` modules** (`106.08 s`, `0` failed, `0` skipped) execute unit, explainability fidelity, SOC analytics, CSV edge-case (`cp1252` & partial coercion), Phase 9B UX, Phase 9C Hybrid Cascade + dual-scale SHAP, and Streamlit `AppTest` workflows, alongside live headless HTTP `200` health verification. Automated desktop browser pixel screenshots (`[FIGURE PLACEHOLDER 8.3]`) remain pending because `playwright`, `selenium`, and `pyppeteer` are not installed in `.venv`.

---

## 8. Limitations & Future Scope

- **Limitations:** Batch CSV processing only (`<= 50,000` rows; no live packet capture); human decision support only (no automated IP blocking); flow statistics remain blind to Layer-7 web attack payloads (`0.00%` SQLi/Web Brute Force at 1.0% FPR); Dataset A test splits contain `23.06%` burst duplicates; explanations are strictly non-causal; alert/source stores persist in browser session memory until exported via CSV.
- **Future Scope:** Streaming Zeek/Suricata event ingestion via Kafka; hybrid Layer-7 payload + netflow features; SQLite/PostgreSQL alert persistence; cross-dataset temporal generalization trials (e.g., UNSW-NB15); and Playwright browser pixel regression tests.

---

## Key Documentation Links
- [Final Academic Project Report](docs/FINAL_ACADEMIC_PROJECT_REPORT.md)
- [Final Project Handover](docs/FINAL_PROJECT_HANDOVER.md)
- [Technical Source of Truth](docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md)
- [Figure & Diagram Index](docs/FIGURE_INDEX.md)
