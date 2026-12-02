# Phase 6 — Prompt 02: Technical Evidence Reconciliation & Authoritative Source of Truth

**Project Title:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection  
**Project Short Name:** XAI-NIDS  
**Document:** `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`  
**Audit Date:** 2026-11-26  
**Execution Mode:** Strictly Read-Only Evidence Reconciliation (Zero changes to code, models, datasets, configurations, or prior reports)  

---

## Purpose & Evidence Hierarchy

This document resolves the technical inconsistencies identified in `docs/PHASE6_PROMPT01_DOCUMENTATION_AUDIT.md` and serves as the **single authoritative technical reference** for preparing the final academic project report and submission materials.

Conflicts were adjudicated according to strict evidence priority:
1. **Tier 1 (Highest):** Actual executed source code and configuration files (`src/`, `dashboard/`, `.streamlit/config.toml`, `requirements.txt`, `tests/`).
2. **Tier 2:** Serialized model binaries and embedded metadata (`models/*.joblib`, `models/experiments/if_candidate_H9.joblib`).
3. **Tier 3:** Authoritative machine-readable evaluation artifacts (`results/reports/*.json`, `results/reports/*.csv`, `results/experiments/*.json`, `results/shap/shap_execution_audit.json`, `dataset/processed/*.parquet`, `dashboard/sample_*.csv`).
4. **Tier 4:** Recent Phase 1–5 and Post-Phase 5 validation reports (`docs/PHASE3_*`, `docs/PHASE4_*`, `docs/PHASE5_*`, `docs/POST_PHASE5_*`, `docs/verified_results_reference.md`, `docs/dataset_source.md`).
5. **Tier 5 (Lowest):** Older pre-redesign narrative drafts (`docs/FINAL_ACADEMIC_PROJECT_REPORT.md`, `docs/FINAL_PROJECT_HANDOVER.md`, `README.md`, `docs/preprocessing_plan.md`, `results/experiments/phase4_*`).

---

## Section A: Risk Scoring and Analyst Triage

### Item A.1 — Risk-Score Weights, Normalization, Formula & Clamping
- **Topic:** Deterministic piecewise flow risk scoring formula and parameters.
- **Authoritative Value / Description:**
  Implemented in `compute_flow_risk()` (`dashboard/risk_scoring.py`, lines 39–144):
  - **`CLASS_BASE_RISK`** (lines 40–46):
    - `Botnet`: **`80.0`**
    - `DDoS`: **`80.0`**
    - `Brute Force`: **`60.0`**
    - `Port Scan`: **`35.0`**
    - `Normal`: **`5.0`**
    - *(Fallback for unrecognized non-Normal labels: `50.0`, line 130)*
  - **`ANOMALY_NORMALIZATION_SCALE`:** **`0.12`** (line 49)
  - **Inputs & Defaults:** `conf` clamped to `[0.0, 1.0]` (`0.5` if `None`/`NaN`, lines 102–105); `score_val = float(iso_score)` (`0.0` if `None`/`NaN`, lines 108–111); `threshold = -0.134832` default (overridden cleanly in `dashboard/inference.py` line 377 by `float(iso_artifact["threshold"])`, which is `-0.13483178615570068`); `is_anomaly = (str(anomaly_flag).strip() == "Anomaly") or (score_val <= threshold)` (line 113).
  - **Three Mutual-Exclusive Piecewise Branches:**
    1. **Benign Normal (`pred_clean == "Normal"` and `not is_anomaly`):**
       $$\text{raw\_score} = 5.0 \times (1.0 - 0.5 \times \text{conf}) \in [2.5, 5.0]$$
    2. **Anomaly-Only (`pred_clean == "Normal"` and `is_anomaly`):**
       $$\text{outlier\_dist} = \max(0.0, \text{threshold} - \text{score\_val}), \quad \text{outlier\_ratio} = \min\left(1.0, \frac{\text{outlier\_dist}}{0.12}\right)$$
       $$\text{raw\_score} = 45.0 + 20.0 \times \text{outlier\_ratio} \in [45.0, 65.0]$$
    3. **Supervised Attack (`pred_clean != "Normal"`):**
       $$\text{supervised\_component} = \text{CLASS\_BASE\_RISK}[\text{pred\_clean}] \times \text{conf}$$
       - If `is_anomaly` (Dual-Engine Confirmation):
         $$\text{anomaly\_boost} = 15.0 + 5.0 \times \text{outlier\_ratio}, \quad \text{raw\_score} = \text{supervised\_component} + \text{anomaly\_boost}$$
       - Else (Signature Only):
         $$\text{raw\_score} = \text{supervised\_component}$$
  - **Final Risk Score:** $\text{risk\_score} = \text{round}(\max(0.0, \min(100.0, \text{raw\_score})), 1)$ (line 144).
- **Exact Evidence File & Location:** `dashboard/risk_scoring.py` lines 40–144; `dashboard/inference.py` lines 371–378; verified in `tests/test_risk_scoring.py` (25 tests).
- **Older Conflicting Values / Statements:**
  - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Section 8.3 (lines 828–835) gives an obsolete additive formula $R = \text{round}(\min(100.0, \max(0.0, B_{\text{pred}} + A_{\text{score}} + C_{\text{weight}})), 1)$ with `Port Scan = 70.0`, `Normal = 0.0`, `+15.0` fixed anomaly term, and `C_weight = 10.0 * (P_max - 0.5)`.
- **Rationale for Authoritative Selection:** Tier 1 source code (`dashboard/risk_scoring.py`) executes on every inference batch and matches `README.md` lines 81–122 and all 25 passing tests in `tests/test_risk_scoring.py`.
- **Recommended Wording for Final Report:** Present the exact three-branch piecewise formulation with `CLASS_BASE_RISK` weights (`Botnet: 80.0`, `DDoS: 80.0`, `Brute Force: 60.0`, `Port Scan: 35.0`, `Normal: 5.0`), normalized anomaly distance factor (`0.12`), and `[45.0, 65.0]` Medium-severity bound for anomaly-only detections.

### Item A.2 — Severity Score Boundaries & Alert Generation Cutoff
- **Topic:** Five continuous risk-score severity bands and alert creation cutoff.
- **Authoritative Value / Description:**
  - **`SEVERITY_THRESHOLDS`** (`dashboard/risk_scoring.py`, lines 22–37 & 147–156):
    - **Critical:** `>= 85.0` (`85.0 – 100.0`)
    - **High:** `>= 70.0` (`70.0 – 84.9`)
    - **Medium:** `>= 40.0` (`40.0 – 69.9`)
    - **Low:** `>= 15.0` (`15.0 – 39.9`)
    - **Informational:** `< 15.0` (`0.0 – 14.9`)
  - **Actionable Alert Creation Cutoff:** Alerts are created for severities **`>= Low` (`risk_score >= 15.0`)** via `min_severity="Low"` in `dashboard/views/common.py` (line 173) and `ACTIONABLE_SEVERITIES = ("Critical", "High", "Medium", "Low")` in `dashboard/alerts.py` (lines 41–46, 128–173). **`Informational`** flows are excluded from `AlertStore`.
  - **Palette (`dashboard/theme.py` / `dashboard/alerts.py`):** Critical `#EF4444` (Red), High `#F97316` (Orange), Medium `#EAB308` (Yellow), Low `#3B82F6` (Blue), Informational `#64748B` (Grey).
- **Exact Evidence File & Location:** `dashboard/risk_scoring.py` lines 22–37, 147–156; `dashboard/alerts.py` lines 41–46, 128–173, 403–409; `dashboard/views/common.py` lines 170–174.
- **Older Conflicting Values / Statements:**
  - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Table 8.1 (lines 838–845) & Section 8.3 (line 849) list `Medium: 50.0–69.9`, `Low: 25.0–49.9`, `Informational: 0.0–24.9` (Green), and state alerts trigger at `R >= 50.0`.
  - `docs/FINAL_PROJECT_HANDOVER.md` Section 7 (lines 232–236) lists a 4-tier scheme (`Low < 30`, `Medium 30 <= Score < 60`, `High 60 <= Score < 85`, `Critical >= 85`).
- **Rationale for Authoritative Selection:** Tier 1 runtime constants in `dashboard/risk_scoring.py`, `dashboard/alerts.py`, and `dashboard/views/common.py`. Verified on the 50-flow sample: 44 flows with `Low`/`Medium`/`High`/`Critical` become alerts and 6 `Informational` flows are excluded.
- **Recommended Wording for Final Report:** Report the 5 canonical severity thresholds (`Critical >= 85.0`, `High 70.0–84.9`, `Medium 40.0–69.9`, `Low 15.0–39.9`, `Informational 0.0–14.9`) and explicitly note that actionable alerts (`Low` through `Critical`, i.e., scores `>= 15.0`) enter `AlertStore`.

### Item A.3 — Analyst Triage States & Conditions
- **Topic:** Exact combined dual-engine `Analyst Triage Status` strings and decision logic.
- **Authoritative Value / Description:**
  Implemented in `run_dashboard_inference()` (`dashboard/inference.py`, lines 359–369):
  - **`dt_pred != "Normal"` and `anomaly_flag == "Anomaly"`:** `f"Confirmed Attack ({pred}) [High Severity]"`
  - **`dt_pred != "Normal"` and `anomaly_flag != "Anomaly"`:** `f"Attack Signature ({pred})"`
  - **`dt_pred == "Normal"` and `anomaly_flag == "Anomaly"`:** `"Suspicious Anomaly (Potential Zero-Day / Novelty)"`
  - **`dt_pred == "Normal"` and `anomaly_flag != "Anomaly"`:** `"Benign Traffic"`
  - Decision depends **exclusively** on `(dt_pred != "Normal")` and `(iso_score <= threshold)` (`"Anomaly"` vs `"Normal"`); **there is no confidence cutoff (`0.70`)** in the triage rule.
- **Exact Evidence File & Location:** `dashboard/inference.py` lines 350–369.
- **Older Conflicting Values / Statements:**
  - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Table 6.2 (lines 696–701) defines states `Known Attack`, `Unusual Anomaly`, `Borderline Investigation`, and `Routine Benign` conditioned on an unused `P_max >= 0.70` / `< 0.70` threshold.
  - `README.md` (lines 74–79) simplifies labels to `Confirmed Threat [High Severity]` and `Suspicious Anomaly (Novelty)`.
- **Rationale for Authoritative Selection:** Tier 1 exact string construction in `dashboard/inference.py` lines 360–369, verified across live inference on `sample_flows.csv`.
- **Recommended Wording for Final Report:** Document the 2×2 `(Supervised Decision Tree Verdict × Isolation Forest Flag)` decision matrix using the exact strings emitted by `dashboard/inference.py`, while clarifying in prose that `"Suspicious Anomaly (Potential Zero-Day / Novelty)"` is a **UI triage label** indicating an unmodeled statistical outlier rather than proof of an unknown real-world zero-day exploit.

---

## Section B: Alert Lifecycle

### Item B.1 — Alert States, Transitions & Investigation History Logging
- **Topic:** Alert lifecycle states, transition permissions, batch deduplication, and history logging.
- **Authoritative Value / Description:**
  Implemented across `dashboard/alerts.py` and `dashboard/views/security_alerts.py`:
  - **Initial Status:** `DEFAULT_ANALYST_STATUS = "New"` (`dashboard/alerts.py`, line 39).
  - **Valid States (`ANALYST_STATUSES`):** `("New", "Investigating", "Confirmed Threat", "False Positive")` (lines 32–37). Updating to any value outside this tuple raises `ValueError` (lines 279–280, 293–294).
  - **Attack Category Mapping (`map_attack_category()`, lines 112–122):** Uses `dt_pred` when `dt_pred != "Normal"`, `"Suspicious Anomaly"` when `dt_pred == "Normal"` and `anomaly_flag == "Anomaly"`, else `"Normal"`.
  - **Sequential Alert IDs & Batch Deduplication (`AlertStore`, lines 206–265):** IDs format as `ALT-00001`, `ALT-00002`, ...; `compute_batch_signature()` computes a 16-char SHA-256 hash over `source_name`, `row_count`, sorted columns, first row, and last row and stores it in `processed_batch_hashes` to skip duplicate alert ingestion on Streamlit reruns or unchanged batches.
  - **Allowed Transitions & Default UI Selection:** Both `AlertStore.update_status()` and `AlertStore.bulk_update_status()` permit direct assignment to **any** of the 4 `ANALYST_STATUSES` (no hard transition lock in backend). In the UI (`dashboard/views/security_alerts.py`, lines 288–294), when `stat_str == "New"`, the `"New Status"` selectbox defaults to the next status (`"Investigating"`), and otherwise defaults to the current status.
  - **History Logging Behavior (`st.session_state["alert_history"]`, `security_alerts.py` lines 302–333):**
    - *Single update (`al_btn_update`):* Records `{"alert_id", "timestamp", "from_status": prev_status, "to_status": new_target_status, "notes": analyst_notes.strip() or "-"}`.
    - *Bulk update (`al_btn_bulk`, post-`L-3` fix):* Captures each alert's actual `Analyst Status` prior to mutation via `prev_status_map = dict(zip(filtered_alerts["Alert ID"], filtered_alerts["Analyst Status"]))` and appends per-alert entries with `"from_status": str(prev_status_map.get(aid, "Unknown"))` and `"notes": "Bulk triage update"`.
  - **Persistence Boundary:** Stored strictly in-memory inside `st.session_state["alert_store"]` and `st.session_state["alert_history"]`, with CSV export (`al_export_csv`) and confirmation-gated queue reset (`al_confirm_clear` + `al_btn_clear`).
- **Exact Evidence File & Location:** `dashboard/alerts.py` lines 32–46, 112–203, 206–308; `dashboard/views/security_alerts.py` lines 286–358; verified by `tests/test_alerts.py` (23 tests) and `tests/test_phase5_dashboard_corrections.py::TestL3BulkAlertHistoryPriorStatus`.
- **Older Conflicting Values / Statements:**
  - `docs/FINAL_PROJECT_HANDOVER.md` line 246 lists `Open -> Under Investigation -> Resolved or False Positive` (copied into `results/experiments/phase4_prompt04_project_closure_report.md` line 132).
  - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Fig. 8.1 line 859 terminates `ConfirmedThreat` with `Containment Executed & Logged`.
- **Rationale for Authoritative Selection:** Tier 1 source code (`dashboard/alerts.py` and `dashboard/views/security_alerts.py`) and 24 passing unit/regression tests.
- **Recommended Wording for Final Report:** Document the exact `ANALYST_STATUSES` (`New`, `Investigating`, `Confirmed Threat`, `False Positive`), the non-restrictive state update model with guided UI progression from `New -> Investigating`, SHA-256 batch deduplication, and per-alert prior-status audit logging (removing any "Containment Executed" automation phrasing).

---

## Section C: Model Configuration & Active vs. Experimental Roles

### Item C.1 — Serialized Model Parameters & Operational Roles
- **Topic:** Verified estimator hyperparameters, disk footprints, SHA-256 checksums, and active vs. experimental designations.
- **Authoritative Values / Descriptions (Verified Directly from `.joblib` Binaries & `models/`):**

| Artifact Path | Exact Serialized Configuration | Role in XAI-NIDS | Disk Size / SHA-256 Verified |
| :--- | :--- | :--- | :--- |
| `models/decision_tree.joblib` | `DecisionTreeClassifier(criterion='gini', max_depth=20, min_samples_split=10, min_samples_leaf=5, class_weight='balanced', random_state=42)`; 76 features; Root node 0: `min_seg_size_forward <= 22.0` (feat idx 67) | **Active Operational Supervised Classifier (Engine 1)** | `35,221 B` / `AF8FAB2FA6B4F0384627AD6A9D7D9232E0607153F92FD2F537765FB013240CC5` |
| `models/random_forest.joblib` | `RandomForestClassifier(n_estimators=30, max_depth=15, max_features='sqrt', min_samples_split=10, min_samples_leaf=5, class_weight='balanced', bootstrap=True, n_jobs=1, random_state=42)`; 76 features | **Offline Supervised Benchmark Only** (Loaded in registry for status/reporting; not executed during batch inference) | `794,347 B` / `130D38413C4627606470E419079D343F12A7942292C637490BC1518E5490158A` |
| `models/isolation_forest.joblib` | `IsolationForest(n_estimators=100, max_samples=256, max_features=1.0, bootstrap=False, contamination='auto', n_jobs=1, random_state=42)`; Max depth `8`; `c(256) = 10.248689925634562`; Trained on `100,000` stratified benign train flows; Serialized `threshold = -0.13483178615570068` (`~1.0%` val normal P01) | **Active Operational Anomaly Detector (Engine 2)** (Powers live inference, triage, risk scoring, and Page 3 IF path-deviation profiling) | `171,192 B` / `2DC28C0F547D74391F69F56F199CEAA7E4768673DB06278DC94A2B2EA67C5E87` |
| `models/experiments/if_candidate_H9.joblib` | `IsolationForest(n_estimators=100, max_samples=2048, max_features=0.5, bootstrap=False, contamination='auto', n_jobs=1, random_state=42)`; Max depth `11` (`38` features/tree); `c(2048) = 14.404157543635435`; Trained on `100,000` benign train flows (`9.187 s`); Calibrated Stage 2 split threshold $\tau_{\text{raw}} = -0.07422010600566864$ ($\tau_A = +0.074220$) | **Offline Experimental Benchmark Candidate Only** (Displayed on Page 6 Section C for comparative analysis; never runs in live inference) | `589,899 B` / `A5AF7A872F3C88E5C9BFA82D697553D56D033C6A71209C8CD040B8594A3E2338` |
| `models/preprocessor.joblib` | `SimpleImputer(missing_values=nan, strategy='median', copy=True)`; fitted strictly on `train_features.parquet` (`1,803,098` rows × `76` features) | **Active Operational Preprocessor** | `2,034 B` / `E92C14DEB718C28E2A87DF91D36D672696A7A42271DF4E486E7E842702A04408` |
| `models/shap_explainer.joblib` | Interventional `shap.TreeExplainer` (`model_output='probability'`, `feature_perturbation='interventional'`, `shap 0.54.1` stored metadata); 200 stratified training background flows (40/class × 5 classes) | **Active Post-Hoc Explainer for Engine 1** (Explains Decision Tree only, not Isolation Forest) | `111,623 B` / `00DA4DD3310BC632B7CBFB92E0D4205FA22E0BC94BEA18028D370037F43E7683` |

- **Exact Evidence File & Location:** Direct Python inspection of `models/*.joblib` and `models/experiments/if_candidate_H9.joblib`; `src/model_training.py` lines 250–310; `src/anomaly_detection.py` lines 47–78; `dashboard/views/model_performance.py` lines 156–228.
- **Older Conflicting Values / Statements:**
  - `docs/FINAL_PROJECT_HANDOVER.md` line 270 & `results/experiments/phase4_prompt04_project_closure_report.md` line 126 state Random Forest has **`100 Trees`**.
  - `docs/PHASE1_COMPLETE_PROJECT_AUDIT.md` line 86 / `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Table 6.1 list `n_estimators=30, max_depth=15` (correct) but omit `min_samples_split=10, min_samples_leaf=5` for both DT and RF.
  - Candidate H9 is completely omitted from `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` and `docs/FINAL_PROJECT_HANDOVER.md`.
- **Rationale for Authoritative Selection:** Tier 2 direct `.joblib` inspection (`get_params()` on deserialized estimators) + Tier 1 `src/model_training.py`.
- **Recommended Wording for Final Report:** Report exact hyperparameters including `min_samples_split=10, min_samples_leaf=5` for DT and `n_estimators=30, max_depth=15, min_samples_split=10, min_samples_leaf=5` for RF, and explicitly label Candidate H9 as an offline experimental benchmark candidate (`models/experiments/if_candidate_H9.joblib`) while Baseline Isolation Forest (`models/isolation_forest.joblib`) remains the sole active operational anomaly model.

---

## Section D: Dataset, Partition Counts & Defect Attribution

### Item D.1 — Authoritative Supervised Partition Counts (Resolving 1-Row Discrepancies)
- **Topic:** Exact per-class record counts across `train`, `val`, `test`, and `heldout` Parquet splits.
- **Authoritative Values (Verified Directly from `dataset/processed/*_labels.parquet` and `models/preprocessor.joblib['metadata']`):**

| Dataset / Class Label | Total Valid Flows | Train (70%) | Validation (15%) | Test (15%, Untouched) | Source Verification |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Normal** | **2,273,097** | **1,591,167** | **340,965** | **340,965** | `*_labels.parquet` & `model_evaluation_metrics.json` |
| **Port Scan** | **158,930** | **111,251** | **23,839** | **23,840** | `*_labels.parquet` & `model_evaluation_metrics.json` |
| **DDoS** | **128,027** | **89,619** | **19,204** | **19,204** | `*_labels.parquet` & `model_evaluation_metrics.json` |
| **Brute Force** | **13,835** | **9,685** | **2,075** | **2,075** | `*_labels.parquet` & `model_evaluation_metrics.json` |
| **Botnet** | **1,966** | **1,376** | **295** | **295** | `*_labels.parquet` & `model_evaluation_metrics.json` |
| **Dataset A Total (Supervised)** | **2,575,855** | **1,803,098** | **386,378** | **386,379** | Exact column sums match totals |
| **Dataset C Total (Held-Out)** | **254,888** | — | — | — | `heldout_labels.parquet` (9 attack families, 0 Normal) |
| **Combined Valid Corpus** | **2,830,743** | — | — | — | Exact union of 12 Parquet files (76 features, 7 metadata cols) |

- **Exact Dataset C Breakdown (`heldout_labels.parquet`):** `DoS Hulk`: `231,073`; `DoS GoldenEye`: `10,293`; `DoS slowloris`: `5,796`; `DoS Slowhttptest`: `5,499`; `Web Attack - Brute Force`: `1,507`; `Web Attack - XSS`: `652`; `Infiltration`: `36`; `Web Attack - Sql Injection`: `21`; `Heartbleed`: `11` (Sum = `254,888`).
- **Older Conflicting Values / Statements:**
  - `docs/preprocessing_plan.md` Table 6.1 (line 198): Lists `Normal` Train `1,591,168` and Val `340,964` (off by ±1, causing Val sum `386,377 != 386,378` and Train sum `1,803,099 != 1,803,098`).
  - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Table 4.2 (line 520) & `docs/PHASE1_COMPLETE_PROJECT_AUDIT.md` (line 126): List `Port Scan` Train `111,250`, Val `23,840`, Test `23,840` (off by ±1, causing Train sum `1,803,097 != 1,803,098` and Val sum `386,379 != 386,378`).
- **Rationale for Authoritative Selection:** Tier 3 direct `.value_counts()` read of `dataset/processed/{train,val,test}_labels.parquet` + Tier 2 `models/preprocessor.joblib['metadata']['split_summaries']` + Tier 3 `results/reports/model_evaluation_metrics.json`. Sums reconcile with zero remainder.

### Item D.2 — Appendix C Validation Confusion Matrices (`FINAL_ACADEMIC_PROJECT_REPORT.md`)
- **Topic:** Exact Validation split confusion matrices for Decision Tree and Random Forest ($N = 386,378$).
- **Authoritative Values (`results/reports/model_evaluation_metrics.json` lines 51–87, 239–275 & `results/reports/confusion_matrix_decision_tree_val.csv`):**
  - **Decision Tree Validation Matrix (`[Normal, Port Scan, DDoS, Brute Force, Botnet]`):**
    - True `Normal` (`340,965`): `[340525, 146, 24, 122, 148]`
    - True `Port Scan` (`23,839`): `[4, 23835, 0, 0, 0]`
    - True `DDoS` (`19,204`): `[3, 0, 19201, 0, 0]`
    - True `Brute Force` (`2,075`): `[2, 1, 0, 2072, 0]`
    - True `Botnet` (`295`): `[18, 0, 0, 0, 277]`
  - **Random Forest Validation Matrix (`[Normal, Port Scan, DDoS, Brute Force, Botnet]`):**
    - True `Normal` (`340,965`): `[336932, 143, 42, 495, 3353]`
    - True `Port Scan` (`23,839`): `[3, 23836, 0, 0, 0]`
    - True `DDoS` (`19,204`): `[4, 0, 19200, 0, 0]`
    - True `Brute Force` (`2,075`): `[5, 0, 0, 2070, 0]`
    - True `Botnet` (`295`): `[0, 0, 0, 0, 295]`
- **Older Conflicting Values / Statements:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Appendix C (lines 1322–1342) prints corrupted rows for DT Validation (`[340525, 143, 23, 121, 153]`, `Port Scan` sum `23,840`, `Botnet` `[17, 0, 0, 0, 278]`) that contradict the metrics (`0.947124`, `0.651765` / `0.938983`) printed immediately below them, and lists `Port Scan` total `23,840` on Validation (contradicting actual Validation `23,839`).
- **Rationale for Authoritative Selection:** Matches `models/decision_tree.joblib['metadata']`, `models/random_forest.joblib['metadata']`, `results/reports/model_evaluation_metrics.json`, and `results/reports/confusion_matrix_decision_tree_val.csv`.

### Item D.3 — Attribution of the 1,358 Missing Values (`NaN`) & Infinities
- **Topic:** Exact feature attribution of `NaN` and infinite values in raw CICIDS2017 flows prior to imputation.
- **Authoritative Value / Description:**
  - Across all `2,830,743` valid raw rows, invalid numerical entries occur **exclusively in two rate features**: **`Flow Bytes/s`** and **`Flow Packets/s`** (caused by zero-duration flows).
  - **All `1,358` `NaN` values (`409` in `BENIGN` / Dataset A; `949` in `DoS Hulk` / Dataset C) occur exclusively in `Flow Bytes/s`**, and each of those `1,358` rows simultaneously contains an infinite value in `Flow Packets/s`.
  - Another `1,509` rows (all in Dataset A) contain infinite values only (total unique affected rows = $1,358 + 1,509 = \mathbf{2,867}$). Zero rows were dropped (`0` rows lost; `0` NaN/Inf in all 4 Parquet splits).
- **Exact Evidence File & Location:** `docs/dataset_source.md` Section 6.3 (lines 103–131); `docs/preprocessing_plan.md` Section 4.4 (lines 126–140).
- **Older Conflicting Values / Statements:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Section 4.3 (line 493) erroneously claims *"1,358 records contain missing (`NaN`) values in `Flow Inter-Arrival Time` statistics."* (No column named `Flow Inter-Arrival Time` exists in the 76-feature schema.)
- **Rationale for Authoritative Selection:** Cross-verified across two independent data audit reports and the canonical feature list in `models/preprocessor.joblib` (`Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean/Std/Max/Min`).

---

## Section E: Model Performance Metrics (Exact Partition & Protocol Attribution)

### Item E.1 — Supervised Classifiers (Decision Tree vs. Random Forest)
All values verified against Tier 3 **`results/reports/model_evaluation_metrics.json`** (DT Validation lines 6–98, DT Test lines 99–191, RF Validation lines 194–286, RF Test lines 287–380) and **`results/experiments/paired_statistical_performance_validation.json`** (full test + McNemar + bootstrap + $N=297,293$ non-overlapping test subset).

| Metric | Decision Tree (Validation, $N=386,378$) | Decision Tree (Test, $N=386,379$) | Random Forest (Validation, $N=386,378$) | Random Forest (Test, $N=386,379$) | Authoritative Source |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Accuracy** | `0.998789` (`99.8789%`) | **`0.998649`** (`99.8649%`) | `0.989531` (`98.9531%`) | **`0.989037`** (`98.9037%`) | `model_evaluation_metrics.json` / `pspv.json` |
| **Macro Precision** | `0.917740` (`91.77%`) | **`0.912421`** (`91.24%`) | `0.775940` (`77.59%`) | **`0.775884`** (`77.59%`) | `model_evaluation_metrics.json` |
| **Macro Recall** | `0.987185` (`98.72%`) | **`0.986791`** (`98.68%`) | `0.997086` (`99.71%`) | **`0.993301`** (`99.33%`) | `model_evaluation_metrics.json` |
| **Macro F1-Score** | `0.947124` (`94.71%`) | **`0.943336`** (`94.33%`) | `0.806331` (`80.63%`) | **`0.805042`** (`80.50%`) | `model_evaluation_metrics.json` / `pspv.json` |
| **Weighted F1-Score** | `0.998832` (`99.88%`) | **`0.998701`** (`0.998701`) | `0.993259` (`99.33%`) | **`0.992976`** (`0.992976`) | `model_evaluation_metrics.json` (`0.99297593`) & `pspv.json` (`0.99297599`) |
| **Normal FPR (Alarms / 340,965)** | `0.001290` (`0.129%`, `440`) | **`0.001417`** (`0.1417%`, `483`) | `0.011828` (`1.183%`, `4,033`) | **`0.012339`** (`1.2339%`, `4,207`) | `model_evaluation_metrics.json` / `pspv.json` |
| **Botnet Precision / Recall / F1** | `65.18%` / `93.90%` / `0.769444` | **`62.9545%`** (`277/440`) / **`93.8983%`** / **`0.753741`** (`75.37%`) | `8.09%` (`295/3,648`) / `100.0%` / `0.149632` | **`7.6076%`** (`290/3,812`) / **`98.3051%`** / **`0.141222`** (`14.12%`) | `model_evaluation_metrics.json` / `pspv.json` |
| **Batch Latency (In-Memory NumPy CPU)** | `0.0801 s` (`0.080097 s`) | **`0.0794 s`** (`0.079443 s`) | `1.3519 s` (`1.351856 s`) | **`1.4046 s`** (`1.404637 s`) | `model_evaluation_metrics.json` (used live by `model_comparison.py`) |
| **Offline Matrix Throughput** | `4,823,850 fps` | **`4,863,616 fps`** | `285,813 fps` | **`275,074 fps`** | `model_evaluation_metrics.json` (`17.68x` latency ratio in JSON Test run) |
| **Training Time** | `83.36 s` | — | `141.30 s` | — | `model_evaluation_metrics.json` |

- **Class-Wise Test F1 (`model_evaluation_metrics.json`, $N=386,379$):**
  - `Normal` (`340,965`): DT `0.999237` vs RF `0.993753` (precision DT `99.9891%`, recall `99.8583%`; RF `99.9920%` / `98.7661%`)
  - `Port Scan` (`23,840`): DT `0.996301` vs RF `0.996322`
  - `DDoS` (`19,204`): DT `0.999219` vs RF `0.998673`
  - `Brute Force` (`2,075`): DT `0.968180` vs RF `0.895238`
  - `Botnet` (`295`): DT **`0.753741`** (`163` normal false alarms) vs RF **`0.141222`** (`3,522` total FPs: `3,521` normal + `1` DDoS)
- **Paired Statistical Validation & Non-Overlapping Subset (`paired_statistical_performance_validation.json` / `.md`):**
  - **McNemar's Test (Full Test, $N=386,379$):** `4,032` discordant pairs (`DT right / RF wrong = 3,873`; `RF right / DT wrong = 159`), Edwards-corrected $\chi^2 = 3,419.2383$ ($p < 1.0 \times 10^{-300}$).
  - **Paired Bootstrap ($B=2,000$):** Accuracy advantage $\Delta_{\text{Acc}}$ mean `+0.9604%` (stratified 95% CI `[+0.9284%, +0.9936%]`; feature-cluster bootstrap 95% CI `[+0.9123%, +1.0155%]` from `[+0.009123, +0.010155]`). Macro F1 advantage mean `+13.83%` (stratified CI `[+13.2446%, +14.4366%]`; cluster CI `[+13.1375%, +14.5961%]`).
  - **Non-Overlapping Test Subset ($N = 297,293$, excluding `89,086` exact training-duplicate rows):** DT Accuracy **`99.885%`**, Macro F1 **`92.41%`**, Normal FPR `0.1097%` (`303` alarms) vs. RF Accuracy **`99.365%`**, Macro F1 **`81.96%`**, Normal FPR `0.6738%` (`1,862` alarms); McNemar $\chi^2 = 1,285.70$ ($p = 1.45 \times 10^{-281}$).
- **Reconciliation of Older Metric Conflicts:**
  - `FINAL_PROJECT_HANDOVER.md` lists Macro F1 `0.943340` / `0.805025` (rounding mismatch vs JSON `0.943336` / `0.805042`) and RF Weighted F1 `0.992983` (also in `README.md` / `FINAL_ACADEMIC_PROJECT_REPORT.md` vs JSON `0.992976`).
  - `README.md` / `FINAL_ACADEMIC_PROJECT_REPORT.md` report DT `0.0795 s` / `4,860,600 fps` and RF `1.3539 s` / `285,386 fps` (`verified_results_reference.md` mixes JSON DT `0.0794 s` / `4,863,616 fps` with legacy RF `1.3540 s` / `285,362 fps`). **`model_evaluation_metrics.json`** establishes **`0.079443 s` (`4,863,616 fps`)** and **`1.404637 s` (`275,074 fps`)** (note: CPU timing varies slightly by run/load; Page 6 dynamically displays `model_evaluation_metrics.json` = `0.079 s` / `4.86M/s` and `1.405 s` / `275k flows/s`).
  - `results/experiments/phase4_prompt04_project_closure_report.md` line 126 cites an unsubstantiated `Botnet F1: 0.816 vs 0.380` — completely superseded by `model_evaluation_metrics.json`.

### Item E.2 — Unsupervised Isolation Forest (Baseline Protocol A vs. Protocol B & Candidate H9)
Never mix measurements from Protocol A (Full-Validation calibration, active production binary threshold) and Protocol B (Stage 2 Split-Validation calibration):

| Experiment Configuration | Calibration Population & Threshold ($\tau_{\text{raw}}$ / $\tau_A$) | Test Normal FPR ($N = 340,965$) | Held-Out Dataset C Detection ($N = 254,888$) | Throughput / Latency Benchmark | Authoritative Evidence |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Baseline IF — Protocol A (Active Operational)** | Full `val_normal` ($N=340,965$), P01: **`-0.13483178615570068`** (`+0.134832`) | **`0.9497%`** (`3,238` alarms) | **`58,306`** (**`22.8751%` $\approx$ `22.88%`**) | `results/reports/isolation_forest_metrics.json`: `2.764 s` / `123,352 fps` (Test Normal); `1.799 s` / `141,714 fps` (Dataset C). Phase 3 warm run: `1.7093 s` / `149,116 fps` (`Dataset C`), `0.3483 s` (`50k`), `0.0445 s` (`5k`) | `models/isolation_forest.joblib`, `results/reports/isolation_forest_metrics.json`, `results/reports/isolation_forest_heldout_breakdown.csv`, verified directly on `test_features.parquet` |
| **Baseline IF — Protocol B (Stage 2 Split-Cal Parity)** | $\mathcal{V}_{\text{cal\_normal}}$ ($N=170,482$), P01: **`-0.13431595265865326`** (`+0.134316`) | **`0.9643%`** (`3,288` alarms); $\mathcal{V}_{\text{eval\_normal}}$ ($170,483$): `1.0230%` (`1,744`) | **`58,566`** (**`22.9772%` $\approx$ `22.98%`**) | Same baseline model binary; `wAP = 0.180011`, `ROC-AUC = 0.635284` on $\mathcal{V}_{\text{eval\_pool}}$ | `results/experiments/baseline_validation_reference.json`, `h9_heldout_evaluation.json`, `baseline_if_discrepancy_reconciliation.md`, verified directly |
| **Candidate H9 — Protocol B (Offline Experimental)** | $\mathcal{V}_{\text{cal\_normal}}$ ($N=170,482$), P01: **`-0.07422010600566864`** (`+0.074220`) | **`0.9678%`** (`3,300` alarms); $\mathcal{V}_{\text{eval\_normal}}$ ($170,483$): **`0.9866%`** (`1,682`); Full Val ($340,965$): `0.9934%` (`3,387`) | **`141,448`** (**`55.4942%` $\approx$ `55.49%`**) | Stage 2 `wAP = 0.269529`, `ROC-AUC = 0.708978`; Phase 3 warm run: `4.1704 s` / **`61,118 fps`** (`Dataset C`, **`2.44x`** vs `149,116`), `0.8574 s` (`50k`), `0.0721 s` (`5k`) | `models/experiments/if_candidate_H9.joblib`, `h9_heldout_evaluation.json`, `stage2_hyperparameter_grid.json`, `PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`, verified directly |

- **Exact Reconciliation of `58,306` vs. `58,566`:** The `+260` flow difference (`+0.1020 pp`) lies strictly inside the score interval $0.13431595 \le \mathcal{A}(x) < 0.13483179$ (`DoS Hulk` `+240`, `DoS Slowhttptest` `+19`, `DoS GoldenEye` `+1`, `0` boundary ties).
- **Candidate H9 Per-Family Breakdown vs. Baseline Protocol B (`h9_heldout_evaluation.json`, 1.0% Budget):**
  - `DoS Hulk` (`231,073`, 90.66% of C): Baseline `56,264` (`24.35%`) $\to$ H9 **`138,922` (`60.12%`)** (`+82,658`, accounting for **`99.73%`** of H9's `+82,882` net gain).
  - `DoS GoldenEye` (`10,293`): `11` (`0.11%`) $\to$ `276` (`2.68%`) (`+265`).
  - `DoS slowloris` (`5,796`): `1,191` (`20.55%`) $\to$ `1,142` (`19.70%`) (`-49`).
  - `DoS Slowhttptest` (`5,499`): `1,079` (`19.62%`) $\to$ `1,071` (`19.48%`) (`-8`) *(Note: Protocol A canonical baseline flags `1,060` / `19.28%` vs `1,079` under Protocol B)*.
  - `Web Attack - Brute Force` (`1,507`): `0` (`0.00%`) $\to$ `0` (`0.00%`).
  - `Web Attack - XSS` (`652`): `0` (`0.00%`) $\to$ `10` (`1.53%`).
  - `Infiltration` (`36`): `10` (`27.78%`) $\to$ `16` (`44.44%`).
  - `Web Attack - Sql Injection` (`21`): `0` (`0.00%`) $\to$ `0` (`0.00%`).
  - `Heartbleed` (`11`): `11` (`100.00%`) $\to$ `11` (`100.00%`).
- **Multi-Budget Sweep (`h9_heldout_evaluation.json`):** `1.0%` (`22.98%` vs `55.49%`), `1.5%` (`39.93%` / `101,776` vs `57.78%` / `147,273`), `2.0%` (`54.58%` / `139,109` vs `58.59%` / `149,338`), `3.0%` (`57.28%` / `145,994` vs `60.96%` / `155,392`).

### Item E.3 — Explainability Verification (`results/shap/shap_execution_audit.json`)
- **Authoritative Values:** `shap.TreeExplainer` (`interventional`, probability space, `200` balanced training background flows `40/class`, evaluated on `500` balanced validation flows `100/class`); `shap_values_shape = [500, 76, 5]`; **`max_absolute_error = 1.45672922169382e-07`**, **`mean_absolute_error = 1.85099123046224e-08`** (`tolerance = 1e-4`, `additivity_holds = true`); Top-1 feature `min_seg_size_forward` (`mean_abs_shap = 0.080308`, `15.64%`).

---

## Section F: Sample CSV Documentation

Verified directly by reading both files on disk and executing `validate_and_prepare_uploaded_data()` + `run_dashboard_inference()` (`dashboard/inference.py`):

| File Name | Actual Shape | Column Schema | Exact Composition & Live Dual-Engine Outputs | Purpose in Project |
| :--- | :---: | :--- | :--- | :--- |
| **`dashboard/sample_flows.csv`** | **50 rows × 84 cols** | Full CICIDS2017 SOC Schema (`76` statistical features + `7` metadata columns [`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`] + ground-truth `Label`) | `40` Dataset A Test flows (`Normal: 8`, `DDoS: 8`, `Port Scan: 8`, `Botnet: 8`, `Brute Force: 8`) + `10` Dataset C Held-Out flows (`DoS Hulk: 4`, `Heartbleed: 2`, `DoS slowloris: 2`, `Infiltration: 2`). **Live Output:** DT predicts `Normal: 18, DDoS: 8, Port Scan: 8, Botnet: 8, Brute Force: 8`; IF flags `Anomaly: 18, Normal: 32`; Severity spans all 5 tiers (`Critical: 4, High: 12, Medium: 22, Low: 6, Informational: 6`); Triage spans all 4 branches (`Confirmed Attack: 6 [4 DDoS, 2 Port Scan]`, `Attack Signature: 26`, `Suspicious Anomaly: 12`, `Benign Traffic: 6`); triggers `44` `AlertStore` alerts. | Primary 1-click UI demonstration batch (`Load 50-Flow Sample`) showcasing full SOC context, dual-engine triage, and all 5 severity tiers. |
| **`dashboard/sample_76features_only.csv`** | **20 rows × 76 cols** | Pure 76-Feature Baseline Schema (exact `PRIMARY_FEATURE_COLUMNS`, `0` metadata cols, `0` `Label` col) | **Live Output:** DT predicts `DDoS: 10, Port Scan: 10`; IF flags `Normal: 20`; Severity maps to `High: 10, Low: 10`. | Minimal schema-compliance & automated test fixture proving ingestion without metadata or labels (`tests/test_dashboard_inference.py`). |

- **Older Conflicting Statements Resolved:**
  - `docs/FINAL_PROJECT_HANDOVER.md` (lines 205–206) and `results/experiments/phase4_prompt04_project_closure_report.md` (lines 44–45) erroneously state **`25` flows** for `sample_flows.csv` and **`10` flows** for `sample_76features_only.csv`.
  - `README.md` (line 262) erroneously states **`50-row`** for `sample_76features_only.csv`.
- **Recommended Wording for Final Report:** Explicitly document `dashboard/sample_flows.csv` as **50 flows × 84 columns** (reconstructed in Phase 2 from verified test and held-out splits) and `dashboard/sample_76features_only.csv` as **20 flows × 76 columns**.

---

## Section G: Environment, Dependencies & Test Verification

### Item G.1 — Active Environment & `requirements.txt` Audit
- **Verified `.venv` Runtime (`python.exe` / `importlib.metadata`):**
  - **OS / Platform:** `Windows-10-10.0.19045-SP0` (Windows 64-bit)
  - **Python:** **`3.13.7`** (MSC v.1944 64 bit AMD64)
  - **`scikit-learn`:** **`1.9.1`**
  - **`shap`:** **`0.54.1`** (matches `models/shap_explainer.joblib['metadata']['shap_version']`)
  - **`streamlit`:** **`1.66.1`** (note: why Phase 5 replaced `use_container_width=True` with `width="stretch"`)
  - **`pyarrow`:** **`26.0.0`** (**MISSING from `requirements.txt`!** Required for all `.parquet` reads/writes via `pandas` and `pyarrow.parquet`)
  - **`pandas`:** **`3.1.0`** | **`numpy`:** **`2.5.4`** | **`joblib`:** **`1.6.0`** | **`plotly`:** **`7.1.0`** | **`matplotlib`:** **`3.11.2`** | **`seaborn`:** **`0.13.2`** | **`pytest`:** **`9.2.0`** | **`jupyter`:** **`1.1.1`** | **`ipykernel`:** **`7.4.0`**
  - **Absent from `.venv`:** `playwright`, `selenium`, `pyppeteer` (confirmed not installed).
- **`requirements.txt` Findings:** All 12 entries (`pandas`, `numpy`, `scikit-learn`, `shap`, `streamlit`, `matplotlib`, `seaborn`, `plotly`, `joblib`, `jupyter`, `ipykernel`, `pytest`) are **completely unpinned**, and **`pyarrow` is omitted**. (No packages or files modified in this prompt.)
- **Older Conflicting Values:** `FINAL_ACADEMIC_PROJECT_REPORT.md` Appendix E lists stale versions (`scikit-learn 1.6.1`, `shap 0.46.0`, `streamlit 1.42.0`, `plotly 6.0.0`, `pandas 2.2.3`, `numpy 2.2.3`, `pyarrow 19.0.0`, `joblib 1.4.2`). `phase4_prompt04` closure lists `streamlit 1.51.0`.

### Item G.2 — Authoritative Dashboard Architecture & Test Suite State
- **Dashboard Structure:** **6 consolidated pages** (`Security Overview`, `Traffic Analysis`, `AI Detection & Explainability`, `Network Intelligence`, `Security Alerts`, `Model Performance`) implemented across `dashboard/views/*.py`, themed via `dashboard/theme.py` + `.streamlit/config.toml` (Dark SOC `#0B1120` / `#111827` / `#14B8A6`), plus collapsible `Technical Settings & Documentation` drawer (`show_tech_docs`) — superseding legacy **8-page** (`README.md`, `FINAL_ACADEMIC_PROJECT_REPORT.md`) and **7-view** (`FINAL_PROJECT_HANDOVER.md`) descriptions.
- **Automated Test Suite (`tests/`, Post-Phase 5 Verified):** **275 / 275 passed in 67.44s** across **18 test modules** (plus `scratch/smoke_test_streamlit.py`: HTTP `200`, `3.88s` startup, clean teardown):
  `test_risk_scoring.py` (`25`), `test_explanation_fidelity_validation.py` (`27`), `test_alerts.py` (`23`), `test_source_analysis.py` (`22`), `test_explainability_improvements.py` (`21`), `test_preprocessing.py` (`20`), `test_dashboard_e2e.py` (`18`), `test_topology.py` (`18`), `test_dashboard_inference.py` (`16`), `test_model_comparison.py` (`15`), `test_dashboard_multiperspective_explainability.py` (`13`), `test_data_loader.py` (`11`), `test_phase5_dashboard_corrections.py` (`11`), `test_dashboard_explainability.py` (`9`), `test_anomaly_detection.py` (`7`), `test_phase4_dashboard_ui.py` (`7`), `test_model_training.py` (`6`), `test_shap_explainability.py` (`6`).
- **Older Conflicting Totals:** Reports cite `191` (`13` suites), `252` (`16` suites), `257`, `264`, and `270` from prior phases.

---

## Section 4: Authoritative Technical Claim Framing (Mandatory Corrections)

| Technical Boundary | Legacy Offending Statement(s) | Authoritative Recommended Wording for Final Report |
| :--- | :--- | :--- |
| **Held-Out Attack Detection vs. Guaranteed Zero-Day Detection** | `PHASE2_DATA_INGESTION_REPORT.md` (`"Zero-day / unseen"`); `FINAL_PROJECT_HANDOVER.md` (`"zero-day traffic"`); `phase4_prompt04` line 145 (`"novel, zero-day attack patterns"`). | *"Evaluations on Dataset C ($N = 254,888$ flows across 9 attack families excluded from supervised training) measure **statistical novelty detection on held-out CICIDS2017 testbed attack categories**, not guaranteed discovery of real-world zero-day exploits in arbitrary enterprise networks. Moreover, 90.66% of Dataset C consists of `DoS Hulk`, and Payload/Layer-7 web attacks (`SQL Injection`, `Web Brute Force`) remain undetected (`0.00%`) at the 1.0% operational FPR budget. Where the UI displays `'Suspicious Anomaly (Potential Zero-Day / Novelty)'`, that string denotes an analyst triage queue indicator for unmodeled outliers."* |
| **File-Based CSV Analysis vs. Live Packet Capture** | `FINAL_ACADEMIC_PROJECT_REPORT.md` line 819 (`"Real-time SOC alert console"`); `FINAL_PROJECT_HANDOVER.md` line 132 (`"real-time batch CSV ingestion"`). | *"XAI-NIDS operates exclusively on **offline tabular netflow CSV batches** (up to 50,000 rows per upload, processed in 5,000-row chunks) formatted as CICFlowMeter statistics or the 76-feature schema. It performs no live NIC packet capture (PCAP sniffing), TCP reassembly, or continuous Kafka/Zeek stream ingestion. Reported CPU throughputs (`4.86M fps` DT; `149k`/`61k fps` IF) reflect in-memory NumPy matrix inference rather than 10 Gbps wire-speed capture."* |
| **Analyst Triage vs. Automated Prevention** | `FINAL_ACADEMIC_PROJECT_REPORT.md` Table 8.1 (`"Immediate host containment and automated IP blocking"`) & Fig. 8.1 (`"Containment Executed & Logged"`). | *"The SOC dashboard is strictly a **read-only analytical decision-support interface** for alert triage, severity prioritization, source profiling, and investigation logging (`New -> Investigating -> Confirmed Threat / False Positive`). It performs no automated firewall rule modification, host isolation, or active packet blocking."* |
| **SHAP Contributions vs. Causal Explanations** | Compliant in recent Phase 2–5 docs; must be safeguarded in updated Ch. 7–8. | *"SHAP (`TreeExplainer`), extracted Decision Tree boolean paths, and Isolation Forest path-deviation profiles quantify **statistical model mechanics and marginal feature attributions** relative to baseline training distributions. They do not establish physical causality, root exploit mechanism, or forensic proof of malicious intent."* |
| **Candidate H9 Role (Offline Experimental vs. Active Production)** | Absent from `FINAL_ACADEMIC_PROJECT_REPORT.md` / `FINAL_PROJECT_HANDOVER.md`. | *"**Baseline Isolation Forest** (`models/isolation_forest.joblib`, `max_samples=256`, $\tau_{\text{raw}} = -0.134832$) remains the **sole active operational anomaly model** driving live inference, triage, and risk scoring. **Candidate H9** (`models/experiments/if_candidate_H9.joblib`, `max_samples=2048, max_features=0.50`, $\tau_{\text{raw}} = -0.074220$) is evaluated strictly as an **offline experimental benchmark candidate** on Page 6."* |

---

## Final Reconciliation Summary Table

| ID | Reconciled Topic | Status | Primary Evidence Basis | Remaining Uncertainty / Caveat |
| :---: | :--- | :---: | :--- | :--- |
| **R-01** | Risk Scoring Formula, Weights & Severity Bands | **Resolved** | `dashboard/risk_scoring.py`, `tests/test_risk_scoring.py` | None |
| **R-02** | Dual-Engine Triage Labels & Conditions | **Resolved** | `dashboard/inference.py` lines 350–369 | None (clarify UI wording scientifically) |
| **R-03** | Alert Lifecycle States & Bulk History Logging | **Resolved** | `dashboard/alerts.py`, `dashboard/views/security_alerts.py` | None |
| **R-04** | Serialized DT, RF (`30` trees), Baseline IF & H9 Specs | **Resolved** | Direct `.joblib` inspection + `src/model_training.py` | None (`6/6` SHA-256 verified intact) |
| **R-05** | Dataset Partition Counts & Validation Confusion Matrices | **Resolved** | `*_labels.parquet`, `model_evaluation_metrics.json`, `preprocessor.joblib` | None (sums exact: `1,803,098 / 386,378 / 386,379 / 254,888`) |
| **R-06** | Attribution of `1,358` NaN Values (`Flow Bytes/s`) | **Resolved** | `docs/dataset_source.md`, `docs/preprocessing_plan.md` | None (`2,867` unique affected rows exact) |
| **R-07** | Supervised DT & RF Metrics & Paired Statistical Tests | **Resolved** | `model_evaluation_metrics.json`, `pspv.json` | Earlier draft timing `1.3539s`/`285,386 fps` & `0.992983` has no saved JSON on disk; use exact JSON (`1.4046s`/`275,074 fps`, `0.992976`) |
| **R-08** | Baseline IF Protocol A vs. B & Candidate H9 Metrics | **Resolved** | `isolation_forest_metrics.json`, `h9_heldout_evaluation.json`, live test verification (`3,238`/`3,288`/`3,300`) | Phase 3 warm batch-latency table (`149,116` vs `61,118 fps`) comes from report stdout rather than persisted JSON (`Requires hardware qualification`) |
| **R-09** | Sample CSV Dimensions & Outputs (`50×84` & `20×76`) | **Resolved** | Direct CSV inspection & `dashboard/inference.py` execution | None |
| **R-10** | `.venv` Environment Versions & Missing `pyarrow` | **Resolved** | `.venv` `importlib.metadata`, `requirements.txt` | `requirements.txt` remains unpinned (`pyarrow` missing) until editing phase |
| **R-11** | Dashboard Structure (`6` pages) & Test Suite (`275` / `18` files) | **Resolved** | `dashboard/views/*.py`, `pytest --collect-only` & `pytest` output | Headless browser screenshots (`L-4`) unexecuted (`playwright`/`selenium` absent) |
| **R-12** | Literature Open Placeholders (`[TOOL-01]`, `[REF-15]`, Arp/Sommer) | **Requires further investigation** | `docs/literature_reference_inventory.md`, `cross_split_duplicate_leakage_audit.md` | Author decision needed in final bibliography editing (citation selection) |
| **R-13** | Candidate H9 Live Production Promotion | **Not applicable** | Project governance & preservation constraint | Explicitly out of scope; Baseline IF stays active operationally |
| **R-14** | Headless Browser Screenshot Automation (`L-4`) | **Not applicable** | `.venv` has no `playwright` / `selenium` | Validated via `AppTest` + HTTP `200` smoke test; not installed per constraint |
