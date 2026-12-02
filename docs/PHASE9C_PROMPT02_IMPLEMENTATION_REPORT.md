# Phase 9C — Prompt 02 Implementation Report: Controlled Opt-In Hybrid Cascade Integration

**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Implementation Date:** `2026-11-27`  
**Reference Design:** [`docs/PHASE9C_PROMPT01_HYBRID_INTEGRATION_DESIGN.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE9C_PROMPT01_HYBRID_INTEGRATION_DESIGN.md)  
**Authorization Scope:** Controlled opt-in dashboard integration only — **NOT production model promotion**.

---

## 1. Implementation Summary

The experimentally validated two-stage supervised cascade (`models/decision_tree.joblib` $\rightarrow$ `models/experiments/hgbc_regdeep_g0.5.joblib`, gated at `max_prob < 1.0 - 1e-12`) has been integrated into `XAI-NIDS` strictly as an **explicit opt-in experimental classification mode**:

- **Default Behavior Preserved:** **Standard Production Mode** (`dt_baseline`, Champion Decision Tree + Baseline Isolation Forest) remains the default on startup, in `init_session_state()`, and in `run_dashboard_inference(..., use_cascade=False)`.
- **Opt-In Experimental Mode:** Analysts can toggle **Experimental Cascade (`DT -> HGBC g0.5`)** in the sidebar without restarting the app and switch back to Standard Production Mode at any time.
- **Downstream & Anomaly Invariance:** Baseline Isolation Forest (`models/isolation_forest.joblib`, threshold `-0.134832`), `risk_scoring`, `AlertStore`, `SourceTracker`, `topology`, `model_comparison`, and CSV exports remain backward-compatible and numerically consistent.
- **Dual-Stage Explainability:** Stage-1 non-routed flows preserve interventional probability SHAP ($\Delta P$), while Stage-2 routed flows execute `shap.TreeExplainer(hgbc_model, model_output="raw")` (`tree_path_dependent`) strictly labeled in **raw log-odds / margin units ($\Delta z$)** without mixing scales.

---

## 2. Exact Files Created and Modified

| File | Action | Summary of Changes |
| :--- | :---: | :--- |
| [`dashboard/inference.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/inference.py) | Modified | Added `compute_file_sha256`, `validate_hgbc_cascade_artifact`, `_decode_hgbc_predictions`, optional SHA-256-verified `hgbc_cascade` registry slot in `load_all_dashboard_artifacts`, opt-in `use_cascade` routing (`max_prob < 1.0 - 1e-12`) and backward-compatible provenance columns in `run_dashboard_inference`, plus cascade summary telemetry in `compute_dashboard_summary_metrics`. |
| [`src/shap_explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/shap_explainability.py) | Modified | Tagged DT output with `attribution_scale="probability"`; added `create_hgbc_raw_tree_explainer` and `generate_hgbc_raw_shap_explanation` (`model_output="raw"`, integer index decoding via `target_classes`, raw margin additivity & softmax consistency checks, explicit `Δz` labels). |
| [`src/explainability_services.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/explainability_services.py) | Modified | Added `explain_cascade_flow_comprehensive` routing Stage-1 vs Stage-2 XAI strictly by `max_prob < 1.0 - 1e-12`, marking DT rule paths as `routing_trigger` when escalated, and keeping `explain_flow_comprehensive` unchanged. |
| [`src/__init__.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/__init__.py) | Modified | Exported `create_hgbc_raw_tree_explainer`, `generate_hgbc_raw_shap_explanation`, and `explain_cascade_flow_comprehensive`. |
| [`dashboard/explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/explainability.py) | Modified | Updated `render_local_attribution_figure` to render `raw_log_odds` (`Δz`, `Not ΔP`) titles/axes distinctly from probability plots (`ΔP`); extended `explain_flow_multiperspective` with opt-in `use_cascade` support. |
| [`dashboard/alerts.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/alerts.py) | Modified | Strengthened `compute_batch_signature` to hash full DataFrame row contents (preventing middle-row collision across modes) and annotated cascade alerts cleanly in `notes` without altering `ALERT_TABLE_COLUMNS`. |
| [`dashboard/source_analysis.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/source_analysis.py) | Modified | Strengthened `SourceTracker.compute_batch_signature` to hash full DataFrame row contents, retained `Classification Mode` / `Supervised Decision Stage` in `add_batch`, and excluded internal `Decision Tree Confidence` float from drilldown clutter. |
| [`dashboard/views/common.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/common.py) | Modified | Added `supervised_engine_mode` (`dt_baseline` default), mode-salted `batch_signature` in `execute_inference_and_store`, `xai_flow_selector` reset on batch re-run/clear, and cascade metadata in Technical Documentation. |
| [`dashboard/app.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/app.py) | Modified | Added sidebar `Classification Mode` radio (`supervised_engine_mode_ui`) defaulting to Standard Production and `HGBC Stage 2 (Exp.)` status badge (`STANDBY` / `OPT-IN` / `N/A`). |
| [`dashboard/views/traffic_analysis.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/traffic_analysis.py) | Modified | Added active mode banner, updated `already_analysed` check to require `active_batch_mode == selected_mode`, safe `try/except` inference guard, cascade routing telemetry, and dynamic `DT Prediction` vs `Cascade Prediction` display labels. |
| [`dashboard/views/security_overview.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/security_overview.py) | Modified | Updated KPI subtext for active batch mode and added `HGBC Stage 2 (hgbc_regdeep_g0.5)` row to Model & Artifact Availability. |
| [`dashboard/views/ai_explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/ai_explainability.py) | Modified | Added lazy `@st.cache_resource` `_get_cached_hgbc_explainer`, mode/stage-aware `flow_cache_key`, jump-state `xai_flow_selector` sync fix, Stage-1 Routing Trigger banner, and dedicated Section B Stage-2 HGBC `Δz` raw log-odds UI. |
| [`tests/test_phase9c_hybrid_cascade.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/tests/test_phase9c_hybrid_cascade.py) | Created | 9 comprehensive unit, SHAP, downstream compatibility, error-handling, and Streamlit `AppTest` verification tests covering all 20 prompt test requirements. |
| [`docs/PHASE9C_PROMPT02_IMPLEMENTATION_REPORT.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE9C_PROMPT02_IMPLEMENTATION_REPORT.md) | Created | This implementation and verification report. |

---

## 3. Model Artifact & Release Archive Hashes (Before vs. After)

All protected artifacts and the submission ZIP were hashed before and after implementation and matched identically:

| Artifact Path | SHA-256 Before Implementation | SHA-256 After Implementation | Status |
| :--- | :--- | :--- | :---: |
| `models/decision_tree.joblib` | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` | **UNCHANGED** |
| `models/random_forest.joblib` | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` | **UNCHANGED** |
| `models/isolation_forest.joblib` | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` | **UNCHANGED** |
| `models/preprocessor.joblib` | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` | **UNCHANGED** |
| `models/shap_explainer.joblib` | `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` | `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` | **UNCHANGED** |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` | **UNCHANGED** |
| `release/XAI_NIDS_Final_Submission.zip` | `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d` | `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d` | **UNCHANGED** |

---

## 4. Mode Selection, Routing, and HGBC Class Mapping Verification

- **Mode Selection:** Controlled by `st.session_state["supervised_engine_mode"]` (default `dt_baseline` / `"Standard Production (Decision Tree)"`) and sidebar radio `supervised_engine_mode_ui`. When `hgbc_cascade` fails loading or SHA-256 verification, the experimental option is omitted cleanly and the UI stays in Standard Production Mode.
- **Routing Gate:** Inside `run_dashboard_inference(..., use_cascade=True)`, Stage 1 computes `dt_probas = dt_model.predict_proba(X_batch_imputed)` and `batch_dt_conf = dt_probas.max(axis=1)`. Only flows satisfying `batch_dt_conf < 1.0 - 1e-12` are passed to `hgbc_model`; all other flows retain Stage-1 Decision Tree predictions and confidences. On `dashboard/sample_flows.csv` (`50` flows), exactly `11` flows (`[18, 21, 27, 31, 32, 34, 35, 36, 37, 38, 39]`) route to Stage 2 while `39` remain on Stage 1.
- **Backward-Compatible Provenance Columns (Cascade Mode Only):** `Classification Mode`, `Supervised Decision Stage` (`"Stage 1: Decision Tree"` vs `"Stage 2: HGBC (g0.5)"`), `Stage 2 Routed`, `Decision Tree Prediction`, and `Decision Tree Confidence`, while all standard columns (`Supervised Prediction`, `Prediction Confidence`, `Confidence_Value`, `Isolation Forest Score`, `Anomaly Score Raw`, `Anomaly Flag`, `Risk Score`, `Severity`, `Analyst Triage Status`) retain identical semantics.
- **HGBC Class Mapping Verification:** `validate_hgbc_cascade_artifact` and `_decode_hgbc_predictions` verify that `hgbc_model.classes_` (`[0, 1, 2, 3, 4]`) aligns 1-to-1 with `artifact["target_classes"]` (`['Normal', 'Port Scan', 'DDoS', 'Brute Force', 'Botnet']`), distinct from Decision Tree's alphabetical `classes_` (`['Botnet', 'Brute Force', 'DDoS', 'Normal', 'Port Scan']`). Out-of-bounds indices or missing `target_classes` raise `ValueError` immediately.

---

## 5. SHAP Implementation & Output-Scale Distinction

- **Stage 1 (Standard Mode OR Non-Routed Cascade Flows):** Uses existing `models/shap_explainer.joblib` (`TreeExplainer`, `feature_perturbation="interventional"`, `model_output="probability"`), tagged `attribution_scale="probability"` (`ΔP`), preserving exact baseline explanations.
- **Stage 2 (Routed Cascade Flows):** Uses `shap.TreeExplainer(hgbc_model, model_output="raw")` (`tree_path_dependent`), selecting the slice matching `model.classes_` $\rightarrow$ `target_classes[cls_idx]`. Tagged `attribution_scale="raw_log_odds"` (`Δz`), rendered with distinct `Raw Log-Odds / Margin Shift Δz` chart labels, `"Not ΔP"` warnings, raw margin metrics (`z(x)`, `z₀`, `Δz`), and softmax probability cross-check.
- **Verified Numerical Additivity on `dashboard/sample_flows.csv`:**
  - **Flow #0** (`Stage 1: Decision Tree`, `Normal`, `scale=probability`): `additivity_error = 1.231e-09`
  - **Flow #18** (`Stage 2: HGBC (g0.5)`, `Port Scan`, `scale=raw_log_odds`): `additivity_error = 1.732e-14`, `softmax_error = 2.331e-15`
  - **Flow #27** (`Stage 2: HGBC (g0.5)`, `Botnet`, `scale=raw_log_odds`): `additivity_error = 1.776e-15`, `softmax_error = 2.220e-16`

---

## 6. Session-State & Cache Isolation Changes

1. **`already_analysed` ([`traffic_analysis.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/traffic_analysis.py)):** Now requires `active_analysis.get("engine_mode") == selected_mode` in addition to `active_file_id == staged_dataset["file_id"]`. Switching modes flags stale results and enables re-analysis.
2. **`flow_cache_key` & `xai_flow_selector` ([`ai_explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/ai_explainability.py), [`common.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/common.py)):** `flow_cache_key` includes `batch_mode` and `decision_stage`; `execute_inference_and_store` and `clear_active_batch` clear `xai_flow_selector`; cross-page jumps sync `st.session_state["xai_flow_selector"] = jumped_flow_idx` so jumped flows always load immediately.
3. **`compute_batch_signature` ([`alerts.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/alerts.py), [`source_analysis.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/source_analysis.py), [`common.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/views/common.py)):** Upgraded to hash full DataFrame row contents and salted with `file_id::selected_mode` in `execute_inference_and_store`, preventing false deduplication collisions when rows change between modes while preserving rerun deduplication within the same mode.

---

## 7. Verification & Test Results

- **Targeted Phase 9C Suite ([`tests/test_phase9c_hybrid_cascade.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/tests/test_phase9c_hybrid_cascade.py)):**
  - `.\.venv\Scripts\python.exe -m pytest tests\test_phase9c_hybrid_cascade.py -v`
  - **Result:** **9 passed in 22.08s** (`0` failed, `0` skipped) — covering all 20 required checks (default mode invariance, HGBC integer decoding, `1.0 - 1e-12` boundary routing, mixed-batch alignment, Stage-2 class-specific SHAP & additivity, IF invariance, schema/risk/alerts/source/topology/CSV compatibility, `AppTest` mode switching & roundtrip, missing/corrupt artifact fallback, and 76-feature sample workflow).
- **Complete Repository Test Suite:**
  - `.\.venv\Scripts\python.exe -m pytest -q`
  - **Result:** **304 passed in 106.08s (0:01:46)** — `0` failed, `0` skipped (`295` existing + `9` new Phase 9C tests).
- **Live Dashboard Startup Smoke Test:**
  - Launched `streamlit run dashboard/app.py --server.headless true --server.port 8519`:
  - **Result:** `HEALTH: 200 ok ROOT: 200`, plus full Streamlit `AppTest` roundtrip switching between Standard Production and Experimental Cascade across Traffic Analysis, AI Explainability, and Security Overview.

---

## 8. Preservation & Operational Confirmations

- **Decision Tree Remains Default:** Confirmed (`dt_baseline` is initialized at startup, selected by default in sidebar, and `use_cascade=False` by default in `run_dashboard_inference`).
- **Isolation Forest Unchanged:** Confirmed (`models/isolation_forest.joblib` hash unchanged; bitwise identical scores and flags across Standard and Cascade modes).
- **No Production Model Promoted:** Confirmed (`models/decision_tree.joblib` untouched; Stage-2 HGBC remains strictly opt-in from `models/experiments/hgbc_regdeep_g0.5.joblib`).
- **Git Staging Preserved:** Confirmed (`git diff --cached --name-only` count = **`76`**; zero `git add`, `reset`, `commit`, `clean`, or `push` commands run).
- **Release ZIP Unmodified:** Confirmed (`release/XAI_NIDS_Final_Submission.zip` SHA-256 = `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d`).

### Remaining Limitations

1. **Cumulative Session Queue Across Mode Switches:** `AlertStore` and `SourceTracker` accumulate across runs within a session; cascade-generated alerts are tagged in `Notes` (`Mode: Experimental Hybrid Cascade (...)`), so analysts testing both modes in one session will see both tagged batches unless they clear the alert queue.
2. **Adversarial / High-Uncertainty Latency:** While typical batches route `~4%` of flows, synthetic or noisy 50,000-row uploads with near-100% DT uncertainty incur `~2.0–3.5 s` Stage-2 HGBC latency.
3. **Scope of Known-Attack & Release Packaging:** Layer-7 Web Attacks remain outside the 5 modeled Dataset A classes; updating `release/XAI_NIDS_Final_Submission.zip` and staging Phase 8B–9C changes remain deferred pending separate authorization.

---

**Final Status:** **`IMPLEMENTATION COMPLETE — ALL CHECKS PASSED`**
