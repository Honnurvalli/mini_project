# XAI-NIDS — Phase 5 Controlled Deployment Fixes Report

**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Reference Audit:** [`docs/PHASE4_DEPLOYMENT_READINESS_AUDIT.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE4_DEPLOYMENT_READINESS_AUDIT.md)  
**Execution Date:** `2026-12-01`  
**Status:** **COMPLETE — VERIFIED** *(Awaiting review before Phase 6)*

---

## 1. Executive Summary

All deployment blockers (`DEP-1`, `DEP-2`, `DEP-4`, `DEP-5`, `DEP-6`) identified in Phase 4 were resolved without changing model weights, thresholds, risk-scoring rules, class mappings, dashboard UI, default Standard Production behavior, release ZIP contents, or Git staging/commit history.

---

## 2. Complete List of Modified & Created Files (`19` Files)

### 2.1 Application & Core Pipeline Path Anchoring (`10` Modified Files)
| File | Modification | Reason |
| :--- | :--- | :--- |
| `dashboard/app.py` | Defined `PROJECT_ROOT = Path(__file__).resolve().parent.parent` and ensured `str(PROJECT_ROOT)` is inserted into `sys.path` prior to `dashboard.*` / `src.*` imports. | Enables `streamlit run dashboard/app.py` (from repo root), `streamlit run app.py` (from `dashboard/`), and `streamlit run Explainable_AI_NIDS/dashboard/app.py` (from parent directory) without `ModuleNotFoundError`. |
| `dashboard/inference.py` | Anchored `DEFAULT_MODELS_DIR`, `DEFAULT_RESULTS_DIR`, and `DEFAULT_SHAP_DIR` to `PROJECT_ROOT = Path(__file__).resolve().parent.parent`. | Prevents `'unavailable'` artifact failures when launched outside repo root. |
| `dashboard/explainability.py` | Anchored `DEFAULT_SHAP_DIR` and `DEFAULT_MODELS_DIR` to `PROJECT_ROOT`. | Ensures global SHAP CSVs/PNGs and model directory resolve independently of CWD. |
| `dashboard/model_comparison.py` | Anchored `DEFAULT_REPORTS_DIR` and added `DEFAULT_H9_EVAL_PATH` anchored to `PROJECT_ROOT` for `get_candidate_h9_benchmark_summary()` and `get_h9_multi_budget_summary()`. | Ensures Page 6 evaluation JSONs and H9 benchmarks load independently of CWD. |
| `dashboard/views/common.py` | Anchored `SAMPLE_FLOWS_PATH` and `SAMPLE_76_PATH` to `PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent`. | Ensures 1-click sample loaders (`dashboard/sample_flows.csv`, `dashboard/sample_76features_only.csv`) work regardless of launch CWD. |
| `src/anomaly_detection.py` | Anchored `DEFAULT_PROCESSED_DIR`, `DEFAULT_MODELS_DIR`, and `DEFAULT_RESULTS_DIR` to `PROJECT_ROOT`. | Removes CWD assumptions in core anomaly detection APIs. |
| `src/data_loader.py` | Anchored `DEFAULT_RAW_DIR` to `PROJECT_ROOT`. | Removes CWD assumptions in raw dataset loader. |
| `src/model_training.py` | Anchored `DEFAULT_PROCESSED_DIR`, `DEFAULT_MODELS_DIR`, and `DEFAULT_RESULTS_DIR` to `PROJECT_ROOT`. | Removes CWD assumptions in supervised training APIs. |
| `src/preprocessing.py` | Anchored `DEFAULT_ARTIFACT_PATH` and `DEFAULT_PROCESSED_DIR` to `PROJECT_ROOT`. | Removes CWD assumptions in preprocessing pipeline APIs. |
| `src/shap_explainability.py` | Anchored `DEFAULT_PROCESSED_DIR`, `DEFAULT_MODELS_DIR`, and `DEFAULT_SHAP_DIR` to `PROJECT_ROOT`. | Removes CWD assumptions in SHAP explainability APIs. |

### 2.2 Git Ignore, Dependencies, Runtime Version & Streamlit Config (`5` Files)
| File | Action | Modification & Reason |
| :--- | :---: | :--- |
| `.gitignore` | **Modified** | Added `!models/experiments/hgbc_regdeep_g0.5.joblib` so the opt-in Stage-2 Cascade model is included in Git-based deployments; added `/archive/` and `/docs/archive/` to exclude archived `scratch/` scripts, `25` unused screening binaries (`16.40 MB`), and historical phase logs from deployment staging without deleting local files. |
| `requirements.txt` | **Modified** | Scoped strictly to the `9` required runtime packages with exact pinned versions (`pandas==3.1.0`, `numpy==2.5.4`, `scikit-learn==1.9.1`, `shap==0.54.1`, `streamlit==1.66.1`, `pyarrow==26.0.0`, `matplotlib==3.11.2`, `plotly==7.1.0`, `joblib==1.6.0`), removing unused `seaborn` and dev/test-only `pytest`, `jupyter`, `ipykernel`; documented Python `3.13` (`3.13.7` verified). |
| `requirements-dev.txt` | **Created** | Created development/testing manifest referencing `-r requirements.txt` plus `pytest==9.2.0`, `jupyter==1.1.1`, `ipykernel==7.4.0`. |
| `.python-version` | **Created** | Added `3.13` to document and configure the supported Python runtime matching the pinned wheels and `.joblib` artifacts. |
| `.streamlit/config.toml` | **Modified** | Added `[server]\nmaxUploadSize = 50` (capping raw HTTP upload payloads at `50 MB`, safely supporting `50,000`-row CICIDS2017 CSVs while protecting container RAM from Streamlit's `200 MB` default). |

### 2.3 Dataset-Independent Testing (`4` Files: `2` Modified + `2` Created Fixtures)
| File | Action | Modification & Reason |
| :--- | :---: | :--- |
| `tests/fixtures/test_explainability_reference_rows.parquet` | **Created** | Extracted the exact `8` real CICIDS2017 test feature rows (`[0, 266, 2810, 19857, 34110, 80277, 230305, 255207]`, `50,906 B`) from `dataset/processed/test_features.parquet`, verified bit-for-bit identical. |
| `tests/fixtures/test_explainability_reference_labels.parquet` | **Created** | Extracted the matching `8` exact labels (`2,157 B`) from `dataset/processed/test_labels.parquet`. |
| `tests/test_explainability_improvements.py` | **Modified** | Anchored `models/` paths to `PROJECT_ROOT`; loads `dataset/processed/test_features.parquet` when present locally and seamlessly falls back to `tests/fixtures/test_explainability_reference_rows.parquet` via `_IndexedRowFrame` when absent, preserving all assertions with `0` skipped tests. |
| `tests/test_explanation_fidelity_validation.py` | **Modified** | Anchored `models/` and `dataset/` paths to `PROJECT_ROOT`; falls back cleanly to `tests/fixtures/test_explainability_reference_*.parquet` when full Parquets are absent, preserving all `0` skipped tests and exact assertions. |

---

## 3. Upload & Session Persistence Behaviour (Documented)

- **Upload Guardrails:** `.streamlit/config.toml` caps raw CSV upload size at **`50 MB`** (`[server] maxUploadSize = 50`), complementing the application-level `MAX_UPLOAD_ROWS = 50000` check in `dashboard/inference.py` (`validate_and_prepare_uploaded_data()`), `5,000`-row chunked batch scoring, and UTF-8 $\to$ `cp1252` fallback.
- **In-Memory Session Persistence:** `AlertStore` (`dashboard/alerts.py`), `SourceTracker` (`dashboard/source_analysis.py`), `active_analysis`, `staged_dataset`, and `alert_history` reside exclusively in `st.session_state` in browser/worker memory. No external database is used; alerts and source histories persist across page navigation and Streamlit reruns within an active session, can be exported via CSV on Pages 2, 4, and 5, and reset when the browser session closes or the hosting worker restarts.

---

## 4. Verification Results

1. **Complete Pytest Regression Suite (`.\.venv\Scripts\python.exe -m pytest -q`):**
   - **Result:** **`304 passed in 116.73s (0:01:56)`** (`0` failed, `0` skipped across all `21` test modules).
2. **Simulated Dataset-Free Pytest Verification (`test_explainability_improvements.py` + `test_explanation_fidelity_validation.py` with `dataset/processed/test_*.parquet` shadowed as absent):**
   - **Result:** **`48 passed in 9.43s`** (`0` failed, `0` skipped; confirms zero assertions weakened and zero skips in dataset-free environments).
3. **Multi-Working-Directory Dashboard Startup (`AppTest.from_file(...)`):**
   - **Repository Root (`Explainable_AI_NIDS/`):** `rc=0`, `0` exceptions, all `6` artifact groups `'loaded'`, both sample CSV paths verified present.
   - **Dashboard Subdirectory (`Explainable_AI_NIDS/dashboard/`):** `rc=0`, `0` exceptions, all `6` artifact groups `'loaded'`, both sample CSV paths verified present.
   - **Parent Directory (`Documents/`):** `rc=0`, `0` exceptions, all `6` artifact groups `'loaded'`, both sample CSV paths verified present.
4. **Standard Production & Experimental Cascade Sample Inference (executed from `dashboard/` CWD):**
   - `dashboard/sample_flows.csv`: `50` rows, `41` alerts (`Risk Score >= 15.0`), `11` Stage-2 routed flows in Cascade mode, Isolation Forest `Anomaly Flag` identical across modes (`if_identical=True`).
   - `dashboard/sample_76features_only.csv`: `20` rows, `20` alerts, `5` Stage-2 routed flows in Cascade mode, Isolation Forest `Anomaly Flag` identical across modes (`if_identical=True`).
5. **`.gitignore` Verification (`git check-ignore -v`):**
   - `models/experiments/hgbc_regdeep_g0.5.joblib` $\to$ un-ignored (`!models/experiments/hgbc_regdeep_g0.5.joblib`).
   - `archive/models_experiments/*` & `archive/scratch/*` $\to$ ignored (`/archive/`).
   - `docs/archive/*` $\to$ ignored (`/docs/archive/`).
6. **Model, Release ZIP & Git State Preservation:**
   - All `7` `.joblib` artifacts (`decision_tree.joblib`, `isolation_forest.joblib`, `preprocessor.joblib`, `random_forest.joblib`, `shap_explainer.joblib`, `hgbc_regdeep_g0.5.joblib`, `if_candidate_H9.joblib`) and `release/XAI_NIDS_Final_Submission.zip` match their exact baseline SHA-256 digests (`ALL_HASHES_MATCH=True`).
   - Git staged index verified unchanged at **`76`** entries; zero `git add`, `git reset`, `git commit`, or `git push` executed.
