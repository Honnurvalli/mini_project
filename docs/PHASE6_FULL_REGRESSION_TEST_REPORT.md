# XAI-NIDS — Phase 6 Full Functional Regression Test Report

**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Execution Date:** `2026-12-01`  
**Execution Mode:** **Strictly READ-ONLY** *(All tests executed with `PYTHONDONTWRITEBYTECODE=1` / `-B` and `-p no:cacheprovider`; zero existing project files, models, datasets, configurations, or Git state modified)*  
**Overall Verdict:** **`PASS`** *(304/304 automated tests passed, 48/48 dataset-free fallback tests passed, all 6 dashboard pages & dual modes verified, live headless HTTP `200` verified, all 7 model SHA-256 hashes & 76 staged Git entries unchanged; documented testing boundaries & Git/platform prerequisites noted in Section 7)*

---

## 1. Automated Pytest Suite Verification

Command executed:
```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"; .\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -v --tb=short
```
- **Total Outcome:** **`304 passed in 113.09s (0:01:53)`** (`0` failed, `0` skipped, `21` modules).

### Per-Module Pass Breakdown (`21` Modules, `304` Tests)
| Test Module | Passed | Failed | Skipped |
| :--- | :---: | :---: | :---: |
| `tests/test_alerts.py` | 23 | 0 | 0 |
| `tests/test_anomaly_detection.py` | 7 | 0 | 0 |
| `tests/test_dashboard_e2e.py` | 18 | 0 | 0 |
| `tests/test_dashboard_explainability.py` | 9 | 0 | 0 |
| `tests/test_dashboard_inference.py` | 16 | 0 | 0 |
| `tests/test_dashboard_multiperspective_explainability.py` | 13 | 0 | 0 |
| `tests/test_data_loader.py` | 11 | 0 | 0 |
| `tests/test_explainability_improvements.py` | 21 | 0 | 0 |
| `tests/test_explanation_fidelity_validation.py` | 27 | 0 | 0 |
| `tests/test_model_comparison.py` | 15 | 0 | 0 |
| `tests/test_model_training.py` | 6 | 0 | 0 |
| `tests/test_phase4_dashboard_ui.py` | 7 | 0 | 0 |
| `tests/test_phase5_dashboard_corrections.py` | 11 | 0 | 0 |
| `tests/test_phase9a_csv_and_samples.py` | 12 | 0 | 0 |
| `tests/test_phase9b_dashboard_fixes.py` | 8 | 0 | 0 |
| `tests/test_phase9c_hybrid_cascade.py` | 9 | 0 | 0 |
| `tests/test_preprocessing.py` | 20 | 0 | 0 |
| `tests/test_risk_scoring.py` | 25 | 0 | 0 |
| `tests/test_shap_explainability.py` | 6 | 0 | 0 |
| `tests/test_source_analysis.py` | 22 | 0 | 0 |
| `tests/test_topology.py` | 18 | 0 | 0 |
| **Total** | **304** | **0** | **0** |

### Dataset-Free Fixture Fallback Verification
Executed `test_explainability_improvements.py` and `test_explanation_fidelity_validation.py` with `dataset/processed/test_features.parquet` and `test_labels.parquet` mocked as absent (`Path.is_file` / `Path.exists` returning `False` for those paths):
- **Outcome:** **`48 passed in 13.42s`** (`0` failed, `0` skipped), confirming full coverage via `tests/fixtures/test_explainability_reference_rows.parquet` and `test_explainability_reference_labels.parquet`.

---

## 2. Six-Page Dashboard & Interactive Workflow Verification (`AppTest` + Headless HTTP)

| Check Area | Verification Scope & Observed Result | Status |
| :--- | :--- | :---: |
| **Page 1: Security Overview** | Loaded cleanly with `50`-flow active batch (`0` exceptions, KPI metrics, charts, model registry). | **PASS** |
| **Page 2: Traffic Analysis** | Loaded `dashboard/sample_flows.csv` (`50 x 84`) and `dashboard/sample_76features_only.csv` (`20 x 76`) via 1-click staging buttons + `Run Dual-Engine Analysis` (`0` exceptions). | **PASS** |
| **Page 3: AI Detection & Explainability** | Rendered DT rules, dual-scale SHAP, IF path-deviation profile, and global SHAP tabs (`0` exceptions). | **PASS** |
| **Page 4: Network Intelligence** | Rendered RFC 1918 vs. WAN source analysis and Sankey topology without exceptions. | **PASS** |
| **Page 5: Security Alerts** | Verified cumulative `AlertStore` (`41` alerts generated from `sample_flows.csv`) and queue rendering (`0` exceptions). | **PASS** |
| **Page 6: Model Performance** | Verified Test/Validation dynamic radio switch (`Validation Partition (386,378 records)`), DT vs. RF tables/charts, Baseline IF, and offline Candidate H9 section (`0` exceptions). | **PASS** |
| **Technical Docs Drawer** | Toggled `show_tech_docs` sidebar toggle to `True` (`0` exceptions). | **PASS** |
| **Live Headless HTTP Server** | Launched `streamlit run dashboard/app.py --server.headless true --server.port 8519 --server.address 127.0.0.1` and verified `GET /_stcore/health` $\to$ `200 (ok)` and `GET /` $\to$ `200`. | **PASS** |

---

## 3. Model, Cascade, Dual-Scale XAI & Risk Verification

- **Standard Production Default Confirmed:** Initial state `supervised_engine_mode == 'dt_baseline'`. On `sample_flows.csv` (`50` flows): DT predictions `{'Normal': 18, 'DDoS': 8, 'Port Scan': 8, 'Botnet': 8, 'Brute Force': 8}`, Isolation Forest anomalies `15`, actionable `AlertStore` alerts `41`.
- **Experimental Cascade Mode (`DT -> hgbc_regdeep_g0.5`) Verified:** Opt-in sidebar switch set `supervised_engine_mode == 'hybrid_cascade'`. Re-running `sample_flows.csv` routed **`11 / 50`** uncertain DT flows (`[18, 21, 27, ...]`) to Stage-2 HGBC while leaving non-routed flows at Stage-1 DT.
- **Isolation Forest Unchanged Across Modes:** Verified bitwise identical `Anomaly Flag` and `Anomaly Score Raw` columns across Standard Production and Experimental Cascade runs (`IF_identical=True`).
- **Dual-Scale SHAP & Rule Verification (`AI Detection & Explainability`):**
  - **Stage-1 Non-Routed Flow:** `attribution_scale == 'probability'` ($\Delta P$), `additivity_holds == True` (`additivity_error = 1.23e-09`), DT rules and IF path profile populated.
  - **Stage-2 Routed Flow:** `attribution_scale == 'raw_log_odds'` ($\Delta z$), `additivity_holds == True` (`additivity_error = 1.73e-14`), strictly separated from $\Delta P$.

---

## 4. Sample CSV & External Upload Edge-Case Verification

- **`dashboard/sample_flows.csv` (`50 x 84`):** Validated, preprocessed, scored (`41` alerts), and explained end-to-end.
- **`dashboard/sample_76features_only.csv` (`20 x 76`):** Validated via UI 1-click button + analysis (`20` rows: `{'DDoS': 10, 'Port Scan': 10}`, `20` alerts).
- **External CSV Edge Cases Verified:**
  - `cp1252` encoding fallback (`read_csv_with_encoding_fallback` decoded `0x96` en-dash bytes cleanly as `'cp1252'`).
  - Partial non-numeric coercion diagnostics (`analyze_numeric_coercion` flagged `1` coerced invalid token in `Flow Bytes/s`).
  - Missing required feature rejection (`ValueError: Missing 1 required feature`).
  - Empty row rejection (`0` data rows raised `ValueError`).
  - Memory guardrail (`50,010` rows raised `ValueError` referencing `50,000`-row limit).

---

## 5. Deployment, Multi-CWD & Runtime Dependency Verification

- **Multi-CWD `AppTest` Startup (`3 / 3` Passed):**
  - Repository root (`Explainable_AI_NIDS/`): `rc=0`, all `6` artifact registry entries `'loaded'`, both sample CSVs resolved.
  - Dashboard subdirectory (`Explainable_AI_NIDS/dashboard/`): `rc=0`, all `6` artifact registry entries `'loaded'`, both sample CSVs resolved.
  - Parent directory (`Documents/`): `rc=0`, all `6` artifact registry entries `'loaded'`, both sample CSVs resolved.
- **Runtime Dependencies (`requirements.txt` & `.python-version`):** Verified `.python-version` = `3.13` (running `3.13.7`) and all `9` pinned runtime packages match installed `.venv` versions (`pandas==3.1.0`, `numpy==2.5.4`, `scikit-learn==1.9.1`, `shap==0.54.1`, `streamlit==1.66.1`, `pyarrow==26.0.0`, `matplotlib==3.11.2`, `plotly==7.1.0`, `joblib==1.6.0`).

---

## 6. Model, Release ZIP & Git Integrity Verification

| Artifact / State | Pre-Test vs. Post-Test | SHA-256 / Count |
| :--- | :---: | :--- |
| `models/decision_tree.joblib` | **UNCHANGED** | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` |
| `models/isolation_forest.joblib` | **UNCHANGED** | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` |
| `models/preprocessor.joblib` | **UNCHANGED** | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` |
| `models/random_forest.joblib` | **UNCHANGED** | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` |
| `models/shap_explainer.joblib` | **UNCHANGED** | `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | **UNCHANGED** | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` |
| `models/experiments/if_candidate_H9.joblib` | **UNCHANGED** | `a5af7a872f3c88e5c9bfa82d697553d56d033c6a71209c8cd040b8594a3e2338` |
| `release/XAI_NIDS_Final_Submission.zip` | **UNCHANGED** | `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d` |
| Git Staged Index (`git diff --cached --name-only`) | **UNCHANGED** | `76` staged entries |
| Working Tree (`git status --short`) | **UNCHANGED** | Identical pre-test and post-test (`0` unexpected writes or cache side effects) |

---

## 7. Untested Boundaries & Remaining Deployment Prerequisites

1. **Interactive Desktop Browser Visual Capture (`[FIGURE PLACEHOLDER 8.3]`):** All UI pages and interactions were verified programmatically via Streamlit `AppTest` and live HTTP `200` probing; automated headless Chromium/Edge screenshot rendering was not run because `playwright`/`selenium` are not installed in `.venv`.
2. **Fresh-Environment `pip install -r requirements.txt`:** Runtime package versions were verified inside `.venv` rather than provisioning a separate blank virtualenv or Docker container.
3. **Git Commit / Push & Cloud Provisioning (Non-Code Blockers):** All technical deployment fixes are complete, but `76` Phase 7 staged entries and working-tree changes from Phases 8B–10 + Cleanup Phases 2–6 await explicit user authorization to stage, commit, and push to GitHub before connecting a Git-backed platform such as Streamlit Community Cloud (selecting Python `3.13` in Advanced Settings). Similarly, `release/XAI_NIDS_Final_Submission.zip` remains frozen at Phase 7 until release packaging is separately authorized.

---

**Final Phase 6 Verdict:** **`PASS`**
