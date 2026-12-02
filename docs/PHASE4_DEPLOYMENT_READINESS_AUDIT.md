# XAI-NIDS — Phase 4 Deployment Readiness Audit (READ-ONLY)

**Project:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Audit Date:** `2026-12-01`  
**Audit Mode:** **Strictly READ-ONLY** *(Zero project files modified, moved, deleted, or reformatted; zero packages installed/upgraded; zero Git changes; no deployment attempted)*  
**Overall Deployment Verdict:** **`NOT READY`** *(for direct Git/cloud deployment without remediation of `.gitignore`, CWD path anchoring, `requirements.txt`, and Python runtime specification; **local execution from repository root inside `.venv` is operational** with `304 / 304` passing tests)*

---

## 1. Executive Summary

| Audit Area | Status | Key Observation |
| :--- | :---: | :--- |
| **1. Application Startup & Paths** | **BLOCKED (High)** | Launches cleanly from repository root (`rc=0`), but **fails from any other CWD** (`dashboard/` or parent dir $\to$ `ModuleNotFoundError`, and even with `PYTHONPATH` set, all `6` model artifacts return `'unavailable'` and `SAMPLE_FLOWS_PATH.is_file()` returns `False`). |
| **2. Model Artifact Availability** | **BLOCKED (High)** | All `7` `.joblib` files exist locally with intact SHA-256 checksums, but `.gitignore` line `55` (`models/experiments/*.joblib`) **ignores `models/experiments/hgbc_regdeep_g0.5.joblib`**, excluding Experimental Cascade Stage 2 from Git-based deployments. `archive/models_experiments/` (`16.40 MB`) is also unignored. |
| **3. Dependencies & Runtime** | **BLOCKED (Medium–High)** | `requirements.txt` pins `13` packages compatible with Python `3.13.7` (`scikit-learn==1.9.1`, `numpy==2.5.4`, `pandas==3.1.0`, `streamlit==1.66.1`), but includes unused/dev-only packages (`seaborn`, `jupyter`, `ipykernel`, `pytest`) and lacks a `.python-version` / runtime specification. |
| **4. Dataset-Independent Execution** | **PASS (Runtime) / NOTE (Tests)** | `dashboard/` has **zero dependencies** on `dataset/raw/` or `dataset/processed/` and runs full inference on `dashboard/sample_flows.csv` & `dashboard/sample_76features_only.csv`. However, `tests/test_explainability_improvements.py` (`L78, L159, L293`) requires `dataset/processed/test_features.parquet` locally. |
| **5. Platform Suitability** | **CONDITIONAL** | Minimal runtime footprint is **`4.62 MB` (`85` files)**; full non-dataset/non-archive repo is **`10.73 MB` (`240` files)**; single-session RSS peaks at **`326.9 MB`** (`50,000` flows, Cascade mode). Suitable for Streamlit Community Cloud (`1 GB` RAM tier) or Docker/VPS for single-session demos, with documented in-memory persistence and concurrency limits. |
| **6. Security & Configuration** | **PASS WITH MINOR NOTES** | Zero hardcoded passwords, tokens, API keys, `eval`/`exec`, or personal Windows paths in `src/`, `dashboard/`, `.streamlit/`, or `tests/`. Dynamic HTML uses `html.escape()`. Minor gap: runtime SHA-256 verification is enforced for `hgbc_regdeep_g0.5.joblib`, not `decision_tree.joblib` or `isolation_forest.joblib`. |
| **7. Regression & Integrity** | **PASS** | **`304 passed in 127.21s (0:02:07)`** (`0` failed, `0` skipped, read-only cache-free run); all `7` model SHA-256 digests, `release/XAI_NIDS_Final_Submission.zip`, and `76` staged Git entries verified unchanged. |

---

## 2. Detailed Findings by Audit Area

### Area 1: Application Startup and Paths

- **Entrypoint Verified:** `dashboard/app.py` is the canonical Streamlit entrypoint (`st.set_page_config` at `L57`, six-page router at `L209-L220`, Technical Settings & Documentation drawer at `L224`).
- **Working-Directory & `sys.path` Failure Evidence:**
  - Running `load_all_dashboard_artifacts()` from **repository root** succeeded (`rc=0`, all `6` registry keys `'loaded'`).
  - Running the exact same import from **`dashboard/`** (`cwd=.../dashboard`) or **parent directory** (`cwd=.../Documents`) **failed (`rc=1`)** with `ModuleNotFoundError: No module named 'dashboard'`.
  - Running from **`dashboard/`** with `PYTHONPATH=<repo_root>` returned `rc=0`, but **every artifact failed to load** (`{'preprocessor': 'unavailable', 'decision_tree': 'unavailable', 'random_forest': 'unavailable', 'isolation_forest': 'unavailable', 'shap_explainer': 'unavailable', 'hgbc_cascade': 'unavailable'}`) and `SAMPLE_FLOWS_PATH.is_file()` returned `False`.
- **Affected Files & Line Numbers (CWD-Relative `Path(...)` Constants):**
  - `dashboard/app.py`: imports `dashboard.*` and `src.*` (`L18-L54`) without ensuring `PROJECT_ROOT = Path(__file__).resolve().parent.parent` is on `sys.path`.
  - `dashboard/inference.py` (`L57-L59`): `DEFAULT_MODELS_DIR = Path("models")`, `DEFAULT_RESULTS_DIR = Path("results/reports")`, `DEFAULT_SHAP_DIR = Path("results/shap")`. (Also `L41-L52` has an import fallback `from risk_scoring import ...` that masks `dashboard.` failure for `risk_scoring`, whereas `from src.data_loader import ...` at `L30` has no fallback.)
  - `dashboard/explainability.py` (`L30-L31`): `DEFAULT_SHAP_DIR = Path("results/shap")`, `DEFAULT_MODELS_DIR = Path("models")`.
  - `dashboard/model_comparison.py` (`L22`, `L373`, `L590`): `DEFAULT_REPORTS_DIR = Path("results/reports")`, `Path("results/experiments/h9_heldout_evaluation.json")` (with fallback to CWD `Path("h9_heldout_evaluation.json")` only).
  - `dashboard/views/common.py` (`L50-L51`): `SAMPLE_FLOWS_PATH = Path("dashboard/sample_flows.csv")`, `SAMPLE_76_PATH = Path("dashboard/sample_76features_only.csv")`.
  - `src/anomaly_detection.py` (`L44-L46`), `src/data_loader.py` (`L20`), `src/model_training.py` (`L41-L43`), `src/preprocessing.py` (`L49-L50`), `src/shap_explainability.py` (`L39-L41`): all default `Path(...)` constants are CWD-relative.
- **Required Fix (Do Not Implement Yet):** Anchor `PROJECT_ROOT = Path(__file__).resolve().parent.parent` in `dashboard/` and `src/` defaults and insert `str(PROJECT_ROOT)` into `sys.path` if absent at top of `dashboard/app.py`.

---

### Area 2: Model Artifact Availability & `.gitignore` Rules

- **Local Inventory & Integrity:** All `7` required/documented `.joblib` artifacts exist on disk and match their exact baseline SHA-256 digests (`Section 5`).
- **Default vs. Optional Cascade Separation:**
  - `dashboard/views/common.py` (`L84`): defaults `supervised_engine_mode = ENGINE_MODE_DT` (`"dt_baseline"`).
  - `dashboard/app.py` (`L101-L103`, `L150-L171`): `Standard Production (Decision Tree)` is index `0` and default; `Experimental Cascade (DT -> HGBC g0.5)` appears only if `hgbc_cascade["status"] == "loaded"` and requires explicit user opt-in.
  - `dashboard/inference.py` (`L541`, `L622-L624`): `use_cascade=False` by default; Isolation Forest scoring (`iso_model.decision_function`, threshold `-0.134832`) executes identically regardless of supervised mode.
- **Critical `.gitignore` Exclusion (`models/experiments/hgbc_regdeep_g0.5.joblib`):**
  - `git check-ignore -v models/experiments/hgbc_regdeep_g0.5.joblib` confirmed:
    `.gitignore:55:models/experiments/*.joblib	models/experiments/hgbc_regdeep_g0.5.joblib`
  - Meanwhile, `.gitignore:56` un-ignores `!models/experiments/if_candidate_H9.joblib` (an offline-only benchmark model) while **excluding the active opt-in Stage-2 Cascade artifact (`1,162,728 B`)**! Any Git-cloned deployment would fail to load Cascade Stage 2.
- **Unignored Archive Bloat Risk (`archive/models_experiments/`):**
  - `git check-ignore -v archive/models_experiments/hgbc_candidate.joblib` and `docs/archive/phase_reports/PHASE1_COMPLETE_PROJECT_AUDIT.md` returned unignored status. If `git add` were run carelessly, `25` obsolete screening binaries (`16,395,171 B`) in `archive/models_experiments/` would be added to Git. (Note: `archive/scratch/` is currently matched accidentally by `.gitignore:66` `scratch/`, which should be made explicit with `/archive/`.)
- **Stale Release Snapshot:** `release/XAI_NIDS_Final_Submission.zip` (`5,040,510 B`) and unpacked `release/XAI_NIDS_Final_Submission/` (`128` files) reflect the Phase 7 snapshot and do not include Phases 8B–10 (`hgbc_regdeep_g0.5.joblib`, `test_phase9a/9b/9c`, or Phase 10 docs).

---

### Area 3: Dependencies and Runtime Compatibility

- **Verified Local Interpreter:** `.venv` runs **Python `3.13.7`**.
- **Current `requirements.txt` (`13` exact `==` pins):**
  - **Required Runtime Dependencies (`9` packages):**
    1. `pandas==3.1.0`
    2. `numpy==2.5.4`
    3. `scikit-learn==1.9.1` *(Critical: `.joblib` models were serialized under `scikit-learn 1.9.1` and require matching version at runtime)*
    4. `shap==0.54.1` *(Critical: `models/shap_explainer.joblib` pickled under `shap 0.54.1`)*
    5. `streamlit==1.66.1`
    6. `pyarrow==26.0.0` *(Required internally by Streamlit `st.dataframe` / Pandas Arrow backend and `src/` Parquet modules)*
    7. `matplotlib==3.11.2`
    8. `plotly==7.1.0`
    9. `joblib==1.6.0`
  - **Unused / Development-Only Dependencies Currently in `requirements.txt` (`4` packages):**
    1. `seaborn==0.13.2` — **0 imports** across `src/`, `dashboard/`, `tests/`, and `results/figures/source/`.
    2. `jupyter==1.1.1` — **0 imports** (`notebooks/` contains only `.gitkeep`); pulls heavy JupyterLab/notebook/pyzmq trees into cloud builds.
    3. `ipykernel==7.4.0` — **0 imports**; development-only.
    4. `pytest==9.2.0` — **Test-only** (`tests/*.py`); not required for production dashboard execution.
- **Python Version Configuration Missing:**
  - No `.python-version` (or Docker `FROM python:3.13-slim`) exists in the repository. Because `numpy==2.5.4`, `pandas==3.1.0`, `scikit-learn==1.9.1`, and `streamlit==1.66.1` target Python `3.13` (not older default Python `3.10`/`3.12` images on some PaaS hosts), deploying without explicitly selecting Python `3.13` risks wheel resolution failures or unpickling incompatibilities.
  - Note on Streamlit Community Cloud: Python `3.13` must be explicitly selected in Streamlit Cloud **Advanced Settings** during app creation (or targeted via a `Dockerfile` for containerized deployment).

---

### Area 4: Dataset-Independent Execution

- **Dashboard Runtime (`dashboard/`):**
  - Static scan confirmed **zero** references to `dataset/raw/` or `dataset/processed/` or `.parquet` across all `17` Python files in `dashboard/`.
  - Dashboard startup, UI rendering, Page 6 benchmarks (`results/reports/*.json`, `results/experiments/h9_heldout_evaluation.json`), Page 3 global SHAP tabs (`results/shap/*`), 1-click sample workflows (`dashboard/sample_flows.csv`, `dashboard/sample_76features_only.csv`), and arbitrary CSV uploads execute **100% independently** of the `2.91 GB` `dataset/` folder.
- **Offline Research / Training Code (`src/`):**
  - `src/data_loader.py` (`DEFAULT_RAW_DIR = Path("dataset/raw/cicids2017/GeneratedLabelledFlows")`) and pipeline entrypoints in `src/preprocessing.py`, `src/model_training.py`, `src/anomaly_detection.py`, and `src/shap_explainability.py` require `dataset/raw/` or `dataset/processed/` **only** if re-running offline preprocessing/training/SHAP generation — never during dashboard inference.
- **Test Suite Dataset Dependencies:**
  - `19` of `21` test modules run with zero `dataset/processed/` dependency (using `dashboard/sample_*.csv` or synthetic DataFrames/Parquets in `tmp_path`).
  - `tests/test_explanation_fidelity_validation.py` (`L65-L68`) checks `dataset/processed/test_features.parquet` & `test_labels.parquet` and cleanly calls `pytest.skip(...)` if missing.
  - **`tests/test_explainability_improvements.py` (`L78, L159, L293`)** calls `pd.read_parquet("dataset/processed/test_features.parquet")` **without** an existence guard or `pytest.skip` (only `L450-L452` has a skip guard). Consequently, running the full `pytest` suite in a dataset-free deployment container without `dataset/processed/` will raise `FileNotFoundError` in `test_explainability_improvements.py`.

---

### Area 5: Deployment Platform Suitability (Streamlit Community Cloud vs. Container/VPS)

- **Repository & Runtime Footprint (Directly Measured):**
  - **Minimal Runtime Payload** (`dashboard/`, `src/`, `.streamlit/config.toml`, `requirements.txt`, `5` root models + `hgbc_regdeep_g0.5.joblib`, `results/reports/`, `results/shap/`, `results/experiments/h9_heldout_evaluation.json`): **`85` files, `4,840,900` bytes (`4.62 MB`)**.
  - **Full Deployable Repo Scope** (excluding `dataset/`, `.venv/`, `.git/`, `archive/`, `release/`): **`240` files, `11,246,514` bytes (`10.73 MB`)**.
  - **Largest Single File:** `models/experiments/hgbc_regdeep_g0.5.joblib` (`1,162,728` bytes / `1.11 MiB`) — well under GitHub's `50 MB` warning and `100 MB` hard file limit.
- **Memory & Latency Profile (Directly Measured in `.venv`):**
  - Python + imports baseline RSS: **`195.9 MB`**
  - After loading all cached models, SHAP reports, and comparison reports: **`219.9 MB`** (`+24.0 MB`)
  - After `50,000`-row batch inference (Standard DT + IF): **`308.4 MB`**
  - After `50,000`-row batch inference (Experimental Cascade + IF): **`326.9 MB`**
- **Platform Constraints & Limitations:**
  1. **Streamlit Community Cloud (`~1 GB` RAM free tier):** Fits single-user sessions (`~327 MB` peak for `50k` rows), **but** Streamlit's default `server.maxUploadSize` (`200 MB`) is not capped in `.streamlit/config.toml`; a large multi-hundred-MB CSV upload before `MAX_UPLOAD_ROWS = 50000` rejects it — or multiple concurrent users holding `active_analysis` + Matplotlib figures in `st.session_state` — could exceed `1 GB` RAM.
  2. **Ephemeral In-Memory Session Persistence:** `AlertStore` and `SourceTracker` live solely in `st.session_state`; container sleep, worker restarts, or browser refreshes clear alert history unless exported via CSV.
  3. **GitHub Synchronization Prerequisite:** Streamlit Community Cloud deploys directly from a GitHub branch. Because `76` files are staged from Phase 7 while Phases 8B–10 remain unstaged/uncommitted (and `hgbc_regdeep_g0.5.joblib` is `.gitignore`d), Streamlit Cloud cannot deploy the current application state until Git is authorized and synchronized.

---

### Area 6: Security and Configuration

- **Secrets & Personal Paths:** Scan of all Python modules in `src/`, `dashboard/`, `tests/`, `.streamlit/config.toml`, `requirements.txt`, and `README.md` confirmed **zero** hardcoded passwords, API keys, tokens, `eval()`, `exec()`, `os.system()`, `subprocess`, or `C:\Users\...` workstation paths.
- **HTML/XSS Hygiene:** `st.markdown(..., unsafe_allow_html=True)` calls in `dashboard/theme.py`, `dashboard/views/ai_explainability.py`, `dashboard/views/security_overview.py`, `dashboard/views/security_alerts.py`, `dashboard/views/model_performance.py`, `dashboard/views/traffic_analysis.py`, and `dashboard/app.py` render either static markup or dynamic values sanitized via `html.escape()`.
- **File Upload & Serialization Safety:**
  - `validate_and_prepare_uploaded_data()` enforces `MAX_UPLOAD_ROWS = 50000`, strips columns, checks duplicate headers, quarantines metadata/labels, and uses `read_csv_with_encoding_fallback` (`utf-8` $\to$ `cp1252`).
  - `.streamlit/config.toml` sets `gatherUsageStats = false`, Dark SOC palette, and no insecure CORS/XSRF overrides, though `server.maxUploadSize` is left at Streamlit's `200 MB` default (setting `maxUploadSize = 50` MB is a recommended hardening improvement for `50,000`-row CSVs).
  - `dashboard/inference.py` verifies SHA-256 for `hgbc_regdeep_g0.5.joblib` (`EXPECTED_HGBC_G05_SHA256`), whereas `EXPECTED_DT_SHA256` (`L66`) is defined as a constant and tested in `tests/test_phase9c_hybrid_cascade.py` rather than enforced inside `load_all_dashboard_artifacts()` (and `isolation_forest.joblib` / `preprocessor.joblib` / `shap_explainer.joblib` have no runtime SHA-256 check).

---

### Area 7: Prioritized Findings & Remediation Matrix (Recommendations Only)

| ID | Severity | Classification | Affected Files | Recommended Correction (For Deployment Phase) |
| :--- | :---: | :--- | :--- | :--- |
| **DEP-1** | **High** | **Blocker** | `.gitignore` (`L55`), `models/experiments/hgbc_regdeep_g0.5.joblib` | Add `!models/experiments/hgbc_regdeep_g0.5.joblib` (and ignore `/archive/`, `/release/`) in `.gitignore` so Cascade Stage 2 is included in Git deployments while `16.4 MB` of archived screening binaries stay excluded. |
| **DEP-2** | **High** | **Blocker** | `dashboard/app.py`, `dashboard/inference.py`, `dashboard/explainability.py`, `dashboard/model_comparison.py`, `dashboard/views/common.py`, `src/*.py` | Anchor default `Path(...)` constants to `PROJECT_ROOT = Path(__file__).resolve().parent.parent` and ensure `PROJECT_ROOT` is in `sys.path` in `dashboard/app.py` for CWD-independent startup. |
| **DEP-3** | **High** | **Blocker (Git/Cloud)** | Git index (`76` staged Phase 7 entries vs. unstaged Phases 8B–10) & `release/` | When separately authorized by user, stage/commit finalized code, models, and docs so GitHub reflects the current Phase 10 state required by Streamlit Cloud, and rebuild `release/` separately. |
| **DEP-4** | **Medium** | **Blocker (Cloud)** | `requirements.txt`, missing `.python-version` | Remove unused `seaborn`, `jupyter`, `ipykernel` from `requirements.txt`, move `pytest` to `requirements-dev.txt`, and document/configure Python `3.13` runtime compatibility (e.g., `.python-version` / Streamlit Cloud Advanced Settings / `Dockerfile`). |
| **DEP-5** | **Medium** | **Optional / CI** | `tests/test_explainability_improvements.py` (`L78, L159, L293`) | Guard `dataset/processed/test_features.parquet` reads with `pytest.skip` (matching `L450-L452` and `test_explanation_fidelity_validation.py`) if CI/deployment testing runs without local Parquets. |
| **DEP-6** | **Low** | **Optional** | `.streamlit/config.toml`, `dashboard/inference.py` | Consider capping `[server] maxUploadSize = 50` in `.streamlit/config.toml` to prevent oversized CSV uploads from exhausting container RAM before row-count validation runs, and optionally enforcing `EXPECTED_DT_SHA256` at load time. |

---

## 3. Regression Testing & Integrity Verification

### 3.1 Automated Test Suite (Read-Only Execution)
Command executed (`PYTHONDONTWRITEBYTECODE=1`, cacheprovider disabled):
```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"; .\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q
```
- **Observed Result:** **`304 passed in 127.21s (0:02:07)`** (`0` failed, `0` skipped across all `21` test modules).

### 3.2 Protected Artifact & Git State Verification
| Artifact / State | Verification Result | Size / SHA-256 Digest |
| :--- | :---: | :--- |
| `models/decision_tree.joblib` | **UNCHANGED** | `35,221 B` · `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` |
| `models/isolation_forest.joblib` | **UNCHANGED** | `171,192 B` · `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` |
| `models/preprocessor.joblib` | **UNCHANGED** | `2,034 B` · `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` |
| `models/random_forest.joblib` | **UNCHANGED** | `794,347 B` · `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` |
| `models/shap_explainer.joblib` | **UNCHANGED** | `111,623 B` · `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | **UNCHANGED** | `1,162,728 B` · `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` |
| `models/experiments/if_candidate_H9.joblib` | **UNCHANGED** | `589,899 B` · `a5af7a872f3c88e5c9bfa82d697553d56d033c6a71209c8cd040b8594a3e2338` |
| `release/XAI_NIDS_Final_Submission.zip` | **UNCHANGED** | `5,040,510 B` · `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d` |
| Git Staged Index (`git diff --cached --name-only`) | **UNCHANGED** | `76` staged entries |

---

## 4. Strict Preservation Confirmation

- **Zero** existing project files, code modules, tests, model artifacts, datasets, `.gitignore`, `requirements.txt`, `pytest.ini`, `.streamlit/config.toml`, or release archives were modified, moved, renamed, or deleted during Phase 4.
- **Zero** packages were installed or upgraded in `.venv`.
- **Zero** Git staging, unstaging, commits, or pushes were performed; only this read-only audit report (`docs/PHASE4_DEPLOYMENT_READINESS_AUDIT.md`) was written.
