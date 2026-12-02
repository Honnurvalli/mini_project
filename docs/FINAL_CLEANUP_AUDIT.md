# XAI-NIDS — Final Project Cleanup Audit & Deployment Readiness Plan (Phase 1)

**Project:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Project Root:** `C:\Users\User\OneDrive\Documents\Explainable_AI_NIDS`  
**Audit Date:** `2026-12-01`  
**Audit Mode:** **READ-ONLY** (Zero deletions, zero code/model/config/Git modifications performed)  
**Status:** **AWAITING EXPLICIT USER APPROVAL FOR PHASE 2**

---

## 1. Executive Summary

A complete read-only audit of the `XAI-NIDS` workspace (~`3.79 GB` total on disk across `~34,000` files, including `.venv` and local CICIDS2017 raw/processed datasets) was completed.

### Key Findings
1. **Application Core is Healthy & Clean:** `src/` (`8` modules, `0.41 MB`), `dashboard/` (`18` Python files + `2` sample CSVs, `0.83 MB` incl. cache), and `tests/` (`21` test modules, `1.48 MB` incl. cache) contain zero hardcoded credentials, zero personal Windows workstation paths (`C:\Users\User\...`), and zero imports from `scratch/`, `seaborn`, `jupyter`, or `ipykernel`.
2. **Primary Bloat & Clutter Sources (Local):**
   - `dataset/`: `2,915.35 MB` (`32` files) — raw CICIDS2017 archives/CSVs + 12 processed Parquets (already `.gitignore`d; excluded from deployment).
   - `.venv/`: `835.93 MB` (`33,535` files) — local Python `3.13.7` virtual environment (already `.gitignore`d; must remain intact locally).
   - `models/experiments/` unused screening binaries: `15.64 MB` (`16,395,171` bytes across `25` non-selected screening `.joblib` files with zero runtime/test dependencies).
   - `release/XAI_NIDS_Final_Submission/`: `6.41 MB` (`128` unpacked files) — stale Phase 7 snapshot duplicating `release/XAI_NIDS_Final_Submission.zip` (`5.04 MB`, protected).
   - `scratch/`: `2.34 MB` (`37` scripts/text dumps + `5` `__pycache__` files) — unreferenced one-off development, extraction, and screening scripts.
   - Python & Pytest caches (`__pycache__/`, `.pytest_cache/`): `~2.06 MB` (`56` files) — generated runtime/test caches.
   - `docs/` (`46` markdown files) & `results/experiments/` (`44` JSON/MD files): `~50` historical phase-by-phase prompt reports and early audit artifacts clutter active folders alongside authoritative final docs and benchmark JSONs.
3. **Critical Deployment Blockers Identified (No Changes Applied Yet):**
   - **Blocker D-1 (`.gitignore` excludes Cascade Stage-2 model):** Line 55 of `.gitignore` (`models/experiments/*.joblib`) currently ignores `models/experiments/hgbc_regdeep_g0.5.joblib` (`1,162,728` B), which is required by `dashboard/inference.py` for Experimental Cascade mode!
   - **Blocker D-2 (CWD-dependent relative paths & `sys.path`):** `dashboard/app.py`, `dashboard/inference.py`, `dashboard/explainability.py`, `dashboard/model_comparison.py`, `dashboard/views/common.py`, and `src/*.py` use CWD-relative `Path("models")`, `Path("results/...")`, `Path("dashboard/sample_*.csv")` without anchoring to `PROJECT_ROOT = Path(__file__).resolve().parent.parent` or ensuring `PROJECT_ROOT` is on `sys.path`. Running `streamlit run app.py` from outside repo root or from inside `dashboard/` would fail.
   - **Blocker D-3 (Stale Release Package & Unstaged Git State):** `release/XAI_NIDS_Final_Submission.zip` is frozen at Phase 7 (missing Phases 8B–10, `hgbc_regdeep_g0.5.joblib`, and 3 test modules). Note: Git staging/commits are prohibited under strict preservation rules unless separately authorized.
   - **Blocker D-4 (Non-runtime & unused packages in `requirements.txt` + Python 3.13 pin):** `requirements.txt` includes unused packages (`seaborn==0.13.2`, `jupyter==1.1.1`, `ipykernel==7.4.0`) and dev-only `pytest==9.2.0`, and pins Python `3.13`-era wheels (`numpy==2.5.4`, `pandas==3.1.0`, `scikit-learn==1.9.1`, `streamlit==1.66.1`) without a `.python-version` / runtime version file for Streamlit Cloud.
   - **Blocker D-5 (`tests/test_explainability_improvements.py` assumes local Parquet):** Lines `78`, `159`, `293`, `450` load `dataset/processed/test_features.parquet` directly (not skipped if absent), meaning full `pytest` passes locally where `dataset/processed/` exists, whereas a stripped deployment package without `dataset/processed/` would fail that specific test file unless guarded or excluded from deployment tests.

---

## 2. Complete Workspace Size & Inventory Summary

| Directory / File | File Count | Total Size | Tracking / Deployment Scope |
| :--- | :---: | :---: | :--- |
| `dataset/` (`raw/` + `processed/`) | 32 | `2,915.35 MB` | `.gitignore`d; **Local research only** (excluded from Git/deployment) |
| `.venv/` | 33,535 | `835.93 MB` | `.gitignore`d; **Retain locally** (excluded from Git/deployment) |
| `models/` (`7` core/cascade/H9 + `25` intermediates + `.gitkeep`) | 33 | `18.37 MB` | `7` models required/documented (`2.76 MB`); `25` intermediates (`15.64 MB`) removable |
| `release/` (`XAI_NIDS_Final_Submission/` + `.zip`) | 129 | `11.22 MB` | `.gitignore`d; `.zip` (`4.81 MiB` / `5.04 MB`) **strictly preserved**; unpacked folder removable |
| `.git/` | 184 | `5.07 MB` | Git repository metadata (untouched) |
| `results/` (`reports/`, `shap/`, `figures/`, `experiments/`) | 77 | `4.24 MB` | Essential evaluation reports, figures, SHAP outputs, and archived logs |
| `scratch/` (incl. `__pycache__/`) | 42 | `2.34 MB` | `.gitignore`d; unreferenced development/grep scripts & dumps |
| `tests/` (incl. `__pycache__/`) | 43 | `1.48 MB` | `21` pytest modules (`0.30 MB` `.py` + `1.18 MB` `__pycache__`) |
| `docs/` | 47 | `1.04 MB` | `46` markdown documents + `.gitkeep` |
| `dashboard/` (incl. `views/` & `__pycache__/`) | 37 | `0.83 MB` | `18` `.py` + `2` sample CSVs + `.gitkeep` (`0.36 MB`) + `__pycache__` (`0.47 MB`) |
| `src/` (incl. `__pycache__/`) | 16 | `0.41 MB` | `8` `.py` modules (`0.20 MB`) + `__pycache__` (`0.21 MB`) |
| Root config & docs (`.gitignore`, `pytest.ini`, `requirements.txt`, `README.md`, `.streamlit/config.toml`) | 5 | `0.02 MB` | Essential config & documentation |
| `.pytest_cache/` | 5 | `0.03 MB` | Temporary pytest cache |
| `notebooks/` (`.gitkeep` only) | 1 | `0.00 MB` | Empty placeholder directory |

---

## 3. Ten-Category Project Classification

### Category 1: Essential Application Source Code (RETAIN)
- **`src/` (8 files):**
  - `src/__init__.py` (`5,101 B`)
  - `src/data_loader.py` (`17,137 B`) — Canonical 76-feature & 7-metadata schema, CICIDS2017 ingestion (`GeneratedLabelledFlows`).
  - `src/preprocessing.py` (`32,720 B`) — Infinity sanitization, median imputation, stratified splitting (`docs/preprocessing_plan.md` referenced).
  - `src/model_training.py` (`21,223 B`) — Decision Tree & Random Forest training/serialization/evaluation.
  - `src/anomaly_detection.py` (`41,435 B`) — Isolation Forest training, calibration, and path-deviation profiling.
  - `src/shap_explainability.py` (`65,355 B`) — Stage-1 DT probability SHAP (`ΔP`) & Stage-2 HGBC raw log-odds SHAP (`Δz`).
  - `src/rule_extraction.py` (`12,149 B`) — Native CART decision-path extraction.
  - `src/explainability_services.py` (`16,944 B`) — Unified multi-perspective local explanation service.
- **`dashboard/` (18 Python files + `.gitkeep`):**
  - Entrypoint: `dashboard/app.py` (`8,925 B`)
  - Core modules: `dashboard/alerts.py` (`17,364 B`), `dashboard/explainability.py` (`24,000 B`), `dashboard/inference.py` (`31,822 B`), `dashboard/model_comparison.py` (`31,847 B`), `dashboard/risk_scoring.py` (`8,008 B`), `dashboard/source_analysis.py` (`18,621 B`), `dashboard/theme.py` (`16,346 B`), `dashboard/topology.py` (`23,300 B`).
  - Modular 6-page views: `dashboard/views/__init__.py`, `common.py`, `security_overview.py`, `traffic_analysis.py`, `ai_explainability.py`, `network_intelligence.py`, `security_alerts.py`, `model_performance.py`.
- **`tests/` (21 test modules + `.gitkeep`):**
  - All `21` modules (`304` tests total): `test_alerts.py`, `test_anomaly_detection.py`, `test_dashboard_e2e.py`, `test_dashboard_explainability.py`, `test_dashboard_inference.py`, `test_dashboard_multiperspective_explainability.py`, `test_data_loader.py`, `test_explainability_improvements.py`, `test_explanation_fidelity_validation.py`, `test_model_comparison.py`, `test_model_training.py`, `test_phase4_dashboard_ui.py`, `test_phase5_dashboard_corrections.py`, `test_phase9a_csv_and_samples.py`, `test_phase9b_dashboard_fixes.py`, `test_phase9c_hybrid_cascade.py`, `test_preprocessing.py`, `test_risk_scoring.py`, `test_shap_explainability.py`, `test_source_analysis.py`, `test_topology.py`.

### Category 2: Trained Production Model Artifacts (RETAIN — HASH-PROTECTED)
| Artifact | Size | SHA-256 Digest | Role |
| :--- | :---: | :--- | :--- |
| `models/decision_tree.joblib` | `35,221 B` | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` | Active Stage-1 / Default Supervised Classifier (CART, `max_depth=20`) |
| `models/isolation_forest.joblib` | `171,192 B` | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` | Active Production Anomaly Detector (`tau_raw = -0.134832`) |
| `models/shap_explainer.joblib` | `111,623 B` | `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` | Active Stage-1 DT `TreeExplainer` + `200`-flow background |
| `models/random_forest.joblib` | `794,347 B` | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` | Offline comparison model (loaded by `dashboard/inference.py` registry) |

### Category 3: Experimental Model Artifacts Required by Optional Cascade & Page 6 Benchmark (RETAIN)
| Artifact | Size | SHA-256 Digest | Role |
| :--- | :---: | :--- | :--- |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | `1,162,728 B` | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` | **Required** for opt-in Experimental Hybrid Cascade Stage 2 (`dashboard/inference.py` verifies exact SHA-256) |
| `models/experiments/if_candidate_H9.joblib` | `589,899 B` | `a5af7a872f3c88e5c9bfa82d697553d56d033c6a71209c8cd040b8594a3e2338` | Offline experimental benchmark artifact referenced on Page 6 (`model_performance.py`) and in Ch. 6/9 |

### Category 4: Required Datasets, Sample CSVs & Preprocessing Artifacts
- **Deployment-Required Samples & Preprocessor (RETAIN EVERYWHERE):**
  - `models/preprocessor.joblib` (`2,034 B`, SHA-256 `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408`) — Frozen training-fitted `SimpleImputer(strategy='median')`.
  - `dashboard/sample_flows.csv` (`29,442 B`) — `50 x 84` preloaded sample covering all 5 Dataset A classes and all 9 Dataset C families.
  - `dashboard/sample_76features_only.csv` (`9,518 B`) — `20 x 76` metadata-free sample fixture.
- **Local Research Datasets (RETAIN LOCALLY; EXCLUDE FROM DEPLOYMENT):**
  - `dataset/processed/*.parquet` (`12` files + `.gitkeep`, `429.38 MB`) — Train/Val/Test/Held-out Parquets (`2,830,743` flows). Required locally by `tests/test_explainability_improvements.py` and offline model/SHAP reproduction; recoverable from `dataset/raw/` via `src/preprocessing.py` (~several minutes runtime).
  - `dataset/raw/cicids2017/GeneratedLabelledFlows/` (`8` CSVs, `1,147.37 MB`) + `GeneratedLabelledFlows.zip` (`270.72 MB`) — Primary raw CICIDS2017 source (`85` columns, `cp1252`). Recoverable from UNB CIC (`https://cicresearch.ca/CICDataset/CIC-IDS-2017/`).
  - `dataset/raw/cicids2017/MachineLearningCSV/` (`8` CSVs, `843.66 MB`) + `MachineLearningCSV.zip` (`224.21 MB`) — Secondary CICIDS2017 archive used only for historical schema cross-verification (`docs/dataset_source.md`). **Not used by any code**; recoverable from UNB CIC. *(Retained untouched unless user explicitly authorizes deletion to save ~1.06 GB local disk space.)*

### Category 5: Essential Configuration & Dependency Files (RETAIN)
- `.streamlit/config.toml` (`190 B`) — Dark SOC theme + telemetry off.
- `requirements.txt` (`203 B`) — Currently `13` pinned packages (needs unused/dev package cleanup in Phase 4/6 after approval).
- `pytest.ini` (`67 B`) — Test path and `pythonpath = .`.
- `.gitignore` (`1,405 B`) — Must be updated (after approval) to un-ignore `!models/experiments/hgbc_regdeep_g0.5.joblib` and document `archive/` cleanly.

### Category 6: Final Academic Documentation (RETAIN IN `docs/` & ROOT)
- `README.md` (`19,750 B`) — Main repository overview & quickstart (needs deployment instructions in Phase 6).
- `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (`141,241 B`) — Primary academic report.
- `docs/FINAL_PROJECT_HANDOVER.md` (`26,136 B`) — Operational handover guide.
- `docs/FIGURE_INDEX.md` (`5,551 B`) — Figure inventory index.
- `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md` (`45,837 B`) — Authoritative numerical source of truth (linked in `README.md`).
- `docs/dataset_source.md` (`11,407 B`), `docs/preprocessing_plan.md` (`20,323 B`, referenced by `src/data_loader.py` & `src/preprocessing.py`), `docs/shap_explainability.md` (`13,383 B`), `docs/explainability_integration_contract.md` (`19,778 B`), `docs/literature_reference_inventory.md` (`27,091 B`), `docs/verified_results_reference.md` (`27,082 B`).

### Category 7: Important Experimental Reports & Evaluation Results (RETAIN)
- `results/reports/` (`8` data files + `.gitkeep`, `26,837 B`): `model_evaluation_metrics.json`, `isolation_forest_metrics.json`, `confusion_matrix_*.csv` (`4` files), `isolation_forest_heldout_breakdown.csv`, `isolation_forest_test_class_breakdown.csv`. *(Loaded at runtime by `dashboard/model_comparison.py`.)*
- `results/shap/` (`17` files, `1,289,161 B`): `global_feature_importance.csv`, `per_class_feature_importance.csv`, `shap_execution_audit.json`, `shap_values_validation_500.joblib`, `validation_samples_summary.csv`, `12` global/local/per-class PNGs. *(Loaded at runtime by `dashboard/explainability.py`.)*
- `results/figures/` (`7` files, `1,869,073 B`): `fig_5_1_system_architecture.png`, `fig_9_1_supervised_comparison.png`, `fig_9_2_baseline_vs_h9_comparison.png`, plus `source/` (`fig_5_1_system_architecture.mmd`, `generate_architecture_diagram.py`, `generate_experimental_figures.py`).
- `results/experiments/` core empirical evidence (`26` files):
  - `h9_heldout_evaluation.json` & `.md` *(JSON loaded at runtime by `dashboard/model_comparison.py`)*
  - `baseline_validation_reference.json` & `.md`, `baseline_if_discrepancy_reconciliation.md`
  - `cross_split_duplicate_leakage_audit.md`, `duplicate_audit_clarification.md`
  - `paired_statistical_performance_validation.json` & `.md`
  - `stage2_feature_selection_screening.json` & `.md`, `stage2_hyperparameter_grid.json` & `.md`, `stage2_representation_screening.json` & `.md`, `stage2_subspace_screening.json` & `.md`
  - `phase8b_checkpoint.json`, `phase8b_dt_confidence_feasibility.json` & `.md`, `phase8b_hybrid_cascade_validation.json` & `.md`, `phase8b_candidate_selection_audit.md`, `phase8b_hybrid_cascade_test.json` & `.md`, `phase8b_final_closure.json`
- Key closure/viva docs in `docs/`:
  - `docs/PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`
  - `docs/PHASE8B_FINAL_CLOSURE_REPORT.md`
  - `docs/PHASE9A_PROMPT01_IMPLEMENTATION_REPORT.md`, `docs/PHASE9B_PROMPT02_IMPLEMENTATION_REPORT.md`, `docs/PHASE9C_PROMPT02_IMPLEMENTATION_REPORT.md`
  - Viva/Demo references (can stay in `docs/` or `docs/viva/`): `PHASE8_PROMPT01_LIVE_DEMO_GUIDE.md`, `PHASE8_PROMPT01_PRESENTATION_BLUEPRINT.md`, `PHASE8_PROMPT01_TEAM_SPEAKING_DISTRIBUTION.md`, `PHASE8_PROMPT01_VIVA_QUESTION_BANK.md`.

### Category 8: Deployment-Related Files
- Currently present: `.streamlit/config.toml`, `requirements.txt`, `dashboard/*`, `src/*`, `models/*.joblib` (`5` files), `models/experiments/hgbc_regdeep_g0.5.joblib`, `models/experiments/if_candidate_H9.joblib` (optional for offline reference), `results/reports/*`, `results/shap/*`, `results/experiments/h9_heldout_evaluation.json`.
- Missing / recommended for Phase 6 (upon approval):
  - `.python-version` (or documented Python `3.13` runtime spec for Streamlit Community Cloud).
  - Clean runtime `requirements.txt` (separating `pytest` into `requirements-dev.txt` or documenting dev extras, and removing unused `seaborn`, `jupyter`, `ipykernel`).
  - CWD-independent `PROJECT_ROOT` path resolution in `dashboard/` and `src/`.
  - Updated `.gitignore` un-ignoring `!models/experiments/hgbc_regdeep_g0.5.joblib`.
  - Clean `DEPLOYMENT.md` or dedicated deployment section in `README.md`.

### Category 9: Temporary Files, Caches & Generated Artifacts
- `dashboard/__pycache__/` (`9` `.pyc` files, `311,806 B`) — **Propose Removal** (auto-regenerated by Python).
- `dashboard/views/__pycache__/` (`8` `.pyc` files, `176,894 B`) — **Propose Removal**.
- `src/__pycache__/` (`8` `.pyc` files, `221,694 B`) — **Propose Removal**.
- `tests/__pycache__/` (`21` `.pyc` files, `1,241,489 B`) — **Propose Removal**.
- `scratch/__pycache__/` (`5` `.pyc` files, `173,593 B`) — **Propose Removal**.
- `.pytest_cache/` (`5` files, `31,358 B`) — **Propose Removal** (auto-regenerated by pytest).
- `.venv/` (`33,535` files, `835.93 MB`) — **RETAIN LOCALLY** (do not delete per strict instruction).
- `notebooks/.gitkeep` (`0 B`) — Empty placeholder folder; retain (or remove if undesired).
- *(No `.ipynb_checkpoints/`, `.log`, `.tmp`, or obsolete screenshots were found anywhere in the workspace.)*

### Category 10: Duplicate, Obsolete, Outdated or Genuinely Unnecessary Files

#### A. Proposed for Removal (Requires Explicit Approval)
1. **`scratch/` (`37` files + `__pycache__/`, `2,448,951 B` / `2.34 MB`):**
   - *Reason:* Entirely `.gitignore`d temporary development, Stage-2 screening runner, audit, and large `.txt` grep/log dump files (`found_subspace_records.txt` `463 KB`, `funnel_excerpts.txt` `631 KB`, `subspace_analysis.txt` `427 KB`, `subspace_funnel_summary.txt` `149 KB`, `stage1_subspace_steps.txt` `135 KB`, `smoke_test_streamlit.py`, `test_dash_inf.py`, `test_inference_risk.py`, `verify_paths.py`, `extract_*.py`, `print_*.py`, `find_funnel.py`, `audit_*.py`, `run_stage2_*.py`, `benchmark_h9_vs_baseline.py`, `generate_baseline_validation_reference.py`, `run_shap_pipeline.py`). Zero imports or references exist in `src/`, `dashboard/`, or `tests/`. All outputs produced by the Stage-2/SHAP/baseline scripts are already persisted in `results/reports/`, `results/shap/`, and `results/experiments/`.
   - *(Optional safeguard: if you wish to keep `generate_baseline_validation_reference.py` or `run_shap_pipeline.py` as reproducibility scripts, we can move those 2 into `scripts/archive/` instead of deleting them.)*

2. **Unused Intermediate Screening Binaries in `models/experiments/` (`25` files, `16,395,171 B` / `15.64 MB`):**
   - `hgbc_candidate.joblib` (`2,084,439 B`)
   - `hgbc_compact_g0.0.joblib` (`1,180,838 B`), `hgbc_compact_g0.5.joblib` (`554,657 B`), `hgbc_compact_g1.0.joblib` (`382,102 B`)
   - `hgbc_regdeep_g0.0.joblib` (`2,080,180 B`), `hgbc_regdeep_g1.0.joblib` (`778,725 B`)
   - `if_candidate_F1.joblib` (`184,640 B`)
   - `if_candidate_H1.joblib` (`352,905 B`), `H2` (`534,127 B`), `H3` (`263,210 B`), `H4` (`518,612 B`), `H5` (`786,840 B`), `H6` (`384,353 B`), `H7` (`763,635 B`), `H8` (`1,162,812 B`), `H10` (`1,163,149 B`), `H11` (`1,752,127 B`)
   - `if_candidate_S1.joblib` (`191,747 B`), `S2` (`181,133 B`), `S3` (`182,200 B`)
   - `if_candidate_T0.joblib` (`171,180 B`), `T1` (`372,486 B`), `T2` (`366,958 B`)
   - `transformer_T1.joblib` (`1,053 B`), `transformer_T2.joblib` (`1,063 B`)
   - *Reason:* All `25` files are already `.gitignore`d intermediates from Stage-2 screening and Phase 8B candidate selection; zero runtime, dashboard, or test references exist; only `hgbc_regdeep_g0.5.joblib` (opt-in Cascade) and `if_candidate_H9.joblib` (Page 6 offline benchmark) are used/retained. All screening metrics remain preserved in `results/experiments/*.json` and `.md`.

3. **Unpacked Stale Release Directory `release/XAI_NIDS_Final_Submission/` (`128` files, `6,722,193 B` / `6.41 MB`):**
   - *Reason:* Exact unpacked duplicate of the Phase 7 snapshot already stored inside `release/XAI_NIDS_Final_Submission.zip` (`5,040,510 B`, which will be **strictly preserved**). It is outdated relative to Phases 8B–10 (`23` modified/missing files including `hgbc_regdeep_g0.5.joblib` and `test_phase9a/9b/9c`). Removing the unpacked duplicate folder eliminates confusion while keeping `release/XAI_NIDS_Final_Submission.zip` intact.

4. **Python & Pytest Caches (`56` files, `~2.06 MB`):**
   - `__pycache__/` under `dashboard/`, `dashboard/views/`, `src/`, `tests/`, `scratch/` + `.pytest_cache/`.
   - *Reason:* Generated bytecode/test caches; automatically recreated when running Python or `pytest`.

5. **Unused Dependencies in `requirements.txt` (`seaborn`, `jupyter`, `ipykernel`) — Code/Manifest Cleanup (Phase 4/6):**
   - *Reason:* Zero imports in `src/`, `dashboard/`, `tests/`, or `results/figures/source/`. `pytest==9.2.0` should also be separated into `requirements-dev.txt` (or documented as dev-only) so Streamlit deployment does not install unnecessary heavy packages (`jupyter` pulls in `jupyterlab`, `notebook`, etc.).

#### B. Proposed for Archival (Move to `docs/archive/`, Zero Deletion)
To declutter active `docs/` and `results/experiments/` while preserving 100% of historical audit and experimental evidence:

1. **Archive into `docs/archive/phase_reports/` (`27` intermediate phase prompt/audit reports from `docs/`):**
   - `PHASE1_COMPLETE_PROJECT_AUDIT.md`, `PHASE2_DATA_INGESTION_REPORT.md`, `phase3_closure_and_phase4_handoff.md`, `phase3_explainability_integration_handoff.md`, `PHASE4_FRONTEND_REDESIGN_REPORT.md`
   - `PHASE5_PROMPT01_DASHBOARD_AUDIT_REPORT.md`, `PHASE5_PROMPT02_CORRECTION_REPORT.md`, `PHASE5_PROMPT03_VISUAL_VERIFICATION_REPORT.md`, `PHASE5_FINAL_VALIDATION_REPORT.md`, `POST_PHASE5_F1_CORRECTION_REPORT.md`
   - `PHASE6_PROMPT01_DOCUMENTATION_AUDIT.md`, `PHASE6_PROMPT03_REPORT_REVISION_SUMMARY.md`, `PHASE6_PROMPT04_FIGURE_COMPLETION_REPORT.md`, `PHASE6_PROMPT05_FINAL_DOCUMENTATION_AUDIT.md`, `PHASE6_PROMPT06_SYNCHRONIZATION_REPORT.md`
   - `PHASE7_PROMPT01_GIT_AUDIT_REPORT.md`, `PHASE7_PROMPT02_REPOSITORY_CLEANUP_REPORT.md`, `PHASE7_PROMPT03_CONTROLLED_STAGING_REPORT.md`, `PHASE7_PROMPT04_RELEASE_PREPARATION_REPORT.md`, `PHASE7_FINAL_CLOSURE_REPORT.md`
   - `PHASE8_PROMPT01_COMPREHENSIVE_GAP_ASSESSMENT.md`, `PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`, `PHASE9_PROMPT01_FINAL_READINESS_AND_INTEGRATION_PLAN.md`, `PHASE9B_PROMPT01_DASHBOARD_USABILITY_AUDIT.md`, `PHASE9C_PROMPT01_HYBRID_INTEGRATION_DESIGN.md`, `PHASE10_PROMPT01_FINAL_SUBMISSION_READINESS_AUDIT.md`, `PHASE10_PROMPT02_DOCUMENTATION_CORRECTION_REPORT.md`
   - *(Note: `PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`, `PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`, `PHASE8B_FINAL_CLOSURE_REPORT.md`, `PHASE9A/9B/9C` implementation reports, and the `4` `PHASE8_PROMPT01_*` viva/demo guides remain in active `docs/` unless you also want `PHASE9A/9B/9C` archived.)*

2. **Archive into `docs/archive/early_phase_logs/` (`18` Phase 2–4 prompt logs currently misplaced in `results/experiments/`):**
   - `phase2_prompt01_explainability_improvements.md`, `phase2_prompt01a_methodology_audit.md`, `phase2_prompt01b_corrections_report.md`, `phase2_prompt01ba_score_threshold_audit.md`, `phase2_prompt01bb_sign_harmonization_report.md`, `phase2_prompt02_explanation_reliability_validation_report.md`, `phase2_prompt03_integration_readiness_report.md`, `phase2_prompt04_closure_report.md`
   - `phase3_prompt01_dashboard_integration_audit.md`, `phase3_prompt02_dashboard_implementation_report.md`, `phase3_prompt02a_verification_report.md`, `phase3_prompt03_integration_hardening_report.md`, `phase3_prompt04_final_validation_report.md`, `phase3_prompt04a_numerical_consistency_correction.md`
   - `phase4_prompt01_final_project_audit.md`, `phase4_prompt02_documentation_reconciliation_report.md`, `phase4_prompt03_final_regression_verification.md`, `phase4_prompt04_project_closure_report.md`
   - *Reason:* These are historical process/prompt logs rather than experimental JSON/MD metric datasets, and zero code/test files reference them. Moving them out of `results/experiments/` leaves `results/experiments/` purely focused on empirical benchmark & statistical validation evidence (`26` files).

---

## 4. Deployment Readiness Preview (Blockers & Hygiene Notes)

| ID | Severity | Finding | Proposed Resolution (After Approval) |
| :--- | :---: | :--- | :--- |
| **D-1** | **High** | `.gitignore` ignores `models/experiments/hgbc_regdeep_g0.5.joblib` (`!models/experiments/if_candidate_H9.joblib` only). | Add `!models/experiments/hgbc_regdeep_g0.5.joblib` to `.gitignore` so Git/Streamlit Cloud deployments include Stage 2 Cascade. |
| **D-2** | **High** | `dashboard/` and `src/` use CWD-relative `Path("models")`, `Path("results/...")`, `Path("dashboard/sample_*.csv")` and assume CWD == repo root for `import dashboard` / `import src`. | Anchor default paths to `PROJECT_ROOT = Path(__file__).resolve().parent.parent` and ensure `PROJECT_ROOT` is on `sys.path` in `dashboard/app.py`. |
| **D-3** | **Medium** | `requirements.txt` contains unused packages (`seaborn`, `jupyter`, `ipykernel`) and test runner (`pytest`), and no `.python-version` file exists for Python `3.13` wheel compatibility (`scikit-learn==1.9.1`, `numpy==2.5.4`). | Clean `requirements.txt` to runtime-only dependencies, move `pytest` to `requirements-dev.txt`, and add `.python-version` (`3.13`) / clear deployment instructions. |
| **D-4** | **Medium** | `tests/test_explainability_improvements.py` reads `dataset/processed/test_features.parquet` without `pytest.skip` if absent. | Local repo retains `dataset/processed/`; document that full `pytest` requires `dataset/processed/` (or guard deployment CI vs full local suite). |
| **D-5** | **Low** | Source docstrings in `dashboard/*.py` and `src/*.py` contain internal phase tags (e.g., `(Phase 6C.2)`, `(Phase 4 Redesign)`, `for Phase 5`). | Clean up internal phase tags and conversational comments in Phase 3 without altering any executable logic. |
| **D-6** | **Info** | `release/XAI_NIDS_Final_Submission.zip` is at Phase 7. | Strictly preserved untouched per user rule; any new clean deployment bundle will be prepared separately in Phase 6. |

---

## 5. Proposed Phase 2 Execution Plan (Pending Explicit Approval)

Upon your approval, I will proceed strictly in order through **Phases 2–7**:
1. **Phase 2 (Controlled Cleanup):**
   - Delete `scratch/` (`37` files + `__pycache__/`). *(Or archive `generate_baseline_validation_reference.py` and `run_shap_pipeline.py` if requested.)*
   - Delete the `25` unused screening binaries under `models/experiments/` (strictly preserving `hgbc_regdeep_g0.5.joblib` and `if_candidate_H9.joblib`).
   - Delete the stale unpacked folder `release/XAI_NIDS_Final_Submission/` (strictly preserving `release/XAI_NIDS_Final_Submission.zip`).
   - Clear `__pycache__/` and `.pytest_cache/`.
   - Archive the `27` historical phase reports in `docs/` -> `docs/archive/phase_reports/` and the `18` early prompt logs in `results/experiments/` -> `docs/archive/early_phase_logs/`.
   - Leave `.venv/`, `dataset/raw/`, `dataset/processed/`, `models/*.joblib`, `release/XAI_NIDS_Final_Submission.zip`, and Git staging/history completely untouched.
2. **Phase 3 (Code Comment & Documentation Review):** Review and polish comments/docstrings across `src/`, `dashboard/`, and docs without changing executable logic or removing academic citations/limitations.
3. **Phase 4 (Deployment Readiness Audit & Fixes):** Fix CWD-independent `PROJECT_ROOT` path resolution and `sys.path` in `dashboard/`/`src/`, clean `requirements.txt` + add `requirements-dev.txt`, update `.gitignore` for `hgbc_regdeep_g0.5.joblib`, and verify secrets/security.
4. **Phase 5 (Functional Regression Testing):** Run the full `304`-test suite across `21` modules, verify headless Streamlit startup, dual-engine analysis, Standard vs. Experimental Cascade modes, SHA-256 model integrity, and protected benchmarks.
5. **Phase 6 (Final Structure & Deployment Docs):** Update `README.md`, `requirements.txt`, `.gitignore`, `.python-version`, and prepare deployment documentation (keeping any deployment package separate from the dev workspace).
6. **Phase 7 (Final Report):** Deliver `docs/FINAL_CLEANUP_AND_DEPLOYMENT_REPORT.md`.

**Please review this Phase 1 audit and confirm if I may proceed with Phase 2 (and let me know if you want any adjustments—for example, keeping `MachineLearningCSV` vs removing it, or keeping any specific file from `scratch/` or `docs/`).**
