# XAI-NIDS — Phase 2 Controlled Cleanup Report

**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Reference Plan:** [`docs/FINAL_CLEANUP_AUDIT.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/FINAL_CLEANUP_AUDIT.md)  
**Execution Date:** `2026-12-01`  
**Status:** **COMPLETE — VERIFIED** *(Awaiting explicit approval before Phase 3)*

---

## 1. Executive Summary & Safeguard Compliance

All approved Phase 2 cleanup and archival actions were executed cleanly on the local filesystem without modifying any source code, model artifacts, datasets, configuration files, or Git state:

- **Archived (`107` files, `19,609,073 B` / `18.70 MB`):**
  - `scratch/` (`37` files, `2,275,358 B`) $\to$ `archive/scratch/`
  - Unused `models/experiments/` screening binaries (`25` files, `16,395,171 B`) $\to$ `archive/models_experiments/`
  - Intermediate phase audit/prompt reports in `docs/` (`27` files, `583,763 B`) $\to$ `docs/archive/phase_reports/`
  - Early Phase 2–4 prompt logs in `results/experiments/` (`18` files, `354,781 B`) $\to$ `docs/archive/early_phase_logs/`
- **Removed (`56` regenerable cache files, `2,156,834 B` / `2.06 MB`):**
  - `51` `.pyc` files across `dashboard/__pycache__/`, `dashboard/views/__pycache__/`, `scratch/__pycache__/`, `src/__pycache__/`, and `tests/__pycache__/`
  - `5` cache files inside `.pytest_cache/`
- **Strictly Preserved Untouched:**
  - All `7` required/documented model artifacts (verified by exact SHA-256 checksums)
  - `release/XAI_NIDS_Final_Submission.zip` (`5,040,510 B`, SHA-256 unchanged) and unpacked `release/XAI_NIDS_Final_Submission/` (`128` files)
  - `.venv/` (`33,535` files), `dataset/raw/` (incl. `GeneratedLabelledFlows` & `MachineLearningCSV`), and `dataset/processed/` (`12` Parquets)
  - `dashboard/sample_flows.csv`, `dashboard/sample_76features_only.csv`, all `8` `src/*.py`, all `17` `dashboard/**/*.py`, all `21` `tests/*.py`, `README.md`, `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`, `docs/FINAL_PROJECT_HANDOVER.md`, `.gitignore`, `requirements.txt`, `.streamlit/config.toml`, `pytest.ini`
  - Git staged index (`76` staged entries unchanged; zero `git add`, `git reset`, `git commit`, or `git push` executed)

---

## 2. Files Removed (Regenerable Caches Only — 56 Files, 2,156,834 Bytes)

1. `dashboard/__pycache__/alerts.cpython-313.pyc` (`23,041 B`)
2. `dashboard/__pycache__/app.cpython-313.pyc` (`117,644 B`)
3. `dashboard/__pycache__/explainability.cpython-313.pyc` (`27,223 B`)
4. `dashboard/__pycache__/inference.cpython-313.pyc` (`33,303 B`)
5. `dashboard/__pycache__/model_comparison.cpython-313.pyc` (`37,189 B`)
6. `dashboard/__pycache__/risk_scoring.cpython-313.pyc` (`7,442 B`)
7. `dashboard/__pycache__/source_analysis.cpython-313.pyc` (`20,587 B`)
8. `dashboard/__pycache__/theme.cpython-313.pyc` (`20,054 B`)
9. `dashboard/__pycache__/topology.cpython-313.pyc` (`25,323 B`)
10. `dashboard/views/__pycache__/__init__.cpython-313.pyc` (`250 B`)
11. `dashboard/views/__pycache__/ai_explainability.cpython-313.pyc` (`43,912 B`)
12. `dashboard/views/__pycache__/common.cpython-313.pyc` (`23,970 B`)
13. `dashboard/views/__pycache__/model_performance.cpython-313.pyc` (`17,267 B`)
14. `dashboard/views/__pycache__/network_intelligence.cpython-313.pyc` (`22,299 B`)
15. `dashboard/views/__pycache__/security_alerts.cpython-313.pyc` (`20,984 B`)
16. `dashboard/views/__pycache__/security_overview.cpython-313.pyc` (`19,860 B`)
17. `dashboard/views/__pycache__/traffic_analysis.cpython-313.pyc` (`28,352 B`)
18. `scratch/__pycache__/representation_transformers.cpython-313.pyc` (`1,353 B`)
19. `scratch/__pycache__/run_stage2_prompt02_screening.cpython-313.pyc` (`49,021 B`)
20. `scratch/__pycache__/run_stage2_prompt04_feature_screening.cpython-313.pyc` (`45,182 B`)
21. `scratch/__pycache__/run_stage2_prompt06_subspace_screening.cpython-313.pyc` (`38,064 B`)
22. `scratch/__pycache__/run_stage2_prompt07_hyperparameter_grid.cpython-313.pyc` (`39,973 B`)
23. `src/__pycache__/__init__.cpython-313.pyc` (`3,587 B`)
24. `src/__pycache__/anomaly_detection.cpython-313.pyc` (`43,420 B`)
25. `src/__pycache__/data_loader.cpython-313.pyc` (`17,628 B`)
26. `src/__pycache__/explainability_services.cpython-313.pyc` (`15,355 B`)
27. `src/__pycache__/model_training.cpython-313.pyc` (`21,051 B`)
28. `src/__pycache__/preprocessing.cpython-313.pyc` (`36,891 B`)
29. `src/__pycache__/rule_extraction.cpython-313.pyc` (`12,323 B`)
30. `src/__pycache__/shap_explainability.cpython-313.pyc` (`71,439 B`)
31. `tests/__pycache__/test_alerts.cpython-313-pytest-9.2.0.pyc` (`73,306 B`)
32. `tests/__pycache__/test_anomaly_detection.cpython-313-pytest-9.2.0.pyc` (`23,145 B`)
33. `tests/__pycache__/test_dashboard_e2e.cpython-313-pytest-9.2.0.pyc` (`100,834 B`)
34. `tests/__pycache__/test_dashboard_explainability.cpython-313-pytest-9.2.0.pyc` (`39,075 B`)
35. `tests/__pycache__/test_dashboard_inference.cpython-313-pytest-9.2.0.pyc` (`52,437 B`)
36. `tests/__pycache__/test_dashboard_multiperspective_explainability.cpython-313-pytest-9.2.0.pyc` (`87,308 B`)
37. `tests/__pycache__/test_data_loader.cpython-313-pytest-9.2.0.pyc` (`35,239 B`)
38. `tests/__pycache__/test_explainability_improvements.cpython-313-pytest-9.2.0.pyc` (`95,245 B`)
39. `tests/__pycache__/test_explanation_fidelity_validation.cpython-313-pytest-9.2.0.pyc` (`73,088 B`)
40. `tests/__pycache__/test_model_comparison.cpython-313-pytest-9.2.0.pyc` (`40,136 B`)
41. `tests/__pycache__/test_model_training.cpython-313-pytest-9.2.0.pyc` (`33,728 B`)
42. `tests/__pycache__/test_phase4_dashboard_ui.cpython-313-pytest-9.2.0.pyc` (`44,962 B`)
43. `tests/__pycache__/test_phase5_dashboard_corrections.cpython-313-pytest-9.2.0.pyc` (`66,004 B`)
44. `tests/__pycache__/test_phase9a_csv_and_samples.cpython-313-pytest-9.2.0.pyc` (`40,356 B`)
45. `tests/__pycache__/test_phase9b_dashboard_fixes.cpython-313-pytest-9.2.0.pyc` (`43,289 B`)
46. `tests/__pycache__/test_phase9c_hybrid_cascade.cpython-313-pytest-9.2.0.pyc` (`87,290 B`)
47. `tests/__pycache__/test_preprocessing.cpython-313-pytest-9.2.0.pyc` (`104,880 B`)
48. `tests/__pycache__/test_risk_scoring.cpython-313-pytest-9.2.0.pyc` (`50,467 B`)
49. `tests/__pycache__/test_shap_explainability.cpython-313-pytest-9.2.0.pyc` (`27,346 B`)
50. `tests/__pycache__/test_source_analysis.cpython-313-pytest-9.2.0.pyc` (`69,080 B`)
51. `tests/__pycache__/test_topology.cpython-313-pytest-9.2.0.pyc` (`54,274 B`)
52. `.pytest_cache/.gitignore` (`37 B`)
53. `.pytest_cache/CACHEDIR.TAG` (`191 B`)
54. `.pytest_cache/README.md` (`302 B`)
55. `.pytest_cache/v/cache/lastfailed` (`2 B`)
56. `.pytest_cache/v/cache/nodeids` (`30,826 B`)

*(Empty directory `scratch/` was also removed after its `37` files were moved to `archive/scratch/`.)*

---

## 3. Files Archived (Moved With Contents Intact — 107 Files)

### 3.1 `scratch/` $\to$ `archive/scratch/` (`37` Files, `2,275,358 B`)
- `scratch/audit_and_correct_stage2_prompt02.py` $\to$ `archive/scratch/audit_and_correct_stage2_prompt02.py` (`27,276 B`)
- `scratch/audit_prompt04.py` $\to$ `archive/scratch/audit_prompt04.py` (`2,123 B`)
- `scratch/audit_prompt06a.py` $\to$ `archive/scratch/audit_prompt06a.py` (`8,262 B`)
- `scratch/audit_prompt06a_output.txt` $\to$ `archive/scratch/audit_prompt06a_output.txt` (`11,768 B`)
- `scratch/audit_stage2_prompt07.py` $\to$ `archive/scratch/audit_stage2_prompt07.py` (`12,317 B`)
- `scratch/benchmark_h9_vs_baseline.py` $\to$ `archive/scratch/benchmark_h9_vs_baseline.py` (`1,241 B`)
- `scratch/check_all_s_tags.py` $\to$ `archive/scratch/check_all_s_tags.py` (`936 B`)
- `scratch/extract_protocol.py` $\to$ `archive/scratch/extract_protocol.py` (`1,065 B`)
- `scratch/extract_stage1_steps.py` $\to$ `archive/scratch/extract_stage1_steps.py` (`856 B`)
- `scratch/extract_stage4.py` $\to$ `archive/scratch/extract_stage4.py` (`468 B`)
- `scratch/extract_subspace_blocks.py` $\to$ `archive/scratch/extract_subspace_blocks.py` (`584 B`)
- `scratch/extracted_f0_f4_protocol.txt` $\to$ `archive/scratch/extracted_f0_f4_protocol.txt` (`42,984 B`)
- `scratch/find_funnel.py` $\to$ `archive/scratch/find_funnel.py` (`693 B`)
- `scratch/found_subspace_records.txt` $\to$ `archive/scratch/found_subspace_records.txt` (`463,430 B`)
- `scratch/funnel_excerpts.txt` $\to$ `archive/scratch/funnel_excerpts.txt` (`631,254 B`)
- `scratch/generate_baseline_validation_reference.py` $\to$ `archive/scratch/generate_baseline_validation_reference.py` (`29,865 B`)
- `scratch/inspect_stage1_details.py` $\to$ `archive/scratch/inspect_stage1_details.py` (`1,174 B`)
- `scratch/print_blocks.py` $\to$ `archive/scratch/print_blocks.py` (`973 B`)
- `scratch/print_subspace_details.py` $\to$ `archive/scratch/print_subspace_details.py` (`793 B`)
- `scratch/printed_blocks.txt` $\to$ `archive/scratch/printed_blocks.txt` (`40,778 B`)
- `scratch/run_shap_pipeline.py` $\to$ `archive/scratch/run_shap_pipeline.py` (`1,021 B`)
- `scratch/run_stage2_prompt02_screening.py` $\to$ `archive/scratch/run_stage2_prompt02_screening.py` (`52,258 B`)
- `scratch/run_stage2_prompt04_feature_screening.py` $\to$ `archive/scratch/run_stage2_prompt04_feature_screening.py` (`46,883 B`)
- `scratch/run_stage2_prompt06_subspace_screening.py` $\to$ `archive/scratch/run_stage2_prompt06_subspace_screening.py` (`38,473 B`)
- `scratch/run_stage2_prompt07_hyperparameter_grid.py` $\to$ `archive/scratch/run_stage2_prompt07_hyperparameter_grid.py` (`40,805 B`)
- `scratch/search_subspace_protocol.py` $\to$ `archive/scratch/search_subspace_protocol.py` (`1,309 B`)
- `scratch/smoke_test_streamlit.py` $\to$ `archive/scratch/smoke_test_streamlit.py` (`3,268 B`)
- `scratch/stage1_inspection_out.txt` $\to$ `archive/scratch/stage1_inspection_out.txt` (`51,008 B`)
- `scratch/stage1_subspace_matches.txt` $\to$ `archive/scratch/stage1_subspace_matches.txt` (`18,277 B`)
- `scratch/stage1_subspace_steps.txt` $\to$ `archive/scratch/stage1_subspace_steps.txt` (`135,416 B`)
- `scratch/stage4_matches.txt` $\to$ `archive/scratch/stage4_matches.txt` (`8,100 B`)
- `scratch/subspace_analysis.txt` $\to$ `archive/scratch/subspace_analysis.txt` (`426,737 B`)
- `scratch/subspace_extracted_lines.txt` $\to$ `archive/scratch/subspace_extracted_lines.txt` (`20,085 B`)
- `scratch/subspace_funnel_summary.txt` $\to$ `archive/scratch/subspace_funnel_summary.txt` (`148,616 B`)
- `scratch/test_dash_inf.py` $\to$ `archive/scratch/test_dash_inf.py` (`2,503 B`)
- `scratch/test_inference_risk.py` $\to$ `archive/scratch/test_inference_risk.py` (`850 B`)
- `scratch/verify_paths.py` $\to$ `archive/scratch/verify_paths.py` (`909 B`)

### 3.2 Unused Screening Binaries: `models/experiments/` $\to$ `archive/models_experiments/` (`25` Files, `16,395,171 B`)
- `models/experiments/hgbc_candidate.joblib` $\to$ `archive/models_experiments/hgbc_candidate.joblib` (`2,084,439 B`)
- `models/experiments/hgbc_compact_g0.0.joblib` $\to$ `archive/models_experiments/hgbc_compact_g0.0.joblib` (`1,180,838 B`)
- `models/experiments/hgbc_compact_g0.5.joblib` $\to$ `archive/models_experiments/hgbc_compact_g0.5.joblib` (`554,657 B`)
- `models/experiments/hgbc_compact_g1.0.joblib` $\to$ `archive/models_experiments/hgbc_compact_g1.0.joblib` (`382,102 B`)
- `models/experiments/hgbc_regdeep_g0.0.joblib` $\to$ `archive/models_experiments/hgbc_regdeep_g0.0.joblib` (`2,080,180 B`)
- `models/experiments/hgbc_regdeep_g1.0.joblib` $\to$ `archive/models_experiments/hgbc_regdeep_g1.0.joblib` (`778,725 B`)
- `models/experiments/if_candidate_F1.joblib` $\to$ `archive/models_experiments/if_candidate_F1.joblib` (`184,640 B`)
- `models/experiments/if_candidate_H1.joblib` $\to$ `archive/models_experiments/if_candidate_H1.joblib` (`352,905 B`)
- `models/experiments/if_candidate_H2.joblib` $\to$ `archive/models_experiments/if_candidate_H2.joblib` (`534,127 B`)
- `models/experiments/if_candidate_H3.joblib` $\to$ `archive/models_experiments/if_candidate_H3.joblib` (`263,210 B`)
- `models/experiments/if_candidate_H4.joblib` $\to$ `archive/models_experiments/if_candidate_H4.joblib` (`518,612 B`)
- `models/experiments/if_candidate_H5.joblib` $\to$ `archive/models_experiments/if_candidate_H5.joblib` (`786,840 B`)
- `models/experiments/if_candidate_H6.joblib` $\to$ `archive/models_experiments/if_candidate_H6.joblib` (`384,353 B`)
- `models/experiments/if_candidate_H7.joblib` $\to$ `archive/models_experiments/if_candidate_H7.joblib` (`763,635 B`)
- `models/experiments/if_candidate_H8.joblib` $\to$ `archive/models_experiments/if_candidate_H8.joblib` (`1,162,812 B`)
- `models/experiments/if_candidate_H10.joblib` $\to$ `archive/models_experiments/if_candidate_H10.joblib` (`1,163,149 B`)
- `models/experiments/if_candidate_H11.joblib` $\to$ `archive/models_experiments/if_candidate_H11.joblib` (`1,752,127 B`)
- `models/experiments/if_candidate_S1.joblib` $\to$ `archive/models_experiments/if_candidate_S1.joblib` (`191,747 B`)
- `models/experiments/if_candidate_S2.joblib` $\to$ `archive/models_experiments/if_candidate_S2.joblib` (`181,133 B`)
- `models/experiments/if_candidate_S3.joblib` $\to$ `archive/models_experiments/if_candidate_S3.joblib` (`182,200 B`)
- `models/experiments/if_candidate_T0.joblib` $\to$ `archive/models_experiments/if_candidate_T0.joblib` (`171,180 B`)
- `models/experiments/if_candidate_T1.joblib` $\to$ `archive/models_experiments/if_candidate_T1.joblib` (`372,486 B`)
- `models/experiments/if_candidate_T2.joblib` $\to$ `archive/models_experiments/if_candidate_T2.joblib` (`366,958 B`)
- `models/experiments/transformer_T1.joblib` $\to$ `archive/models_experiments/transformer_T1.joblib` (`1,053 B`)
- `models/experiments/transformer_T2.joblib` $\to$ `archive/models_experiments/transformer_T2.joblib` (`1,063 B`)

### 3.3 Intermediate Phase Reports: `docs/` $\to$ `docs/archive/phase_reports/` (`27` Files, `583,763 B`)
- `docs/PHASE1_COMPLETE_PROJECT_AUDIT.md` $\to$ `docs/archive/phase_reports/PHASE1_COMPLETE_PROJECT_AUDIT.md`
- `docs/PHASE2_DATA_INGESTION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE2_DATA_INGESTION_REPORT.md`
- `docs/phase3_closure_and_phase4_handoff.md` $\to$ `docs/archive/phase_reports/phase3_closure_and_phase4_handoff.md`
- `docs/phase3_explainability_integration_handoff.md` $\to$ `docs/archive/phase_reports/phase3_explainability_integration_handoff.md`
- `docs/PHASE4_FRONTEND_REDESIGN_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE4_FRONTEND_REDESIGN_REPORT.md`
- `docs/PHASE5_PROMPT01_DASHBOARD_AUDIT_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE5_PROMPT01_DASHBOARD_AUDIT_REPORT.md`
- `docs/PHASE5_PROMPT02_CORRECTION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE5_PROMPT02_CORRECTION_REPORT.md`
- `docs/PHASE5_PROMPT03_VISUAL_VERIFICATION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE5_PROMPT03_VISUAL_VERIFICATION_REPORT.md`
- `docs/PHASE5_FINAL_VALIDATION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE5_FINAL_VALIDATION_REPORT.md`
- `docs/POST_PHASE5_F1_CORRECTION_REPORT.md` $\to$ `docs/archive/phase_reports/POST_PHASE5_F1_CORRECTION_REPORT.md`
- `docs/PHASE6_PROMPT01_DOCUMENTATION_AUDIT.md` $\to$ `docs/archive/phase_reports/PHASE6_PROMPT01_DOCUMENTATION_AUDIT.md`
- `docs/PHASE6_PROMPT03_REPORT_REVISION_SUMMARY.md` $\to$ `docs/archive/phase_reports/PHASE6_PROMPT03_REPORT_REVISION_SUMMARY.md`
- `docs/PHASE6_PROMPT04_FIGURE_COMPLETION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE6_PROMPT04_FIGURE_COMPLETION_REPORT.md`
- `docs/PHASE6_PROMPT05_FINAL_DOCUMENTATION_AUDIT.md` $\to$ `docs/archive/phase_reports/PHASE6_PROMPT05_FINAL_DOCUMENTATION_AUDIT.md`
- `docs/PHASE6_PROMPT06_SYNCHRONIZATION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE6_PROMPT06_SYNCHRONIZATION_REPORT.md`
- `docs/PHASE7_PROMPT01_GIT_AUDIT_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE7_PROMPT01_GIT_AUDIT_REPORT.md`
- `docs/PHASE7_PROMPT02_REPOSITORY_CLEANUP_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE7_PROMPT02_REPOSITORY_CLEANUP_REPORT.md`
- `docs/PHASE7_PROMPT03_CONTROLLED_STAGING_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE7_PROMPT03_CONTROLLED_STAGING_REPORT.md`
- `docs/PHASE7_PROMPT04_RELEASE_PREPARATION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE7_PROMPT04_RELEASE_PREPARATION_REPORT.md`
- `docs/PHASE7_FINAL_CLOSURE_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE7_FINAL_CLOSURE_REPORT.md`
- `docs/PHASE8_PROMPT01_COMPREHENSIVE_GAP_ASSESSMENT.md` $\to$ `docs/archive/phase_reports/PHASE8_PROMPT01_COMPREHENSIVE_GAP_ASSESSMENT.md`
- `docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md` $\to$ `docs/archive/phase_reports/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`
- `docs/PHASE9_PROMPT01_FINAL_READINESS_AND_INTEGRATION_PLAN.md` $\to$ `docs/archive/phase_reports/PHASE9_PROMPT01_FINAL_READINESS_AND_INTEGRATION_PLAN.md`
- `docs/PHASE9B_PROMPT01_DASHBOARD_USABILITY_AUDIT.md` $\to$ `docs/archive/phase_reports/PHASE9B_PROMPT01_DASHBOARD_USABILITY_AUDIT.md`
- `docs/PHASE9C_PROMPT01_HYBRID_INTEGRATION_DESIGN.md` $\to$ `docs/archive/phase_reports/PHASE9C_PROMPT01_HYBRID_INTEGRATION_DESIGN.md`
- `docs/PHASE10_PROMPT01_FINAL_SUBMISSION_READINESS_AUDIT.md` $\to$ `docs/archive/phase_reports/PHASE10_PROMPT01_FINAL_SUBMISSION_READINESS_AUDIT.md`
- `docs/PHASE10_PROMPT02_DOCUMENTATION_CORRECTION_REPORT.md` $\to$ `docs/archive/phase_reports/PHASE10_PROMPT02_DOCUMENTATION_CORRECTION_REPORT.md`

### 3.4 Early Prompt Logs: `results/experiments/` $\to$ `docs/archive/early_phase_logs/` (`18` Files, `354,781 B`)
- `results/experiments/phase2_prompt01_explainability_improvements.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt01_explainability_improvements.md`
- `results/experiments/phase2_prompt01a_methodology_audit.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt01a_methodology_audit.md`
- `results/experiments/phase2_prompt01b_corrections_report.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt01b_corrections_report.md`
- `results/experiments/phase2_prompt01ba_score_threshold_audit.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt01ba_score_threshold_audit.md`
- `results/experiments/phase2_prompt01bb_sign_harmonization_report.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt01bb_sign_harmonization_report.md`
- `results/experiments/phase2_prompt02_explanation_reliability_validation_report.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt02_explanation_reliability_validation_report.md`
- `results/experiments/phase2_prompt03_integration_readiness_report.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt03_integration_readiness_report.md`
- `results/experiments/phase2_prompt04_closure_report.md` $\to$ `docs/archive/early_phase_logs/phase2_prompt04_closure_report.md`
- `results/experiments/phase3_prompt01_dashboard_integration_audit.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt01_dashboard_integration_audit.md`
- `results/experiments/phase3_prompt02_dashboard_implementation_report.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt02_dashboard_implementation_report.md`
- `results/experiments/phase3_prompt02a_verification_report.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt02a_verification_report.md`
- `results/experiments/phase3_prompt03_integration_hardening_report.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt03_integration_hardening_report.md`
- `results/experiments/phase3_prompt04_final_validation_report.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt04_final_validation_report.md`
- `results/experiments/phase3_prompt04a_numerical_consistency_correction.md` $\to$ `docs/archive/early_phase_logs/phase3_prompt04a_numerical_consistency_correction.md`
- `results/experiments/phase4_prompt01_final_project_audit.md` $\to$ `docs/archive/early_phase_logs/phase4_prompt01_final_project_audit.md`
- `results/experiments/phase4_prompt02_documentation_reconciliation_report.md` $\to$ `docs/archive/early_phase_logs/phase4_prompt02_documentation_reconciliation_report.md`
- `results/experiments/phase4_prompt03_final_regression_verification.md` $\to$ `docs/archive/early_phase_logs/phase4_prompt03_final_regression_verification.md`
- `results/experiments/phase4_prompt04_project_closure_report.md` $\to$ `docs/archive/early_phase_logs/phase4_prompt04_project_closure_report.md`

---

## 4. Post-Cleanup Integrity Verification

| Protected Artifact / Directory | Verification Result | SHA-256 / Count |
| :--- | :---: | :--- |
| `models/decision_tree.joblib` | **INTACT** | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` (`35,221 B`) |
| `models/isolation_forest.joblib` | **INTACT** | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` (`171,192 B`) |
| `models/preprocessor.joblib` | **INTACT** | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` (`2,034 B`) |
| `models/random_forest.joblib` | **INTACT** | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` (`794,347 B`) |
| `models/shap_explainer.joblib` | **INTACT** | `00da4dd3310bc632b7cbfb92e0d4205fa22e0bc94bea18028d370037f43e7683` (`111,623 B`) |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | **INTACT** | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` (`1,162,728 B`) |
| `models/experiments/if_candidate_H9.joblib` | **INTACT** | `a5af7a872f3c88e5c9bfa82d697553d56d033c6a71209c8cd040b8594a3e2338` (`589,899 B`) |
| `release/XAI_NIDS_Final_Submission.zip` | **INTACT** | `ad0319849197f500916e80998271eb03bc2d7511ff854bf56a5d319e64db184d` (`5,040,510 B`) |
| `release/XAI_NIDS_Final_Submission/` | **INTACT** | `128` files |
| `src/*.py`, `dashboard/**/*.py`, `dashboard/*.csv`, `tests/*.py` | **INTACT** | `8` + `17` + `2` + `21` files |
| `dataset/processed/` & `dataset/raw/` (incl. `MachineLearningCSV`) | **INTACT** | `12` Parquets + `8` GLF CSVs + `8` ML CSVs + `2` ZIPs |
| `.venv/` | **INTACT** | Untouched |
| Git Staged Index | **UNTOUCHED** | `76` staged entries |
