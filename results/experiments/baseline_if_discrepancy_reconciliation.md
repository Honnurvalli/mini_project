# Phase 1 — Prompt 01A: Baseline Isolation Forest Result Discrepancy Reconciliation Report

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Timestamp (UTC):** `2026-11-13T12:58:30+00:00`  
**Stage:** Phase 1 — Empirical Audits, Novelty Benchmarking & Statistical Rigor  
**Task:** Reconciliation of Baseline Dataset C Detection Count Discrepancy (58,306 vs. 58,566)  
**Execution Mode:** STRICTLY READ-ONLY (No Code, Model, Dataset, or Threshold Modifications)  

---

## 1. Executive Verdict: Fully Reconciled

**Verdict:** **FULLY RECONCILED (100% Mathematically and Empirically Proven)**

The 260-flow difference between the earlier reported baseline detection count of **58,306 flows (22.8751%)** and the Phase 1 Prompt 01 count of **58,566 flows (22.9772%)** has been completely and conclusively traced to its root cause:

1. **Identical Model Binary:** Both evaluations used the exact same, unaltered Isolation Forest model artifact (`models/isolation_forest.joblib`, SHA-256: `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87`).
2. **Identical Dataset & Preprocessor:** Both evaluations used the exact same canonical Dataset C partitions (254,888 records, 76 features, SHA-256: `236e3ef3...`) and the exact same preprocessor (`models/preprocessor.joblib`, SHA-256: `e92c14de...`).
3. **Exact Mathematical Root Cause:** The 260-flow difference is **100% attributable to a minor shift in the calibrated 1.0% operational false-alarm threshold ($\Delta \tau = 0.000516$)** arising from two distinct calibration protocols applied at different stages of the project:
   - **Earlier Evaluation (58,306 detections):** Calibrated at the 1.0th percentile of the **entire, un-split validation normal partition** ($N = 340,965$), yielding $\tau_{\text{raw}} = -0.13483178615570068$ ($\tau_{\mathcal{A}} = +0.13483178615570068$).
   - **Phase 1 Prompt 01 Evaluation (58,566 detections):** Calibrated under the **Stage 2 split-calibration protocol** on the calendar-day stratified calibration subset $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$), yielding $\tau_{\mathcal{A}} = +0.13431595265865326$ (rounded `+0.134316`), which achieved an independent out-of-sample evaluation FPR of $1.022976\%$ on $\mathcal{V}_{\text{eval\_normal}}$ ($N = 170,483$).
4. **Boundary Flow Verification:** Exactly 260 records in Dataset C have anomaly scores falling into the narrow half-open interval $[+0.13431595, +0.13483179)$. When the threshold was shifted from $+0.134832$ to $+0.134316$, exactly 260 flows transitioned from missed to detected:
   - `DoS Hulk`: +240 flows ($56,024 \to 56,264$)
   - `DoS Slowhttptest`: +19 flows ($1,060 \to 1,079$)
   - `DoS GoldenEye`: +1 flow ($10 \to 11$)
   - All other 6 attack families: 0 flow change.
   - $\sum \Delta = 240 + 19 + 1 = \mathbf{260}$ flows.

Both historical numbers are 100% reproducible from the current project files without any ambiguity.

---

## 2. Provenance of the Earlier 58,306 Result

The 58,306 detection count originated during the initial model baseline evaluation phase (prior to the Stage 2 multi-candidate screening funnel).

### Key Artifacts Documenting the Earlier Result
1. **Primary Metric Report:** `results/reports/isolation_forest_metrics.json` (lines 90–108)  
   - Key: `evaluation.stratum_b_heldout_attacks`
   - Total held-out records: `254888`
   - Total detected as anomalous: `58306`
   - Overall detection rate: `0.22875145161796553` (22.88%)
   - Calibrated decision threshold: `-0.13483178615570068`
2. **Category Breakdown CSV:** `results/reports/isolation_forest_heldout_breakdown.csv`  
   - Total detections across 9 categories: $\sum \text{detected\_count} = 58,306$.
3. **Reference Documentation:**
   - `docs/verified_results_reference.md` (Section 6, Table 6.1)
   - `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Table 4.4 and Section 4.3)
   - `README.md` (Model performance overview)
   - `dashboard/model_comparison.py` (Benchmarking metrics)

### Calibration Methodology of Earlier Result
- Calibration population: Entire `validation_normal` partition ($N = 340,965$ normal flows).
- Formula: `np.percentile(scores, 1.0)` on raw decision function values.
- Resulting threshold: $\tau_{\text{raw}} = -0.13483178615570068$ ($\tau_{\mathcal{A}} = +0.13483178615570068$).
- Operational condition: $\text{decision\_function}(x) \le -0.13483178615570068 \iff \mathcal{A}(x) \ge +0.13483178615570068$.

---

## 3. Provenance of the Latest 58,566 Result

The 58,566 detection count was generated during **Phase 1 Prompt 01** using the frozen benchmark threshold established in **Funnel Stage 2**.

### Key Artifacts Documenting the Latest Result
1. **Stage 2 Benchmark Reference:** `results/experiments/baseline_validation_reference.json` (executed 2026-11-12)  
   - Section: `multi_budget_threshold_evaluations.budget_1.0pct`
   - Nominal budget: `1.0%`
   - `threshold_A`: `0.13431595265865326`
   - `threshold_raw_S`: `-0.13431595265865326`
   - Calibrated on: $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$, stratified across 5 collection days).
   - Independent validation evaluation: FPR = $1.022976\%$ on $\mathcal{V}_{\text{eval\_normal}}$ ($N = 170,483$).
2. **Phase 1 Prompt 01 Deliverables:**
   - `h9_heldout_evaluation.json`
   - `h9_heldout_evaluation.md`
   - `results/experiments/h9_heldout_evaluation.json`
   - `results/experiments/h9_heldout_evaluation.md`

### Calibration Methodology of Latest Result
- In Stage 2, a split-calibration protocol was instituted to establish out-of-sample false-alarm rigor across all candidate models (H0 through H11).
- The 340,965 validation normal flows were partitioned 50/50:
  - $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$): Strictly for calibrating thresholds.
  - $\mathcal{V}_{\text{eval\_normal}}$ ($N = 170,483$): Strictly for evaluating out-of-sample FPR.
- On $\mathcal{V}_{\text{cal\_normal}}$, the empirical 1.0% quantile of anomaly scores was $\tau_{\mathcal{A}} = +0.13431595265865326$ (rounded `+0.134316`).
- Candidate H9 was calibrated on the exact same $\mathcal{V}_{\text{cal\_normal}}$ split ($\tau_{\mathcal{A}} = +0.074220$).
- When $\tau_{\mathcal{A}} = +0.134316$ was applied to Dataset C in Prompt 01, exactly **58,566** flows were flagged.

---

## 4. Model Artifact Identity and Cryptographic Hashes

To confirm that the model binary was never retrained, modified, or swapped, SHA-256 cryptographic hashes were audited:

| Component | File Path | Exact File Size | SHA-256 Hash | State / Verification |
| :--- | :--- | :---: | :--- | :---: |
| **Baseline Model Binary** | `models/isolation_forest.joblib` | 171,192 bytes | `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87` | **Identical across both evaluations** |
| **Preprocessor Artifact** | `models/preprocessor.joblib` | 2,034 bytes | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` | **Identical across both evaluations** |
| **H9 Candidate Binary** | `models/experiments/if_candidate_H9.joblib` | 589,899 bytes | `cf89381ea624b4fbf3dbb0870932822a101297db3c9e6a98218d6a894a4c6437` | Preserved Frozen |

### Verified Model Parameters (Both Evaluations)
- `n_estimators`: 100
- `max_samples`: 256
- `max_features`: 1.0 (76 features/tree)
- `bootstrap`: False
- `contamination`: 'auto'
- `random_state`: 42
- `n_jobs`: 1

**Conclusion:** The Isolation Forest model artifact is 100% identical in both runs. Zero retraining or weight drift occurred.

---

## 5. Dataset C and Preprocessing Identity

| Dataset Partition | File Path | Exact File Size | Record Count | SHA-256 Hash |
| :--- | :--- | :---: | :---: | :--- |
| **Dataset C Features** | `dataset/processed/heldout_features.parquet` | 26,806,743 bytes | 254,888 | `236e3ef3f39fb6db965fe31ca1689ec08674b9de73658ce9ae9370f737b90c52` |
| **Dataset C Labels** | `dataset/processed/heldout_labels.parquet` | 1,533,144 bytes | 254,888 | `22e4ce76944c60bcc96169a262f4ede4326e7d46e20c88855807ae6b35110899` |
| **Dataset C Metadata** | `dataset/processed/heldout_metadata.parquet` | 3,002,048 bytes | 254,888 | `a6262b33c3c5b8e9a1ee17f2694475ff81db15e56473fa3e0cf76de9e0ca2d5b` |

### Preprocessing and Feature Schema Audit
- Preprocessor: `SimpleImputer(strategy='median')` fitted strictly on training normal flows ($N = 100,000$).
- Input space: Exactly 76 flow features with identical names, ordering, and data types (`float64`).
- Null and Inf count: Exactly 0 across all 254,888 rows.

**Conclusion:** The input dataset, row order, column order, and numerical feature values are 100% identical in both evaluations.

---

## 6. Exact Threshold Values and Score Conventions

| Parameter | Earlier Baseline Evaluation | Phase 1 Prompt 01 Evaluation | Difference ($\Delta$) |
| :--- | :---: | :---: | :---: |
| **Calibration Set** | Entire Validation Normal ($N = 340,965$) | Split Calibration $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$) | Sample size halved for out-of-sample validation |
| **Nominal False-Alarm Budget** | 1.0% | 1.0% | None |
| **Anomaly Score Formula** | $\mathcal{A}(x) = -\text{decision\_function}(x)$ | $\mathcal{A}(x) = -\text{decision\_function}(x)$ | Identical |
| **Anomaly Threshold ($\tau_{\mathcal{A}}$)** | **`+0.13483178615570068`** | **`+0.13431595265865326`** (`+0.134316`) | **`-0.00051583349704742`** |
| **Raw Score Threshold ($\tau_{\text{raw}}$)** | **`-0.13483178615570068`** | **`-0.13431595265865326`** (`-0.134316`) | **`+0.00051583349704742`** |
| **Threshold Conservatism** | Slightly more conservative (higher $\tau_{\mathcal{A}}$) | Slightly less conservative (lower $\tau_{\mathcal{A}}$) | - |
| **Dataset C Detections** | **58,306** | **58,566** | **+260 flows** |
| **Dataset C Detection Rate** | **22.8751%** | **22.9772%** | **+0.1020 percentage points** |

---

## 7. Detection Comparison Operators and Precision Audit

### Operator Equivalence
In both evaluations, the decision rule is algebraically identical:

$$\text{Flagged} \iff \mathcal{A}(x) \ge \tau_{\mathcal{A}} \iff \text{decision\_function}(x) \le \tau_{\text{raw}}$$

### Boundary Tie Audit (Strict vs. Non-Strict Inequalities)
To determine whether ties at the threshold boundary contributed to any difference, both comparison operators were tested on Dataset C:

| Threshold Evaluated | Strict Inequality Count ($\mathcal{A} > \tau$ or $S < \tau$) | Non-Strict Inequality Count ($\mathcal{A} \ge \tau$ or $S \le \tau$) | Tie Count at Boundary |
| :--- | :---: | :---: | :---: |
| $\tau = -0.13483178615570068$ | 58,306 | 58,306 | **0** |
| $\tau = -0.13431595265865326$ (Exact) | 58,566 | 58,566 | **0** |
| $\tau = +0.134316$ (6-decimal rounded) | 58,566 | 58,566 | **0** |

**Conclusion:** There are zero boundary ties. Floating-point precision rounding between 6 decimal places (`0.134316`) and full IEEE 754 float64 (`0.13431595265865326`) produces **0 difference** in detected records.

---

## 8. Evidence-Supported Explanation for the 260-Flow Difference

Because the model, preprocessor, dataset, features, and operators are identical, the 260-flow difference is **purely a function of the threshold difference**:

$$\Delta \tau_{\mathcal{A}} = 0.13483178615570068 - 0.13431595265865326 = 0.00051583349704742$$

In an anomaly detection scoring distribution, a threshold decrease of $0.000516$ flags all flows whose anomaly score lies in the half-open interval:

$$0.13431595265865326 \le \mathcal{A}(x) < 0.13483178615570068$$

### Family-by-Family Breakdown of the 260 Transition Flows

Filtering Dataset C records to this exact score interval reveals precisely where the 260 flows reside:

| Attack Category | Total Support ($N$) | Earlier Baseline Detections ($\tau = +0.134832$) | Prompt 01 Detections ($\tau = +0.134316$) | Net Delta ($\Delta$) | Transition Flow Breakdown |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `DoS Hulk` | 231,073 | 56,024 | 56,264 | **+240** | Exactly 240 Hulk flows have $0.134316 \le \mathcal{A}(x) < 0.134832$ |
| `DoS Slowhttptest` | 5,499 | 1,060 | 1,079 | **+19** | Exactly 19 Slowhttptest flows have $0.134316 \le \mathcal{A}(x) < 0.134832$ |
| `DoS GoldenEye` | 10,293 | 10 | 11 | **+1** | Exactly 1 GoldenEye flow has $0.134316 \le \mathcal{A}(x) < 0.134832$ |
| `DoS slowloris` | 5,796 | 1,191 | 1,191 | **0** | No flows in interval |
| `Heartbleed` | 11 | 11 | 11 | **0** | No flows in interval (all 11 have $\mathcal{A}(x) > 0.17$) |
| `Infiltration` | 36 | 10 | 10 | **0** | No flows in interval |
| `Web Attack - Brute Force` | 1,507 | 0 | 0 | **0** | No flows in interval (all have $\mathcal{A}(x) < 0.101$) |
| `Web Attack - Sql Injection`| 21 | 0 | 0 | **0** | No flows in interval (all have $\mathcal{A}(x) < 0.032$) |
| `Web Attack - XSS` | 652 | 0 | 0 | **0** | No flows in interval (all have $\mathcal{A}(x) < 0.127$) |
| **TOTAL DATASET C** | **254,888** | **58,306** | **58,566** | **+260** | **Reconciles to exactly 260 flows** |

$$\text{Total Reconciliation Check:} \quad 240 + 19 + 1 + 0 + 0 + 0 + 0 + 0 + 0 = \mathbf{260} \quad (\text{Exact Match})$$

---

## 9. Recommendation: Retain the Prompt 01 Result (58,566)

**Recommendation:** Retain **58,566 flows (22.9772%)** as the official baseline benchmark figure for all Phase 1 comparative evaluations and final reporting, with the earlier 58,306 figure documented in the audit trail.

### Methodological Justifications

1. **Strict Methodological Parity with Candidate H9:**  
   Candidate H9 was trained and tuned during Funnel Stage 2. Its operational thresholds (1.0%, 1.5%, 2.0%, 3.0%) were calibrated strictly on $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$) to preserve independent out-of-sample evaluation on $\mathcal{V}_{\text{eval\_normal}}$. Comparing H9 against a baseline calibrated on the full validation partition ($N = 340,965$) would violate protocol uniformity.
2. **Coherent Multi-Budget Threshold Architecture:**  
   In Phase 1 Prompt 01, both models are evaluated across four matching operational budgets (1.0%, 1.5%, 2.0%, and 3.0%). The baseline thresholds for all four budgets:
   - 1.0%: `+0.134316`
   - 1.5%: `+0.116396`
   - 2.0%: `+0.096426`
   - 3.0%: `+0.069224`  
   All four thresholds derive from the same split-calibration dataset $\mathcal{V}_{\text{cal\_normal}}$ recorded in `baseline_validation_reference.json`. Substituting the earlier single-budget threshold (`-0.134832`) would disrupt the multi-budget calibration consistency.
3. **Audited Transparency in Documentation:**  
   The final academic report and dissertation should transparently present:
   - **Canonical Split-Sample Benchmark (Recommended):** Baseline detects **58,566 flows (22.98%)** at 1.0% operational FPR budget (calibrated on $\mathcal{V}_{\text{cal}}$).
   - **Full-Validation Sensitivity Note:** Under full-validation calibration ($N = 340,965$, $\tau = -0.134832$), baseline detects **58,306 flows (22.88%)**.
   - This demonstrates complete scientific rigor and proves that baseline performance is robust ($\Delta = 0.10$ percentage points across calibration protocols).

---

## 10. Limitations and Missing Evidence

- **Missing Evidence:** None. All relevant binaries, parquet datasets, metrics JSON files, breakdown CSVs, and calibration scripts were located, inspected, and verified on disk.
- **Empirical Reproducibility:** Both 58,306 and 58,566 were reproduced in live Python execution from the frozen model binary `models/isolation_forest.joblib` and `dataset/processed/heldout_features.parquet`.
- **Zero Ambiguity:** There are no unexplained discrepancies, floating-point rounding errors, or data corruptions.

---

## 11. Final Verification & Boundary Notice

- [x] Read-only audit completed; no existing models, code, data, or configuration files modified.
- [x] Exact causes of both numbers identified with 100% empirical proof.
- [x] Deliverable saved to `results/experiments/baseline_if_discrepancy_reconciliation.md`.
- [x] Execution stopped strictly at Phase 1 Prompt 01A. No execution of Prompt 02.
