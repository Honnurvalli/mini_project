# Stage 2 — Prompt 04: Feature Selection Screening Report (F0 vs F1)

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Date (UTC):** `2026-11-12T17:40:21.500908+00:00`  
**Stage Scope:** Funnel Stage 2 — Feature Selection Screening (F0 vs F1)  
**Strict Constraints Enforced:** Zero access to quarantined test partition and Dataset C; production baseline models untouched; F0 reused without refitting; exactly 1 new candidate fit (F1).  

---

## 1. Executive Summary & Funnel Decision

This experiment executed the **approved second stage of the Isolation Forest optimization funnel**, comparing the baseline 76-feature set against the de-noised 68-feature set under the frozen **T0 (Raw Feature Representation)**:

1. **Candidate F0 (Baseline Feature Set):** All 76 features in raw `float32` representation. Reuses the approved `if_candidate_T0` model directly without refitting.
2. **Candidate F1 (De-noised Feature Set):** Exactly 68 features, removing the 8 verified corpus-wide zero-variance constant features (`Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`). Fitted on the identical 100,000 day-stratified benign training flows (`random_state=42`).

### Funnel Advancement Decision
- **Advancement Winner:** **Candidate F0 (76 features)**
- **Decision Rationale:** F0 is the only candidate passing all mandatory gates.
- **Handoff Action:** Advance Candidate F0 as the frozen feature set for Funnel Stage 3 (Subspace Ratio Screening).

---

## 2. Head-to-Head Comparison Table (Baseline vs F0 vs F1)

All metrics evaluated on $\mathcal{V}_{\text{eval\_pool}}$ ($N = 215,896$: 170,483 normal + 45,413 attacks) with exact rational sample weighting $w_{\text{normal}} = 340,965 / 170,483 \approx 1.999994134312512$ reconstructing parent validation prevalence ($\pi = 11.7535\%$). Operational metrics calibrated on disjoint subset $\mathcal{V}_{\text{cal}}$ ($N = 170,482$).

| Candidate / Baseline | Feature Set Description | Feature Count | wAP (Primary) | ROC-AUC (Secondary) | 1.0% Budget Recall | 1.0% Eval FPR | Adjusted Precision | Adjusted F1 | Gate 1 (wAP) | Gate 2 (Recall) | Gate 3 (FPR $\le$ 1.10%) | Mandatory Gate Qualification | Funnel Action |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen Baseline** | Production IF Model | 76 | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | `18.7326%` | `0.032351` | Baseline | Baseline | Baseline | **REFERENCE** | Reference Benchmark |
| **Candidate F0** | Baseline Feature Set | 76 | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | `18.7326%` | `0.032351` | `PASS` | `PASS` | `PASS` | **QUALIFIED** | Reused Control |
| **Candidate F1** | Clean De-noised Set | 68 | `0.178581` | `0.641028` | `2.6072%` | `1.0066%` | `25.6500%` | `0.047333` | `FAIL` | `PASS` | `PASS` | **DISQUALIFIED** | **Retain as Benchmark** |

---

## 3. Unrounded Full-Precision Mandatory Gate Audit

| Gate Identifier | Target Hurdle | Candidate F0 Measured | Candidate F1 Measured | F0 Status | F1 Status | Delta (F1 vs F0) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gate 1: wAP** | $\ge 0.18001144965492344$ | `0.18001144965492344` | `0.17858118125833833` | `PASS` | `FAIL` | `-0.00143026839658511` |
| **Gate 2: Recall (1.0%)** | $\ge 0.01770418$ (`1.770418%`) | `0.01770418162200251` | `0.02607182965230220` | `PASS` | `PASS` | `+0.836765%` |
| **Gate 3: Eval FPR (1.0%)** | $\le 0.0110$ (`1.10%`) | `0.01022975897890112` | `0.01006551972923986` | `PASS` | `PASS` | `-0.016424%` |
| **Secondary: ROC-AUC** | Ref: `0.6352840482813571` | `0.63528404828135709` | `0.64102782090416877` | Reference | `HIGHER` | `+0.00574377262281167` |

---

## 4. Multi-Budget Operational Trade-Off Table (1.0%, 1.5%, 2.0%, 3.0%)

### Candidate F0: Baseline Feature Set (76 Features)

| Budget | Nominal Budget | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.134316` | `1.0001%` | `1.0230%` | `1023.0` | `1.7704%` | `18.7326%` | `0.032351` |
| **1.5%** | `1.5%` | `0.116396` | `1.5005%` | `1.4852%` | `1485.2` | `6.0842%` | `35.3009%` | `0.103794` |
| **2.0%** | `2.0%` | `0.096426` | `2.0002%` | `1.9697%` | `1969.7` | `6.9606%` | `32.0037%` | `0.114343` |
| **3.0%** | `3.0%` | `0.069224` | `3.0021%` | `2.9856%` | `2985.6` | `6.9914%` | `23.7739%` | `0.108052` |

### Candidate F1: Clean De-noised Feature Set (68 Features)

| Budget | Nominal Budget | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.143158` | `1.0001%` | `1.0066%` | `1006.6` | `2.6072%` | `25.6500%` | `0.047333` |
| **1.5%** | `1.5%` | `0.121080` | `1.5005%` | `1.4934%` | `1493.4` | `5.4412%` | `32.6723%` | `0.093288` |
| **2.0%** | `2.0%` | `0.105801` | `2.0002%` | `1.9750%` | `1975.0` | `6.9275%` | `31.8422%` | `0.113794` |
| **3.0%** | `3.0%` | `0.079786` | `3.0003%` | `2.9358%` | `2935.8` | `7.0993%` | `24.3615%` | `0.109946` |

---

## 5. Per-Family Attack Detection Breakdown

Reconciliation of detection counts ($N_{\text{detected}} / N_{\text{support}}$) and recall percentages across attack families in $\mathcal{V}_{\text{eval\_pool}}$ ($N_{\text{attack}} = 45,413$):

| Candidate | Budget | Port Scan (23,839) | DDoS (19,204) | Brute Force (2,075) | Botnet (295) | Total Attack Detections ($N_{\text{TP}} / 45,413$) | Overall Attack Recall | Normal False Alarms ($N_{\text{FP}} / 170,483$) | Eval FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **F0** | `1.0%` | `2 (0.0084%)` | `802 (4.1762%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`804`** | `1.7704%` | `1,744` | `1.0230%` |
| **F0** | `1.5%` | `3 (0.0126%)` | `2,757 (14.3564%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`2,763`** | `6.0842%` | `2,532` | `1.4852%` |
| **F0** | `2.0%` | `8 (0.0336%)` | `3,147 (16.3872%)` | `0 (0.0000%)` | `6 (2.0339%)` | **`3,161`** | `6.9606%` | `3,358` | `1.9697%` |
| **F0** | `3.0%` | `8 (0.0336%)` | `3,160 (16.4549%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,175`** | `6.9914%` | `5,090` | `2.9856%` |
| **F1** | `1.0%` | `0 (0.0000%)` | `1,183 (6.1602%)` | `0 (0.0000%)` | `1 (0.3390%)` | **`1,184`** | `2.6072%` | `1,716` | `1.0066%` |
| **F1** | `1.5%` | `2 (0.0084%)` | `2,462 (12.8202%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`2,471`** | `5.4412%` | `2,546` | `1.4934%` |
| **F1** | `2.0%` | `3 (0.0126%)` | `3,136 (16.3299%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,146`** | `6.9275%` | `3,367` | `1.9750%` |
| **F1** | `3.0%` | `3 (0.0126%)` | `3,214 (16.7361%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,224`** | `7.0993%` | `5,005` | `2.9358%` |

---

## 6. Sensitivity Analysis & MAE Transition Decisions

Marginal Alert Efficiency (MAE) evaluates operational budget transitions: $\text{MAE} = \Delta \text{Recall} / \Delta \text{FPR}$.

| Transition | Metric Delta | Candidate F0 (76 Features) | Candidate F1 (68 Features) |
| :--- | :--- | :---: | :---: |
| **1.0% to 1.5%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `9.33` | `5.82` |
| | Decision | REJECTED (MAE 9.33 < hurdle 10.0) | REJECTED (MAE 5.82 < hurdle 10.0) |
| **1.5% to 2.0%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `1.81` | `3.09` |
| | Decision | REJECTED (MAE 1.81 < hurdle 10.0) | REJECTED (MAE 3.09 < hurdle 10.0) |
| **2.0% to 3.0%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `0.03` | `0.18` |
| | Decision | REJECTED (Recall gain below 0.50% hurdle) | REJECTED (Recall gain below 0.50% hurdle) |

---

## 7. Computational & Telemetry Overhead

| Telemetry Metric | Candidate F0 (76 Features) | Candidate F1 (68 Features) | Delta / Efficiency Impact |
| :--- | :---: | :---: | :---: |
| **Model Fit Duration (100k flows)** | `0.61 s` (Reused) | `0.95 s` | `+0.34 s` |
| **Validation Scoring Time (386k flows)** | `3.84 s` | `5.09 s` | `+1.25 s` |
| **Scoring Throughput (flows/sec)** | `100,621.9` | `75,889.4` | `-24,732.4 fps` |
| **Peak Python Memory Allocation** | `3.89 MB` | `3.90 MB` | `+0.01 MB` |
| **Process RSS Memory** | `1153.75 MB` | `1029.36 MB` | `-124.39 MB` |

---

## 8. Artifact Inventory & Integrity Hashes

- **Frozen Baseline JSON:** [`results/experiments/baseline_validation_reference.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/baseline_validation_reference.json) (SHA-256: `C810B6ACD473C9176B9C8FBFC24E5EBA51E29BB27E8C3469F72C76D70C68D957`)
- **Candidate F0 Model (Reused):** [`models/experiments/if_candidate_T0.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_T0.joblib)
- **Candidate F1 Model (Fitted):** [`models/experiments/if_candidate_F1.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_F1.joblib)
- **Feature Screening JSON:** [`results/experiments/stage2_feature_selection_screening.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/stage2_feature_selection_screening.json)
- **Screening Report:** [`results/experiments/stage2_feature_selection_screening.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/stage2_feature_selection_screening.md)

---
**Sign-off:** Stage 2 Prompt 04 Feature Selection Screening completed strictly within protocol. Exactly 1 new model fitted. Candidate **F0** advanced to Funnel Stage 3 (Subspace Ratio Screening).
