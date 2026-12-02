# Stage 2 — Prompt 02A: Advancement Decision Audit and Corrected Screening Report

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Audit & Correction Date (UTC):** `2026-11-12T17:14:07.658541+00:00`  
**Stage Scope:** Stage 2 — Prompt 02A (Advancement Decision Audit and Report Correction)  
**Integrity Restrictions Enforced:** No models refitted or rescored; zero access to quarantined test/Dataset C partitions; production baseline artifacts untouched.  

---

## 1. Executive Summary & Corrected Funnel Decision

Following Stage 2 Prompt 02, an audit of the advancement decision was conducted to strictly enforce the three mandatory gates approved in Stage 1 Prompt 07. Under the mandatory protocol:

- **Gate 1:** Prevalence-adjusted Average Precision (wAP) $\ge 0.18001144965492344$
- **Gate 2:** Attack Recall at 1.0% operational budget $\ge 1.770418\%$
- **Gate 3:** Independent evaluation FPR $\le 1.10\%$

**All three gates must pass simultaneously for a candidate representation to qualify for advancement.**

### Corrected Candidate Classifications

1. **Gate-Qualified Representation (Advances to Funnel Stage 2):**
   * **Candidate T0 (Raw Baseline Representation)**
   * Measurements: wAP = `0.180011`, Recall(1.0%) = `1.7704%`, Eval FPR = `1.0230%`.
   * **Status: ONLY QUALIFIED CANDIDATE.** Passes Gate 1, Gate 2, and Gate 3.

2. **Highest-wAP Exploratory Representation (Disqualified under Mandatory Gates):**
   * **Candidate T1 (Safe Signed Log1p / Symlog)**
   * Measurements: wAP = `0.240876` (+33.81% vs baseline), ROC-AUC = `0.793866` (+24.96% vs baseline), Recall(1.0%) = `0.0308%`, Eval FPR = `0.9895%`.
   * **Status: DISQUALIFIED FROM ADVANCEMENT.** Passes Gate 1 and Gate 3, but **FAILS Gate 2** (`0.0308%` < `1.7704%`).

3. **Runner-Up Exploratory Representation (Disqualified under Mandatory Gates):**
   * **Candidate T2 (Selective Volumetric Log1p)**
   * Measurements: wAP = `0.215446` (+19.68% vs baseline), ROC-AUC = `0.757499` (+19.24% vs baseline), Recall(1.0%) = `0.0639%`, Eval FPR = `0.9954%`.
   * **Status: DISQUALIFIED FROM ADVANCEMENT.** Passes Gate 1 and Gate 3, but **FAILS Gate 2** (`0.0639%` < `1.7704%`).

> [!IMPORTANT]
> **Corrected Funnel Advancement Action:**
> Candidate **T0** is the **ONLY** representation eligible for advancement under the mandatory gates and is advanced as the frozen representation for **Funnel Stage 2 (Feature Selection Sets F0–F4)**.
> Candidates **T1** and **T2** must **NOT** be advanced as the selected representation under the mandatory gates. Candidate T1 is retained strictly as an exploratory research reference for non-volumetric attack investigations.

---

## 2. Mandatory Advancement Gate Audit Table

All metrics evaluated on $\mathcal{V}_{\text{eval\_pool}}$ ($N=215,896$: 170,483 normal + 45,413 attacks) with exact rational sample weighting $w_{\text{normal}} = 340,965 / 170,483 \approx 1.999994134312512$ reconstructing parent validation prevalence ($\pi = 11.7535\%$). Operational metrics calibrated on disjoint subset $\mathcal{V}_{\text{cal}}$ ($N=170,482$ normal flows).

| Candidate / Baseline | Representation Description | wAP (Primary) | ROC-AUC (Secondary) | 1.0% Budget Recall | 1.0% Eval FPR | Gate 1 (wAP $\ge$ Base) | Gate 2 (Recall $\ge$ 1.7704%) | Gate 3 (FPR $\le$ 1.10%) | Mandatory Gate Qualification | Funnel Decision |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen Baseline** | Production Model (100k Benign) | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | Baseline | Baseline | Baseline | **REFERENCE** | Baseline Benchmark |
| **Candidate T0** | Raw Baseline (76 features unscaled) | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | `PASS` | `PASS` | `PASS` | **QUALIFIED** | **ADVANCE TO FUNNEL STAGE 2** |
| **Candidate T1** | Safe Signed Log1p (58 continuous) | `0.240876` | `0.793866` | `0.0308%` | `0.9895%` | `PASS` | `FAIL` | `PASS` | **DISQUALIFIED** | Retain as Exploratory Reference |
| **Candidate T2** | Volumetric Log1p (55 volumetric) | `0.215446` | `0.757499` | `0.0639%` | `0.9954%` | `PASS` | `FAIL` | `PASS` | **DISQUALIFIED** | Eliminated from Funnel |

---

## 3. Numerical Consistency and Per-Family Detection Audit

### A. Reconciliation of Reported Candidate T1 Detections at 3.0% Budget
The evaluation log was audited to investigate the reported Candidate T1 3.0% budget total of **2,096 detected attacks** against individual family detections:

- **Evaluation Pool Ground Truth (`stage2_representation_screening.json`):**
  * **Port Scan:** `33` detected flows out of `23,839` (`0.1384%` recall)
  * **DDoS:** `2,056` detected flows out of `19,204` (`10.7061%` recall)
  * **Brute Force:** `0` detected flows out of `2,075` (`0.0000%` recall)
  * **Botnet:** `7` detected flows out of `295` (`2.3729%` recall)
  * **Total Attack Detections (True Positives):** `33 + 2,056 + 0 + 7 = 2,096` flows (`4.6154%` overall attack recall)

- **Audit Conclusion:**
  The saved evaluation JSON contains **zero discrepancy**. The confusion matrix True Positive count is exactly `2,096`, which identically equals the sum of the four family detection counts ($33 + 2056 + 0 + 7 = 2096$).
  The query regarding '29 Port Scan' arose because Candidate **T2** detected exactly 29 Port Scan flows at 1.0% and 1.5% budgets. Candidate **T1** detected 33 Port Scan flows at the 3.0% budget. There are no missing detections or altered metrics.

### B. Comprehensive Per-Family Detection Count Reconciliation Table

The following table provides the complete, mathematically reconciled detection counts ($N_{\text{detected}} / N_{\text{support}}$) and recall percentages across all four operating budgets for Candidates T0, T1, and T2:

| Candidate | Budget | Port Scan (23,839) | DDoS (19,204) | Brute Force (2,075) | Botnet (295) | Total Attack Detections ($N_{\text{TP}} / 45,413$) | Overall Attack Recall | Normal False Alarms ($N_{\text{FP}} / 170,483$) | Eval FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **T0** | `1.0%` | `2 (0.0084%)` | `802 (4.1762%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`804`** | `1.7704%` | `1,744` | `1.0230%` |
| **T0** | `1.5%` | `3 (0.0126%)` | `2,757 (14.3564%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`2,763`** | `6.0842%` | `2,532` | `1.4852%` |
| **T0** | `2.0%` | `8 (0.0336%)` | `3,147 (16.3872%)` | `0 (0.0000%)` | `6 (2.0339%)` | **`3,161`** | `6.9606%` | `3,358` | `1.9697%` |
| **T0** | `3.0%` | `8 (0.0336%)` | `3,160 (16.4549%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,175`** | `6.9914%` | `5,090` | `2.9856%` |
| **T1** | `1.0%` | `11 (0.0461%)` | `0 (0.0000%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`14`** | `0.0308%` | `1,687` | `0.9895%` |
| **T1** | `1.5%` | `30 (0.1258%)` | `0 (0.0000%)` | `0 (0.0000%)` | `4 (1.3559%)` | **`34`** | `0.0749%` | `2,555` | `1.4987%` |
| **T1** | `2.0%` | `33 (0.1384%)` | `0 (0.0000%)` | `0 (0.0000%)` | `5 (1.6949%)` | **`38`** | `0.0837%` | `3,444` | `2.0201%` |
| **T1** | `3.0%` | `33 (0.1384%)` | `2,056 (10.7061%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`2,096`** | `4.6154%` | `5,170` | `3.0326%` |
| **T2** | `1.0%` | `29 (0.1216%)` | `0 (0.0000%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`29`** | `0.0639%` | `1,697` | `0.9954%` |
| **T2** | `1.5%` | `29 (0.1216%)` | `0 (0.0000%)` | `0 (0.0000%)` | `1 (0.3390%)` | **`30`** | `0.0661%` | `2,602` | `1.5263%` |
| **T2** | `2.0%` | `30 (0.1258%)` | `0 (0.0000%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`33`** | `0.0727%` | `3,504` | `2.0553%` |
| **T2** | `3.0%` | `33 (0.1384%)` | `12 (0.0625%)` | `0 (0.0000%)` | `5 (1.6949%)` | **`50`** | `0.1101%` | `5,148` | `3.0197%` |

---

## 4. Multi-Budget Operational Trade-Off Table (1.0%, 1.5%, 2.0%, 3.0%)

### Candidate T0: Raw Baseline Representation (Gate-Qualified)

| Budget | Nominal Budget | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.134316` | `1.0001%` | `1.0230%` | `1023.0` | `1.7704%` | `18.7326%` | `0.032351` |
| **1.5%** | `1.5%` | `0.116396` | `1.5005%` | `1.4852%` | `1485.2` | `6.0842%` | `35.3009%` | `0.103794` |
| **2.0%** | `2.0%` | `0.096426` | `2.0002%` | `1.9697%` | `1969.7` | `6.9606%` | `32.0037%` | `0.114343` |
| **3.0%** | `3.0%` | `0.069224` | `3.0021%` | `2.9856%` | `2985.6` | `6.9914%` | `23.7739%` | `0.108052` |

### Candidate T1: Safe Signed Log1p (Highest wAP, Disqualified under Mandatory Gates)

| Budget | Nominal Budget | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.127075` | `1.0001%` | `0.9895%` | `989.5` | `0.0308%` | `0.4132%` | `0.000574` |
| **1.5%** | `1.5%` | `0.121101` | `1.5010%` | `1.4987%` | `1498.7` | `0.0749%` | `0.6610%` | `0.001345` |
| **2.0%** | `2.0%` | `0.114737` | `2.0002%` | `2.0201%` | `2020.1` | `0.0837%` | `0.5487%` | `0.001452` |
| **3.0%** | `3.0%` | `0.098789` | `3.0003%` | `3.0326%` | `3032.6` | `4.6154%` | `16.8543%` | `0.072465` |

### Candidate T2: Selective Volumetric Log1p (Disqualified under Mandatory Gates)

| Budget | Nominal Budget | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.120915` | `1.0001%` | `0.9954%` | `995.4` | `0.0639%` | `0.8472%` | `0.001188` |
| **1.5%** | `1.5%` | `0.113827` | `1.5005%` | `1.5263%` | `1526.3` | `0.0661%` | `0.5732%` | `0.001185` |
| **2.0%** | `2.0%` | `0.107227` | `2.0002%` | `2.0553%` | `2055.3` | `0.0727%` | `0.4687%` | `0.001258` |
| **3.0%** | `3.0%` | `0.095509` | `3.0003%` | `3.0197%` | `3019.7` | `0.1101%` | `0.4833%` | `0.001793` |

---

## 5. Marginal Alert Efficiency (MAE) Sensitivity Transitions

| Transition | Metric Delta | Candidate T0 | Candidate T1 | Candidate T2 |
| :--- | :--- | :---: | :---: | :---: |
| **1.0%_to_1.5%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `9.33` | `0.09` | `0.00` |
| | Decision | REJECTED (MAE 9.33 < hurdle 10.0) | REJECTED (Recall gain below 0.50% hurdle) | REJECTED (Recall gain below 0.50% hurdle) |
| **1.5%_to_2.0%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `1.81` | `0.02` | `0.01` |
| | Decision | REJECTED (MAE 1.81 < hurdle 10.0) | REJECTED (Recall gain below 0.50% hurdle) | REJECTED (Recall gain below 0.50% hurdle) |
| **2.0%_to_3.0%** | MAE Ratio ($\Delta \text{Recall} / \Delta \text{FPR}$) | `0.03` | `4.48` | `0.04` |
| | Decision | REJECTED (Recall gain below 0.50% hurdle) | REJECTED (MAE 4.48 < hurdle 15.0) | REJECTED (Recall gain below 0.50% hurdle) |

---

## 6. Computational & Telemetry Overhead

| Metric | Candidate T0 (Raw) | Candidate T1 (Signed Log1p) | Candidate T2 (Volumetric Log1p) |
| :--- | :---: | :---: | :---: |
| **Training Transformation Time** | `0.00 s` (None) | `0.43 s` | `0.26 s` |
| **Model Fit Duration (100k flows)** | `0.61 s` | `0.74 s` | `0.50 s` |
| **Validation Scoring Time (386k flows)** | `3.84 s` | `3.95 s` | `3.70 s` |
| **Throughput (flows/sec)** | `100,621.9` | `97,729.8` | `104,317.5` |
| **Peak Python Memory Allocation** | `3.89 MB` | `3.89 MB` | `3.89 MB` |
| **Process RSS Memory** | `1153.75 MB` | `1299.61 MB` | `1299.88 MB` |

---

## 7. Artifact Inventory & Integrity Hashes

### A. Baseline and Candidate Artifacts (Untouched)
- **Baseline JSON:** [`results/experiments/baseline_validation_reference.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/baseline_validation_reference.json) (SHA-256: `C810B6ACD473C9176B9C8FBFC24E5EBA51E29BB27E8C3469F72C76D70C68D957`)
- **Candidate T0 Model:** [`models/experiments/if_candidate_T0.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_T0.joblib)
- **Candidate T1 Model:** [`models/experiments/if_candidate_T1.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_T1.joblib)
- **Candidate T2 Model:** [`models/experiments/if_candidate_T2.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_T2.joblib)
- **Transformer T1:** [`models/experiments/transformer_T1.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/transformer_T1.joblib)
- **Transformer T2:** [`models/experiments/transformer_T2.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/transformer_T2.joblib)

### B. Corrected Report Files (Prompt 02A)
- **Experiment JSON (`stage2_representation_screening.json`):**
  * Pre-correction SHA-256: `038B01013777B036D1C4329E75C9494FD06E455E3023B8637B014E530394726D`
  * Post-correction SHA-256: `5D3A7E34B2FD6F1EFDC1DDC4545205F9BBB5EBCD0A1E9EFA4ACD7DCC2963451C`
- **Screening Report (`stage2_representation_screening.md`):**
  * Pre-correction SHA-256: `77AEBEC43460A922282A068C5C820F394C494B878754F77C65D364F68AB71AB9`

---
**Audit Sign-off:** Stage 2 Prompt 02A Decision Audit successfully completed. Candidate T0 verified as sole gate-qualified representation. Ready for user review before proceeding to Funnel Stage 2.

