# Baseline Validation Measurement Reference: Existing Isolation Forest

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Stage:** Stage 2 — Baseline Validation Measurement (Prompt 01)  
**Execution Timestamp:** 2026-11-12T16:30:10.756286+00:00  
**Execution Status:** Completed Successfully (Inference-Only, Zero Model Refits)  

---

## 1. Executive Summary & Verification

This document establishes the official **pre-experiment validation baseline** for the existing, frozen Isolation Forest detector ([isolation_forest.joblib](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/isolation_forest.joblib)). 

In strict adherence to the Stage 1 Prompt 06/07 protocol:
1. Normal validation traffic ($N = 340,965$) was partitioned into disjoint **Calibration ($\mathcal{V}_{\text{cal}}$, $N = 170,482$)** and **Evaluation ($\mathcal{V}_{\text{eval}}$, $N = 170,483$)** subsets stratified across all 5 collection days (seed 42).
2. Thresholds were calibrated exclusively on $\mathcal{V}_{\text{cal}}$ and evaluated out-of-sample on $\mathcal{V}_{\text{eval}}$ and $\mathcal{V}_{\text{attack}}$ ($N = 45,413$).
3. All metrics are weighted using the exact normal expansion weight $w_{\text{normal}} = 340,965 / 170,483 \approx 1.999994134$, exactly reconstructing the parent validation partition prevalence ($\pi = 11.7535\%$).
4. **Neither the Test Partition (`test_features.parquet`) nor Dataset C (`heldout_features.parquet`) was accessed.**

---

## 2. Threshold-Independent Ranking Metrics

Evaluated on the out-of-sample validation evaluation pool $\mathcal{V}_{\text{eval\_pool}}$ ($N = 215,896$ flows):

| Metric | Measured Baseline Value | Effective Attack Prevalence ($\pi$) | Scientific Role & Interpretation |
| :--- | :---: | :---: | :--- |
| **Prevalence-Adjusted Average Precision (wAP)** | **`0.180011`** | **11.7535%** | **Primary Stage 2 Model Selection Metric.** Evaluates rectangular area under PR curve without interpolation bias. |
| **Unweighted Average Precision** | `0.301593` | 21.0347% | Raw evaluation pool score (unweighted, for local diagnostic reference only). |
| **ROC-AUC Score (Weighted)** | **`0.635284`** | 11.7535% | **Secondary Ranking Metric.** Probability of ranking attack higher than normal flow. |
| **ROC-AUC Score (Unweighted)** | `0.635284` | 21.0347% | Mathematically identical to weighted ROC-AUC within numerical precision. |

---

## 3. Multi-Budget Threshold Calibration & Operational Metrics

Thresholds were calibrated on $\mathcal{V}_{\text{cal}}$ ($N = 170,482$) at nominal false-alarm budgets $\alpha \in \{1.0\%, 1.5\%, 2.0\%, 3.0\%\}$ and evaluated on $\mathcal{V}_{\text{eval}}$ ($N = 170,483$) and $\mathcal{V}_{\text{attack}}$ ($N = 45,413$):

| Nominal Budget ($\alpha$) | Standardized Cutoff ($\tau_A$) | Raw Scikit Cutoff ($\tau_S$) | Achieved Cal FPR ($\mathcal{V}_{\text{cal}}$) | Independent Eval FPR ($\mathcal{V}_{\text{eval}}$) | Alerts per 100k Normal | Attack Recall (%) | Prevalence-Adjusted Precision | Prevalence-Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `0.134316` | `-0.134316` | 1.0001% (1,705) | **1.0230%** (1,744) | 1,023.0 | **1.7704%** (804) | 18.7326% | **`0.032351`** |
| **1.5%** | `0.116396` | `-0.116396` | 1.5005% (2,558) | **1.4852%** (2,532) | 1,485.2 | **6.0842%** (2,763) | 35.3009% | **`0.103794`** |
| **2.0%** | `0.096426` | `-0.096426` | 2.0002% (3,410) | **1.9697%** (3,358) | 1,969.7 | **6.9606%** (3,161) | 32.0037% | **`0.114343`** |
| **3.0%** | `0.069224` | `-0.069224` | 3.0021% (5,118) | **2.9856%** (5,090) | 2,985.6 | **6.9914%** (3,175) | 23.7739% | **`0.108052`** |

---

## 4. Confusion Matrix Analysis Across Budgets

Confusion matrix breakdown evaluated across $\mathcal{V}_{\text{eval\_pool}}$ ($N = 215,896$ unweighted rows; $N = 386,378$ prevalence-weighted rows):

| Operational Budget | Raw TN ($\mathcal{V}_{\text{eval}}$) | Raw FP ($\mathcal{V}_{\text{eval}}$) | Raw FN ($\mathcal{V}_{\text{attack}}$) | Raw TP ($\mathcal{V}_{\text{attack}}$) | Weighted TN | Weighted FP | Weighted FN | Weighted TP | Total Weighted Rows |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0% ($\tau_A = 0.134316$)** | 168,739 | 1,744 | 44,609 | 804 | 337,477.0 | 3,488.0 | 44,609.0 | 804.0 | 386,378.0 |
| **1.5% ($\tau_A = 0.116396$)** | 167,951 | 2,532 | 42,650 | 2,763 | 335,901.0 | 5,064.0 | 42,650.0 | 2,763.0 | 386,378.0 |
| **2.0% ($\tau_A = 0.096426$)** | 167,125 | 3,358 | 42,252 | 3,161 | 334,249.0 | 6,716.0 | 42,252.0 | 3,161.0 | 386,378.0 |
| **3.0% ($\tau_A = 0.069224$)** | 165,393 | 5,090 | 42,238 | 3,175 | 330,785.0 | 10,180.0 | 42,238.0 | 3,175.0 | 386,378.0 |

*Note: Raw counts reflect the evaluation pool ($170,483$ normal + $45,413$ attack flows). Weighted counts scale normal flows by $w_{\text{normal}} = 340,965 / 170,483$ to reflect parent validation partition proportions.*

---

## 5. Disaggregated Per-Class Attack Recall

Breakdown of attack detection across all four modeled validation attack families:

| Operational Budget | Port Scan Recall ($N=23,839$) | DDoS Recall ($N=19,204$) | Brute Force Recall ($N=2,075$) | Botnet Recall ($N=295$) |
| :---: | :---: | :---: | :---: | :---: |
| **1.0% ($\tau_A = 0.134316$)** | 0.0084% (2) | 4.1762% (802) | 0.0000% (0) | 0.0000% (0) |
| **1.5% ($\tau_A = 0.116396$)** | 0.0126% (3) | 14.3564% (2,757) | 0.0000% (0) | 1.0169% (3) |
| **2.0% ($\tau_A = 0.096426$)** | 0.0336% (8) | 16.3872% (3,147) | 0.0000% (0) | 2.0339% (6) |
| **3.0% ($\tau_A = 0.069224$)** | 0.0336% (8) | 16.4549% (3,160) | 0.0000% (0) | 2.3729% (7) |

---

## 6. Marginal Alert Efficiency (MAE) Transition Analysis

Evaluating whether expanding the operational false-alarm budget is mathematically justified under the safeguarded decision rule:

1. **Transition $1.0\% \to 1.5\%$:**
   * $\Delta \text{Eval FPR} = +0.004622$ ($+0.4622\%$, $+788$ additional normal false alarms in $\mathcal{V}_{\text{eval}}$).
   * $\Delta \text{Recall} = +0.043138$ ($+4.3138\%$, $+1,959$ additional attack flows detected).
   * $\Delta \text{F1} = +0.071443$ (Positive precision and F1 gain).
   * **$\text{MAE} = \Delta \text{Recall} / \Delta \text{FPR} = \mathbf{9.33}$** *(Slightly below strict 10.0 hurdle; pending candidate optimization)*.
2. **Transition $1.5\% \to 2.0\%$:**
   * $\Delta \text{Eval FPR} = +0.004845$ ($+0.4845\%$, $+826$ additional normal false alarms in $\mathcal{V}_{\text{eval}}$).
   * $\Delta \text{Recall} = +0.008764$ ($+0.8764\%$, $+398$ additional attack flows detected).
   * **$\text{MAE} = \mathbf{1.81} \ll 10.0$** *(Fails hurdle; excessive false alarms for marginal recall gain)*.
3. **Transition $2.0\% \to 3.0\%$:**
   * $\Delta \text{Eval FPR} = +0.010159$ ($+1.0159\%$, $+1,732$ additional normal false alarms in $\mathcal{V}_{\text{eval}}$).
   * $\Delta \text{Recall} = +0.000308$ ($+0.0308\%$, **only 14 additional attack flows detected out of 45,413**).
   * $\Delta \text{F1} = -0.006291$ (Performance degradation).
   * **$\text{MAE} = \mathbf{0.0303} \ll 15.0$** *(**STRICTLY REJECTED**)*.

---

## 7. Inference Workload & Resource Telemetry

Measured over the full validation matrix ($N = 386,378$ flows) using `time.perf_counter()`, `tracemalloc`, and `psutil`:

| Telemetry Parameter | Measured Value | Operational Scope / Unit |
| :--- | :---: | :--- |
| **Total Flows Evaluated** | **386,378** | Complete validation feature partition |
| **Wall-Clock Scoring Duration** | **`3.36 s`** | CPU inference using the existing Isolation Forest configuration (n_jobs=1); underlying numerical-library threading was not independently profiled. |
| **Scoring Throughput** | **`114,839.3 flows/sec`** | In-memory NumPy batch evaluation |
| **Peak Python Heap Allocation** | **`3.91 MB`** | Recorded via `tracemalloc.get_traced_memory()` |
| **Operating System Process RSS** | **`723.30 MB`** | Recorded via `psutil.Process().memory_info().rss` |

---

## 8. Mandatory Integrity Sign-Off

```markdown
[x] 1. Parent validation partition verified: 386,378 flows (340,965 Normal, 45,413 Attacks).
[x] 2. Disjoint normal split verified: V_cal = 170,482; V_eval = 170,483 (intersection = 0).
[x] 3. V_attack contains exactly 45,413 flows; V_eval_pool contains exactly 215,896 flows.
[x] 4. Exact sample weight w_normal = 340965 / 170483 used for all prevalence-sensitive metrics.
[x] 5. Primary metric standardized: Prevalence-adjusted Average Precision (wAP = 0.180011).
[x] 6. Thresholds calibrated exclusively on V_cal; FPR measured out-of-sample on V_eval.
[x] 7. Zero model fitting, refitting, or preprocessor modification occurred.
[x] 8. Test partition (test_features.parquet) and Dataset C (heldout_features.parquet) remained quarantined.
[x] 9. Existing baseline artifacts (models/isolation_forest.joblib, reports) remain intact.
[x] 10. Generated artifacts: baseline_validation_reference.json and baseline_validation_reference.md verified.
```
