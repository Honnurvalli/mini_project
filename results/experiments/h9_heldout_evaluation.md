# Phase 1 — Prompt 01: Frozen Isolation Forest Evaluation on Held-Out Attack Categories (Dataset C)

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Timestamp (UTC):** `2026-11-13T12:47:37.517357+00:00`  
**Stage:** Phase 1 — Empirical Audits, Novelty Benchmarking & Statistical Rigor  
**Task:** Frozen Baseline vs. H9 Candidate Evaluation on Dataset C (Held-Out Attack Categories)  
**Execution Mode:** Strictly Frozen Evaluation-Only (No Training, No Retraining, No Parameter Tuning, No Dataset C Threshold Re-calibration)  

---

## 1. Executive Summary

This empirical audit evaluates the frozen production **Baseline Isolation Forest** and the **H9 Isolation Forest Candidate** on **Dataset C (Held-Out Attack Categories)**. Dataset C comprises **exactly 254,888 network flow records** across **nine attack categories** intentionally excluded from supervised model training in the primary five-class detection engine.

### Key Evaluation Findings

1. **H9 Detects Significantly More Held-Out Attacks Overall:** Across all four calibrated operational false-alarm budgets (1.0%, 1.5%, 2.0%, and 3.0%), candidate H9 detects substantially more held-out attack flows than the baseline model:
   - **1.0% Budget:** H9 detects **141,448** flows (**55.4942%**) vs. Baseline **58,566** flows (**22.9772%**), representing a net gain of **+82,882 attack flows (+32.5170 percentage points, +141.52% relative increase)**.
   - **1.5% Budget:** H9 detects **147,273** flows (**57.7795%**) vs. Baseline **101,776** flows (**39.9297%**), a net gain of **+45,497 attack flows (+17.8498 percentage points, +44.70% relative increase)**.
   - **2.0% Budget:** H9 detects **149,338** flows (**58.5897%**) vs. Baseline **139,109** flows (**54.5765%**), a net gain of **+10,229 attack flows (+4.0131 percentage points, +7.35% relative increase)**.
   - **3.0% Budget:** H9 detects **155,392** flows (**60.9648%**) vs. Baseline **145,994** flows (**57.2777%**), a net gain of **+9,398 attack flows (+3.6871 percentage points, +6.44% relative increase)**.

2. **Heavy Family Volume Dominance by `DoS Hulk`:** `DoS Hulk` represents **231,073 flows (90.6567%)** of Dataset C. The overall detection gain is overwhelmingly driven by `DoS Hulk`:
   - At the 1.0% operational budget, **+82,658** of the **+82,882** net detected flows (**99.73%**) originate from `DoS Hulk`.
   - At the 1.5% operational budget, **+44,237** of the **+45,497** net detected flows (**97.23%**) originate from `DoS Hulk`.
   - While H9 demonstrates genuine structural advantages on volumetric application floods, aggregate detection metrics must not be conflated with uniform cross-family efficacy.

3. **Per-Family Heterogeneity and Non-Uniformity:**
   - **Volumetric HTTP Floods (`DoS Hulk`, `DoS GoldenEye`):** Substantial and sustained gains for H9 across all budgets. At 3.0% budget, `DoS GoldenEye` detection rises from 10.12% (1,042 flows) to 46.99% (4,837 flows, +36.87 pp).
   - **Slow-and-Low DoS (`DoS slowloris`, `DoS Slowhttptest`):** Mixed behavior. At 1.0% budget, H9 slightly deteriorates on slowloris (-49 flows, -0.85 pp) and Slowhttptest (-8 flows, -0.15 pp). At looser budgets (1.5%–3.0%), H9 recovers to match or moderately exceed baseline.
   - **Web Application Attacks (`Web Attack - Brute Force`, `Web Attack - XSS`):** Both models exhibit near-total blindness at tight false-alarm budgets (0.00% detection at 1.0% budget). H9 achieves small non-zero pickups at 2.0% budget for Web Brute Force (+68 flows, 4.58%) and at 1.0% budget for XSS (+10 flows, 1.53%), but overall detection remains critically depressed (<5%).
   - **SQL Injection (`Web Attack - Sql Injection`):** Complete failure mode for **both** models across all four thresholds (0 / 21 flows detected, **0.00% detection rate**).
   - **Severe Statistical Uncertainty in Small-Sample Families:** Infiltration ($N=36$), SQL Injection ($N=21$), and Heartbleed ($N=11$) possess minuscule sample support ($<0.015\%$ of Dataset C). Although Heartbleed displays 100% detection in both models, this represents exactly 11 flows and cannot be generalized as proof of reliable novelty defense.

4. **Strict Architectural Invariance:** No models were retrained, no hyperparameters were altered, no thresholds were re-calibrated on Dataset C, and no Funnel Stage 5 interaction tests were conducted.

---

## 2. Artifact and Configuration Verification

Prior to evaluation, all model binaries, preprocessing objects, and dataset partitions were verified against canonical project specifications:

### Model and Preprocessor Verification Summary

| Component | Artifact Path | Verified Class / Type | Verified Hyperparameters / Configuration | Schema Alignment |
| :--- | :--- | :--- | :--- | :---: |
| **Baseline Isolation Forest** | `models/isolation_forest.joblib` | `sklearn.ensemble.IsolationForest` | `n_estimators=100`, `max_samples=256`, `max_features=1.0`, `bootstrap=False`, `contamination='auto'`, `random_state=42` | 76 features (100% match) |
| **H9 Isolation Forest Candidate** | `models/experiments/if_candidate_H9.joblib` | `sklearn.ensemble.IsolationForest` | `n_estimators=100`, `max_samples=2048`, `max_depth=11`, `max_features=0.50` (`subspace_ratio=0.5`), `bootstrap=False`, `random_state=42` | 76 features (100% match) |
| **Canonical Preprocessor** | `models/preprocessor.joblib` | `SimpleImputer(strategy='median')` | Fitted strictly on Training partition; 76 feature statistics | Canonical Reference |

### Feature Representation Compatibility

- Both models ingest raw canonical features ($T_0$, unscaled `float64` / `float32`).
- Both models operate on the full 76-feature input space ($F_0$).
- Baseline uses full-feature trees (`max_features = 1.0`, 76 features per tree).
- Candidate H9 enforces random subspace subsampling (`max_features = 0.50`, exactly 38 features randomly drawn per tree split).
- Both models share identical feature column order and semantic definitions without any discrepancies.

---

## 3. Dataset Verification (Dataset C)

Canonical Dataset C partitions were audited directly from disk:

| Partition File | Exact Path | Record Count | Column Count | Data Type / Content | Null Count | Inf Count |
| :--- | :--- | :---: | :---: | :--- | :---: | :---: |
| **Features** | `dataset/processed/heldout_features.parquet` | **254,888** | 76 | Numerical flow metrics | **0** | **0** |
| **Labels** | `dataset/processed/heldout_labels.parquet` | **254,888** | 1 | Unmodeled attack categories (string) | **0** | **0** |
| **Metadata** | `dataset/processed/heldout_metadata.parquet` | **254,888** | 7 | SOC telemetry (`Flow ID`, IPs, Ports, Timestamp) | **0** | **0** |

### Held-Out Attack Family Support Breakdown

The 254,888 records partition across exactly nine documented CICIDS2017 attack categories:

| Attack Category | Canonical Family Name | Record Support ($N$) | % of Dataset C | Capture Session | Network / Flow Characterization |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `DoS Hulk` | Volumetric Application DoS | **231,073** | 90.6567% | Wednesday | Volumetric HTTP GET/POST flood with randomized source headers |
| `DoS GoldenEye` | HTTP Keep-Alive DoS | **10,293** | 4.0382% | Wednesday | HTTP Keep-Alive and Cache-Control header pool exhaustion |
| `DoS slowloris` | Slow-Rate HTTP DoS | **5,796** | 2.2740% | Wednesday | Low-bandwidth persistent partial HTTP header transmission |
| `DoS Slowhttptest` | Slow-Rate HTTP DoS | **5,499** | 2.1574% | Wednesday | Slow HTTP message body and read buffer starvation |
| `Web Attack - Brute Force` | Web Application Attack | **1,507** | 0.5912% | Thursday Morning | Application-layer web login form credential guessing |
| `Web Attack - XSS` | Web Application Attack | **652** | 0.2558% | Thursday Morning | Injected script payloads within standard HTTP request URIs |
| `Infiltration` | Lateral Movement / Exploit | **36** | 0.0141% | Thursday Afternoon | Multi-stage network lateral movement and exploit execution |
| `Web Attack - Sql Injection` | Web Application Attack | **21** | 0.0082% | Thursday Morning | SQL parameter syntax injections in HTTP parameters |
| `Heartbleed` | Protocol Vulnerability | **11** | 0.0043% | Wednesday | OpenSSL TLS heartbeat buffer over-read (CVE-2014-0160) |
| **TOTAL DATASET C** | **All 9 Held-Out Families** | **254,888** | **100.0000%** | | **Reconciled exactly to 254,888 records** |

---

## 4. Evaluation Methodology

### 4.1 Score Orientation and Decision Logic

The canonical project score orientation is formally preserved:

```
A(x) = -decision_function(x)
```

- Higher anomaly scores $A(x)$ denote greater tree isolation (higher anomalousness).
- A network flow $x$ is flagged as anomalous if:

```
A(x) >= threshold_A  <=>  decision_function(x) <= threshold_raw_S
```

### 4.2 Calibrated Operating Thresholds

Thresholds were calibrated previously on the disjoint validation calibration partition $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$) at four predefined false-positive budgets. **No thresholds were calibrated, fitted, or adjusted on Dataset C.**

| False-Alarm Budget | Baseline Anomaly Threshold ($\tau_{\mathcal{A}}$) | Baseline Raw Threshold ($\tau_{\text{raw}}$) | H9 Anomaly Threshold ($\tau_{\mathcal{A}}$) | H9 Raw Threshold ($\tau_{\text{raw}}$) |
| :---: | :---: | :---: | :---: | :---: |
| **1.0% Budget** | `+0.134316` | `-0.134316` | `+0.074220` | `-0.074220` |
| **1.5% Budget** | `+0.116396` | `-0.116396` | `+0.048672` | `-0.048672` |
| **2.0% Budget** | `+0.096426` | `-0.096426` | `+0.034103` | `-0.034103` |
| **3.0% Budget** | `+0.069224` | `-0.069224` | `+0.004876` | `-0.004876` |

---

## 5. Overall Results Table

Comprehensive performance of both frozen models across all four operational budgets on Dataset C ($N = 254,888$):

| Model | False-Alarm Budget | Applied Threshold ($\tau_{\mathcal{A}}$) | Total Evaluated | Total Flagged (Detected) | Total Missed | Detection Rate (%) | Miss Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline Isolation Forest** | **1.0%** | `+0.134316` | 254,888 | 58,566 | 196,322 | **22.9772%** | **77.0228%** |
| **H9 Candidate Model** | **1.0%** | `+0.074220` | 254,888 | 141,448 | 113,440 | **55.4942%** | **44.5058%** |
| **Baseline Isolation Forest** | **1.5%** | `+0.116396` | 254,888 | 101,776 | 153,112 | **39.9297%** | **60.0703%** |
| **H9 Candidate Model** | **1.5%** | `+0.048672` | 254,888 | 147,273 | 107,615 | **57.7795%** | **42.2205%** |
| **Baseline Isolation Forest** | **2.0%** | `+0.096426` | 254,888 | 139,109 | 115,779 | **54.5765%** | **45.4235%** |
| **H9 Candidate Model** | **2.0%** | `+0.034103` | 254,888 | 149,338 | 105,550 | **58.5897%** | **41.4103%** |
| **Baseline Isolation Forest** | **3.0%** | `+0.069224` | 254,888 | 145,994 | 108,894 | **57.2777%** | **42.7223%** |
| **H9 Candidate Model** | **3.0%** | `+0.004876` | 254,888 | 155,392 | 99,496 | **60.9648%** | **39.0352%** |

---

## 6. Per-Family Results Table

Detailed category-level detection counts and rates for all nine held-out attack families across both models and all thresholds:

### Budget 1.0% ($\tau_{\text{base}} = +0.134316$, $\tau_{\text{H9}} = +0.074220$)

| Attack Category | Support ($N$) | Baseline Detected | Baseline Missed | Baseline Detection Rate (%) | H9 Detected | H9 Missed | H9 Detection Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `DoS Hulk` | 231,073 | 56,264 | 174,809 | 24.3486% | 138,922 | 92,151 | **60.1204%** |
| `DoS GoldenEye` | 10,293 | 11 | 10,282 | 0.1069% | 276 | 10,017 | **2.6814%** |
| `DoS slowloris` | 5,796 | 1,191 | 4,605 | **20.5487%** | 1,142 | 4,654 | 19.7032% |
| `DoS Slowhttptest` | 5,499 | 1,079 | 4,420 | **19.6217%** | 1,071 | 4,428 | 19.4763% |
| `Web Attack - Brute Force` | 1,507 | 0 | 1,507 | 0.0000% | 0 | 1,507 | 0.0000% |
| `Web Attack - XSS` | 652 | 0 | 652 | 0.0000% | 10 | 642 | **1.5337%** |
| `Infiltration` | 36 | 10 | 26 | 27.7778% | 16 | 20 | **44.4444%** |
| `Web Attack - Sql Injection` | 21 | 0 | 21 | 0.0000% | 0 | 21 | 0.0000% |
| `Heartbleed` | 11 | 11 | 0 | **100.0000%** | 11 | 0 | **100.0000%** |
| **Total Reconciled** | **254,888** | **58,566** | **196,322** | **22.9772%** | **141,448** | **113,440** | **55.4942%** |

### Budget 1.5% ($\tau_{\text{base}} = +0.116396$, $\tau_{\text{H9}} = +0.048672$)

| Attack Category | Support ($N$) | Baseline Detected | Baseline Missed | Baseline Detection Rate (%) | H9 Detected | H9 Missed | H9 Detection Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `DoS Hulk` | 231,073 | 97,369 | 133,704 | 42.1378% | 141,606 | 89,467 | **61.2819%** |
| `DoS GoldenEye` | 10,293 | 361 | 9,932 | 3.5072% | 1,456 | 8,837 | **14.1455%** |
| `DoS slowloris` | 5,796 | 2,855 | 2,941 | 49.2581% | 2,856 | 2,940 | **49.2754%** |
| `DoS Slowhttptest` | 5,499 | 1,159 | 4,340 | 21.0766% | 1,308 | 4,191 | **23.7861%** |
| `Web Attack - Brute Force` | 1,507 | 0 | 1,507 | 0.0000% | 0 | 1,507 | 0.0000% |
| `Web Attack - XSS` | 652 | 7 | 645 | 1.0736% | 15 | 637 | **2.3006%** |
| `Infiltration` | 36 | 14 | 22 | 38.8889% | 21 | 15 | **58.3333%** |
| `Web Attack - Sql Injection` | 21 | 0 | 21 | 0.0000% | 0 | 21 | 0.0000% |
| `Heartbleed` | 11 | 11 | 0 | **100.0000%** | 11 | 0 | **100.0000%** |
| **Total Reconciled** | **254,888** | **101,776** | **153,112** | **39.9297%** | **147,273** | **107,615** | **57.7795%** |

### Budget 2.0% ($\tau_{\text{base}} = +0.096426$, $\tau_{\text{H9}} = +0.034103$)

| Attack Category | Support ($N$) | Baseline Detected | Baseline Missed | Baseline Detection Rate (%) | H9 Detected | H9 Missed | H9 Detection Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `DoS Hulk` | 231,073 | 134,310 | 96,763 | 58.1245% | 142,600 | 88,473 | **61.7121%** |
| `DoS GoldenEye` | 10,293 | 651 | 9,642 | 6.3247% | 2,394 | 7,899 | **23.2585%** |
| `DoS slowloris` | 5,796 | 2,885 | 2,911 | 49.7757% | 2,893 | 2,903 | **49.9137%** |
| `DoS Slowhttptest` | 5,499 | 1,217 | 4,282 | 22.1313% | 1,329 | 4,170 | **24.1680%** |
| `Web Attack - Brute Force` | 1,507 | 1 | 1,506 | 0.0664% | 69 | 1,438 | **4.5786%** |
| `Web Attack - XSS` | 652 | 16 | 636 | 2.4540% | 16 | 636 | 2.4540% |
| `Infiltration` | 36 | 18 | 18 | 50.0000% | 26 | 10 | **72.2222%** |
| `Web Attack - Sql Injection` | 21 | 0 | 21 | 0.0000% | 0 | 21 | 0.0000% |
| `Heartbleed` | 11 | 11 | 0 | **100.0000%** | 11 | 0 | **100.0000%** |
| **Total Reconciled** | **254,888** | **139,109** | **115,779** | **54.5765%** | **149,338** | **105,550** | **58.5897%** |

### Budget 3.0% ($\tau_{\text{base}} = +0.069224$, $\tau_{\text{H9}} = +0.004876$)

| Attack Category | Support ($N$) | Baseline Detected | Baseline Missed | Baseline Detection Rate (%) | H9 Detected | H9 Missed | H9 Detection Rate (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `DoS Hulk` | 231,073 | 140,457 | 90,616 | 60.7847% | 145,972 | 85,101 | **63.1714%** |
| `DoS GoldenEye` | 10,293 | 1,042 | 9,251 | 10.1234% | 4,837 | 5,456 | **46.9931%** |
| `DoS slowloris` | 5,796 | 2,977 | 2,819 | 51.3630% | 3,074 | 2,722 | **53.0366%** |
| `DoS Slowhttptest` | 5,499 | 1,392 | 4,107 | **25.3137%** | 1,384 | 4,115 | 25.1682% |
| `Web Attack - Brute Force` | 1,507 | 71 | 1,436 | 4.7113% | 71 | 1,436 | 4.7113% |
| `Web Attack - XSS` | 652 | 16 | 636 | 2.4540% | 16 | 636 | 2.4540% |
| `Infiltration` | 36 | 28 | 8 | **77.7778%** | 27 | 9 | 75.0000% |
| `Web Attack - Sql Injection` | 21 | 0 | 21 | 0.0000% | 0 | 21 | 0.0000% |
| `Heartbleed` | 11 | 11 | 0 | **100.0000%** | 11 | 0 | **100.0000%** |
| **Total Reconciled** | **254,888** | **145,994** | **108,894** | **57.2777%** | **155,392** | **99,496** | **60.9648%** |

---

## 7. Baseline versus H9 Comparison

### 7.1 Aggregate Comparison Across Matching False-Alarm Budgets

| Budget Label | Nominal FPR Budget | Baseline Detected | Baseline Detection Rate (%) | H9 Detected | H9 Detection Rate (%) | Net Delta Detected (H9 - Base) | Absolute Rate Delta (pp) | Relative Increase (%) | Higher Detector |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0% Budget** | 1.0% | 58,566 | 22.9772% | 141,448 | 55.4942% | **+82,882** | **+32.5170 pp** | **+141.52%** | **H9** |
| **1.5% Budget** | 1.5% | 101,776 | 39.9297% | 147,273 | 57.7795% | **+45,497** | **+17.8498 pp** | **+44.70%** | **H9** |
| **2.0% Budget** | 2.0% | 139,109 | 54.5765% | 149,338 | 58.5897% | **+10,229** | **+4.0131 pp** | **+7.35%** | **H9** |
| **3.0% Budget** | 3.0% | 145,994 | 57.2777% | 155,392 | 60.9648% | **+9,398** | **+3.6871 pp** | **+6.44%** | **H9** |

### 7.2 Category-Level Improvement and Deterioration Matrix

The matrix below traces the net flow difference ($\Delta = \text{Detected}_{\text{H9}} - \text{Detected}_{\text{Baseline}}$) and rate difference across all four budgets:

| Attack Category | Support ($N$) | 1.0% Budget $\Delta$ (pp) | 1.5% Budget $\Delta$ (pp) | 2.0% Budget $\Delta$ (pp) | 3.0% Budget $\Delta$ (pp) | Consistency Profile |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `DoS Hulk` | 231,073 | **+82,658 (+35.77 pp)** | **+44,237 (+19.14 pp)** | **+8,290 (+3.59 pp)** | **+5,515 (+2.39 pp)** | Consistently Improved (Primary driver of gains) |
| `DoS GoldenEye` | 10,293 | **+265 (+2.57 pp)** | **+1,095 (+10.64 pp)** | **+1,743 (+16.93 pp)** | **+3,795 (+36.87 pp)** | Consistently Improved (Gains accelerate at looser budgets) |
| `DoS slowloris` | 5,796 | -49 (-0.85 pp) | +1 (+0.02 pp) | +8 (+0.14 pp) | **+97 (+1.67 pp)** | Mixed (Minor dip at 1.0%, parity at 1.5%–2.0%, gain at 3.0%) |
| `DoS Slowhttptest` | 5,499 | -8 (-0.15 pp) | **+149 (+2.71 pp)** | **+112 (+2.04 pp)** | -8 (-0.15 pp) | Mixed (Parity/slight dip at 1.0% & 3.0%, improved at 1.5% & 2.0%) |
| `Web Attack - Brute Force` | 1,507 | 0 (0.00 pp) | 0 (0.00 pp) | **+68 (+4.51 pp)** | 0 (0.00 pp) | Parity (Blind at 1.0% & 1.5%; H9 leads at 2.0%; parity at 3.0%) |
| `Web Attack - XSS` | 652 | **+10 (+1.53 pp)** | **+8 (+1.23 pp)** | 0 (0.00 pp) | 0 (0.00 pp) | Parity/Slight Lead (H9 detects modest flows early; equal at 2.0%–3.0%) |
| `Infiltration` | 36 | **+6 (+16.67 pp)** | **+7 (+19.44 pp)** | **+8 (+22.22 pp)** | -1 (-2.78 pp) | Small Sample (H9 leads 1.0%–2.0%, baseline leads 3.0%; low statistical power) |
| `Web Attack - Sql Injection` | 21 | 0 (0.00 pp) | 0 (0.00 pp) | 0 (0.00 pp) | 0 (0.00 pp) | Invariant Failure Mode (0% detected across all thresholds) |
| `Heartbleed` | 11 | 0 (0.00 pp) | 0 (0.00 pp) | 0 (0.00 pp) | 0 (0.00 pp) | Invariant Ceiling (100% detected across all thresholds) |

---

## 8. Interpretation, Statistical Rigor, and Limitations

### 8.1 Volumetric Dominance of `DoS Hulk`
A primary finding of this evaluation is the disproportionate representation of `DoS Hulk` ($N = 231,073$, 90.66% of Dataset C). Because H9 achieves a dramatic increase in Hulk detection at the 1.0% budget (+35.77 pp, moving from 24.35% to 60.12%), the aggregate metric jumps by +32.52 pp. However:
- If `DoS Hulk` is removed from consideration, Dataset C contains 23,815 flows across 8 attack categories.
- On those remaining 23,815 flows at the 1.0% budget:
  - Baseline detects: $11 + 1191 + 1079 + 0 + 0 + 10 + 0 + 11 = 2,302$ flows (**9.6662%**).
  - H9 detects: $276 + 1142 + 1071 + 0 + 10 + 16 + 0 + 11 = 2,526$ flows (**10.6068%**).
  - Net gain outside Hulk at 1.0% budget: **+224 flows (+0.9406 pp)**.
- At looser budgets, H9's non-Hulk advantage expands significantly (e.g., at 3.0% budget, H9 detects 9,420 non-Hulk flows [39.55%] vs. Baseline 5,537 non-Hulk flows [23.25%], an increase of +3,883 flows [+16.30 pp], primarily driven by `DoS GoldenEye`).
- **Analytical Takeaway:** The large aggregate gain at strict 1.0% FPR is heavily concentrated in high-volume application floods (`DoS Hulk`), while broader cross-family gains emerge as the false-alarm budget is relaxed to 1.5%–3.0%.

### 8.2 Extremely Small Sample Sizes (Infiltration, SQL Injection, Heartbleed)
Three attack categories possess very small sample sizes:
- `Infiltration` ($N = 36$): At $N=36$, each detected flow shifts the detection rate by **2.78 percentage points**. While H9 detects 16 flows (44.44%) vs. 10 (27.78%) at 1.0% budget, the 95% Wilson score confidence intervals for these estimates overlap substantially. These variations must not be interpreted as definitive proof of structural superiority on infiltration attacks.
- `Web Attack - Sql Injection` ($N = 21$): Neither model flags a single flow across any threshold ($0/21$, 0.00%). While this indicates that SQL injection attacks closely mimic normal HTTP query structures in the selected 76 flow-statistical features, the sample size ($N=21$) represents only 21 TCP sessions, limiting the statistical generalizability of this blind spot.
- `Heartbleed` ($N = 11$): Both models achieve 100% detection ($11/11$) across all four operational thresholds. The TLS heartbeat exploit creates anomalous packet payload ratios and duration profiles that trigger strong isolation scores in both configurations. However, $N=11$ is insufficient to claim robust generalized protection against TLS-layer exploits.

### 8.3 Important Evaluation Restrictions and Distinctions
- **Dataset C is Strictly Attack-Only:** There are zero normal records in Dataset C. As mandated by evaluation integrity rules, **no false-positive rate (FPR) can or has been computed on Dataset C**.
- **No Standalone ROC-AUC or wAP:** ROC-AUC and prevalence-adjusted average precision (wAP) require binary class separation (both negative and positive instances). Because $y=1$ for all flows in Dataset C, ROC-AUC and wAP are mathematically undefined and are omitted.
- **Distinction from Validation Evaluation:** Validation evaluation ($\mathcal{V}_{\text{eval\_pool}}$, $N = 215,896$) evaluated models against modeled attack classes (`Port Scan`, `DDoS`, `Brute Force`, `Botnet`) alongside 170,483 normal flows with exact prevalence adjustment ($\pi = 11.7535\%$). Dataset C evaluates **out-of-repertoire anomaly flagging**, not supervised classification accuracy.
- **Academic Benchmark, Not Real-World Zero-Day Traffic:** These nine attack categories are documented components of the CICIDS2017 benchmark. Demonstrating that an unsupervised tree ensemble flags them does not guarantee equivalent detection against novel zero-day malware in production enterprise telemetry.

---

## 9. Final Findings and Handoff

1. **Frozen Evaluation Execution Complete:** All eight model-threshold configurations were executed without modification to model binaries, feature definitions, or calibrated threshold values.
2. **Reconciliation Verified:** All 254,888 Dataset C records and all nine attack categories reconcile exactly to the underlying parquet partitions.
3. **Candidate H9 Superiority Confirmed on Novelty Data:** H9 consistently outperforms the baseline Isolation Forest in detecting held-out attacks, achieving higher detection rates at every evaluated operational threshold (+32.52 pp at 1.0% budget, +17.85 pp at 1.5% budget, +4.01 pp at 2.0% budget, and +3.69 pp at 3.0% budget).
4. **Primary Mechanism of Gain:** The deeper trees (`max_depth = 11`, `max_samples = 2048`) and random subspace partitioning (`max_features = 0.50`, 38 features/tree) in H9 successfully isolate complex multi-feature interactions in volumetric and keep-alive HTTP attacks that shallow baseline trees (`max_samples = 256`, depth 8) fail to separate.
5. **Phase 1 Execution Boundary Honored:** In accordance with the execution protocol, no parameters were tuned on Dataset C, no Funnel Stage 5 tests were initiated, and work stops here pending subsequent Phase 1 prompt authorization.
