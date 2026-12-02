# Stage 2 — Prompt 06: Subspace Ratio Screening Report (S0, S1, S2, S3)

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Date (UTC):** `2026-11-12T18:12:13.279936+00:00`  
**Stage Scope:** Funnel Stage 3 — Subspace Ratio Screening (S0, S1, S2, S3)  
**Fit Budget:** Exactly 3 new fits executed + 1 reused fit.  
**Strict Constraints Enforced:** Zero access to quarantined test partition and Dataset C; production baseline models untouched; F0 76-feature raw T0 representation frozen.  

---

## 1. Executive Summary & Funnel Decision

This experiment executed the **approved third stage of the Isolation Forest optimization funnel**, screening four feature subspace ratios (`max_features`) under the frozen **F0 (76-feature baseline representation, raw T0)**:

1. **Candidate S0 (`max_features = 1.00`, 76 features/tree):** Reused directly from `if_candidate_T0` (0 fits).
2. **Candidate S1 (`max_features = 0.70`, 53 features/tree):** Newly fitted on 100,000 day-stratified benign flows.
3. **Candidate S2 (`max_features = 0.50`, 38 features/tree):** Newly fitted on 100,000 day-stratified benign flows.
4. **Candidate S3 (`max_features = 0.25`, 19 features/tree):** Newly fitted on 100,000 day-stratified benign flows.

### Funnel Advancement Decision
- **Advancement Winner:** **Candidate S2 (`max_features = 0.5`)**
- **Decision Rationale:** Candidate S2 (max_features=0.5) achieves highest wAP (0.195926) among gate-qualified candidates.
- **Handoff Action:** Advance Candidate S2 (max_features = 0.5) as the frozen subspace configuration for Funnel Stage 4 (Focused Hyperparameter Grid).

---

## 2. Head-to-Head Comparison Table (Baseline vs S0–S3)

All metrics evaluated on $\mathcal{V}_{\text{eval\_pool}}$ ($N = 215,896$: 170,483 normal + 45,413 attacks) with exact rational sample weighting $w_{\text{normal}} = 340,965 / 170,483 \approx 1.999994134312512$ reconstructing parent validation prevalence ($\pi = 11.7535\%$). Operational metrics calibrated on disjoint subset $\mathcal{V}_{\text{cal}}$ ($N = 170,482$).

| Candidate | `max_features` | Drawn / Tree | wAP (Primary) | ROC-AUC (Secondary) | 1.0% Budget Recall | 1.0% Eval FPR | Adjusted Precision | Adjusted F1 | Gate 1 (wAP) | Gate 2 (Recall) | Gate 3 (FPR $\le$ 1.10%) | Mandatory Gate Status | Funnel Action |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen Baseline** | `1.00` | 76 | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | `18.7326%` | `0.032351` | Baseline | Baseline | Baseline | **REFERENCE** | Benchmark Reference |
| **Candidate S0** | `1.00` | 76 | `0.180011` | `0.635284` | `1.7704%` | `1.0230%` | `18.7326%` | `0.032351` | `PASS` | `PASS` | `PASS` | **QUALIFIED** | Retained as Alternative |
| **Candidate S1** | `0.70` | 53 | `0.179652` | `0.652535` | `0.7465%` | `1.0341%` | `8.7710%` | `0.013759` | `FAIL` | `FAIL` | `PASS` | **DISQUALIFIED** | Disqualified |
| **Candidate S2** | `0.50` | 38 | `0.195926` | `0.658476` | `5.2562%` | `1.0001%` | `41.1765%` | `0.093224` | `PASS` | `PASS` | `PASS` | **QUALIFIED** | **ADVANCE TO STAGE 4** |
| **Candidate S3** | `0.25` | 19 | `0.166890` | `0.635725` | `0.7377%` | `0.9761%` | `9.1455%` | `0.013652` | `FAIL` | `FAIL` | `PASS` | **DISQUALIFIED** | Disqualified |

---

## 3. Unrounded Full-Precision Mandatory Gate Audit

| Candidate | `max_features` | Measured wAP (Gate 1 $\ge 0.1800114$) | Measured Recall 1.0% (Gate 2 $\ge 1.770418\%$) | Measured Eval FPR 1.0% (Gate 3 $\le 1.10\%$) | All Gates Pass | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Candidate S0** | `1.00` | `0.18001144965492344` (PASS) | `1.770418%` (PASS) | `1.022976%` (PASS) | `True` | **QUALIFIED** |
| **Candidate S1** | `0.70` | `0.17965227835291381` (FAIL) | `0.746482%` (FAIL) | `1.034121%` (PASS) | `False` | **DISQUALIFIED** |
| **Candidate S2** | `0.50` | `0.19592594700015534` (PASS) | `5.256204%` (PASS) | `1.000100%` (PASS) | `True` | **QUALIFIED** |
| **Candidate S3** | `0.25` | `0.16688974905234830` (FAIL) | `0.737674%` (FAIL) | `0.976050%` (PASS) | `False` | **DISQUALIFIED** |

---

## 4. Multi-Budget Operational Trade-Off Table (1.0%, 1.5%, 2.0%, 3.0%)

### Candidate S0 (`max_features = 1.00`)

| Budget | Nominal | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.134316` | `1.0001%` | `1.0230%` | `1023.0` | `1.7704%` | `18.7326%` | `0.032351` |
| **1.5%** | `1.5%` | `0.116396` | `1.5005%` | `1.4852%` | `1485.2` | `6.0842%` | `35.3009%` | `0.103794` |
| **2.0%** | `2.0%` | `0.096426` | `2.0002%` | `1.9697%` | `1969.7` | `6.9606%` | `32.0037%` | `0.114343` |
| **3.0%** | `3.0%` | `0.069224` | `3.0021%` | `2.9856%` | `2985.6` | `6.9914%` | `23.7739%` | `0.108052` |

### Candidate S1 (`max_features = 0.70`)

| Budget | Nominal | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.138447` | `1.0001%` | `1.0341%` | `1034.1` | `0.7465%` | `8.7710%` | `0.013759` |
| **1.5%** | `1.5%` | `0.108215` | `1.5005%` | `1.4975%` | `1497.5` | `3.7170%` | `24.8455%` | `0.064666` |
| **2.0%** | `2.0%` | `0.095057` | `2.0002%` | `1.9855%` | `1985.5` | `5.8574%` | `28.2079%` | `0.097004` |
| **3.0%** | `3.0%` | `0.072510` | `3.0537%` | `3.0161%` | `3016.1` | `7.0134%` | `23.6469%` | `0.108183` |

### Candidate S2 (`max_features = 0.50`)

| Budget | Nominal | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.147383` | `1.0001%` | `1.0001%` | `1000.1` | `5.2562%` | `41.1765%` | `0.093224` |
| **1.5%** | `1.5%` | `0.116464` | `1.5005%` | `1.5415%` | `1541.5` | `6.9562%` | `37.5402%` | `0.117374` |
| **2.0%** | `2.0%` | `0.100993` | `2.0002%` | `1.9967%` | `1996.7` | `6.9782%` | `31.7631%` | `0.114425` |
| **3.0%** | `3.0%` | `0.079577` | `3.0003%` | `2.9587%` | `2958.7` | `7.2204%` | `24.5306%` | `0.111569` |

### Candidate S3 (`max_features = 0.25`)

| Budget | Nominal | Threshold $\tau_A$ | Cal FPR | Eval FPR | Alerts / 100k | Attack Recall | Adjusted Precision | Adjusted F1 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.0%** | `1.0%` | `0.137303` | `1.0001%` | `0.9761%` | `976.1` | `0.7377%` | `9.1455%` | `0.013652` |
| **1.5%** | `1.5%` | `0.120237` | `1.5005%` | `1.4359%` | `1435.9` | `1.6537%` | `13.2991%` | `0.029416` |
| **2.0%** | `2.0%` | `0.100106` | `2.0002%` | `1.9509%` | `1950.9` | `4.5868%` | `23.8466%` | `0.076937` |
| **3.0%** | `3.0%` | `0.073501` | `3.0003%` | `2.9745%` | `2974.5` | `6.9804%` | `23.8132%` | `0.107961` |

---

## 5. Raw and Weighted Confusion Matrices

| Candidate | Budget | Raw Confusion Matrix $[TN, FP; FN, TP]$ | Weighted Confusion Matrix $[TN_w, FP_w; FN_w, TP_w]$ | Eval FPR | Attack Recall | Adjusted Precision |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **S0** | `1.0%` | `[168739, 1744; 44609, 804]` | `[337477.01, 3487.99; 44609.00, 804.00]` | `1.0230%` | `1.7704%` | `18.7326%` |
| **S0** | `1.5%` | `[167951, 2532; 42650, 2763]` | `[335901.01, 5063.99; 42650.00, 2763.00]` | `1.4852%` | `6.0842%` | `35.3009%` |
| **S0** | `2.0%` | `[167125, 3358; 42252, 3161]` | `[334249.02, 6715.98; 42252.00, 3161.00]` | `1.9697%` | `6.9606%` | `32.0037%` |
| **S0** | `3.0%` | `[165393, 5090; 42238, 3175]` | `[330785.03, 10179.97; 42238.00, 3175.00]` | `2.9856%` | `6.9914%` | `23.7739%` |
| **S1** | `1.0%` | `[168720, 1763; 45074, 339]` | `[337439.01, 3525.99; 45074.00, 339.00]` | `1.0341%` | `0.7465%` | `8.7710%` |
| **S1** | `1.5%` | `[167930, 2553; 43725, 1688]` | `[335859.01, 5105.99; 43725.00, 1688.00]` | `1.4975%` | `3.7170%` | `24.8455%` |
| **S1** | `2.0%` | `[167098, 3385; 42753, 2660]` | `[334195.02, 6769.98; 42753.00, 2660.00]` | `1.9855%` | `5.8574%` | `28.2079%` |
| **S1** | `3.0%` | `[165341, 5142; 42228, 3185]` | `[330681.03, 10283.97; 42228.00, 3185.00]` | `3.0161%` | `7.0134%` | `23.6469%` |
| **S2** | `1.0%` | `[168778, 1705; 43026, 2387]` | `[337555.01, 3409.99; 43026.00, 2387.00]` | `1.0001%` | `5.2562%` | `41.1765%` |
| **S2** | `1.5%` | `[167855, 2628; 42254, 3159]` | `[335709.02, 5255.98; 42254.00, 3159.00]` | `1.5415%` | `6.9562%` | `37.5402%` |
| **S2** | `2.0%` | `[167079, 3404; 42244, 3169]` | `[334157.02, 6807.98; 42244.00, 3169.00]` | `1.9967%` | `6.9782%` | `31.7631%` |
| **S2** | `3.0%` | `[165439, 5044; 42134, 3279]` | `[330877.03, 10087.97; 42134.00, 3279.00]` | `2.9587%` | `7.2204%` | `24.5306%` |
| **S3** | `1.0%` | `[168819, 1664; 45078, 335]` | `[337637.01, 3327.99; 45078.00, 335.00]` | `0.9761%` | `0.7377%` | `9.1455%` |
| **S3** | `1.5%` | `[168035, 2448; 44662, 751]` | `[336069.01, 4895.99; 44662.00, 751.00]` | `1.4359%` | `1.6537%` | `13.2991%` |
| **S3** | `2.0%` | `[167157, 3326; 43330, 2083]` | `[334313.02, 6651.98; 43330.00, 2083.00]` | `1.9509%` | `4.5868%` | `23.8466%` |
| **S3** | `3.0%` | `[165412, 5071; 42243, 3170]` | `[330823.03, 10141.97; 42243.00, 3170.00]` | `2.9745%` | `6.9804%` | `23.8132%` |

---

## 6. Per-Family Attack Detection Breakdown

| Candidate | Budget | Port Scan (23,839) | DDoS (19,204) | Brute Force (2,075) | Botnet (295) | Total Detected ($N_{\text{TP}} / 45,413$) | Overall Attack Recall | Normal False Alarms ($N_{\text{FP}} / 170,483$) | Eval FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S0** | `1.0%` | `2 (0.0084%)` | `802 (4.1762%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`804`** | `1.7704%` | `1,744` | `1.0230%` |
| **S0** | `1.5%` | `3 (0.0126%)` | `2757 (14.3564%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`2,763`** | `6.0842%` | `2,532` | `1.4852%` |
| **S0** | `2.0%` | `8 (0.0336%)` | `3147 (16.3872%)` | `0 (0.0000%)` | `6 (2.0339%)` | **`3,161`** | `6.9606%` | `3,358` | `1.9697%` |
| **S0** | `3.0%` | `8 (0.0336%)` | `3160 (16.4549%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,175`** | `6.9914%` | `5,090` | `2.9856%` |
| **S1** | `1.0%` | `0 (0.0000%)` | `335 (1.7444%)` | `0 (0.0000%)` | `4 (1.3559%)` | **`339`** | `0.7465%` | `1,763` | `1.0341%` |
| **S1** | `1.5%` | `3 (0.0126%)` | `1678 (8.7378%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`1,688`** | `3.7170%` | `2,553` | `1.4975%` |
| **S1** | `2.0%` | `8 (0.0336%)` | `2645 (13.7732%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`2,660`** | `5.8574%` | `3,385` | `1.9855%` |
| **S1** | `3.0%` | `8 (0.0336%)` | `3170 (16.5070%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,185`** | `7.0134%` | `5,142` | `3.0161%` |
| **S2** | `1.0%` | `0 (0.0000%)` | `2387 (12.4297%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`2,387`** | `5.2562%` | `1,705` | `1.0001%` |
| **S2** | `1.5%` | `0 (0.0000%)` | `3155 (16.4289%)` | `0 (0.0000%)` | `4 (1.3559%)` | **`3,159`** | `6.9562%` | `2,628` | `1.5415%` |
| **S2** | `2.0%` | `2 (0.0084%)` | `3161 (16.4601%)` | `0 (0.0000%)` | `6 (2.0339%)` | **`3,169`** | `6.9782%` | `3,404` | `1.9967%` |
| **S2** | `3.0%` | `3 (0.0126%)` | `3269 (17.0225%)` | `0 (0.0000%)` | `7 (2.3729%)` | **`3,279`** | `7.2204%` | `5,044` | `2.9587%` |
| **S3** | `1.0%` | `1 (0.0042%)` | `334 (1.7392%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`335`** | `0.7377%` | `1,664` | `0.9761%` |
| **S3** | `1.5%` | `3 (0.0126%)` | `748 (3.8950%)` | `0 (0.0000%)` | `0 (0.0000%)` | **`751`** | `1.6537%` | `2,448` | `1.4359%` |
| **S3** | `2.0%` | `3 (0.0126%)` | `2077 (10.8155%)` | `0 (0.0000%)` | `3 (1.0169%)` | **`2,083`** | `4.5868%` | `3,326` | `1.9509%` |
| **S3** | `3.0%` | `8 (0.0336%)` | `3156 (16.4341%)` | `0 (0.0000%)` | `6 (2.0339%)` | **`3,170`** | `6.9804%` | `5,071` | `2.9745%` |

---

## 7. Sensitivity Analysis & MAE Transitions

| Candidate | Transition | $\Delta \text{Recall}$ | $\Delta \text{Eval FPR}$ | $\Delta \text{F1}$ | MAE Ratio | Decision |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **S0** | `1.0%_to_1.5%` | `+4.3137%` | `+0.4622%` | `+0.071443` | `9.33` | REJECTED (MAE 9.33 < hurdle 10.0) |
| **S0** | `1.5%_to_2.0%` | `+0.8764%` | `+0.4845%` | `+0.010548` | `1.81` | REJECTED (MAE 1.81 < hurdle 10.0) |
| **S0** | `2.0%_to_3.0%` | `+0.0308%` | `+1.0159%` | `-0.006291` | `0.03` | REJECTED (Recall gain below 0.50% hurdle) |
| **S1** | `1.0%_to_1.5%` | `+2.9705%` | `+0.4634%` | `+0.050907` | `6.41` | REJECTED (MAE 6.41 < hurdle 10.0) |
| **S1** | `1.5%_to_2.0%` | `+2.1404%` | `+0.4880%` | `+0.032339` | `4.39` | REJECTED (MAE 4.39 < hurdle 10.0) |
| **S1** | `2.0%_to_3.0%` | `+1.1561%` | `+1.0306%` | `+0.011178` | `1.12` | REJECTED (MAE 1.12 < hurdle 15.0) |
| **S2** | `1.0%_to_1.5%` | `+1.7000%` | `+0.5414%` | `+0.024150` | `3.14` | REJECTED (MAE 3.14 < hurdle 10.0) |
| **S2** | `1.5%_to_2.0%` | `+0.0220%` | `+0.4552%` | `-0.002949` | `0.05` | REJECTED (Recall gain below 0.50% hurdle) |
| **S2** | `2.0%_to_3.0%` | `+0.2422%` | `+0.9620%` | `-0.002856` | `0.25` | REJECTED (Recall gain below 0.50% hurdle) |
| **S3** | `1.0%_to_1.5%` | `+0.9160%` | `+0.4599%` | `+0.015764` | `1.99` | REJECTED (MAE 1.99 < hurdle 10.0) |
| **S3** | `1.5%_to_2.0%` | `+2.9331%` | `+0.5150%` | `+0.047521` | `5.70` | REJECTED (MAE 5.70 < hurdle 10.0) |
| **S3** | `2.0%_to_3.0%` | `+2.3936%` | `+1.0236%` | `+0.031024` | `2.34` | REJECTED (MAE 2.34 < hurdle 15.0) |

---

## 8. Computational & Telemetry Overhead

| Candidate | `max_features` | Training Fit Duration | Scoring Duration (386k) | Throughput (flows/s) | Peak Python Mem | Process RSS Mem |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **S0** | `1.00` | 0.61 s (Reused) | 5.36 s | 72,134.6 fps | 3.90 MB | 1160.59 MB |
| **S1** | `0.70` | 11.61 s | 12.22 s | 31,607.7 fps | 14.00 MB | 1164.68 MB |
| **S2** | `0.50` | 8.60 s | 10.22 s | 37,794.7 fps | 11.13 MB | 1164.76 MB |
| **S3** | `0.25` | 4.78 s | 7.76 s | 49,811.6 fps | 7.51 MB | 1165.71 MB |

---

## 9. Artifact Inventory & Integrity Hashes

- **Frozen Baseline JSON:** [`results/experiments/baseline_validation_reference.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/baseline_validation_reference.json)
- **Candidate S0 Model:** [`models/experiments/if_candidate_T0.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_T0.joblib)
- **Candidate S1 Model:** [`models/experiments/if_candidate_S1.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_S1.joblib)
- **Candidate S2 Model:** [`models/experiments/if_candidate_S2.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_S2.joblib)
- **Candidate S3 Model:** [`models/experiments/if_candidate_S3.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/if_candidate_S3.joblib)
- **Screening JSON:** [`results/experiments/stage2_subspace_screening.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/stage2_subspace_screening.json)
- **Screening Report:** [`results/experiments/stage2_subspace_screening.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/stage2_subspace_screening.md)

---
**Sign-off:** Stage 2 Prompt 06 Subspace Ratio Screening completed strictly within protocol. Exactly 3 new models fitted. Champion candidate **S2** advanced to Funnel Stage 4 (Focused Hyperparameter Grid).