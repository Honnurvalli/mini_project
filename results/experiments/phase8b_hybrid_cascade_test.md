# Phase 8B — Prompt 07: Locked Final Test Evaluation & Statistical Comparison Report

**Execution Timestamp (UTC):** `2026-11-27T15:30:38+00:00`  
**Phase / Step:** Phase 8B — Steps 5–7 (Single-Shot Locked Test Evaluation & Statistical Comparison)  
**Approved Plan Reference:** [`docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md)  
**Candidate Selection Lock:** [`results/experiments/phase8b_candidate_selection_audit.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_candidate_selection_audit.md)  
**Machine-Readable Results:** [`results/experiments/phase8b_hybrid_cascade_test.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_test.json)

> [!IMPORTANT]
> **Preservation & Separation Notice:** All locked model SHA-256 hashes were verified identically before and after evaluation. No thresholds, configurations, or model weights were altered after observing test outcomes. Dataset C (`heldout_*.parquet`) remained completely unread (`dataset_c_accessed: false`). Zero source, dashboard, dataset, test, dependency, or staged Git index files (`76` entries) were modified, and no production model was promoted or replaced.

---

## 1. Locked Configurations & Verified SHA-256 Hashes

| Role | Model / Configuration | Artifact Path | Verified SHA-256 (Pre & Post) | Size (KB) |
| :--- | :--- | :--- | :--- | :---: |
| **Champion Baseline** | Frozen CART Decision Tree (`max_depth=20, class_weight="balanced"`) | `models/decision_tree.joblib` | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` | `34.4` |
| **Benchmark** | Frozen Random Forest (`n_estimators=30, max_depth=15`) | `models/random_forest.joblib` | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` | `775.7` |
| **Locked Standalone** | `hgbc_regdeep_g0.0` (`L=63, l2=2.0, lr=0.06, gamma=0.0`) | `models/experiments/hgbc_regdeep_g0.0.joblib` | `5940cb55f4cf711937c5931105d81eed25d29f3b09ec10fd60b01db6597279b3` | `2,031.4` |
| **Locked Primary Cascade** | `DT → hgbc_regdeep_g0.5` (`gamma=0.5`, rule **`max_prob < 1.0 - 1e-12`**) | `models/decision_tree.joblib` + `models/experiments/hgbc_regdeep_g0.5.joblib` | `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` *(Stage 2)* | `1,169.9` (`1.14 MB` combined) |

---

## 2. Evaluation Datasets & Exact Stratum Counts

- **Full Test Partition (`test_features.parquet`, `N = 386,379 × 76`):** `Normal = 340,965`, `Port Scan = 23,840`, `DDoS = 19,204`, `Brute Force = 2,075`, `Botnet = 295`.
- **Non-Overlapping Test Subset (`N = 297,293 × 76`, `89,086` exact training twins removed):** Reconstructed deterministically over canonical `PRIMARY_FEATURE_COLUMNS` (`76` cols) cast directly from Parquet storage to little-endian IEEE 754 `float64` (`<f8`), asserting `0` `NaN`/`Inf` and canonicalizing `-0.0 -> +0.0` prior to SHA-256 presence filtering against `train_features.parquet`. Verified exact class strata: `Normal = 276,327`, `Port Scan = 270`, `DDoS = 19,199`, `Brute Force = 1,286`, `Botnet = 211`.

---

## 3. Full Test Evaluation (`N = 386,379`)

### 3.1 Overall Metrics, Normal False Alarms, Systems Telemetry & Transitions

| Model | Accuracy | Bal. Acc | Macro P | Macro R | **Macro F1** | Weighted F1 | Normal FA (`FPR %`) | Latency (s) | Throughput (`fps`) | Peak Py (`MB`) / RSS (`MB`) | DT Fixed / Broken |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen Decision Tree** | `99.8649%` | `98.68%` | `0.9124` | `0.9868` | `0.943336` | `0.998701` | `483` (`0.1417%`) | `0.0951` | `4,062,379` | `34.0 / 540.0` | Baseline |
| **Frozen Random Forest** | `98.9037%` | `99.33%` | `0.7759` | `0.9933` | `0.805042` | `0.992976` | `4,207` (`1.2339%`) | `1.4999` | `257,607` | `33.9 / 556.2` | `159 / 3,873` |
| **Standalone HGBC (`g0.0`)** | `99.9229%` | `94.24%` | `0.9708` | `0.9424` | `0.955272` | `0.999215` | `198` (`0.0581%`) | `29.0416` | `13,304` | `242.0 / 575.4` | `301 / 77` |
| **Primary Cascade (`g0.5`)** | **`99.9117%`** | **`98.40%`** | `0.9342` | `0.9840` | **`0.955325`** | **`0.999148`** | **`298` (`0.0874%`)** | **`0.9010`** | **`428,821`** | `50.5 / 597.4` | **`187 / 6`** (`0` new FA) |

### 3.2 Per-Class Precision, Recall, and F1 (`Full Test`, `N = 386,379`)

| Class (`Support`) | Decision Tree (`P / R / F1`) | Random Forest (`P / R / F1`) | Standalone HGBC `g0.0` (`P / R / F1`) | **Primary Cascade `g0.5` (`P / R / F1`)** |
| :--- | :---: | :---: | :---: | :---: |
| **Normal** (`340,965`) | `0.9999 / 0.9986 / 0.9992` | `0.9999 / 0.9877 / 0.9938` | `0.9997 / 0.9994 / 0.9996` | `0.9999 / 0.9991 / 0.9995` |
| **Port Scan** (`23,840`) | `0.9929 / 0.9997 / 0.9963` | `0.9929 / 0.9998 / 0.9963` | `0.9932 / 0.9998 / 0.9965` | `0.9931 / 0.9998 / 0.9965` |
| **DDoS** (`19,204`) | `0.9989 / 0.9995 / 0.9992` | `0.9980 / 0.9994 / 0.9987` | `1.0000 / 0.9996 / 0.9998` | `0.9999 / 0.9995 / 0.9997` |
| **Brute Force** (`2,075`) | `0.9409 / 0.9971 / 0.9682` | `0.8126 / 0.9966 / 0.8952` | `1.0000 / 0.9981 / 0.9990` | **`0.9990 / 0.9961 / 0.9976`** |
| **Botnet** (`295`) | `0.6295 / 0.9390 / 0.7537` | `0.0761 / 0.9831 / 0.1412` | `0.8612 / 0.7153 / 0.7815` | **`0.6791 / 0.9254 / 0.7834`** |

### 3.3 Primary Cascade Confusion Matrix & Routing Telemetry (`Full Test`)

- **Confusion Matrix (`rows=True [Normal, Port Scan, DDoS, Brute Force, Botnet]`, `cols=Pred`):**
  - `DT`: `[[340482, 171, 21, 128, 163], [4, 23834, 0, 2, 0], [9, 0, 19195, 0, 0], [6, 0, 0, 2069, 0], [18, 0, 0, 0, 277]]`
  - `Standalone HGBC g0.0`: `[[340767, 164, 0, 0, 34], [4, 23836, 0, 0, 0], [8, 0, 19196, 0, 0], [4, 0, 0, 2071, 0], [84, 0, 0, 0, 211]]`
  - `Primary Cascade g0.5`: `[[340667, 165, 2, 2, 129], [4, 23836, 0, 0, 0], [9, 0, 19195, 0, 0], [8, 0, 0, 2067, 0], [22, 0, 0, 0, 273]]`
- **Cascade Routing (`max_prob < 1.0 - 1e-12`):** Total routed = **`16,352` (`4.23%`)**; Benign escalated = **`470` (`0.1378%`)**; DT errors captured = **`465 / 522`** (`57` uncaptured, incl. all pure-Normal-leaf false negatives); Stage-1 DT `predict_proba` = `0.0680 s`, Stage-2 routed HGBC = `0.7727 s`, end-to-end Cascade = **`0.9010 s`**.
- **Stage-2 Routing by True Class:** `Normal 0.14%` | `Port Scan 47.88%` | `DDoS 15.32%` | `Brute Force 66.46%` | `Botnet 49.15%`.
- **Stage-2 Routing by DT Predicted Class:** `Normal 0.00%` | `Port Scan 48.22%` | `DDoS 15.42%` | `Brute Force 68.58%` | `Botnet 67.50%`.

---

## 4. Non-Overlapping Test Subset Evaluation (`N = 297,293`)

### 4.1 Overall Metrics, False Alarms, Systems Telemetry & Transitions

| Model | Accuracy | Bal. Acc | Macro P | Macro R | **Macro F1** | Weighted F1 | Normal FA (`FPR %`) | Latency (s) | Throughput (`fps`) | Peak Py (`MB`) / RSS (`MB`) | DT Fixed / Broken |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen Decision Tree** | `99.8850%` | `97.72%` | `0.8879` | `0.9772` | `0.924070` | `0.998925` | `303` (`0.1097%`) | `0.0747` | `3,977,739` | `26.1 / 620.7` | Baseline |
| **Frozen Random Forest** | `99.3646%` | `98.90%` | `0.7888` | `0.9890` | `0.819578` | `0.995830` | `1,862` (`0.6738%`) | `1.1257` | `264,099` | `26.1 / 633.2` | `156 / 1,703` |
| **Standalone HGBC (`g0.0`)** | `99.9573%` | `91.86%` | `0.9642` | `0.9186` | `0.937987` | `0.999545` | `29` (`0.0105%`) | `21.0725` | `14,108` | `186.0 / 647.9` | `290 / 75` |
| **Primary Cascade (`g0.5`)** | **`99.9432%`** | **`97.48%`** | `0.9198` | `0.9748` | **`0.942085`** | **`0.999475`** | **`126` (`0.0456%`)** | **`0.2801`** | **`1,061,211`** | `38.8 / 662.7` | **`179 / 6`** (`0` new FA) |

### 4.2 Per-Class Precision, Recall, and F1 (`Non-Overlapping`, `N = 297,293`)

| Class (`Support`) | Decision Tree (`P / R / F1`) | Random Forest (`P / R / F1`) | Standalone HGBC `g0.0` (`P / R / F1`) | **Primary Cascade `g0.5` (`P / R / F1`)** |
| :--- | :---: | :---: | :---: | :---: |
| **Normal** (`276,327`) | `0.9999 / 0.9989 / 0.9994` | `0.9999 / 0.9933 / 0.9966` | `0.9996 / 0.9999 / 0.9998` | `0.9998 / 0.9995 / 0.9997` |
| **Port Scan** (`270`) | `0.9635 / 0.9778 / 0.9706` | `0.9636 / 0.9815 / 0.9725` | `0.9888 / 0.9852 / 0.9870` | **`0.9852 / 0.9852 / 0.9852`** |
| **DDoS** (`19,199`) | `0.9989 / 0.9995 / 0.9992` | `0.9980 / 0.9995 / 0.9987` | `1.0000 / 0.9996 / 0.9998` | `0.9999 / 0.9995 / 0.9997` |
| **Brute Force** (`1,286`) | `0.9097 / 0.9953 / 0.9506` | `0.8701 / 0.9946 / 0.9282` | `1.0000 / 0.9969 / 0.9984` | **`0.9984 / 0.9938 / 0.9961`** |
| **Botnet** (`211`) | `0.5676 / 0.9147 / 0.7005` | `0.1126 / 0.9763 / 0.2020` | `0.8323 / 0.6114 / 0.7049` | **`0.6156 / 0.8957 / 0.7297`** |

### 4.3 Non-Overlapping Confusion Matrices & Cascade Routing

- `DT`: `[[276024, 10, 21, 125, 147], [4, 264, 0, 2, 0], [9, 0, 19190, 0, 0], [6, 0, 0, 1280, 0], [18, 0, 0, 0, 193]]`
- `Standalone HGBC g0.0`: `[[276298, 3, 0, 0, 26], [4, 266, 0, 0, 0], [8, 0, 19191, 0, 0], [4, 0, 0, 1282, 0], [82, 0, 0, 0, 129]]`
- `Primary Cascade g0.5`: `[[276201, 4, 2, 2, 118], [4, 266, 0, 0, 0], [9, 0, 19190, 0, 0], [8, 0, 0, 1278, 0], [22, 0, 0, 0, 189]]`
- **Cascade Routing (`Non-Overlap`):** Routed = **`4,557` (`1.53%`)**; Benign escalated = **`294` (`0.1064%`)**; DT errors captured = **`291 / 342`** (`51` uncaptured); Stage-1 = `0.0550 s`, Stage-2 = `0.1785 s`, end-to-end = **`0.2801 s`** (`1.06M fps`).
- **Stage-2 Routing by True Class (`Non-Overlap`):** `Normal 0.11%` | `Port Scan 2.59%` | `DDoS 15.32%` | `Brute Force 96.35%` | `Botnet 35.55%`.

---

## 5. Paired Statistical Evaluation (Aligned Predictions & `B = 2,000` Stratified Bootstrap)

### 5.1 McNemar's Continuity-Corrected & Exact Binomial Tests

| Split (`N`) | Comparison (`A vs B`) | Both Correct (`n11`) | `A` Wins (`n10`) | `B` Wins (`n01`) | Net Wins | McNemar $\chi^2$ | Exact Binomial $p$ |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Full (`386,379`) | **Cascade (`g0.5`) vs DT** | `385,851` | **`187`** | `6` | **`+181`** | `167.88` | **`1.09e-47`** |
| Full (`386,379`) | Standalone HGBC (`g0.0`) vs DT | `385,780` | `301` | `77` | `+224` | `131.56` | `2.13e-32` |
| Full (`386,379`) | Cascade (`g0.5`) vs Standalone (`g0.0`) | `385,966` | `72` | `115` | `-43` | `9.43` | `0.00205` |
| Full (`386,379`) | **Cascade (`g0.5`) vs RF** | `382,122` | **`3,916`** | `21` | **`+3,895`** | `3,851.47` | **`0.0`** |
| Non-Ov (`297,293`) | **Cascade (`g0.5`) vs DT** | `296,945` | **`179`** | `6` | **`+173`** | `159.91` | **`2.16e-45`** |
| Non-Ov (`297,293`) | Standalone HGBC (`g0.0`) vs DT | `296,876` | `290` | `75` | `+215` | `125.47` | `6.00e-31` |
| Non-Ov (`297,293`) | Cascade (`g0.5`) vs Standalone (`g0.0`) | `297,054` | `70` | `112` | `-42` | `9.24` | `0.00228` |
| Non-Ov (`297,293`) | **Cascade (`g0.5`) vs RF** | `295,383` | **`1,741`** | `21` | **`+1,720`** | `1,677.05` | **`0.0`** |

### 5.2 Class-Stratified Paired Bootstrap (`B = 2,000` Replicates, Exact Stratum Support Preserved)

| Split | Comparison | $\Delta\text{Accuracy}$ (`95% CI`, $p$) | $\Delta\text{Macro F1}$ (`95% CI`, $p$) | $\Delta\text{Botnet F1}$ (`95% CI`, $p$) | $\Delta\text{Brute Force F1}$ (`95% CI`, $p$) | $\Delta\text{Normal FPR}$ (`95% CI`, $p$) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Full Test** | **Cascade (`g0.5`) $-$ DT** | `+0.0468 pp` `[+0.0396, +0.0541]` ($0.0$) | **`+1.1989 pp` `[+0.9084, +1.4782]` ($0.0$)** | **`+2.9616 pp` `[+1.6320, +4.3354]` ($0.0$)** | `+2.9407 pp` `[+2.4409, +3.4508]` ($0.0$) | `-0.0543 pp` `[-0.0622, -0.0463]` ($0.0$) |
| **Full Test** | Standalone (`g0.0`) $-$ DT | `+0.0580 pp` `[+0.0476, +0.0673]` ($0.0$) | `+1.1936 pp` `[+0.3253, +1.9984]` ($0.007$) | `+2.7740 pp` `[-1.4077, +6.7312]` (**`0.199` NS**) | `+3.0856 pp` `[+2.5579, +3.6177]` ($0.0$) | `-0.0836 pp` `[-0.0930, -0.0736]` ($0.0$) |
| **Full Test** | Cascade (`g0.5`) $-$ Standalone | `-0.0111 pp` `[-0.0179, -0.0047]` ($0.001$) | `+0.0053 pp` `[-0.7411, +0.7946]` (`0.973`) | `+0.1876 pp` `[-3.5363, +4.1513]` (`0.904`) | `-0.1448 pp` `[-0.2901, -0.0241]` ($0.036$) | `+0.0293 pp` `[+0.0232, +0.0358]` ($0.0$) |
| **Non-Ov** | **Cascade (`g0.5`) $-$ DT** | `+0.0582 pp` `[+0.0494, +0.0669]` ($0.0$) | **`+1.8015 pp` `[+1.3804, +2.2309]` ($0.0$)** | **`+2.9185 pp` `[+1.2057, +4.6507]` ($0.001$)** | `+4.5490 pp` `[+3.7635, +5.3625]` ($0.0$) | `-0.0641 pp` `[-0.0735, -0.0550]` ($0.0$) |
| **Non-Ov** | Standalone (`g0.0`) $-$ DT | `+0.0723 pp` `[+0.0602, +0.0844]` ($0.0$) | `+1.3917 pp` `[+0.1886, +2.4723]` ($0.031$) | `+0.4374 pp` `[-5.4544, +5.6415]` (**`0.844` NS**) | `+4.7830 pp` `[+3.9579, +5.6226]` ($0.0$) | `-0.0992 pp` `[-0.1111, -0.0872]` ($0.0$) |
| **Non-Ov** | Cascade (`g0.5`) $-$ RF | `+0.5786 pp` `[+0.5500, +0.6068]` ($0.0$) | `+12.2507 pp` `[+11.4843, +13.0173]` ($0.0$) | `+52.7769 pp` `[+49.2827, +56.1223]` ($0.0$) | `+6.7946 pp` `[+5.9009, +7.7285]` ($0.0$) | `-0.6282 pp` `[-0.6579, -0.5975]` ($0.0$) |

*(Critical Insight: While Standalone `g0.0` achieves slightly fewer Normal false alarms, its `Botnet` recall drops to `71.53%` Full / `61.14%` Non-Overlap, rendering its $\Delta\text{Botnet F1}$ vs DT statistically non-significant [$p = 0.199$ Full, $p = 0.844$ Non-Overlap]. Primary Cascade `g0.5` preserves `92.54%` / `89.57%` Botnet recall AND achieves statistically significant gains in both `Macro F1` and `Botnet F1` on both splits while running `32x–75x` faster than Standalone `g0.0`!)*

---

## 6. Pre-Registered Promotion Gate Evaluation

| Promotion Gate | Criterion (`PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md` Step 9) | Observed Primary Cascade (`g0.5`) | Result |
| :--- | :--- | :--- | :---: |
| **`G-FPR-Test`** | Full Test Normal FPR `<= 0.1800%` (`<= 613 / 340,965`) | **`0.0874%`** (`298 / 340,965`) | **PASS** |
| **`G-FPR-NonOv`** | Non-Overlap Test Normal FPR `<= 0.1500%` (`<= 414 / 276,327`) | **`0.0456%`** (`126 / 276,327`) | **PASS** |
| **`G1-Effect`** | Both Splits: `Macro F1 >= DT + 0.50 pp` OR `Botnet F1 >= DT + 2.00 pp`, other classes `>= -0.20 pp` | Full: `+1.20 pp` Macro, `+2.96 pp` Botnet; Non-Ov: `+1.80 pp` Macro, `+2.92 pp` Botnet; min other class delta `+0.017 pp` | **PASS** |
| **`G2-Stat`** | Both Splits: 95% CI of $\Delta\text{Macro F1}$ or $\Delta\text{Botnet F1}$ strictly `> 0` | Full Macro CI `[+0.91, +1.48] pp` & Botnet CI `[+1.63, +4.34] pp`; Non-Ov Macro CI `[+1.38, +2.23] pp` & Botnet CI `[+1.21, +4.65] pp` | **PASS** |
| **`G3-Route`** | Routed `<= 35%`, Benign esc `<= 5.0%`, Faster than Standalone, `>= 98%` Standalone Macro F1 gain | `4.23%` routed, `0.1378%` benign esc, `0.9010 s < 29.0416 s`, `100.4%` gain retention | **PASS** |
| **`G4-Compute`** | Size `<= 25 MB`, Full Test `386k` latency `<= 1.0 s` (`>= 386k fps`) | **`1.14 MB`**, **`0.9010 s`**, **`428,821 fps`** | **PASS** |

---

## 7. Methodological & Statistical Limitations

1. **Known-Attack Scope Only (No Zero-Day Guarantee):** This experiment evaluates the 5 modeled Dataset A classes only; held-out Dataset C novelty detection remains governed strictly by the active unsupervised Isolation Forest and earlier Stage 2/Dataset C benchmarks.
2. **Row-Wise Split & Temporal Session Entanglement:** Even after stripping the `89,086` exact 76D training feature twins (`N = 297,293`), CICIDS2017's random row-wise partitioning still shares Flow IDs/Source IPs across splits within the same capture week; cross-day or external (`CSE-CIC-IDS2018`) testing remains future work.
3. **Bootstrap Within Small Rare Strata:** `Botnet` (`295` Full / `211` Non-Overlap) and `Port Scan` Non-Overlap (`270`) carry wider discrete sampling uncertainty, though class-stratified paired CIs confirm $\Delta\text{Botnet F1} > 0$ cleanly on both splits.
4. **Follow-Up Explainability & Integration Deferred:** Clearing statistical promotion gates does **not** automatically alter production inference (`models/decision_tree.joblib` remains active). Any future promotion requires a dedicated SHAP parity & rule-integration check (`Phase 8B.2`) plus controlled dashboard/documentation updates.

---

## 8. Final Decision Verdict

**`CASCADE PROMOTION CRITERIA SATISFIED`**

All pre-registered statistical, false-positive, selective-routing, and runtime efficiency gates (`G-FPR-Test`, `G-FPR-NonOv`, `G1-Effect`, `G2-Stat`, `G3-Route`, `G4-Compute`) are satisfied on both Full Test (`N = 386,379`) and deterministic Non-Overlapping Test (`N = 297,293`). In strict compliance with preservation boundaries, **no production model has been promoted or replaced automatically**.
