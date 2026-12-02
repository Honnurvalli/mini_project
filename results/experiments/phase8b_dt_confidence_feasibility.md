# Phase 8B — Prompt 04: Decision Tree Confidence Feasibility Diagnostic Report

**Execution Timestamp (UTC):** `2026-11-27T13:53:44+00:00`  
**Phase / Step:** Phase 8B — Step 1 Confidence Feasibility Diagnostic (Read-Only)  
**Frozen Model Audited:** `models/decision_tree.joblib` (SHA-256: `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5`, `scikit-learn 1.9.1`)  
**Machine-Readable Results:** [`results/experiments/phase8b_dt_confidence_feasibility.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_dt_confidence_feasibility.json)

> [!IMPORTANT]
> **Preservation Notice:** Strictly read-only diagnostic on `val` (`386,378 × 76`) and `train` leaf-count mapping (`1,803,098 × 76`). Zero models were trained, zero repository source/test/dashboard/dataset files were modified, and `test_*` plus Dataset C (`heldout_*.parquet`) remained completely unread.

---

## 1. Execution Provenance & Data Shapes

- **Executed Command:** `.venv\Scripts\python.exe ...\scratch\run_dt_feasibility.py` (using canonical `src.model_training.load_feature_array` and `compute_evaluation_metrics`).
- **Model Topology:** CART Decision Tree (`class_weight="balanced"`, `max_depth=20`, `997` total nodes, `499` leaves, classes `['Botnet', 'Brute Force', 'DDoS', 'Normal', 'Port Scan']`).
- **Partition Shapes:** `X_train` = `(1,803,098, 76)` `float32`; `X_val` = `(386,378, 76)` `float32`.
- **Verified Validation Baseline Parity:** Accuracy = `99.8789%`, Macro F1 = `0.947124`, Normal False Alarms = `440 / 340,965` (`0.1290%` FPR; breakdown: `148` Normal$\to$Botnet, `146` Normal$\to$Port Scan, `122` Normal$\to$Brute Force, `24` Normal$\to$DDoS), Total Misclassified = `468` (`440` Normal false alarms + `18` missed Botnet + `3` missed Brute Force + `3` missed DDoS + `4` missed Port Scan).

---

## 2. Confidence & Unweighted Leaf-Composition Distributions (`val`, `N = 386,378`)

Verified under `scikit-learn 1.9.1`: `dt.tree_.value[leaf_id, 0, :]` stores **normalized weighted leaf composition** summing to `1.0` (`max_abs_diff` vs `dt.predict_proba(X_val)` = **`0.0`**), while `dt.tree_.n_node_samples` stores exact **unweighted integer leaf sample counts** (matched `100%` against `train`-applied `np.bincount` totals across all `386,378` flows, range `5` to `473,385`, median `121,240`).

| Subgroup (`val`) | Support (`N`) | `< 1.0` (`max_prob`) | `< 0.999` (`max_prob`) | `< 0.99` (`max_prob`) | `< 0.95` (`max_prob`) | Mean / p50 / Min (`max_prob`) | Weighted-Majority Flip Count (`%`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Correctly Classified** | `385,910` | `15,809` (**`4.10%`**) | `3,465` (`0.90%`) | `41` (`0.01%`) | `25` (`0.01%`) | `0.99996 / 1.0000 / 0.7803` | `69` (`0.02%`) |
| **Misclassified (All Errors)** | `468` | `416` (**`88.89%`**) | `246` (`52.56%`) | `72` (`15.38%`) | `22` (`4.70%`) | `0.98906 / 0.9989 / 0.6413` | `143` (`30.56%`) |
| **Normal False Alarms** | `440` | `416` (**`94.55%`**) | `246` (`55.91%`) | `72` (`16.36%`) | `22` (`5.00%`) | `0.98836 / 0.9989 / 0.6413` | `143` (`32.50%`) |
| — *Normal $\to$ Botnet Subset* | `148` | `132` (**`89.19%`**) | `103` (`69.59%`) | `31` (`20.95%`) | `0` (`0.00%`) | `0.99494 / 0.9986 / 0.9824` | **`105` (`70.95%`)** |
| **Missed Botnet Attacks** | `18` | `0` (**`0.00%`**) | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00%`) | `1.00000 / 1.0000 / 1.0000` | `0` (`0.00%`) |
| **Missed Brute Force Attacks** | `3` | `0` (**`0.00%`**) | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00%`) | `1.00000 / 1.0000 / 1.0000` | `0` (`0.00%`) |

### Key Structural Observations
1. **Strong False-Alarm Separation at the High-Probability Tail (`0.99–1.0`):** Only `4.10%` of correct flows sit below `max_prob == 1.0`, whereas **`94.55%` (`416 / 440`) of all Normal false alarms** sit below `1.0` (`55.91%` below `0.999`).
2. **Balanced Weight Compression Artifact:** Because `class_weight="balanced"` applies ~`1,200:1` inverse-frequency weighting to Botnet, `max_prob` is compressed into `[0.9824, 1.0]` for all `148` Normal $\to$ Botnet errors (`0%` fall below `0.95`), making naive `< 0.95` probability thresholds blind. Recovering **unweighted training leaf counts** via `dt.apply(X_train)` reveals that **`70.95%` (`105 / 148`) of Normal $\to$ Botnet false alarms** fall in **weighted-majority flip leaves** where `Normal` actually formed the unweighted training majority!
3. **Top-2 Probability Margin (`p_(1) - p_(2)`):** Closely mirrors `max_prob`: `88.89%` (`416 / 468`) of errors and `4.10%` (`15,809 / 385,910`) of correct flows have `margin < 1.0`, with tighter thresholds (`< 0.95`, `< 0.80`) losing error recall identically to `max_prob`.
4. **False-Negative Ceiling (`0 / 28` Missed Attacks):** Every single missed attack flow (`18 / 18` Botnet, `3 / 3` Brute Force, `3 / 3` DDoS, `4 / 4` Port Scan) falls in a pure `Normal` leaf (`max_prob == 1.0`, `margin == 1.0`, `unweighted_pred_purity == 1.0`). Thus, cascade gating primarily repairs **precision / false-alarm errors**, not false negatives.

---

## 3. Routing Strategy & Per-Class Escalation Comparison (`val`)

| Candidate Routing Rule | Total Routed (`%`) | Errors Captured (`468`) | Normal FA Captured (`440`) | Benign Escalated (`340,965`) | Port Scan Routed (`%`) | DDoS Routed (`%`) | Brute Force Routed (`%`) | Botnet Routed (`%`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `max_prob < 0.95` *(Conventional cutoff — too strict)* | `47` (`0.01%`) | `22` (`4.7%`) | `22` (`5.0%`) | `0.013%` (`45`) | `0.00%` | `0.00%` | `0.05%` | `0.00%` |
| `max_prob < 0.999` | `3,711` (`0.96%`) | `246` (`52.6%`) | `246` (`55.9%`) | `0.079%` (`269`) | `13.35%` | `1.02%` | `0.48%` | `18.31%` |
| **`max_prob < 1.0`** (`< 0.999999999`) | **`16,225` (`4.20%`)** | **`416` (`88.9%`)** | **`416` (`94.5%`)** | **`0.129%` (`439`)** | `47.45%` | `15.21%` | `67.28%` | `53.90%` |
| **`unweighted_pred_purity < 0.99`** *(Train-recovered)* | **`6,662` (`1.72%`)** | **`389` (`83.1%`)** | **`389` (`88.4%`)** | **`0.121%` (`412`)** | `18.88%` | `1.02%` | `67.28%` | `53.90%` |
| `unweighted_pred_purity < 0.95` *(Train-recovered)* | `2,369` (`0.61%`) | `308` (`65.8%`) | `308` (`70.0%`) | `0.090%` (`308`) | `2.33%` | `0.04%` | `66.36%` | `41.02%` |
| `weighted_majority_flip` *(Unweighted maj != pred)* | `212` (`0.05%`) | `143` (`30.6%`) | `143` (`32.5%`) | `0.042%` (`143`) | `0.00%` | `0.01%` | `0.34%` | `20.68%` |
| `class_aware: DT_pred == Botnet` | `425` (`0.11%`) | `148` (`31.6%`) | `148` (`33.6%`) | `0.043%` (`148`) | `0.00%` | `0.00%` | `0.00%` | `93.90%` |
| **`(DT_pred == Botnet) OR (max_prob < 1.0)`** | **`16,359` (`4.23%`)** | **`432` (`92.3%`)** | **`432` (`98.2%`)** | **`0.133%` (`455`)** | `47.45%` | `15.21%` | `67.28%` | `93.90%` |

*(Across all viable candidates above, benign escalation stays `<= 0.134%`, far below the `5.0%` benign-escalation ceiling and `35%` total-routing cap. Missed Botnet/Brute Force capture in Stage 1 is `0 / 18` and `0 / 3` across all rules.)*

---

## 4. Limitations & Analytical Conclusions

1. **Conventional Probability Thresholds (`0.70–0.95`) Do Not Work Here:** Any threshold below `0.98` misses `100%` of DT's `148` Normal $\to$ Botnet false alarms due to `class_weight="balanced"` inflation. Gating must operate near `1.0` (`< 1.0`, `< 0.999`), on recovered unweighted training leaf purity (`< 0.99` / `< 0.95`), on `weighted_majority_flip`, or via `(DT_pred == Botnet) OR (max_prob < 1.0)`.
2. **Upper Bound on False-Negative Recovery:** Because all `28` missed attack flows (`18` Botnet, `3` Brute Force, `3` DDoS, `4` Port Scan) fall into `100%`-pure Normal leaves, cascade routing can only raise `Macro F1` / `Botnet F1` by **filtering DT's `440` Normal false alarms (`94.5%–98.2%` reachable)**. Comparing both **`Cascade`** and **`Standalone HGBC`** side by side in Step 4–6 will determine whether Standalone HGBC also recovers missed attacks or whether DT + Cascade is faster with comparable gains.
3. **High Attack Escalation on Impure Leaves (`max_prob < 1.0`):** Note that `max_prob < 1.0` routes `47.45%` of Port Scan and `67.28%` of Brute Force true positives, whereas `unweighted_pred_purity < 0.99` cuts total routed traffic by `2.4x` (`4.20% -> 1.72%`) and Port Scan routing (`47.45% -> 18.88%`) while keeping `88.4%` Normal FA recall. Both signals merit inclusion in Step 4 threshold selection.

---

## 5. Final Feasibility Outcome

**VERDICT: `CASCADE FEASIBLE`** — Proceed to approved Stage-2 candidate training (`HistGradientBoostingClassifier`, Step 3) and validation routing selection (Step 4), evaluating candidate thresholds near the impurity boundary (`max_prob < 1.0`, `max_prob < 0.999`, `unweighted_pred_purity < 0.99/0.95`, `DT_pred == Botnet`, and `(DT_pred == Botnet) OR (max_prob < 1.0)`) fairly against **Frozen DT**, **Frozen RF**, and **Standalone HGBC**.
