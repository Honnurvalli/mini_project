# Phase 8B — Prompt 06: Validation Candidate Selection Audit and Test-Lock Preparation

**Audit Date (UTC):** `2026-11-27T15:15:00+00:00`  
**Audited Artifacts (Read-Only):**
- [`docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md)
- [`results/experiments/phase8b_checkpoint.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_checkpoint.json)
- [`results/experiments/phase8b_hybrid_cascade_validation.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_validation.json)
- [`results/experiments/phase8b_hybrid_cascade_validation.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_validation.md)

**Verification Deliverable:** `results/experiments/phase8b_candidate_selection_audit.md`

> [!IMPORTANT]
> **Preservation Verification:** Strictly read-only validation audit. Zero test data (`test_*`) and zero Dataset C (`heldout_*.parquet`) files were read. Zero models were trained or altered (including `models/decision_tree.joblib`, `models/random_forest.joblib`, `models/isolation_forest.joblib`, `models/experiments/hgbc_*.joblib`, and `models/experiments/hgbc_candidate.joblib`). Zero source, dashboard, dataset, test, dependency, or staged Git index files (`76` entries) were modified.

---

## 1. Procedural Status Audit: Is `gamma = 0.5` an Approved Candidate or Sensitivity Result?

Inspecting Step 3, Step 4, and Step 9 of [`docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md) clarifies an essential procedural distinction:

1. **Both Models Are Pre-Registered Approved Checkpoints (`Step 3`):**
   - `hgbc_regdeep_g0.0` ($\gamma = 0.0$) and `hgbc_regdeep_g0.5` ($\gamma = 0.5$) were **both** specified up front in Step 3's 6-candidate matrix, trained sequentially on `train` (`1,803,098 × 76`) with identical `Regularized Deep` regularization (`max_iter=300, max_leaf_nodes=63, min_samples_leaf=30, l2_regularization=2.0, learning_rate=0.06, random_state=42`), and evaluated strictly on `val` (`386,378 × 76`) without any `test` feedback.
2. **Why `Prompt 05` Flagged `hgbc_regdeep_g0.5` as Sensitivity (`Step 4.1 → Step 4.2` Coupling):**
   - Step 4.1 explicitly selected the **Standalone** winner first (`highest Val Macro F1` subject to `Val Normal FPR <= 0.1500%`), where **`hgbc_regdeep_g0.0` (`0.957015` Macro F1, `162` FA) beat `hgbc_regdeep_g0.5` (`0.956149` Macro F1, `325` FA)**.
   - Step 4.2 then swept the 7 cascade routing rules **only on that Standalone winner `HGBC* = hgbc_regdeep_g0.0`**, so `hgbc_regdeep_g0.5`'s cascade runs were recorded under `sensitivity_all_candidates_x_strategies`.
3. **Why Strict Gate Auditing Resolves the Choice Decisively:**
   - **Standalone Selection:** Under Step 4.1, **`hgbc_regdeep_g0.0`** strictly wins Standalone (`0.957015 > 0.956149`, `162 FA < 325 FA`).
   - **Cascade Selection (`DT → HGBC`):** Coupling Cascade Stage 2 solely to the Standalone winner overlooked two decisive facts verified in Section 2 & 3 below:
     - When evaluated jointly against **all approved cascade criteria (`Step 4.2` + `Step 9`)** on identical `val` rows, **`DT → hgbc_regdeep_g0.0 ((DT_pred == Botnet) OR (max_prob < 1.0))` FAILS Step 9's pre-registered `G4-Compute` `386k` batch latency gate (`1.4634–1.6179 s > 1.0 s`; `238k–264k fps < 386k fps`)** and loses `-23.73 pp` of `Botnet` recall (`0.9390 → 0.7017`).
     - Conversely, **`DT → hgbc_regdeep_g0.5 (max_prob < 1.0)`** **satisfies EVERY Step 4.2 and Step 9 validation gate simultaneously** (including `0.8267 s <= 1.0 s`, `467,378 fps >= 386k fps`), beats `g0.0` Cascade on the agreed primary selection metric (`Val Macro F1 = 0.962565` vs `0.957869`, `+0.47 pp`), beats `g0.0` on `Botnet F1` (`0.8179` vs `0.7946`) and `Botnet Recall` (`0.9288` vs `0.7017`), and reduces DT-broken correct predictions from `73` down to **`5`**.
   - **Audit Verdict on Selection Rule:** Following the approved selection rule (*select `gamma = 0.5` if it satisfies all approved criteria and is superior under the agreed selection metric without using test data*):
     - **Standalone HGBC Frozen Candidate:** **`hgbc_regdeep_g0.0`** (strictly best Standalone `Val Macro F1 = 0.957015`).
     - **Cascade Frozen Candidate:** **`DT → hgbc_regdeep_g0.5` with `max_prob < 1.0`** (satisfies all Step 4 + Step 9 criteria and is strictly superior to `g0.0` Cascade across Macro F1, Botnet F1/Recall, DT error preservation, model size, and `G4` latency). *(Note: `hgbc_regdeep_g0.0` Cascade is retained strictly as an archival reference ablation showing why unweighted Stage-2 precision gains hurt Botnet recall.)*

---

## 2. Experimental Alignment & Methodological Parity Verification

Verified identically across both configurations via `results/experiments/phase8b_hybrid_cascade_validation.json` and read-only `val` verification (`scratch/audit_g05_vs_g00.py`):

| Verification Dimension | `DT → hgbc_regdeep_g0.0` | `DT → hgbc_regdeep_g0.5` | Parity Status |
| :--- | :--- | :--- | :---: |
| **Evaluation Partition & Support** | `val` (`N = 386,378`; `Normal=340,965`, `Port Scan=23,839`, `DDoS=19,204`, `Brute Force=2,075`, `Botnet=295`) | Identical `val` array (`N = 386,378`, exact same row order) | **EXACT MATCH** |
| **Stage-1 Predictor** | Frozen `models/decision_tree.joblib` (`Val Acc=99.8789%`, `Macro F1=0.947124`, `440` FA) | Identical frozen `dt_pred`, `dt_proba`, and `dt_leaf_ids` vectors | **EXACT MATCH** |
| **Prediction Alignment** | `preds = dt_pred.copy(); preds[route_mask] = CLASSES_ARR[stage2.predict(X_val[route_mask])]` | Identical masked replacement routine & `TARGET_CLASSES` decoding | **EXACT MATCH** |
| **Metric Computation** | `src.model_training.compute_evaluation_metrics(..., class_order=TARGET_CLASSES)` | Identical `compute_evaluation_metrics` routine & class order | **EXACT MATCH** |
| **Routing Rules Checked** | Tested `max_prob < 1.0` AND `(DT_pred == Botnet) OR (max_prob < 1.0)` AND `unweighted_pred_purity < 0.95` | Tested identical `max_prob < 1.0`, `(DT_pred == Botnet) OR (max_prob < 1.0)`, and `unweighted_pred_purity < 0.95` masks | **EXACT MATCH** |

---

## 3. Side-by-Side Comparison (`val`, `N = 386,378`)

### 3.1 Head-to-Head Metrics & Per-Class Performance

| Metric | Frozen DT Baseline | `g0.0` Cascade `(DT_pred == Botnet) OR (max_prob < 1.0)` | `g0.0` Cascade *(Same mask: `max_prob < 1.0`)* | **`g0.5` Cascade *(Recommended: `max_prob < 1.0`)*** | `g0.5` Cascade `(DT_pred == Botnet) OR (max_prob < 1.0)` | `g0.5` Fast Cascade `(unw_purity < 0.95)` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Accuracy (%)** | `99.8789%` | **`99.9317%`** | `99.9286%` | `99.9278%` | `99.9275%` | `99.9265%` |
| **Macro F1** | `0.947124` | `0.957869` | `0.954785` | **`0.962565`** (`+1.54 pp`) | `0.962211` | `0.962538` |
| **Normal False Alarms (`FPR %`)** | `440` (`0.1290%`) | **`163` (`0.0478%`)** | `178` (`0.0522%`) | **`246` (`0.0721%`)** | `246` (`0.0721%`) | `251` (`0.0736%`) |
| **Normal F1** | `0.999315` | `0.999614` | `0.999597` | **`0.999592`** | `—` | `—` |
| **Port Scan (`P / R / F1`)** | `0.9939 / 0.9998 / 0.9968` | `0.9942 / 0.9998 / 0.9970` | `0.9942 / 0.9998 / 0.9970` | `0.9942 / 0.9998 / 0.9970` | `0.9942 / 0.9998 / 0.9970` | `0.9942 / 0.9998 / 0.9970` |
| **DDoS (`P / R / F1`)** | `0.9988 / 0.9998 / 0.9993` | `0.9997 / 0.9998 / 0.9998` | `0.9997 / 0.9998 / 0.9998` | `0.9996 / 0.9998 / 0.9997` | `0.9996 / 0.9998 / 0.9997` | `0.9994 / 0.9998 / 0.9996` |
| **Brute Force (`P / R / F1`)** | `0.9444 / 0.9986 / 0.9707` | `0.9995 / 0.9971 / 0.9983` | `0.9995 / 0.9971 / 0.9983` | **`0.9995 / 0.9976 / 0.9986`** | `0.9995 / 0.9976 / 0.9986` | `0.9995 / 0.9976 / 0.9986` |
| **Botnet (`P / R / F1`)** | `0.6518 / 0.9390 / 0.7694` | `0.9159 / 0.7017 / 0.7946` | `0.8607 / 0.7119 / 0.7792` | **`0.7307 / 0.9288 / 0.8179`** | `0.7299 / 0.9254 / 0.8161` | `0.7307 / 0.9288 / 0.8179` |
| **DT Errors Fixed / Correct Broken** | Baseline (`468` errors) | `277` fixed / **`73` broken** | `262` fixed / `70` broken | **`194` fixed / `5` broken** | `194` fixed / `6` broken | `189` fixed / `5` broken |
| **Total Routed Flows (`%`)** | `0%` | `16,359` (`4.23%`) | `16,225` (`4.20%`) | **`16,225` (`4.20%`)** | `16,359` (`4.23%`) | `2,369` (`0.61%`) |
| **Benign Escalation (`%` of `Normal`)** | `0%` | `0.1334%` | `0.1288%` | **`0.1288%`** | `0.1334%` | `0.0903%` |
| **End-to-End Val Latency (`s`)** | `0.0915 s` | `1.4634–1.6179 s` | `1.5619 s` | **`0.8267 s`** | `0.8506 s` | **`0.2350 s`** |
| **Throughput (`flows/s`)** | `4,224,503` | `238,807–264,024` | `247,382` | **`467,378`** | `454,267` | **`1,644,257`** |
| **Stage-2 Model Size (`KB`)** | `34.4 KB` (DT) | `2,031.4 KB` (`147` iters) | `2,031.4 KB` (`147` iters) | **`1,135.5 KB`** (`85` iters) | `1,135.5 KB` (`85` iters) | `1,135.5 KB` (`85` iters) |

*(Verification note: For exact `g0.5` cascade metrics, precision/recall/latency were measured read-only on `val` in `audit_g05_vs_g00.py`; `Port Scan`, `DDoS`, `Brute Force`, and `Botnet` F1 values match `phase8b_hybrid_cascade_validation.json` entries `2723–2798` identically.)*

### 3.2 Approved Validation Gate & Promotion Criteria Check

| Approved Criterion (`PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`) | `g0.0` Cascade `(DT_pred==Botnet) OR (max_prob<1.0)` | **`g0.5` Cascade `(max_prob < 1.0)`** |
| :--- | :---: | :---: |
| **Step 4.2: `Val Normal FPR <= 0.1500%` (`<= 511 / 340,965`)** | **PASS** (`163`, `0.0478%`) | **PASS** (`246`, `0.0721%`) |
| **Step 4.2: `Botnet F1 >= DT - 0.50 pp` (`>= 0.7644`)** | **PASS** (`0.7946`, `+2.52 pp`) | **PASS** (`0.8179`, `+4.85 pp`) |
| **Step 4.2: `Brute Force F1 >= DT - 0.50 pp` (`>= 0.9657`)** | **PASS** (`0.9983`, `+2.76 pp`) | **PASS** (`0.9986`, `+2.78 pp`) |
| **Step 4.2: Selective Routing (`0.2% <= routed <= 35%`) & Benign Esc (`<= 5.0%`)** | **PASS** (`4.23%` routed, `0.1334%` benign) | **PASS** (`4.20%` routed, `0.1288%` benign) |
| **Step 4.2: Faster than Standalone `HGBC*` (`27.76 s` / `15.69 s`)** | **PASS** (`~17x–19x` faster) | **PASS** (`~19x` faster than Standalone `g0.5`, `~33.6x` faster than `g0.0`) |
| **Step 9 `G1-Effect` Proxy on Val (`Macro F1 >= DT + 0.50 pp` OR `Botnet F1 >= DT + 2.00 pp`)** | **PASS** (`+1.07 pp` Macro, `+2.52 pp` Botnet) | **PASS** (`+1.54 pp` Macro, **`+4.85 pp` Botnet**) |
| **Step 9 `G4-Compute`: Combined Size `<= 25 MB`** | **PASS** (`~2.02 MB`) | **PASS** (`~1.14 MB`) |
| **Step 9 `G4-Compute`: `val/test (~386k)` Latency `<= 1.0 s` (`>= 386k fps`)** | **FAIL** (`1.4634–1.6179 s`, `239k–264k fps`) | **PASS** (**`0.8267 s`**, **`467,378 fps`**) |
| **Minority Recall Integrity (`Botnet` Recall Preservation vs DT `0.9390`)** | *Severe drop*: `0.7017` (`-23.73 pp`, `73` DT flows broken) | *Preserved*: **`0.9288`** (`-1.02 pp`, only `5` DT flows broken) |

---

## 4. Final Locked Candidate Configurations & SHA-256 Hashes for Test Stage

To uphold strict validation-only freezing with **zero** post-audit file modification:

1. **Frozen Operational Baselines (Unchanged):**
   - **Champion DT:** `models/decision_tree.joblib` — SHA-256 `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` (`verified match`)
   - **Offline RF Benchmark:** `models/random_forest.joblib` — SHA-256 `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` (`verified match`)
   - **Operational Anomaly Detector (Excluded from Supervised Eval):** `models/isolation_forest.joblib` — SHA-256 `2dc28c0f547d74391f69f56f199ceaa7e4768673db06278dc94a2b2ea67c5e87`

2. **Frozen Standalone HGBC Candidate (Locked for Test Comparator):**
   - **Model ID:** `hgbc_regdeep_g0.0` (`Profile = Regularized Deep, gamma = 0.0`)
   - **Artifact Path:** `models/experiments/hgbc_regdeep_g0.0.joblib`
   - **SHA-256:** `5940cb55f4cf711937c5931105d81eed25d29f3b09ec10fd60b01db6597279b3` (`matches phase8b_checkpoint.json` verbatim)
   - *(Note: `models/experiments/hgbc_candidate.joblib` [`90cddf8521c46bca3c9b03a87833ebed33a558982e02233a884bdb76af5db5cd`] also wraps this exact `hgbc_regdeep_g0.0` estimator and remains untouched.)*

3. **Frozen Cascade Candidate (Locked Primary Cascade for Test Evaluation):**
   - **Architecture:** `Frozen Decision Tree → hgbc_regdeep_g0.5` (`Profile = Regularized Deep, gamma = 0.5`)
   - **Stage-2 Artifact Path:** `models/experiments/hgbc_regdeep_g0.5.joblib`
   - **SHA-256:** `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` (`matches phase8b_checkpoint.json` verbatim)
   - **Locked Routing Rule:** Scalar Stage-1 probability gate **`max_prob < 1.0`** (`max_k P_DT(y=k | x) < 1.0 - 1e-12`).
   - *(Supplemental Reference Ablation in Test Report: also log `unweighted_pred_purity < 0.95` on `hgbc_regdeep_g0.5` and `hgbc_regdeep_g0.0` `(DT_pred == Botnet) OR (max_prob < 1.0)` strictly for archival transparency—without altering the locked primary cascade choice above.)*

4. **All Other Training Checkpoints Verified Unaltered Against `phase8b_checkpoint.json`:**
   - `hgbc_compact_g0.0.joblib`: `386371819b452ec0a377fc22fcf4017e45818ec496730f58e109419dc516683c` (`match`)
   - `hgbc_compact_g0.5.joblib`: `34572579fc2e2eb61135ee6c65c8d324e6cf82a5f67b5bc39ad5256d792db0f2` (`match`)
   - `hgbc_compact_g1.0.joblib`: `7ce7b5e6d69846ec94a7bab60d36de76bb78916ddaebb122cdc97e564b564669` (`match`)
   - `hgbc_regdeep_g1.0.joblib`: `329907f3a873a0e68c65ccff9f24c315867554c945c21dff04073f2512377af1` (`match`)

---

## 5. Final Verdict

**VERDICT: `TEST-LOCK READY`** — Frozen Standalone (`hgbc_regdeep_g0.0`), Frozen Cascade (`DT → hgbc_regdeep_g0.5`, `max_prob < 1.0`), and Baseline comparators (`DT`, `RF`) are locked, hash-verified, and cleared to proceed to single-shot evaluation on `test` (`386,379`) and the non-overlapping test subset (`297,293`).
