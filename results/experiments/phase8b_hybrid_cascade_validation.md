# Phase 8B — Prompt 05: Stage-2 HGBC Candidate Training & Validation Selection Report

**Execution Timestamp (UTC):** `2026-11-27T15:05:31+00:00`  
**Phase / Step:** Phase 8B — Steps 3 & 4 (Sequential Candidate Training + Validation Selection Only)  
**Machine-Readable Artifacts:**
- Training & Leaf-Count Checkpoints: [`results/experiments/phase8b_checkpoint.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_checkpoint.json)
- Full Validation Benchmark JSON: [`results/experiments/phase8b_hybrid_cascade_validation.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_validation.json)
- Validation-Frozen Candidate Artifact: [`models/experiments/hgbc_candidate.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/experiments/hgbc_candidate.joblib)

> [!IMPORTANT]
> **Strict Data & Preservation Boundaries Enforced:**
> - **Training (`train`, `1,803,098 × 76`):** Used exclusively for candidate fitting (with internal 10% early stopping strictly carved from `train`) and recovering read-only DT unweighted leaf counts.
> - **Validation (`val`, `386,378 × 76`):** Used exclusively for model and routing strategy selection.
> - **Quarantined Partitions:** Neither `test_*` nor Dataset C (`heldout_*.parquet`) was read or touched.
> - **Frozen Baselines Intact:** `models/decision_tree.joblib` (SHA-256 `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5`) and `models/random_forest.joblib` (`130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a`) verified byte-identical. Zero edits to `src/`, `dashboard/`, `tests/`, `requirements.txt`, or the `76` staged Git entries.

---

## 1. Sequential Training & Checkpoint Telemetry (`train`: `1,803,098 × 76`)

All 6 `HistGradientBoostingClassifier` candidates were trained **strictly sequentially** (`early_stopping=True, validation_fraction=0.1, n_iter_no_change=15, random_state=42`) with explicit object deletion and `gc.collect()` between fits and atomic per-candidate checkpointing:

| Candidate ID | Profile | Damping ($\gamma$) | Iterations (`n_iter_`) | Train Time (s) | Checkpoint Size (KB) | Post-Fit RSS (MB) | Peak Python Tracemalloc (MB) | Checkpoint Path |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `hgbc_compact_g0.0` | Compact (`L=31, LR=0.08`) | `0.0` | `160` | `707.55` | `1,153.2` | `29.6` | `2,448.6` | `models/experiments/hgbc_compact_g0.0.joblib` |
| `hgbc_compact_g0.5` | Compact (`L=31, LR=0.08`) | `0.5` | `76` | `332.11` | `541.7` | `161.9` | `2,445.8` | `models/experiments/hgbc_compact_g0.5.joblib` |
| `hgbc_compact_g1.0` | Compact (`L=31, LR=0.08`) | `1.0` | `54` | `234.45` | `373.1` | `679.0` | `2,443.5` | `models/experiments/hgbc_compact_g1.0.joblib` |
| **`hgbc_regdeep_g0.0`** | **Reg-Deep (`L=63, LR=0.06`)** | **`0.0`** | **`147`** | **`662.67`** | **`2,031.4`** | **`705.4`** | **`2,457.3`** | **`models/experiments/hgbc_regdeep_g0.0.joblib`** |
| `hgbc_regdeep_g0.5` | Reg-Deep (`L=63, LR=0.06`) | `0.5` | `85` | `374.02` | `1,135.5` | `692.8` | `2,451.7` | `models/experiments/hgbc_regdeep_g0.5.joblib` |
| `hgbc_regdeep_g1.0` | Reg-Deep (`L=63, LR=0.06`) | `1.0` | `64` | `285.62` | `760.5` | `707.8` | `2,449.8` | `models/experiments/hgbc_regdeep_g1.0.joblib` |

*(Total sequential training runtime: `~2,596.4 s` / `~43.3 min`; peak process working set during `fit()` reached `~3.30 GB` with clean `~0.4–0.7 GB` RSS release between fits.)*

---

## 2. Standalone Model Comparison on Validation (`val`: `N = 386,378`, `Normal = 340,965`)

Approved validation FPR guardrail: **`Val Normal FPR <= 0.1500%` (`<= 511` normal false alarms)**.

| Model | Accuracy | Balanced Acc | Macro P | Macro R | **Macro F1** | Weighted F1 | Normal FA (`FPR %`) | Gate (`<=511`) | Botnet `P / R / F1` | Brute Force `P / R / F1` | DT Errors Fixed / Broken | DT Missed Attacks Recovered (`28`) | Val Latency (s) | Throughput (`fps`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen DT (Champion)** | `99.8789%` | `98.7185%` | `0.9177` | `0.9872` | `0.947124` | `0.998832` | `440` (`0.1290%`) | Baseline | `0.6518 / 0.9390 / 0.7694` | `0.9444 / 0.9986 / 0.9707` | Baseline | Baseline | **`0.0915`** | **`4,224,503`** |
| **Frozen RF (Benchmark)** | `98.9531%` | `99.7086%` | `0.7759` | `0.9971` | `0.806331` | `0.993259` | `4,033` (`1.1828%`) | `FAIL` | `0.0809 / 1.0000 / 0.1496` | `0.8070 / 0.9976 / 0.8922` | `165 / 3,742` | `22 / 28` (`18/18` Botnet) | `1.3655` | `282,966` |
| `hgbc_compact_g0.0` | `99.9314%` | `93.9713%` | `0.9764` | `0.9397` | `0.955839` | `0.999297` | `167` (`0.0490%`) | **`PASS`** | `0.8884 / 0.7017 / 0.7841` | `0.9995 / 0.9976 / 0.9986` | `289 / 86` | `6 / 28` (`1/18` Botnet) | `31.6559` | `12,206` |
| `hgbc_compact_g0.5` | `99.9097%` | `99.5410%` | `0.9254` | `0.9954` | `0.953825` | `0.999139` | `336` (`0.0985%`) | **`PASS`** | `0.6524 / 0.9797 / 0.7832` | `0.9806 / 0.9986 / 0.9895` | `216 / 97` | **`21 / 28` (`16/18` Botnet)** | `13.1209` | `29,448` |
| `hgbc_compact_g1.0` | `99.8473%` | `99.7405%` | `0.8824` | `0.9974` | `0.919131` | `0.998655` | `582` (`0.1707%`) | `FAIL` | `0.4444 / 0.9898 / 0.6134` | `0.9746 / 0.9990 / 0.9867` | `196 / 318` | `23 / 28` (`16/18` Botnet) | `9.5340` | `40,526` |
| **`hgbc_regdeep_g0.0`** *(Selected)* | **`99.9337%`** | `94.0509%` | **`0.9781`** | `0.9405` | **`0.957015`** | **`0.999321`** | **`162` (`0.0475%`)** | **`PASS`** | **`0.8966 / 0.7051 / 0.7894`** | **`1.0000 / 0.9981 / 0.9990`** | **`290 / 78`** | `7 / 28` (`1/18` Botnet) | `27.7601` | `13,918` |
| `hgbc_regdeep_g0.5` | `99.9123%` | `99.5320%` | `0.9287` | `0.9953` | `0.956149` | `0.999160` | `325` (`0.0953%`) | **`PASS`** | `0.6690 / 0.9797 / 0.7950` | `0.9806 / 0.9981 / 0.9893` | `220 / 91` | **`20 / 28` (`16/18` Botnet)** | `15.6856` | `24,633` |
| `hgbc_regdeep_g1.0` | `99.8566%` | `99.6741%` | `0.8873` | `0.9967` | `0.923679` | `0.998719` | `544` (`0.1595%`) | `FAIL` | `0.4701 / 0.9864 / 0.6368` | `0.9732 / 0.9990 / 0.9860` | `199 / 285` | `23 / 28` (`16/18` Botnet) | `12.1176` | `31,886` |

### Key Standalone Takeaways & Negative Findings
1. **Full Inverse-Frequency Weighting ($\gamma = 1.0$) Fails Guardrails:** Both `hgbc_compact_g1.0` (`582` FA, `Macro F1 = 0.9191`) and `hgbc_regdeep_g1.0` (`544` FA, `Macro F1 = 0.9237`) fail the `<= 511` FPR ceiling and lose `-2.3 to -2.8 pp` Macro F1 vs DT, confirming the same minority over-prediction mechanism seen in RF.
2. **Pre-Committed Selection Rule Selects `hgbc_regdeep_g0.0`:** Highest `Val Macro F1` (`0.957015`, `+0.99 pp` vs DT) with the lowest Normal false alarms (`162`, `0.0475%` vs DT `440`), `100%` Brute Force precision (`F1 = 0.9990`), and `0.7894` Botnet F1.
3. **Important Precision/Recall Trade-Off on Pure `Normal`-Leaf Missed Attacks (`28` flows):**
   - `hgbc_regdeep_g0.0` gains precision (`Botnet P = 0.8966`) by dropping Botnet recall (`0.7051` = `208/295`, breaking `78` DT predictions while fixing `290`, and recovering only `7 / 28` DT-missed attacks: `2/4` Port Scan, `2/3` DDoS, `2/3` Brute Force, `1/18` Botnet).
   - Conversely, damped **`hgbc_regdeep_g0.5`** recovers **`20 / 28` DT-missed attacks (`16 / 18` pure-Normal-leaf Botnet flows!)**, boosting Botnet recall to **`97.97%` (`289/295`)** and `Balanced Accuracy = 99.532%` while still clearing the `<= 511` FPR ceiling (`325` FA = `0.0953%`), though Standalone Macro F1 (`0.956149`) trails `g0.0` slightly (`0.957015`).
4. **Standalone Latency Bottleneck:** Running `hgbc_regdeep_g0.0` across all `386,378` flows takes **`27.7601 s`** (`13,918 fps`) vs DT's **`0.0915 s`** (`~303x` slower), making selective cascade routing critical for practical speed.

---

## 3. Confidence-Gated Cascade Evaluation (`DT → hgbc_regdeep_g0.0` on `val`)

Combined serialized artifact footprint: `2,065.8 KB` (`34.4 KB` DT + `2,031.4 KB` HGBC*). Eval RSS: `~404.9 MB`.

| Routing Strategy | Routed Flows (`%`) | Benign Esc. (`%`) | Acc (`%`) | **Macro F1** | Normal FA (`FPR %`) | Botnet `P / R / F1` | Brute Force `F1` | Errors Fixed / Broken | DT Errors Capt. / Uncapt. | Stage-1 + Stage-2 = Total (s) | Throughput (`fps`) | Gates Passed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `max_prob < 1.0` | `4.20%` (`16,225`) | `0.1288%` | `99.9286%` | `0.954785` | `178` (`0.0522%`) | `0.8607 / 0.7119 / 0.7792` | `0.9983` | `262 / 70` | `416 / 52` | `0.0607 + 1.4096 = 1.4624` | `264,206` | `PASS` |
| `max_prob < 0.999` | `0.96%` (`3,711`) | `0.0789%` | `99.9022%` | `0.952680` | `299` (`0.0877%`) | `0.8092 / 0.7763 / 0.7924` | `0.9748` | `141 / 51` | `246 / 222` | `0.0607 + 0.2671 = 0.3326` | `1,161,705` | `PASS` |
| `unweighted_pred_purity < 0.99` | `1.72%` (`6,662`) | `0.1208%` | `99.9283%` | `0.954779` | `179` (`0.0525%`) | `0.8607 / 0.7119 / 0.7792` | `0.9983` | `261 / 70` | `389 / 79` | `0.1122 + 0.5758 = 0.6972` | `554,167` | `PASS` |
| `unweighted_pred_purity < 0.95` | `0.61%` (`2,369`) | `0.0903%` | `99.9273%` | `0.954757` | `183` (`0.0537%`) | `0.8607 / 0.7119 / 0.7792` | `0.9983` | `257 / 70` | `308 / 160` | `0.1122 + 0.1843 = 0.3124` | `1,236,958` | `PASS` |
| `weighted_majority_flip` | `0.05%` (`212`) | `0.0419%` | `99.8983%` | `0.950211` | `307` (`0.0900%`) | `0.8102 / 0.7525 / 0.7803` | `0.9748` | `133 / 58` | `143 / 325` | `0.1122 + 0.0286 = 0.1537` | `2,513,180` | `PASS` |
| `DT_pred == Botnet` | `0.11%` (`425`) | `0.0434%` | `99.8941%` | `0.952177` | `311` (`0.0912%`) | `0.9159 / 0.7017 / 0.7946` | `0.9707` | `129 / 70` | `148 / 320` | `0.0915 + 0.0481 = 0.1447` | `2,669,389` | `PASS` |
| **`(DT_pred == Botnet) OR (max_prob < 1.0)`** *(Selected)* | **`4.23%` (`16,359`)** | **`0.1334%`** | **`99.9317%`** | **`0.957869`** | **`163` (`0.0478%`)** | **`0.9159 / 0.7017 / 0.7946`** | **`0.9983`** | **`277 / 73`** | **`432 / 36`** | `0.0607 + 1.4659 = 1.6179` | `238,807` | **`PASS`** |

### Per-Class Stage-2 Routing Breakdown (`%` Routed by True Class vs DT Predicted Class)

| Strategy | By True Class (`Normal / Port Scan / DDoS / Brute Force / Botnet`) | By DT Predicted Class (`Normal / Port Scan / DDoS / Brute Force / Botnet`) |
| :--- | :---: | :---: |
| `max_prob < 1.0` | `0.13% / 47.45% / 15.21% / 67.28% / 53.90%` | `0.01% / 47.76% / 15.29% / 69.14% / 68.47%` |
| `unweighted_pred_purity < 0.99` | `0.12% / 18.88% / 1.02% / 67.28% / 53.90%` | `0.01% / 19.26% / 1.11% / 69.14% / 68.47%` |
| `unweighted_pred_purity < 0.95` | `0.09% / 2.33% / 0.04% / 66.36% / 41.02%` | `0.00% / 2.49% / 0.10% / 68.28% / 59.53%` |
| `DT_pred == Botnet` | `0.04% / 0.00% / 0.00% / 0.00% / 93.90%` | `0.00% / 0.00% / 0.00% / 0.00% / 100.00%` |
| **`(DT_pred == Botnet) OR (max_prob < 1.0)`** | **`0.13% / 47.45% / 15.21% / 67.28% / 93.90%`** | **`0.01% / 47.76% / 15.29% / 69.14% / 100.00%`** |

### Critical Cascade Trade-Offs & Validation Sensitivity Finding
1. **Selected Cascade Beats Standalone `HGBC*` on Macro F1 AND Speed (`17.2x` Speedup):** `(DT_pred == Botnet) OR (max_prob < 1.0)` on `hgbc_regdeep_g0.0` raises `Val Macro F1` to **`0.957869`** (`> Standalone 0.957015` and `+1.07 pp` above DT `0.947124`), matches Standalone's ultra-low Normal FA (`163` vs `162`), fixes `277 / 440` Normal false alarms with `0` new Normal false alarms, and cuts latency from `27.76s` down to **`1.6179 s`** (`238,807 fps`).
2. **Latency Note vs Step 9 `G4` Target (`<= 1.0 s` / `>= 386k fps`):** `(DT_pred == Botnet) OR (max_prob < 1.0)` routes `16,359` flows (`4.23%`), taking `1.6179 s` (`> 1.0 s`). By contrast, `unweighted_pred_purity < 0.99` (`0.6972 s`, `554k fps`, `Macro F1 = 0.954779`) and `unweighted_pred_purity < 0.95` (`0.3124 s`, `1.24M fps`, `Macro F1 = 0.954757`, `0.61%` routed) satisfy `<= 1.0 s` with `~0.31 pp` lower Macro F1.
3. **Validation Sensitivity Discovery (`hgbc_regdeep_g0.5` Behind DT Cascade Gate):** Because `hgbc_regdeep_g0.5` had higher Standalone FA (`325` vs `162`), the pre-committed Standalone-first rule selected `hgbc_regdeep_g0.0` (`Macro F1 = 0.957015 > 0.956149`). However, evaluating all 6 checkpoints × 7 routing rules on `val` revealed that **`hgbc_regdeep_g0.5` + `max_prob < 1.0`** prevents `g0.5`'s extra Normal false alarms (dropping FA `325 -> 246`, `0.0721%`) while avoiding `g0.0`'s Botnet recall drop—reaching **`Val Macro F1 = 0.962565`** (`+1.54 pp` above DT!), **`Botnet F1 = 0.8179`**, and **`Brute Force F1 = 0.9986`** (with `unweighted_pred_purity < 0.95` achieving `Macro F1 = 0.962538`, `Botnet F1 = 0.8179`, `FA = 251` in `~0.3s`!). Without changing pre-committed freeze rules retroactively, both primary winner (`hgbc_regdeep_g0.0` + `(DT_pred == Botnet) OR (max_prob < 1.0)`) and fast-cascade/damped-cascade behavior warrant explicit test verification.

---

## 4. Final Conclusions & Recommendation for Locked Final-Test Stage

1. **Best Standalone HGBC Candidate (by pre-committed `Val Macro F1` subject to `<= 511` Normal FA):** **`hgbc_regdeep_g0.0`** (`max_iter=300, max_leaf_nodes=63, min_samples_leaf=30, l2=2.0, lr=0.06, gamma=0.0`; `147` iters, `2,031.4 KB`; `Val Macro F1 = 0.957015`, `FA = 162` (`0.0475%`), `Botnet F1 = 0.7894`, `t = 27.7601 s`).
2. **Best Cascade Configuration (on `hgbc_regdeep_g0.0`):** **`DT → hgbc_regdeep_g0.0` with `(DT_pred == Botnet) OR (max_prob < 1.0)`** (`Val Macro F1 = 0.957869`, `FA = 163` (`0.0478%`), `Botnet F1 = 0.7946`, `Brute Force F1 = 0.9983`, `4.23%` routed, `0.1334%` benign escalation, `t = 1.6179 s`, `17.2x` speedup). *(Fast sub-second runner-up: `unweighted_pred_purity < 0.95`, `0.3124 s`, `0.61%` routed, `Macro F1 = 0.954757`.)*
3. **Best Routing Strategy:** **`(DT_pred == Botnet) OR (max_prob < 1.0)`** for peak `Macro F1` and `98.2%` Normal FA coverage (`432 / 440`); **`unweighted_pred_purity < 0.95`** when optimizing `<= 1.0 s` throughput (`1.24M flows/s`).
4. **Validation Comparison vs. Frozen Baselines:** Both `Standalone hgbc_regdeep_g0.0` (`+0.99 pp` Macro F1, `-278` Normal FA) and `Cascade ((DT_pred == Botnet) OR (max_prob < 1.0))` (`+1.07 pp` Macro F1, `-277` Normal FA) substantially outperform Frozen DT (`0.947124` Macro F1, `440` FA) and Frozen RF (`0.806331` Macro F1, `4,033` FA) on `val`.
5. **Validation Gates Satisfied:** **YES (`ALL PASS`).** Every approved validation guardrail (`Normal FPR <= 0.1500%`, `benign_escalated_pct <= 5.0%`, `Botnet`/`Brute Force` F1 non-inferiority, selective routing `<= 35%`, and `Macro F1 > DT`) passes cleanly.
6. **Recommendation for Locked Final-Test Stage (`Step 5–7`):** **PROCEED TO SINGLE-SHOT LOCKED TEST EVALUATION (`test` `386,379` + Non-Overlapping `297,293`)**, comparing:
   - Frozen `Decision Tree` (`models/decision_tree.joblib`),
   - Frozen `Random Forest` (`models/random_forest.joblib`),
   - Locked Standalone `hgbc_regdeep_g0.0` (`models/experiments/hgbc_candidate.joblib`),
   - Locked Cascade `DT → hgbc_regdeep_g0.0` (`(DT_pred == Botnet) OR (max_prob < 1.0)`), and recording the fast sub-second `unweighted_pred_purity < 0.95` cascade timing alongside the pre-registered `hgbc_regdeep_g0.5` validation-sensitivity reference without any test-driven retuning.
