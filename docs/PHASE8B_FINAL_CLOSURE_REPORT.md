# Phase 8B — Prompt 08: Final Experimental Audit, Guide-Requirement Reconciliation & Closure Report

**Closure Timestamp (UTC):** `2026-11-27T15:40:00+00:00`  
**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Machine-Readable Closure Summary:** [`results/experiments/phase8b_final_closure.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_final_closure.json)

> [!IMPORTANT]
> **Preservation & Operational Boundary Notice:** Conducted strictly read-only over completed Phase 8B artifacts. Frozen operational models (`models/decision_tree.joblib`, `models/isolation_forest.joblib`), source code (`src/`, `dashboard/`), datasets (`dataset/processed/`), tests (`tests/`), `requirements.txt`, and all `76` staged Git index entries remain untouched. **No production model was replaced**; promotion of `DT → hgbc_regdeep_g0.5` is recorded strictly as an empirically qualified experimental recommendation requiring separate authorization.

---

## 1. Phase 8B Experimental Completion & Consistency Audit

Every approved step in [`docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/PHASE8B_PROMPT02_REFINED_EXPERIMENT_PLAN.md) was executed in order and reconciled identically across paired `.md` and `.json` artifacts:

| Stage / Step | Scope & Data Partition | Deliverable Pair | Consistency Audit |
| :--- | :--- | :--- | :---: |
| **Step 1: Confidence Feasibility** | Read-only DT (`models/decision_tree.joblib`) probability/margin/leaf audit on `val` (`386,378 × 76`) + `train` leaf counts (`1,803,098 × 76`). Proved `94.55%` (`416/440`) of Normal FA have `max_prob < 1.0`, returning `CASCADE FEASIBLE`. | [`phase8b_dt_confidence_feasibility.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_dt_confidence_feasibility.md) / `.json` | **PASS (Exact Match)** |
| **Step 2–4: Sequential Training & Validation Selection** | Sequential training of 6 `HistGradientBoostingClassifier` candidates on `train` only + evaluation vs DT/RF and across 7 cascade rules on `val` only. Zero test/Dataset C access. | [`phase8b_checkpoint.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_checkpoint.json), [`phase8b_hybrid_cascade_validation.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_validation.md) / `.json` | **PASS (Exact Match)** |
| **Step 4B: Candidate Selection Audit** | Verified procedural parity & resolved `g0.0` Standalone (`0.957015` Macro F1) vs `g0.5` Primary Cascade (`max_prob < 1.0 - 1e-12`, `0.962565` Val Macro F1, `0.8267 s <= 1.0 s`, `Botnet F1 = 0.8179`). Locked SHA-256 hashes pre-test (`TEST-LOCK READY`). | [`phase8b_candidate_selection_audit.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_candidate_selection_audit.md) | **PASS (Exact Match)** |
| **Step 5–7: Locked Final Test & Promotion Gates** | Single-shot evaluation of DT, RF, Standalone `g0.0`, and Primary Cascade `g0.5` on Full Test (`386,379`) and deterministic `<f8` SHA-256 Non-Overlapping Test (`297,293`), McNemar + `2,000` stratified bootstraps, and all 6 gates. | [`phase8b_hybrid_cascade_test.md`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_test.md) / `.json` | **PASS** *(p-value bound refined below)* |

---

## 2. Final Cascade Decision, Locked Models & Statistical Summary

### 2.1 Locked Model Manifest & SHA-256 Hashes

- **Frozen Champion Baseline (`Active Production`):** CART Decision Tree (`models/decision_tree.joblib`) — `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` (`34.4 KB`).
- **Frozen Benchmark (`Offline Comparison`):** Random Forest (`models/random_forest.joblib`) — `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` (`775.7 KB`).
- **Best Standalone HGBC:** `hgbc_regdeep_g0.0` (`models/experiments/hgbc_regdeep_g0.0.joblib`, $\gamma=0.0, L=63, l_2=2.0, lr=0.06$, `147` iters) — `5940cb55f4cf711937c5931105d81eed25d29f3b09ec10fd60b01db6597279b3` (`2,031.4 KB`).
- **Selected Primary Cascade (`Experimental Promotion-Qualified`):** **`Frozen DT → hgbc_regdeep_g0.5`** (`models/experiments/hgbc_regdeep_g0.5.joblib`, $\gamma=0.5, L=63, l_2=2.0, lr=0.06$, `85` iters) — `d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8` (`1,169.9 KB` combined = `1.14 MB`) under exact routing rule **`max_prob < 1.0 - 1e-12`**.

### 2.2 Reconciled Full Test (`N = 386,379`) & Non-Overlapping Test (`N = 297,293`) Performance

| Comparator | Split | Accuracy | Macro F1 | Weighted F1 | Normal FA (`FPR %`) | Botnet F1 (`P / R`) | Brute Force F1 | Routed (`%`) | Latency (`s`) / Speed |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen DT** | Full (`386,379`) | `99.8649%` | `0.943336` | `0.998701` | `483` (`0.1417%`) | `0.7537` (`0.6295 / 0.9390`) | `0.9682` | `0%` | `0.0951` / `4.06M fps` |
| **Frozen RF** | Full (`386,379`) | `98.9037%` | `0.805042` | `0.992976` | `4,207` (`1.2339%`) | `0.1412` (`0.0761 / 0.9831`) | `0.8952` | `0%` | `1.4999` / `258k fps` |
| **Standalone `g0.0`** | Full (`386,379`) | `99.9229%` | `0.955272` | `0.999215` | `198` (`0.0581%`) | `0.7815` (`0.8612 / 0.7153`) | `0.9990` | `100%` | `29.0416` / `13.3k fps` |
| **Primary Cascade `g0.5`** | Full (`386,379`) | **`99.9117%`** | **`0.955325`** | **`0.999148`** | **`298` (`0.0874%`)** | **`0.7834` (`0.6791 / 0.9254`)** | **`0.9976`** | **`4.23%`** | **`0.9010` / `429k fps`** |
| **Frozen DT** | Non-Ov (`297,293`) | `99.8850%` | `0.924070` | `0.998925` | `303` (`0.1097%`) | `0.7005` (`0.5676 / 0.9147`) | `0.9506` | `0%` | `0.0747` / `3.98M fps` |
| **Frozen RF** | Non-Ov (`297,293`) | `99.3646%` | `0.819578` | `0.995830` | `1,862` (`0.6738%`) | `0.2020` (`0.1126 / 0.9763`) | `0.9282` | `0%` | `1.1257` / `264k fps` |
| **Standalone `g0.0`** | Non-Ov (`297,293`) | `99.9573%` | `0.937987` | `0.999545` | `29` (`0.0105%`) | `0.7049` (`0.8323 / 0.6114`) | `0.9984` | `100%` | `21.0725` / `14.1k fps` |
| **Primary Cascade `g0.5`** | Non-Ov (`297,293`) | **`99.9432%`** | **`0.942085`** | **`0.999475`** | **`126` (`0.0456%`)** | **`0.7297` (`0.6156 / 0.8957`)** | **`0.9961`** | **`1.53%`** | **`0.2801` / `1.06M fps`** |

### 2.3 Promotion Gates Summary (`Primary Cascade g0.5`)

- **`G-FPR-Test` (`<= 0.1800% / <= 613`):** **PASS** (`0.0874%`, `298` FA)
- **`G-FPR-NonOv` (`<= 0.1500% / <= 414`):** **PASS** (`0.0456%`, `126` FA)
- **`G1-Effect`:** **PASS** (`+1.20 pp` Macro F1 & `+2.96 pp` Botnet F1 Full; `+1.80 pp` Macro F1 & `+2.92 pp` Botnet F1 Non-Ov; zero class regression)
- **`G2-Stat` (`95% CI > 0` both splits):** **PASS** (`Macro F1 CI` & `Botnet F1 CI` strictly positive on both splits)
- **`G3-Route`:** **PASS** (`4.23%` routed, `0.1378%` benign escalation, `100.4%` Standalone Macro F1 gain retention, `32.2x` speedup)
- **`G4-Compute` (`<= 25 MB`, `<= 1.0 s` / `>= 386k fps`):** **PASS** (`1.14 MB`, `0.9010 s`, `428,821 fps`)

**Cascade Experimental Qualification:** **QUALIFIES FOR PROMOTION** (`CASCADE PROMOTION CRITERIA SATISFIED`). Operational replacement of [`models/decision_tree.joblib`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/decision_tree.joblib) remains intentionally deferred pending separate SHAP/UI integration approval.

---

## 3. Statistical Reporting Audit & Bounded p-Value Reconciliation

Review of [`results/experiments/phase8b_hybrid_cascade_test.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/phase8b_hybrid_cascade_test.json) confirmed exact preservation of class counts per stratum (`Full`: `340,965 / 23,840 / 19,204 / 2,075 / 295`; `Non-Overlap`: `276,327 / 270 / 19,199 / 1,286 / 211`), identical row alignment (`n_total = 386,379` / `297,293`), consistent CIs/effect sizes, and **one statistical notation refinement**:

- **Audit Correction Applied:** In the raw JSON, empirical Monte Carlo p-values from `B = 2,000` class-stratified paired bootstrap replicates printed `0.0` whenever `0 / 2,000` draws crossed zero, and McNemar's exact binomial p-values on `Cascade vs RF` printed `0.0` due to IEEE `float64` underflow (`< 10^-308` at $\chi^2 = 3,851.47$ / $1,677.05$).
- **Corrected Closure Reporting:** With `B = 2,000` finite resamples, zero observed sign crossings give finite-sample tail resolution `1 / 2000 = 0.0005` (`(0+1)/(2000+1) = 0.0004998` continuity-corrected one-sided bound) and are formally reported below as **`p < 0.0005`** (`p < 1e-300` for McNemar float64 underflows), never as literal `p = 0.0`:

| Comparison (`Primary Cascade g0.5` vs `Baseline`) | Split | McNemar (`n10 vs n01`, $\chi^2$, Binomial $p$) | $\Delta\text{Macro F1}$ (`95% CI`, Bound $p$) | $\Delta\text{Botnet F1}$ (`95% CI`, Exact/Bound $p$) | $\Delta\text{Normal FPR}$ (`95% CI`, Bound $p$) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Cascade vs DT** | Full (`386k`) | `187 vs 6`, $\chi^2=167.88$, `p = 1.09e-47` | `+1.1989 pp` `[+0.9084, +1.4782]`, **`p < 0.0005`** | `+2.9616 pp` `[+1.6320, +4.3354]`, **`p < 0.0005`** | `-0.0543 pp` `[-0.0622, -0.0463]`, **`p < 0.0005`** |
| **Cascade vs DT** | Non-Ov (`297k`) | `179 vs 6`, $\chi^2=159.91$, `p = 2.16e-45` | `+1.8015 pp` `[+1.3804, +2.2309]`, **`p < 0.0005`** | `+2.9185 pp` `[+1.2057, +4.6507]`, `p = 0.001` | `-0.0641 pp` `[-0.0735, -0.0550]`, **`p < 0.0005`** |
| **Cascade vs RF** | Full (`386k`) | `3,916 vs 21`, $\chi^2=3,851.47$, **`p < 1e-300`** | `+15.0283 pp` `[+14.4602, +15.6015]`, **`p < 0.0005`** | `+64.2135 pp` `[+61.5392, +67.0264]`, **`p < 0.0005`** | `-1.1465 pp` `[-1.1819, -1.1116]`, **`p < 0.0005`** |
| **Cascade vs RF** | Non-Ov (`297k`) | `1,741 vs 21`, $\chi^2=1,677.05$, **`p < 1e-300`** | `+12.2507 pp` `[+11.4843, +13.0173]`, **`p < 0.0005`** | `+52.7769 pp` `[+49.2827, +56.1223]`, **`p < 0.0005`** | `-0.6282 pp` `[-0.6579, -0.5975]`, **`p < 0.0005`** |

---

## 4. Guide & User Requirements Reconciliation Table

| Source & Requirement | Classification | Verified Evidence | Documented Scope Limits / Remaining Gaps |
| :--- | :---: | :--- | :--- |
| **Guide #1:** Explore hybrid algorithms for attack detection | **COMPLETED** | Risk fusion (`compute_flow_risk`) active; Phase 8B benchmarked 6 HGBC candidates + verified `DT → hgbc_regdeep_g0.5` (`max_prob < 1.0 - 1e-12`) clearing all 6 gates (`+1.20 / +1.80 pp` Macro F1). | Remains offline-qualified (`models/decision_tree.joblib` retained live pending separate promotion/SHAP authorization). |
| **Guide #2:** Improve Isolation Forest detection performance | **COMPLETED** | Stage 2 optimization funnel (`T0–T2, F0–F1, S0–S3, H0–H11`) delivered Candidate H9 (`55.49%` vs Baseline `22.98%` Dataset C recall at `1.0%` Val FPR; `0.9678%` Test FPR; `2.44x` latency). | Candidate H9 kept as offline comparative benchmark on Page 6; Baseline IF remains live (`149k fps`). |
| **Guide #3:** Work on unknown attack identification | **PARTIALLY COMPLETED** | Held-out Dataset C (`254,888` flows, 9 unseen families) audited under both Baseline IF & H9; `Anomaly-Only (Unrecognized)` triage surfaced across dashboard. | Unknown attacks are **not** solved generally: H9 gains are `99.73%` `DoS Hulk`; non-Hulk recall is `10.61%`; Web SQLi/Brute Force remain `0.00%` (`1.0%` FPR). |
| **Guide #4:** Improve preloaded samples to include unknown attacks | **PARTIALLY COMPLETED** | `dashboard/sample_flows.csv` (`50 × 84`) spans all 5 Dataset A classes + 10 Dataset C flows (`DoS Hulk`, `Heartbleed`, `DoS slowloris`, `Infiltration`); `sample_76features_only.csv` (`20 × 76`) tests headless mode. | `sample_flows.csv` omits `DoS GoldenEye`, `DoS Slowhttptest`, and `Web Attack` rows; no 1-click UI preset button for `sample_76features_only.csv`. |
| **Guide #5:** Verify external CSV uploads | **PARTIALLY COMPLETED** | Phase 5 verified `M-1`, `F-1`, `Fwd Header Length.1` check, `76`-feature schema validation, missing imputation, metadata/label quarantine, `50k` row limit, and empty/malformed guards. | `traffic_analysis.py` lacks `cp1252` fallback for raw GLF bytes (`\x96`), per-column partial coercion report, and truncated preview option above `50k` rows. |
| **User #1:** Professional, user-friendly frontend | **COMPLETED** | Dark SOC theme (`theme.py`), unified KPI cards, standardized severity palette, crisp status pills. | Optional Phase 8A UX polish (beginner formula tooltips, `BATCH`/`SESSION` scope badges) documented as non-blocking backlog. |
| **User #2:** Improved dashboard navigation and visualization | **COMPLETED** | 6-page layout (`NAV_PAGES`), Sankey topology, confusion matrices, H9 multi-budget charts, Technical Docs drawer. | Optional Phase 8A polish (cross-page auto-SHAP, Page 4$\to$3 inspect button, Page 6 tabs) deferred. |
| **User #3:** Relevant information without unnecessary clutter | **COMPLETED** | Metadata isolation, Ground Truth quarantined in opt-in expander, explicit Active vs Experimental model banners. | None structural. |
| **User #4:** Preservation of existing backend functionality | **COMPLETED** | Production models (`decision_tree.joblib`, `random_forest.joblib`, `isolation_forest.joblib`), `src/`, `dashboard/`, and `dataset/` intact. | None. |
| **User #5:** Testing, documentation, and release preparation | **PARTIALLY COMPLETED** | `275 / 275` regression tests passing (`71.70s` pre-Phase 8), `76` staged Git files, `128`-file release zip, Phases 1–8B documented. | Formal academic report still holds administrative/binding placeholders (`L14–68`), `[FIGURE PLACEHOLDER 8.3]`, and `[TOOL-01]`/`[REF-15]`. New cascade tests/UI integration deferred pending promotion. |

---

## 5. Remaining Limitations Summary

1. **`DoS Hulk` Skew & Weak Non-Hulk Unknown-Attack Detection:** `DoS Hulk` (`231,073` flows, `90.66%` of Dataset C) drives `99.73%` of H9's improvement (`+82,658 / +82,882` at `1.0%` FPR). Across the remaining `23,815` non-Hulk Dataset C flows, recall moves only `9.67% → 10.61%`, `Web Attack - Sql Injection` (`0/21`) and `Web Brute Force` (`0/1,507`) stay `0.00%` at `1.0%` FPR due to missing L7 HTTP payloads, and micro-samples (`Heartbleed N=11`, `Infiltration N=36`) cannot support broad generalization claims.
2. **CICIDS2017 Split & Non-Overlapping Methodology Limits:** While removing `89,086` exact 76D training feature twins (`N = 297,293`) eliminates rote vector lookup, the underlying CICIDS2017 train/val/test split remains random row-wise within the same capture week (`Flow ID` and `Source IP` overlap across partitions remains).
3. **Offline Flow-CSV Scope:** No live packet capture (`PCAP`/NIC sniffing) or inline firewall blocking exists—`XAI-NIDS` operates strictly on offline 76-feature flow CSVs.
4. **External Validation Not Executed:** Cross-year/cross-network evaluation on external corpora (`CSE-CIC-IDS2018`, `UNSW-NB15`) was scoped out of Phase 8B and remains future research work.
5. **Documented Academic Placeholders (`FINAL_ACADEMIC_PROJECT_REPORT.md`):** Institutional binding fields (`[CANDIDATE_NAME_PLACEHOLDER]`, `[PROJECT_GUIDE_NAME_PLACEHOLDER]`, etc. at `L14–68`), desktop screenshot capture **`[FIGURE PLACEHOLDER 8.3]`** (`L234, L795, L1022` — Playwright/Selenium absent in `.venv`), and `[TOOL-01]` / `[REF-15-ADVERSARIAL-FLOWS]` (`L1051, L1069`) remain open pending student curation/browser capture.
6. **Cascade Operational Integration Pending Separate Authorization:** Clearing Phase 8B promotion gates qualifies `DT → hgbc_regdeep_g0.5` statistically and computationally, **but SHAP `TreeExplainer` parity on HGBC (`Phase 8B.2`), `dashboard/inference.py` wiring, and `pytest` updates remain unexecuted** until explicitly authorized.

---

## 6. Overall Project Readiness Assessment & Final Conclusion

- **Preservation Verification Post-Audit:** `76` staged Git entries preserved identically, `0` unstaged modifications to tracked files, `git rev-list --count HEAD` = `1`, all frozen model SHA-256 hashes unchanged.
- **Academic Review & Live Demo Readiness:** **STRONG / DEMO-READY.** The repository stands on unified, empirically audited evidence: reproducible training/evaluation splits, `275 / 275` passing regression tests on production components, clean 6-page Dark SOC demo with preloaded sample flows, rigorous honest treatment of H9/`DoS Hulk` skew and duplicate leakage, and a statistically validated `DT → HistGradientBoostingClassifier` hybrid cascade ready either for viva presentation as an advanced experimental extension or for controlled production promotion in a dedicated follow-up phase.

**Final Phase 8B Status:**

**`PHASE 8B COMPLETE WITH DOCUMENTED LIMITATIONS`**
