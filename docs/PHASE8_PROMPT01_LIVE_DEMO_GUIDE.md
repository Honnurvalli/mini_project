# Phase 8 — Prompt 01: XAI-NIDS Live Dashboard Demonstration Guide

**Project:** Explainable AI-Based Network Intrusion Detection System (`XAI-NIDS`)  
**Required Application:** `.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py` (`http://localhost:8501`)  
**Demonstration Dataset (`50 × 84`):** `dashboard/sample_flows.csv`  
**Schema-Only Backup Dataset (`20 × 76`):** `dashboard/sample_76features_only.csv`  

---

## Pre-Demo Readiness Checklist (Run 5 Minutes Before Viva)

1. Confirm working directory is repository root (`Explainable_AI_NIDS`).
2. Confirm virtual environment works:
   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
   ```
3. Wait until `http://localhost:8501` loads with the **Modern Dark SOC** theme (`#0B1120` dark background, `#14B8A6` teal accents) and verify all **4 Operational Engines** in the left sidebar show **`ONLINE`** (`Decision Tree`, `Isolation Forest`, `Preprocessor (76)`, `SHAP Explainer`, with `IF Baseline: Cutoff -0.1348`).
4. Keep `results/figures/` PNGs (`fig_5_1_system_architecture.png`, `fig_9_1_supervised_comparison.png`, `fig_9_2_baseline_vs_h9_comparison.png`) open in a backup viewer tab just in case network/browser issues interrupt live Streamlit rendering.

---

## 9-Step Live Demonstration Sequence

### Step 1 — Open Dashboard & Inspect Empty Overview (`Security Overview`)
- **What to Click:** Launch browser at `http://localhost:8501` (lands automatically on **Page 1: Security Overview**).
- **What the Reviewer Should Observe:** Left sidebar (`SOC Navigation` radio with `6` pages, `Session Telemetry` showing `0 flows`, `4` green `ONLINE` engine badges, `Technical Settings & Docs` toggle at bottom, and explicit footer note: *"Offline batch mode (max 50,000 flows). Metadata excluded from ML inputs"*). Main canvas shows `0`-state KPI cards and `Go to Traffic Analysis` / `Load 50-Flow Sample` buttons.
- **What to Explain:** *"Notice two architectural guardrails right on the sidebar: first, we operate in offline CSV batch mode (not live packet sniffing); second, all four runtime engines—Decision Tree, Baseline Isolation Forest at cutoff -0.1348, 76-feature preprocessor, and SHAP TreeExplainer—are loaded and active."*
- **Fallback:** Show `results/figures/fig_5_1_system_architecture.png` and `README.md` Section `4` UI description.

---

### Step 2 — Navigate to `Traffic Analysis` & Stage the Preloaded Sample (`50 × 84`)
- **What to Click:** Click **`Traffic Analysis`** in sidebar radio (or **`Go to Traffic Analysis`**), then click **`Load 50-Flow Sample`** (`key="btn_load_sample"`).
- **What the Reviewer Should Observe:** File uploader (`Upload External Netflow CSV`, max `50,000` flows) on the left; on the right, clicking `Load 50-Flow Sample` immediately opens *Section B (Dataset Information)* confirming `50` records, `84` raw columns, **`Validated (76/76 canonical features)`**, `7` metadata attributes isolated, and `Label` quarantined. *(Optionally show **`Upload External Netflow CSV`** with `dashboard/sample_76features_only.csv` afterwards to prove metadata-free `20 × 76` compatibility.)*
- **What to Explain:** *"This preloaded sample combines 40 Dataset A test flows across all 5 known classes plus 10 Dataset C held-out flows (DoS Hulk, Heartbleed, slowloris, Infiltration). Notice our validation layer isolates IP addresses, ports, and the actual Label before ML inference ever sees the data."*
- **Expected Result:** `50 rows`, `76/76 canonical features`, `0` runtime errors.
- **Fallback:** Point to `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Table `8.3` (`sample_flows.csv` `50×84`, `sample_76features_only.csv` `20×76`).

---

### Step 3 — Run Dual-Engine Analysis & Inspect Overview Telemetry
- **What to Click:** Click primary teal button **`Run Dual-Engine Analysis`** (`key="btn_run_analysis"`), inspect the summary table, then switch back briefly to **`Security Overview`** in sidebar.
- **What the Reviewer Should Observe:**
  - Exact verified KPI counts across the `50` sample flows:
    - **Supervised Predictions (`Engine 1`):** `Normal: 18`, `DDoS: 8`, `Port Scan: 8`, `Botnet: 8`, `Brute Force: 8` (`32` known attacks).
    - **Unsupervised Anomalies (`Engine 2`):** `18` anomalies (`36.0%`), `32` inliers.
    - **Severity Distribution:** `Critical: 4`, `High: 12`, `Medium: 22`, `Low: 6`, `Informational: 6`.
    - **Active `AlertStore` Alerts (`>= Low`, score `>= 15.0`):** **`44` alerts** (`6` Informational benign flows excluded).
  - On **Security Overview**, 3 Dark SOC Matplotlib charts render (`Normal vs. Suspicious Traffic`, `Known Attack Category Distribution`, `Risk Severity Distribution`) plus `Recent Alerts`.
- **What to Explain:** *"Both engines run in parallel on the 76 sanitized features. Notice on the overview charts how 44 actionable alerts enter the queue while 6 routine benign flows stay filtered out cleanly."*
- **Fallback:** Reference `README.md` Section `4` and `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md` Section `F`.

---

### Step 4 — Demonstrate Known-Attack vs. Held-Out Anomaly Detection (`Traffic Analysis`)
- **What to Click:** Return to **`Traffic Analysis`** and use filters/search or scroll the results table; optionally toggle **`Ground-Truth Evaluation (Isolated from Model Inputs)`** expander (`expanded=False` by default).
- **What the Reviewer Should Observe:**
  - All `4` combined `Analyst Triage Status` strings appear cleanly:
    - **`Confirmed Attack (DDoS) [High Severity]`** (e.g., **Flow `#8`**, `172.16.0.1 -> 192.168.10.50:80`, Risk **`95.0 Critical`**, DT `DDoS 100.0%`, IF `-0.1349`)
    - **`Attack Signature (Botnet)`** (e.g., **Flow `#24`**, `192.168.10.9 -> 205.174.165.73:8080`, Risk **`80.0 High`**, DT `Botnet 100.0%`, IF `+0.1549`)
    - **`Suspicious Anomaly (Potential Zero-Day / Novelty)`** (`12` flows — e.g., **Flow `#6`** at Risk **`51.8 Medium`** [`DT Normal` + `IF -0.1759`], plus Dataset C held-out flows at rows `40–49`, proving Medium `[45.0, 65.0]` bounding for anomaly-only detections!)
    - **`Benign Traffic`** (`6` flows, `Informational` risk `2.5–5.0`)
  - Ground-truth expander keeps `Actual Label` strictly isolated from prediction inputs (`80.0%` supervised match on the `50` flows specifically because `10` rows are unmodeled Dataset C labels outside DT's 5-class vocabulary).
- **What to Explain:** *"Look at Flow #8 versus Anomaly-Only flows: when both engines agree on DDoS, risk escalates to 95.0 Critical. When DT predicts Normal but Isolation Forest spots a statistical outlier, risk stays strictly bounded in Medium (45–65) so novel anomalies get investigated without causing false Critical storms. And `"Potential Zero-Day / Novelty"` is a triage queue label, not proof of a real-world zero-day."*
- **Fallback:** Cite `dashboard/inference.py` and `dashboard/risk_scoring.py` exact outputs in `Table 8.3`.

---

### Step 5 — Open `AI Detection & Explainability` & Explain a Flow Decision (DT Rules + SHAP + IF)
- **What to Click:** In `Traffic Analysis`, pick **Flow `#8`** in `Inspect in Explainability` (or go to **`AI Detection & Explainability`** in sidebar, pick Flow `#8` in dropdown, and click **`Explain Flow Decisions`**).
- **What the Reviewer Should Observe:**
  - **4 Summary KPI Cards:** Predicted Class (`DDoS`), Confidence (`100.0%`), IF Anomaly Verdict (`ANOMALOUS`), Combined Risk (`95.0 Critical`).
  - **Section A (Decision Tree Detection):** Exact `IF-THEN` boolean traversal rule starting from `min_seg_size_forward <= 22.0`, step-by-step split table, leaf class proportions, and quarantined flow metadata.
  - **Section B (SHAP Explanation):** Exact interventional `TreeExplainer` probability shift from background baseline (`~0.20`) to final probability (`1.00`), dark waterfall plot, top `+/-` contributor tables, and explicit non-causal disclosure. *(Also expand **`Global & Class-Wise SHAP Reference`** to show precomputed global `|SHAP|` rankings.)*
  - **Section C (Isolation Forest Explanation):** Harmonized `A(x)` (`+0.1349`) > threshold `+0.1348`, 100-tree observed mean path depth vs. baseline expected length $c(256) = 10.24869$, and diagnostic path features.
  - **Section D (Model Disagreement & Triage Interpretation):** Agreement badge and batch-wide `pd.crosstab` expander (`Batch-Wide Model Agreement Matrix`).
- **What to Explain:** *"This is the core explainability contribution. Instead of one black-box score, an analyst sees three independent lenses for Flow #8: the exact Decision Tree boolean rule, mathematically additive SHAP attributions showing which flow counters drove DDoS probability to 100%, and the Isolation Forest path-depth profile."*
- **Expected Result:** Zero errors; SHA-256 cached instantaneous reload on repeat clicks. *(Optionally explain Flow `#6` afterwards to show a Model Disagreement case where DT says Normal while IF flags ANOMALOUS!)*
- **Fallback:** Present **`results/shap/global_shap_bar_plot.png`** (`Figure 7.1`) and **`results/shap/local_explanation_ddos.png`** (`Figure 7.2`).

---

### Step 6 — Inspect `Network Intelligence` (SourceTracker & 3-Stage Logical Sankey)
- **What to Click:** Select **`Network Intelligence`** in the left sidebar. Expand **`Source IP Drill-Down Profile`** or **`Source -> Destination -> Port Connection Triples`** if desired.
- **What the Reviewer Should Observe:**
  - Top filters (`Source Address`, `Destination Address`, `Destination Port`, `Traffic Category`, `Severity`), RFC 1918 Private LAN (`192.168.10.*`, `172.16.0.1`) vs. Public WAN source classification, repeated-offender table with `Session Alerts` counts, and **2 interactive dark Plotly visualizations**:
    1. 3-stage **Logical Sankey Diagram** (`Source Scope -> Destination Host -> Target Port / Service`, e.g., Port `80` HTTP, Port `8080`, Port `22` SSH).
    2. **Target Port Concentration Bar Chart**.
- **What to Explain:** *"Because testbed private IPs (RFC 1918 like 172.16.0.1 and 192.168.10.x) do not exist at real physical world coordinates, we refuse to fabricate fake geo-IP maps and instead render logical 3-stage communication topology."*
- **Fallback:** Show `Figure 8.2` schematic in `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Section `8.3`.

---

### Step 7 — Manage `Security Alerts` Lifecycle (`AlertStore`)
- **What to Click:** Select **`Security Alerts`** in the left sidebar. Inspect KPI cards (`Total Alerts: 44`, `New: 44`, `Investigating: 0`, `Confirmed Threats: 0`, `False Positives: 0`). Select alert **`ALT-00001`** (or an alert for Flow `#8`), observe `New Status` defaulting to **`Investigating`**, enter note `"Verified DDoS flood via Flow #8 SHAP waterfall"`, click **`Apply Status Update`**. Optionally click **`Open Flow in AI Detection & Explainability`** or show **`Alert Timeline Visualization`**.
- **What the Reviewer Should Observe:** Alert status transitions `New -> Investigating`, KPI cards update (`New: 43`, `Investigating: 1`), and Investigation History table logs `{alert_id, timestamp, from_status: "New", to_status: "Investigating", notes}`. Also highlight the CSV download button (`Download Alert Ledger CSV`) and safety confirmation checkbox (`Confirm queue reset`) before clearing alerts.
- **What to Explain:** *"Notice our AlertStore tracks analyst investigation lifecycles cleanly from New to Investigating to Confirmed Threat or False Positive—preserving exact prior statuses on bulk updates too—and exports audit logs cleanly to CSV without any automated IP blocking."*
- **Fallback:** Reference `Figure 8.1` state diagram in `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` Section `8.2`.

---

### Step 8 — Compare Models & Offline Candidate H9 (`Model Performance`)
- **What to Click:** Select **`Model Performance`** in the left sidebar. Switch **`Test`** / **`Validation`** partition radio, check **`Confusion Matrices`** tab, scroll down to **Section B (`ACTIVE OPERATIONAL MODEL` — Baseline Isolation Forest)** and **Section C (`Offline Experimental Benchmark Candidate` — Candidate H9)**.
- **What the Reviewer Should Observe:**
  - **DT vs. RF:** DT `99.86%` Acc / `0.943` Macro F1 / `0.142%` FPR vs. RF `98.90%` Acc / `0.805` Macro F1 / `1.234%` FPR (`3,522` false Botnet predictions).
  - **Baseline IF vs. Candidate H9:** Baseline clearly badged **`ACTIVE OPERATIONAL MODEL`** (`22.88%` canonical / `22.98%` split on Dataset C); Candidate H9 clearly badged **`Offline Experimental Benchmark Candidate`** (`55.49%` Dataset C, `0.9678%` test FPR, `2.44x` latency), plus all **4 comparative charts** and explicit scientific interpretation highlighting `DoS Hulk` (`99.73%` of gain) and `Web Attack` (`0.00%`) limitations.
- **What to Explain:** *"Page 6 makes our scientific honesty visible directly inside the app: Random Forest and Candidate H9 are strictly offline benchmarks—Candidate H9 stays offline because its gain is dominated by DoS Hulk at 2.44x CPU latency while leaving Layer-7 SQLi undetected."*
- **Fallback:** Display **`results/figures/fig_9_1_supervised_comparison.png`** and **`results/figures/fig_9_2_baseline_vs_h9_comparison.png`**.

---

### Step 9 — Open `Technical Settings & Docs` Drawer (`show_tech_docs`)
- **What to Click:** Toggle **`Technical Settings & Docs`** at the bottom of the left sidebar (`key="show_tech_docs"`), expand **`Technical Settings & Documentation`** at the bottom of the page, and switch tabs (`76-Feature Spec`, `Models & Thresholds`, `Technical Formulas`, `Dataset & Isolation`, `System Info`), typing `"Init_Win"` in the feature search box.
- **What the Reviewer Should Observe:** Interactive 76-feature dictionary search, exact risk/IF/SHAP LaTeX formulas, `1.0%` calibration thresholds, metadata isolation policy, and live `.venv` runtime stack versions (`Python 3.13.7`, `Streamlit 1.66.1`, `scikit-learn 1.9.1`, `SHAP 0.54.1`).
- **What to Explain:** *"Rather than cluttering the Overview with long reference tables, all technical formulas, hyperparameters, and all 76 flow feature definitions live cleanly inside this collapsible drawer."*
- **Fallback:** Reference `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md` or `Appendix A` & `Table 8.2` of `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`.

---

## Global Emergency Fallback Plan (If Live Streamlit Fails During Review)

1. Run `.\.venv\Scripts\python.exe scratch\smoke_test_streamlit.py` (or restart Streamlit on another port `--server.port 8502` if `8501` is occupied).
2. If browser/server cannot start during presentation: walk through the exact verified flow above using:
   - Static architecture figure (`results/figures/fig_5_1_system_architecture.png`),
   - Verified SHAP figures (`results/shap/global_shap_bar_plot.png`, `local_explanation_ddos.png`),
   - Verified evaluation plots (`results/figures/fig_9_1_supervised_comparison.png`, `fig_9_2_baseline_vs_h9_comparison.png`), and
   - `.\.venv\Scripts\pytest.exe tests/test_phase4_dashboard_ui.py tests/test_phase5_dashboard_corrections.py -v` live terminal execution showing automated `AppTest` verification of all 6 pages (`0` errors).
