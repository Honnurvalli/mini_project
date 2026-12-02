# Phase 8 — Prompt 01: XAI-NIDS Presentation Blueprint & Technical Guide

**Project:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Phase:** 8 — Presentation & Viva Preparation  
**Authoritative Evidence Base:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`, `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`, `README.md`, `results/reports/model_evaluation_metrics.json`, `results/reports/isolation_forest_metrics.json`, `results/experiments/h9_heldout_evaluation.json`  

---

## Part A: 15-Slide College Project Review Presentation Blueprint

*(Recommended Timing: 12–15 minutes total across 4 presenters; ~45–60 seconds per slide + Live Demo integration.)*

### Slide 1 — Title & Project Team
- **Slide Text (Display Points):**
  - Title: **Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)**
  - Subtitle: *Offline CSV Netflow Triage Prototype Combining Supervised CART, Unsupervised Isolation Forest, and Multi-Perspective Explainability*
  - Presented by: `[Team Member 1]`, `[Team Member 2]`, `[Team Member 3]`, `[Team Member 4]` *(Placeholder — replace with actual student names & roll numbers)*
  - Guided by: `[Guide Name & Designation]` | `[Department & Institution Name]` | `[Academic Year]`
- **Recommended Visual Asset:** Clean title card featuring the repository header badge `XAI-NIDS` (`#0B1120` dark navy + `#14B8A6` teal accent from `dashboard/theme.py`).
- **Speaker Notes (What to Say):** *"Good morning/afternoon everyone. Today we present XAI-NIDS, an explainable AI decision-support prototype designed to help Security Operations Center analysts detect known network attacks, flag statistically unusual network flows, and understand the reasons behind every alert through a six-page Streamlit dashboard."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Preliminary Pages, Abstract), `README.md`.

---

### Slide 2 — Introduction to Network Intrusion Detection Systems (NIDS)
- **Slide Text:**
  - **What is an NIDS?** Security software that inspects network traffic to identify unauthorized probes, floods, brute-force logins, and botnet activity.
  - **Packet Inspection vs. Flow Analysis:** Packet tools examine raw byte payloads; **flow-based NIDS** analyzes connection summaries (duration, packet counts, byte lengths, inter-arrival timing, TCP flags) — scalable even on encrypted traffic headers.
  - **Why SOCs Need Better Triage Tools:** Enterprise networks generate thousands of daily flows; analysts need low false-alarm tools that explain *why* traffic was flagged.
- **Recommended Visual Asset:** Simple conceptual contrast table (*Signature Rules* vs. *Classical Statistical Anomaly* vs. *Flow-Based Explainable AI*), referencing Literature Review Sections `2.1–2.2`.
- **Speaker Notes:** *"Modern SOC analysts monitor massive volumes of traffic telemetry. Signature rules reliably catch known byte patterns, but miss unfamiliar variants. Machine learning models analyzing flow statistics scale well and recognize complex patterns, provided they keep false alarms low and explain their outputs."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 1.1, Ch. 2.1).

---

### Slide 3 — Problem Statement
- **Slide Text:**
  1. **Closed-World Supervised Blindness:** Supervised classifiers only recognize attack labels seen during training and silently misclassify novel attack families.
  2. **Rare-Class False-Alarm Inflation:** Under extreme class imbalance (`>1,000:1` Normal vs. Botnet), aggressive ensemble weighting can flood SOCs with thousands of false alerts.
  3. **Black-Box Opacity:** Returning only a predicted label or probability gives analysts zero clue which flow statistics triggered the alarm.
  4. **Fragmented Analyst Workflows:** Offline accuracy tables alone do not provide risk prioritization, alert lifecycle tracking, or source/target visibility.
- **Recommended Visual Asset:** Concise 4-quadrant problem diagram built from the four bullet items above.
- **Speaker Notes:** *"Before building XAI-NIDS, we observed four gaps in standard ML intrusion detectors: supervised models ignore unmodeled attack families, balanced ensembles can explode with false positives on rare classes like Botnets, opaque models leave analysts guessing, and offline scripts lack practical SOC triage screens."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 1.2, Ch. 2.2, Ch. 9.3).

---

### Slide 4 — Research Gap & Motivation
- **Slide Text:**
  - **Gap 1 — Separate vs. Coupled Detection:** Prior pipelines rarely pair known-attack classification with an explicit `1.0%` false-alarm-budgeted anomaly detector inside one triage rule.
  - **Gap 2 — Unaudited & Confused Explainability:** Few systems combine deterministic tree rules, mathematically checked SHAP values (`max error < 10^-4`), and anomaly tree path deviations — while avoiding IP/port leakage features.
  - **Gap 3 — Decision-Support Workflow:** Connecting model scores to bounded `0–100` risk tiers, alert status workflows, and network topology maps.
  - **Transparency Drivers:** Regulatory accountability mandates (EU AI Act, GDPR Art. 22) emphasize human oversight in security decisions *(cited strictly as external context)*.
- **Recommended Visual Asset:** 4-column mapping visual comparing *Known-Attack Classification*, *Held-Out Anomaly Flagging*, *Multi-Perspective XAI*, and *Analyst Triage UI*.
- **Speaker Notes:** *"We do not claim to invent new machine learning algorithms like CART or SHAP. Instead, our contribution addresses how these tools are integrated cleanly: isolating network metadata to avoid IP memorization, pairing active supervised and unsupervised models under a strict false-alarm budget, auditing SHAP math, and packaging everything into an analyst dashboard."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 1.4, Ch. 2.4–2.7), `docs/literature_reference_inventory.md`.

---

### Slide 5 — Project Objectives & Strict Scope Boundaries
- **Slide Text:**
  - **Objectives:**
    1. Build a metadata-isolated `76`-feature CICIDS2017 ingestion pipeline retaining `100%` of valid flows.
    2. Decouple active **Decision Tree** (`5` classes) + active **Isolation Forest** (`1.0%` validation FPR budget).
    3. Benchmark **Random Forest** (`30` trees) and offline experimental **Candidate H9** transparently.
    4. Integrate non-causal local XAI (DT Rules + SHAP `TreeExplainer` + IF Path Deviation).
    5. Build a **6-page Modern Dark SOC** Streamlit dashboard backed by automated tests (`275 / 275`).
  - **Strict Scope Boundaries:** Offline **CSV batches (`<= 50,000` rows)** only — **no live packet sniffing**, **no automated firewall/IP blocking**, and held-out novelty detection is **not** a zero-day guarantee.
- **Recommended Visual Asset:** Two-column callout card (*Core Objectives* vs. *Explicit Scope Boundaries*).
- **Speaker Notes:** *"It is equally important to state what XAI-NIDS does NOT do: it analyzes offline CSV flow batches up to 50,000 rows rather than live wire packets, and it provides analyst decision support rather than automatic IP blocking."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 1.3–1.4, Ch. 11.1), `README.md`.

---

### Slide 6 — Proposed System & Six-Tier Architecture
- **Slide Text:**
  - **Tier 1 (Ingestion & Hygiene):** CSV upload / 50-flow sample (`<= 50,000` rows), 9 validation guards, quarantine of `7` metadata attributes + `Label`, `sanitize_infinities()` + frozen training median imputer.
  - **Tier 2 (Canonical Matrix):** Exact `76` numeric statistical flow features (`float32`, `5,000`-row chunks).
  - **Tier 3 (Active Dual Engine vs. Offline Benchmarks):** Active **Decision Tree** + Active **Baseline Isolation Forest**; **Random Forest** & **Candidate H9** isolated as offline benchmarks on Page 6.
  - **Tier 4 (Post-Hoc XAI):** DT Rule Extraction, SHAP `TreeExplainer`, IF Path Deviation + SHA-256 cache.
  - **Tier 5–6 (SOC Analytics & UI):** Piecewise Risk Scoring, `AlertStore`, `SourceTracker`, Sankey Topology $\to$ **6-Page Dark SOC UI**.
- **Recommended Visual Asset:** **`results/figures/fig_5_1_system_architecture.png`** (*Figure 5.1* — crisp static schematic showing solid active paths vs. dashed offline benchmarks).
- **Speaker Notes:** *"As shown in Figure 5.1, every CSV enters through strict schema validation. Telemetry identifiers like IP addresses and ports are separated so models never cheat by memorizing IP addresses. Only the 76 sanitized flow statistics reach our active Decision Tree and Baseline Isolation Forest."*
- **Evidence Reference:** `results/figures/fig_5_1_system_architecture.png`, `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 5.2).

---

### Slide 7 — CICIDS2017 Dataset & Preprocessing Pipeline
- **Slide Text:**
  - **Source Data:** `GeneratedLabelledFlows` (`85` GLF columns across `5` days); dropped `288,602` blank Thursday padding rows & duplicate header `Fwd Header Length.1` $\to$ **`2,830,743` valid flows**.
  - **Missing/Infinite Repair:** All `1,358` `NaN`s occur strictly in **`Flow Bytes/s`** alongside `2,867` inf/NaN rows $\to$ `sanitize_infinities()` + training-only median imputer (`0` rows lost).
  - **Partition Split (`70/15/15` Stratified):**
    - **Dataset A (`2,575,855` flows, `5` classes):** Train `1,803,098` | Val `386,378` | Untouched Test `386,379` (`Normal`, `Port Scan`, `DDoS`, `Brute Force`, `Botnet`).
    - **Dataset C (`254,888` flows, `9` held-out attack families, `0` Normal):** Used strictly for novelty detection testing (`DoS Hulk`, `GoldenEye`, `slowloris`, `Slowhttptest`, `Web Attacks`, `Infiltration`, `Heartbleed`).
  - **Disclosure:** Random splitting leaves `89,086` (`23.06%`) burst-duplicate test vectors (verified via `N = 297,293` non-overlapping audit).
- **Recommended Visual Asset:** `Table 4.2` partition counts + `Figure 5.2` Mermaid flowchart / Dataset C summary strip.
- **Speaker Notes:** *"Out of 2.83 million valid CICIDS2017 flows, six common labels form Dataset A across a 70/15/15 split, while nine unmodeled attack families are quarantined in Dataset C to test anomaly detection without any supervised training exposure. Crucially, we audited cross-split duplicate burst vectors and tested a deduplicated subset too."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 3.3–3.5, Ch. 4.1–4.7), `results/experiments/cross_split_duplicate_leakage_audit.md`.

---

### Slide 8 — Machine Learning Models & Triage Logic
- **Slide Text:**
  - **Active Engine 1 — Decision Tree:** CART (`gini`, `max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`); `35.22 KB`.
  - **Offline Benchmark — Random Forest:** `30` trees (`max_depth=15`, `max_features='sqrt'`); `794.35 KB` (evaluated offline on Page 6 only).
  - **Active Engine 2 — Baseline Isolation Forest:** `100` trees, `max_samples=256`, trained on `100,000` multi-day benign flows; calibrated `1.0%` val FPR cutoff **Protocol A $\tau_{\text{raw}} = -0.134832$** (`Protocol B parity = -0.134316`).
  - **Combined Triage Matrix:** `Confirmed Attack ({pred}) [High Severity]` | `Attack Signature ({pred})` | `Suspicious Anomaly (Potential Zero-Day / Novelty)` | `Benign Traffic`.
- **Recommended Visual Asset:** `Table 6.1` summary + `Figure 6.1` triage decision flowchart.
- **Speaker Notes:** *"Every flow runs through two active engines. When both flag danger, it becomes a Confirmed Attack. When Decision Tree sees Normal traffic but Isolation Forest detects a statistical outlier, it enters the Suspicious Anomaly triage queue for human inspection."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 6.2–6.5), `dashboard/inference.py`.

---

### Slide 9 — Multi-Perspective Explainable AI Implementation
- **Slide Text:**
  - **Perspective 1 — Native DT Rules (`src/rule_extraction.py`):** Exact root-to-leaf boolean conditions (root split: `min_seg_size_forward <= 22.0`), sample support & leaf purity.
  - **Perspective 2 — SHAP `TreeExplainer` (`models/shap_explainer.joblib`):** Exact interventional probability decomposition over `200` training background flows; additivity verified on `500` validation flows (`max_err = 1.4567e-7 < 10^-4`).
  - **Perspective 3 — IF Path Deviation (`src/anomaly_detection.py`):** Measures mean isolation depth across `100` trees relative to benign baseline expected path length $c(256) = 10.24869$.
  - **Non-Causal Boundary:** Explains *how models partitioned flow statistics*, never physical root cause.
- **Recommended Visual Asset:** **`results/shap/global_shap_bar_plot.png`** (`Figure 7.1`) and **`results/shap/local_explanation_ddos.png`** (`Figure 7.2`) side by side.
- **Speaker Notes:** *"Instead of one explanation chart, Page 3 shows three complementary views on demand: exact Decision Tree IF-THEN rules, SHAP feature contributions checked to 10^-7 mathematical accuracy, and Isolation Forest tree depth ratios—clearly marked as non-causal model explanations."*
- **Evidence Reference:** `results/shap/shap_execution_audit.json`, `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 7.3–7.7), `docs/explainability_integration_contract.md`.

---

### Slide 10 — Six-Page Modern Dark SOC Dashboard & Operational Analytics
- **Slide Text:**
  - **6 Modular Views (`dashboard/views/*.py`):**
    1. `Security Overview`: KPIs + traffic/severity charts.
    2. `Traffic Analysis`: Upload CSV (`<= 50k` rows) or 1-click **50-Flow Sample**, `9` upload guards, isolated Ground-Truth check, CSV export.
    3. `AI Detection & Explainability`: On-demand Multi-Perspective Inspector + Global SHAP tabs.
    4. `Network Intelligence`: `SourceTracker` (RFC 1918 vs. WAN) + 3-stage Plotly Sankey topology.
    5. `Security Alerts`: `AlertStore` (`New -> Investigating -> Confirmed Threat / False Positive`) + per-alert audit history (`>= Low`, score `>= 15.0`).
    6. `Model Performance`: Active Baseline vs. Offline RF & Candidate H9 benchmarks.
  - **Plus:** Collapsible **Technical Settings & Docs** drawer & piecewise `0–100` Risk Scoring (`Botnet/DDoS 80`, `Brute Force 60`, `Port Scan 35`, `Normal 5`).
- **Recommended Visual Asset:** Page map diagram / clean 6-card layout *(Note: Browser screenshots `[FIGURE PLACEHOLDER 8.3]` remain pending due to absent Playwright/Selenium; demonstrate live or show verified UI widget map from `Table 8.2`)*.
- **Speaker Notes:** *"In Phase 4 and Phase 5, we consolidated the interface into a Modern Dark SOC dashboard with six focused views plus a settings drawer. Alerts start at Low risk score 15 or higher and progress cleanly through analyst triage states with CSV exports."*
- **Evidence Reference:** `dashboard/app.py`, `dashboard/views/*.py`, `dashboard/risk_scoring.py`, `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 8).

---

### Slide 11 — Experimental Results: Supervised Classification (DT vs. RF)
- **Slide Text:**
  - **Untouched Test Split ($N = 386,379$, `model_evaluation_metrics.json`):**
    - **Decision Tree (Active):** **`99.8649%`** Acc | **`0.943336`** Macro F1 | **`0.998701`** Weighted F1 | **`0.1417%`** Normal FPR (`483` alarms) | **`0.0794 s`** CPU batch latency (`4,863,616 fps` memory-resident matrix).
    - **Random Forest (`30` Trees, Offline):** `98.9037%` Acc | `0.805042` Macro F1 | `0.992976` Weighted F1 | `1.2339%` Normal FPR (`4,207` alarms) | `1.4046 s` (`275,074 fps`).
  - **Key Finding:** RF triggers **`3,522` false Botnet alarms** (`7.61%` precision, **`0.141222` F1**), whereas DT preserves **`0.753741` Botnet F1** (`62.95%` precision) with `17.68x` faster batch prediction.
  - **Statistical Validation:** Full McNemar $\chi^2 = 3,419.24$ ($p < 10^{-300}$); deduplicated subset ($N = 297,293$): DT `99.885%` vs. RF `99.365%` Acc ($\chi^2 = 1,285.70$).
- **Recommended Visual Asset:** **`results/figures/fig_9_1_supervised_comparison.png`** (*Figure 9.1* — Test Confusion Matrices & Class-Wise F1 Bar Chart).
- **Speaker Notes:** *"Notice why accuracy alone misleads: Random Forest gets 98.90% accuracy, yet triggers over 3,500 false Botnet alarms on benign traffic, dropping Botnet F1 to 14.12%. The single regularized Decision Tree avoids this rare-class false-alarm explosion and runs 17.7 times faster."*
- **Evidence Reference:** `results/figures/fig_9_1_supervised_comparison.png`, `results/reports/model_evaluation_metrics.json`, `results/experiments/paired_statistical_performance_validation.md`.

---

### Slide 12 — Unsupervised Novelty & Offline Candidate H9 Benchmark
- **Slide Text:**
  - **Active Baseline Isolation Forest:**
    - **Protocol A (Active, full val $\tau=-0.134832$):** `0.9497%` Test Normal FPR (`3,238 / 340,965`); flags **`22.88%`** (`58,306 / 254,888`) of Dataset C held-out attacks (`Heartbleed` `100%`, `DoS Hulk` `24.25%`).
    - **Protocol B (Split-Cal Parity $\tau=-0.134316$):** `0.9643%` Test Normal FPR (`3,288`); **`22.98%`** (`58,566`) Dataset C.
  - **Offline Experimental Candidate H9 (`max_samples=2048, max_features=0.50`, $\tau=-0.074220$):**
    - Raises Dataset C detection to **`55.49%`** (`141,448 / 254,888`) at **`0.9678%` Test Normal FPR** (`3,300`), with `2.44x` warm CPU latency overhead (`0.8574 s` vs. `0.3483 s` on `50k` rows).
  - **Critical Scientific Caveats:** **`DoS Hulk` (`90.66%` of Dataset C) drives `99.73%` (`+82,658 / +82,882`) of H9's gain**; Layer-7 `Web Attack - Sql Injection` & `Brute Force` remain at **`0.00%`**.
- **Recommended Visual Asset:** **`results/figures/fig_9_2_baseline_vs_h9_comparison.png`** (*Figure 9.2* — Multi-budget, Benign FPR, Per-Family Breakdown & Latency).
- **Speaker Notes:** *"Candidate H9 stays strictly offline for scientific comparison—the baseline Isolation Forest remains our active detector. H9 raises Dataset C detection from 22.98% to 55.49% while keeping false positives under 1%, but honesty matters: nearly all of that improvement comes from DoS Hulk floods, while SQL injection and web brute force remain invisible to flow counters."*
- **Evidence Reference:** `results/figures/fig_9_2_baseline_vs_h9_comparison.png`, `results/experiments/h9_heldout_evaluation.json`, `docs/PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`.

---

### Slide 13 — Key Advantages & Engineering Verification
- **Slide Text:**
  - **Rare-Class False-Alarm Control:** ~`8.7x` lower benign FPR on Test (`0.1417%` DT vs. `1.2339%` RF) prevents analyst alert fatigue.
  - **Verified Math & Leak Prevention:** Strictly excluded `7` metadata attributes + `Label`, training-only imputer medians, SHAP additivity error $\le 1.4567 \times 10^{-7}$.
  - **Reproducible Software Stack:** Modular `src/` + `dashboard/views/` architecture, pinned `requirements.txt` (`13` dependencies incl. `pyarrow==26.0.0`), `275 / 275` passing pytest tests across `18` modules, `6/6` SHA-256 verified model artifacts, and `50×84` / `20×76` sample CSVs.
- **Recommended Visual Asset:** Verification summary card (`Table 10.1` scorecard + `Table 10.2` SHA-256 check status).
- **Speaker Notes:** *"Every module is backed by automated verification: 275 tests across 18 test suites pass with zero failures, checking preprocessing leaks, CSV upload edge cases, risk math, alert deduplication, SHAP additivity, and six-page dashboard navigation."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 10), `docs/PHASE6_PROMPT06_SYNCHRONIZATION_REPORT.md`.

---

### Slide 14 — Limitations & Future Scope
- **Slide Text:**
  - **Current Limitations:**
    - Offline batch CSV analysis only (`<= 50,000` rows; no live packet sniffing or continuous streaming).
    - Decision-support triage only (zero automated firewall/IP blocking).
    - Flow counters cannot inspect HTTP payloads (`0.00%` SQLi/Web Brute Force detection).
    - Dataset A test partition contains `23.06%` duplicate burst vectors; browser pixel screenshots (`[FIGURE PLACEHOLDER 8.3]`) and session-external database persistence remain pending.
  - **Future Scope:** Kafka + Zeek/Suricata streaming ingestion; hybrid WAF/DPI payload telemetry; SQLite/PostgreSQL alert ledger; cross-dataset evaluation (e.g., UNSW-NB15); Playwright browser UI pixel tests.
- **Recommended Visual Asset:** Balanced two-column *Limitations vs. Roadmap* slide.
- **Speaker Notes:** *"Looking forward, moving from an offline CSV prototype toward production would require coupling our 76-feature schema to streaming flow exporters like Zeek, adding Layer-7 payload inspection for web attacks, and persisting alerts to a database instead of browser session memory."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 11.1–11.2), `docs/FINAL_PROJECT_HANDOVER.md` (Sec. 9).

---

### Slide 15 — Conclusion & Live Demo Transition
- **Slide Text:**
  - **Summary:** Built **XAI-NIDS**, a decoupled dual-engine intrusion triage prototype uniting fast CART classification (`99.8649%` Acc, `0.943336` Macro F1), 1%-budgeted Isolation Forest novelty flagging, mathematically audited multi-perspective XAI, and a six-page Dark SOC UI (`275 / 275` tests passed).
  - **Next:** **Live Dashboard Demonstration** using the preloaded `50`-flow sample (`dashboard/sample_flows.csv`).
- **Recommended Visual Asset:** Architecture mini-badge + concise metrics summary strip + *"Questions & Live Demo"* cue.
- **Speaker Notes:** *"In summary, XAI-NIDS demonstrates how interpretable, budget-calibrated models paired with practical SOC dashboards improve alert quality without sacrificing transparency. We would now like to walk you through a live demonstration of the six-page dashboard."*
- **Evidence Reference:** `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` (Ch. 12), `docs/PHASE7_FINAL_CLOSURE_REPORT.md`.

---

## Part B: Beginner-Friendly Technical Concepts Reference

| Concept | 1. Simple Definition | 2. How Used in XAI-NIDS | 3. Concrete Example in This Project |
| :--- | :--- | :--- | :--- |
| **1. Network Intrusion Detection System (NIDS)** | A digital alarm system that watches network traffic records to spot attacks like scans, floods, or password guessing. | Acts as a decision-support triage console helping analysts prioritize suspicious traffic batches. | Flags a DDoS flood on HTTP port `80` so an analyst reviews it at Critical priority (`95.0`). |
| **2. Network-Flow Data** | A summary receipt of a network conversation (duration, total packets, bytes, timing, TCP flags) rather than full message text. | Models read `76` numerical flow statistics per row in uploaded or sample CSV files (`<= 50,000` rows). | Instead of reading raw website text, a flow records `"120 forward packets in 0.8s with SYN/ACK flags"`. |
| **3. CICIDS2017 Dataset** | A widely used cybersecurity benchmark collected over 5 days by UNB CIC mixing normal office traffic with 14 realistic attacks. | Provides `2,830,743` cleaned flow records split into `Dataset A` (`5` known classes) and `Dataset C` (`9` held-out attacks). | Tuesday contains SSH/FTP brute force; Wednesday captures DoS Hulk floods & Heartbleed. |
| **4. Preprocessing & Feature Selection** | Cleaning broken numbers, filling blanks consistently, and removing cheating columns like IPs before feeding ML models. | Drops empty padding lines, replaces `inf` and `1,358` `Flow Bytes/s` NaNs using training medians, and quarantines `7` metadata columns (`IPs`, `Ports`, `Flow ID`). | Quarantine ensures the classifier learns flood *behavior*, not `"IP 172.16.0.1 is always bad"`. |
| **5. Supervised Learning** | Teaching a model from labeled past examples (*"this is DDoS, this is Normal"*) so it learns patterns to label new flows. | Used in Engine 1 (`1,803,098` labeled Dataset A training rows) to classify `5` operational categories. | Trained on labeled Friday DDoS examples to recognize new DDoS bursts in test batches. |
| **6. Decision Tree (CART)** | A flowchart of simple *yes/no* threshold questions on features leading to a final predicted label. | Active **Engine 1** (`decision_tree.joblib`, max depth `20`, `35.22 KB`), chosen for high Botnet F1 and low false alarms. | Root split checks `min_seg_size_forward <= 22.0` before branching down to leaf predictions. |
| **7. Random Forest** | A committee of many Decision Trees voting together on random subsets of data and features. | Evaluated strictly as an **offline comparison benchmark** (`30` trees, `random_forest.joblib`) in Page 6 benchmarks. | Under extreme skew, 30 balanced trees over-vote for rare `Botnet`, causing `3,522` false alarms (`14.12%` F1). |
| **8. Anomaly Detection** | Spotting data points that look statistically unusual compared to normal everyday traffic baselines without needing attack labels. | Active **Engine 2** alerts analysts when a connection behaves strangely even if supervised rules call it `Normal`. | Flags `Heartbleed` (`100%` on Dataset C) even though Engine 1 was never trained on `Heartbleed`. |
| **9. Isolation Forest** | An anomaly detector that makes random cuts; rare outliers get isolated in very few cuts (short tree paths). | `100` random trees trained only on `100,000` benign flows; flagged when score `<= -0.134832` (`~1.0%` false alarm ceiling). | A high-volume `DoS Hulk` flow isolates near root depth instead of normal depth ~`10.25`. |
| **10. Explainable AI (XAI)** | Methods that open the *"why"* behind an AI prediction so humans can audit and trust decisions. | Powers Page 3's Multi-Perspective Flow Inspector using three distinct views (Rules, SHAP, Path Deviation). | Shows *why* Flow `#8` scored `95.0 Critical` instead of displaying a bare `"DDoS"` label. |
| **11. SHAP** | A fair game-theory score showing how much each feature pushed a prediction up or down from baseline expectation. | Interventional `TreeExplainer` explains Decision Tree class probabilities (additivity error `<= 1.4567e-7`). | Explains `Flow #8` by ranking `min_seg_size_forward` and packet length stats as top positive contributors. |
| **12. DT Rule Explanation** | Printing the exact chain of threshold checks along the single path the Decision Tree walked for one flow. | Shows step-by-step conditions, observed flow value, and training purity at the landing leaf. | Reads like: *"IF `min_seg_size_forward <= 22.0` AND ... THEN DDoS (100% confidence)."* |
| **13. Anomaly Explanation Method** | Measuring how quickly the Isolation Forest isolated one flow vs. average normal traffic and which features split first. | Traverses all `100` trees, comparing observed depth $h(x)$ against expected normal depth $c(256) = 10.24869$. | Shows a shorter mean depth and flags top path-splitting features driving the anomaly score. |
| **14. Known Classification vs. Anomaly Detection** | Classification picks from a known menu (`5` labels); anomaly detection spots *"something unfamiliar"* outside normal baseline. | Engine 1 names known attacks (`DDoS`, `Port Scan`, etc.); Engine 2 surfaces unfamiliar/held-out traffic (`Dataset C`). | Dataset C `Heartbleed`: Engine 1 cannot name `"Heartbleed"` (untrained), while Engine 2 flags it `100%`. |

---

## Part C: Metrics & Evaluation Guide (Presenter Reference)

| Metric | Simple Meaning | Verified Value(s) & Scientific Caveat |
| :--- | :--- | :--- |
| **Accuracy** | Overall % of test flows classified correctly across all 5 classes. | DT: **`99.8649%`** vs. RF: `98.9037%` ($N = 386,379$). *Caveat:* Because `88.2%` of Test flows are `Normal`, high accuracy alone can hide catastrophic rare-class false alarms. |
| **Macro F1-Score** | Equal-weight average of F1 scores across all 5 classes (`Normal` counts the same as rare `Botnet`). | DT: **`0.943336`** (`94.33%`) vs. RF: `0.805042` (`80.50%`). Exposes RF's rare-class `Botnet` collapse (`0.141222` vs DT `0.753741`). |
| **Weighted F1-Score** | Class-size-weighted F1 average across all 5 classes. | DT: **`0.998701`** vs. RF: `0.992976`. |
| **False Positive Rate (Normal FPR)** | Fraction of benign traffic wrongly flagged as an attack (`False Alarms / 340,965 Benign Test Flows`). | DT: **`0.1417%`** (`483 / 340,965`) vs. RF: `1.2339%` (`4,207 / 340,965`). Baseline IF Protocol A: **`0.9497%`** (`3,238`); Protocol B: `0.9643%` (`3,288`); H9: **`0.9678%`** (`3,300`). |
| **Held-Out Detection Rate** | % of `254,888` held-out attack flows (Dataset C, 0 benign flows) flagged by the anomaly detector. | Active Baseline IF (Protocol A): **`22.88%`** (`58,306`); Protocol B: `22.98%` (`58,566`); Offline Candidate H9: **`55.49%`** (`141,448`). *Never call this "accuracy"!* |
| **Prediction Latency** | CPU wall-clock time to score a fixed batch of pre-extracted vectors. | Supervised Test (`386,379` flows): DT **`0.0794 s`** vs. RF `1.4046 s` (`17.68x`). Warm IF CPU (`50k` batch): Base `0.3483 s` vs. H9 `0.8574 s` (`2.46x`). |
| **Offline Throughput** | In-memory NumPy `float32` rows scored per second (excludes NIC packet capture / CICFlowMeter overhead). | DT: **`4,863,616 fps`** vs. RF: `275,074 fps`; Dataset C warm CPU: Base `149,116 fps` vs. H9 `61,118 fps` (`2.44x`). *Explicitly NOT 10 Gbps wire-speed capture.* |
| **Feature Contribution (`SHAP`)** | Exact probability shift added or subtracted by a flow feature relative to the `200`-flow background baseline (`~0.20`). | Top global feature: `min_seg_size_forward` (`0.080308` mean `|SHAP|`, `15.64%` share); additivity audit `max error = 1.4567e-7`. |
| **Anomaly Threshold ($\tau$)** | Exact benign 1st-percentile decision boundary calibrating false alarms to `<= 1.0%` on validation normal flows. | Active Protocol A: $\tau_{\text{raw}} = -0.134832$ ($\tau_A = +0.134832$). Protocol B Parity: `-0.134316`. Offline H9: `-0.074220`. |
