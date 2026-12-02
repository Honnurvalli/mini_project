# Phase 8 — Prompt 01: XAI-NIDS Initial Viva Question Bank (50 Questions)

**Project:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Evidence Reference:** `docs/PHASE6_PROMPT02_TECHNICAL_SOURCE_OF_TRUTH.md`, `docs/FINAL_ACADEMIC_PROJECT_REPORT.md`  

---

## Section 1: Basic Networking & NIDS Concepts (Q1–Q5)

**Q1. What is a Network Intrusion Detection System (NIDS), and why is it needed?**  
**A:** An NIDS monitors network traffic to detect unauthorized activity such as scans, denial-of-service floods, credential brute forcing, and botnet communication so SOC analysts can investigate threats before damage escalates.

**Q2. What is the difference between signature-based NIDS and ML/anomaly-based NIDS?**  
**A:** Signature NIDS (like Snort/Suricata rules) matches exact known patterns deterministically with low false alarms, but misses unmodeled variations and encrypted payloads. ML/anomaly NIDS learns statistical flow behavior to generalize across patterns or surface unusual outliers, provided false alarms are budgeted.

**Q3. What is network-flow data as opposed to raw packet capture (PCAP)?**  
**A:** Raw PCAP captures every byte of every packet, including payloads. A network flow aggregates bidirectional packets between two endpoints into summary statistics—such as duration, packet counts, byte lengths, inter-arrival times, and TCP flags—allowing scalable analysis even when payloads are encrypted.

**Q4. Does XAI-NIDS perform live packet capture or continuous network monitoring?**  
**A:** No. XAI-NIDS is an offline batch CSV analysis prototype. Users upload or preload CICIDS2017/76-feature netflow CSVs (up to `50,000` rows per batch); it does not capture live packets from a network interface card or stream live traffic continuously.

**Q5. Can XAI-NIDS block an attacker's IP address automatically?**  
**A:** No. It is strictly a read-only decision-support system for human SOC analysts. It computes risk scores, generates deduplicated alerts, logs analyst triage updates (`New -> Investigating -> Confirmed Threat / False Positive`), and exports CSVs, with zero automated firewall blocking or TCP resets.

---

## Section 2: Dataset & Preprocessing (Q6–Q12)

**Q6. What is CICIDS2017, and why did you select the `GeneratedLabelledFlows` (GLF) archive?**  
**A:** CICIDS2017 is a 5-day benchmark created by UNB CIC combining synthetic benign B-Profile users with 14 attack categories. Both official archives have `2,830,743` valid rows, but GLF contains `85` columns preserving `6` essential SOC telemetry attributes (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Protocol`, `Timestamp`) missing from the 79-column ML archive.

**Q7. How did you clean the raw GLF CSV files?**  
**A:** In `src/data_loader.py`, we read using `cp1252` encoding, dropped `288,602` blank padding rows (mostly in Thursday Morning Web Attacks) with null labels, stripped leading/trailing header whitespace, normalized en-dash characters, removed the exact duplicate column `Fwd Header Length.1`, and separated telemetry metadata from the `76` numeric features.

**Q8. Why were `7` metadata columns excluded from model training and inference?**  
**A:** Attributes like `Flow ID`, IPs, ports, protocol, and timestamps are testbed environment identifiers rather than invariant attack mechanics. Quarantining them in separate metadata tables prevents models from shortcut-learning specific IP addresses while keeping them available for SOC alert tables and Sankey topology charts.

**Q9. Where did missing (`NaN`) and infinite values appear, and how were they handled?**  
**A:** Zero-duration flows caused division-by-zero in rate columns: `1,358` `NaN` cells occurred exclusively in `Flow Bytes/s` alongside `2,867` total rows with `+inf`/`-inf` in `Flow Bytes/s` or `Flow Packets/s`. We mapped infinities to `NaN` via `sanitize_infinities()` and imputed them with a `SimpleImputer(strategy='median')` fitted strictly on the `1,803,098`-row training split, retaining `100%` of records (`0` dropped).

**Q10. Why is the dataset divided into Dataset A and Dataset C?**  
**A:** Dataset A (`2,575,855` flows) groups the six well-represented known labels into `5` modeled classes (`Normal`, `Port Scan`, `DDoS`, `Brute Force`, `Botnet`) across a `70/15/15` split (`1,803,098` train / `386,378` val / `386,379` test). Dataset C (`254,888` flows) isolates `9` held-out attack families completely excluded from supervised training so we can honestly test unsupervised novelty detection on unmodeled attacks.

**Q11. What is the cross-split duplicate feature-vector issue in CICIDS2017?**  
**A:** Because random row-wise splitting separates burst flows from the same attack session, our leakage audit (`cross_split_duplicate_leakage_audit.md`) found that `89,086` (`23.06%`) test flows—including `98.87%` of test `Port Scan` flows—have exact 76-feature duplicates in training. We therefore re-validated DT vs. RF on the strictly non-overlapping test subset ($N = 297,293$), confirming DT still outperforms RF (`99.885%` vs `99.365%` accuracy).

**Q12. What are the two preloaded sample CSV fixtures in `dashboard/`?**  
**A:** `dashboard/sample_flows.csv` has `50` rows and `84` columns (`76` features + `7` metadata + `Label`: `40` Dataset A test flows + `10` Dataset C held-out flows) used by the 1-click demo loader, and `dashboard/sample_76features_only.csv` has `20` rows and `76` numeric features only (no metadata or labels) to prove schema compatibility.

---

## Section 3: Machine Learning Algorithms (Q13–Q19)

**Q13. What is supervised learning, and how does Engine 1 use it?**  
**A:** Supervised learning learns patterns from labeled examples (`X -> y`). Engine 1 uses a balanced CART `DecisionTreeClassifier` trained on `1,803,098` labeled rows to predict `Normal`, `Port Scan`, `DDoS`, `Brute Force`, or `Botnet`.

**Q14. Why did you select a Decision Tree (`max_depth=20`) as the active operational classifier?**  
**A:** Empirically, it achieved superior rare-class balance and operational efficiency on the untouched test split: `99.8649%` accuracy, `0.943336` Macro F1, `75.37%` Botnet F1, `0.1417%` normal FPR (`483` false alarms), `35.22 KB` size, and `0.0794 s` batch latency, while providing transparent boolean rules and fast exact SHAP explanations.

**Q15. Why use Random Forest (`30` trees) as a benchmark if Decision Tree won?**  
**A:** Random Forest (`n_estimators=30`, `max_depth=15`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`) served as a rigorous ensemble baseline to test whether variance reduction helped. Instead, ensemble probability voting under heavy `class_weight='balanced'` skew inflated false Botnet alarms (`3,522` FPs, `7.61%` Botnet precision, `1.2339%` normal FPR), giving strong empirical justification for selecting the pruned Decision Tree.

**Q16. What is the difference between known-attack classification and anomaly detection?**  
**A:** Known-attack classification assigns a flow into one of `5` known categories seen during training, whereas anomaly detection checks whether a flow deviates from a learned model of benign baseline behavior—flagging unusual traffic without requiring prior attack labels or assigning a specific novel attack name.

**Q17. How does Isolation Forest work intuitively?**  
**A:** It builds `100` random binary trees by randomly picking features and split values. Rare or extreme anomalies sit far from dense normal clusters, so they get isolated much closer to the root of each tree (shorter average path length) than normal points.

**Q18. Why is Isolation Forest needed alongside the Decision Tree?**  
**A:** A supervised Decision Tree operates under a closed-world vocabulary (`5` classes) and can label an unfamiliar attack family as `Normal`. Adding a 1%-budget-calibrated Isolation Forest catches statistical outliers like `Heartbleed` or `DoS Hulk` floods that fall outside benign traffic patterns.

**Q19. What happens when the system encounters an unseen attack family?**  
**A:** The supervised Decision Tree classifies it into the closest of its `5` known labels (often `Normal`). If its flow profile diverges sharply from the `100,000` benign training baseline (`score <= -0.134832`), Isolation Forest flags `"Anomaly"`, routing a Decision-Tree-`Normal` flow into the `"Suspicious Anomaly (Potential Zero-Day / Novelty)"` analyst triage state.

---

## Section 4: Explainable AI (Q20–Q26)

**Q20. What is Explainable AI (XAI), and why is it critical in SOCs?**  
**A:** XAI refers to techniques that reveal how a model arrived at a prediction in human-understandable terms. In a SOC, analysts cannot act on unexplained alarms; explanations speed triage, distinguish real attacks from false positives, and support auditability.

**Q21. What is SHAP, and why did you use `TreeExplainer` instead of LIME or KernelSHAP?**  
**A:** SHAP assigns each of the `76` features an exact additive contribution to class probability based on Shapley values from cooperative game theory. While LIME and KernelSHAP use noisy random sampling (exponential complexity $O(2^{76})$), `TreeExplainer` computes exact interventional Shapley attributions for trees in deterministic polynomial time with zero sampling jitter.

**Q22. How did you verify that your SHAP attributions are mathematically valid?**  
**A:** Using `500` stratified validation flows (`100` per class) against a `200`-flow training background reference, we tested the efficiency/additivity axiom: $\sum \phi_{i,j,c} + E[P(c)] = P(Y=c \mid X_i)$. The observed maximum absolute error was `1.4567e-7` (`mean = 1.8510e-8`), far tighter than the `1.0e-4` threshold.

**Q23. What was the top global SHAP feature, and what is the Decision Tree root split?**  
**A:** Globally across `500` validation flows, `min_seg_size_forward` ranked #1 (`mean |SHAP| = 0.080308`, `15.64%` share), followed by `Bwd Packet Length Min` (`8.05%`) and `Init_Win_bytes_forward` (`7.33%`). Consistently, node `0` (root split) of the active Decision Tree tests `min_seg_size_forward <= 22.0`.

**Q24. What does a Decision Tree rule explanation show?**  
**A:** It traces the exact path of boolean threshold tests (`<=` / `>`) from root to leaf for that single flow, reporting path depth, observed feature values, leaf sample count, and class proportions in plain IF-THEN text.

**Q25. What does the Isolation Forest anomaly explanation method show?**  
**A:** Because SHAP in XAI-NIDS explains Engine 1 (Decision Tree) only, anomaly explanations traverse all `100` trees of the active Isolation Forest, computing the leaf-corrected path length $h_i(x) = e_i(x) + c(n_{\text{leaf}})$, path length ratio $R(x) = \bar{h}(x) / c(256)$ ($c(256) = 10.24869$), harmonized score $A(x) = -S(x)$ vs. $+0.134832$, and ranking features encountered on short isolation splits.

**Q26. Are SHAP values and rule paths proof of real-world causality?**  
**A:** No. As explicitly disclosed in the UI and Chapter 7.7, explanations describe *statistical associations and internal model partitions* across flow counters—they do not establish physical network causality or legal proof of intent.

---

## Section 5: Architecture, Risk Scoring & Dashboard Workflow (Q27–Q33)

**Q27. Walk through the end-to-end workflow when an analyst uses the dashboard.**  
**A:** On Page 2 (`Traffic Analysis`), the analyst uploads a CSV or clicks **Load 50-Flow Sample** (`<= 50,000` rows) $\to$ `9` validation guards + infinity/median preprocessing run without refitting $\to$ **Run Dual-Engine Analysis** executes DT and IF in `5,000`-row chunks $\to$ `compute_flow_risk()` assigns `0–100` risk and severity $\to$ `Low..Critical` flows (`>= 15.0`) enter `AlertStore` and `SourceTracker` $\to$ analyst inspects any flow on Page 3, topology on Page 4, alerts on Page 5, and benchmarks on Page 6.

**Q28. How does deterministic risk scoring (`0.0–100.0`) combine DT and IF outputs?**  
**A:** `compute_flow_risk()` uses three branches (`CLASS_BASE_RISK`: `Botnet 80`, `DDoS 80`, `Brute Force 60`, `Port Scan 35`, `Normal 5`; `ANOMALY_NORMALIZATION_SCALE = 0.12`):
- Benign (`Normal` + not anomaly): `[2.5, 5.0]` (`Informational`).
- Anomaly-only (`Normal` + anomaly): `45.0 + 20.0 * outlier_ratio` $\in [45.0, 65.0]$ (strictly bounded inside `Medium`).
- Known attack: `base * confidence`, plus `15.0 + 5.0 * outlier_ratio` if IF also flags anomaly (e.g., `DDoS` at `100%` + anomaly $\to$ `95.0 Critical`), clamped to `[0.0, 100.0]`.

**Q29. What are the five severity tiers and the `AlertStore` triage states?**  
**A:** Five severity bands: `Critical (>= 85.0)`, `High (70.0–84.9)`, `Medium (40.0–69.9)`, `Low (15.0–39.9)`, and `Informational (< 15.0)`. Actionable severities (`Low` through `Critical`, `R >= 15.0`) create deduplicated alerts initialized to `"New"` and updated by analysts across **`New -> Investigating -> Confirmed Threat / False Positive`** with per-alert prior-status audit history.

**Q30. How does Network Intelligence handle private RFC 1918 IP addresses?**  
**A:** `dashboard/source_analysis.py` separates private RFC 1918 LAN subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) from public WAN and loopback addresses. Because internal RFC 1918 IPs have no real-world physical location, `topology.py` renders a **logical** 3-stage Plotly Sankey (`Source Scope -> Destination Host -> Target Port`) and avoids fake world-map coordinates.

**Q31. How are invalid CSV uploads and Streamlit rerun edge cases handled (`M-1` & `F-1`)?**  
**A:** `dashboard/views/traffic_analysis.py` guards against empty files, header-only files, malformed syntax, encoding errors, missing columns, all-NaN columns, and `>50,000` rows. On invalid upload (`M-1`), `staged_dataset` is cleared to `None`; via content-hashed `last_handled_upload_id` (`F-1`), loading the 50-flow sample is never undone on rerun even if a prior CSV stays selected in `st.file_uploader`.

**Q32. Why does SHAP explanation run only on single flows (`N = 1`) instead of all 50,000 batch rows?**  
**A:** Computing 76-feature Shapley probability arrays and rendering charts for every row in a 50,000-flow upload would introduce unnecessary latency. Running SHAP on demand in single-flow mode (`N=1`) with SHA-256 vector caching keeps bulk scoring fast while giving deep diagnostics where the analyst clicks.

**Q33. Where are alerts and source profiles stored during a session?**  
**A:** In browser session memory (`st.session_state["alert_store"]`, `alert_history`, and `source_tracker`), with CSV download buttons on Pages 2, 4, and 5 for external export. This is a documented prototype boundary (future enhancement: SQLite/PostgreSQL persistence).

---

## Section 6: Evaluation Metrics (Q34–Q39)

**Q34. Why is overall accuracy (`99.86%` vs `98.90%`) alone insufficient for intrusion detection?**  
**A:** In CICIDS2017 Dataset A test data, `88.25%` (`340,965 / 386,379`) of flows are `Normal` while only `0.076%` (`295`) are `Botnet`. A model can exceed `98%` accuracy while generating thousands of false Botnet alarms or missing rare attacks completely. Macro F1 and Normal FPR expose those failures.

**Q35. What is the significance of the Normal False Positive Rate (FPR)?**  
**A:** Even a small benign FPR becomes a huge daily alert burden in enterprise traffic: on `340,965` benign test flows, RF's `1.2339%` FPR creates `4,207` false alarms, compared to only `483` false alarms under Decision Tree's `0.1417%` FPR (`~8.7x` reduction). Similarly, our Isolation Forest is explicitly budgeted at `~1.0%` benign FPR.

**Q36. Why did we report both Macro F1 and Weighted F1?**  
**A:** Weighted F1 weights each class by its support (so `Normal` dominates at `0.998701` DT vs `0.992976` RF). Macro F1 treats all `5` classes equally (`0.943336` DT vs `0.805042` RF), highlighting rare-class Botnet precision failure.

**Q37. What is the difference between offline batch throughput (`4.86M fps`) and production 10 Gbps line rate?**  
**A:** `4,863,616 flows/s` measures pure CPU `predict()` speed over RAM-resident `float32` NumPy arrays (`0.0794 s` for `386,379` flows). Live 10 Gbps production monitoring also incurs NIC packet capture, kernel ring-buffer copies, TCP state reassembly, and CICFlowMeter statistical feature extraction before inference even starts.

**Q38. Why can we NOT report "Accuracy" or "FPR" on Dataset C?**  
**A:** Dataset C (`254,888` rows) contains *only* held-out attack flows (`0` Normal rows). Without negative (`BENIGN`) samples in Dataset C, FPR and precision are undefined—only the held-out attack-family **detection rate** can be measured on Dataset C, while FPR is measured separately on Validation/Test Normal splits.

**Q39. Why are there two baseline Isolation Forest percentages (`22.88%` vs. `22.98%`)?**  
**A:** **Protocol A** (active model cutoff $\tau_{\text{raw}} = -0.134832$, calibrated on all `340,965` `val_normal` flows) flags `58,306 / 254,888 = 22.88%`. **Protocol B** (Stage 2 split-calibration parity $\tau_{\text{raw}} = -0.134316$, calibrated on `170,482` $\mathcal{V}_{\text{cal}}$ flows so Candidate H9 could be tested fairly out-of-sample on $\mathcal{V}_{\text{eval}}$) flags `58,566 / 254,888 = 22.98%`. The `+260` flow difference lies strictly between `+0.134316` and `+0.134832`.

---

## Section 7: Experimental Results, Candidate H9 & Research Contribution (Q40–Q46)

**Q40. What did McNemar's test and the non-overlapping subset test prove?**  
**A:** On the full test split ($N = 386,379$), DT was right while RF was wrong on `3,873` flows vs. `159` the reverse (`McNemar` $\chi^2 = 3,419.24$, $p < 10^{-300}$). Even after deleting all `89,086` exact training-duplicate rows ($N = 297,293$), DT maintained `99.885%` vs `99.365%` accuracy ($\chi^2 = 1,285.70$), proving DT's gain is not mere duplicate lookup.

**Q41. What is Candidate H9, and how does it compare to the Baseline Isolation Forest?**  
**A:** Candidate H9 scales Isolation Forest from `max_samples=256` (depth `8`), `max_features=1.0` to `max_samples=2048` (depth `11`), `max_features=0.50` (`38` random features/tree). Under Protocol B (`1.0%` budget), Dataset C detection jumps from `22.98%` (`58,566`) to **`55.49%` (`141,448`)** while holding independent benign Test Normal FPR at `0.9678%` (`<= 1.0%`).

**Q42. Why does Candidate H9 remain an offline benchmark rather than replacing the active Baseline Isolation Forest?**  
**A:** First, `99.73%` (`+82,658 / +82,882`) of H9's Dataset C improvement comes from a single volumetric category (`DoS Hulk`, `90.66%` of Dataset C), whereas slow-rate DoS (`slowloris`, `Slowhttptest`) dropped slightly (`-49`, `-8` flows) and Web SQL Injection/Brute Force stayed at `0.00%`. Second, deeper trees increase warm CPU scoring latency by **`2.44x`** (`61,118 fps` vs `149,116 fps`) and `if_candidate_H9.joblib` is `3.45x` larger (`589.9 KB` vs `171.2 KB`). Keeping Baseline active preserves our audited runtime baseline while transparently showing the research trade-off on Page 6.

**Q43. Does Isolation Forest anomaly detection guarantee zero-day attack detection?**  
**A:** No. Dataset C measures statistical novelty detection against nine historical CICIDS2017 attack families. Real-world zero-days that mimic normal flow sizes and rates, or rely on Layer-7 application payloads, can evade purely statistical flow detectors.

**Q44. What are the main limitations of flow-based detection revealed by your experiments?**  
**A:** Flow-level statistical aggregates cannot inspect HTTP/application payloads. As a result, at the `1.0%` operational false-alarm budget, **`Web Attack - Sql Injection` (`0/21`) and `Web Attack - Brute Force` (`0/1,507`) had `0.00%` detection** in both Baseline IF and Candidate H9 (`Web Attack - XSS` reached only `1.53%` / `10/652` under H9), confirming flow NIDS must complement—never replace—WAFs or Deep Packet Inspection (DPI).

**Q45. How was software quality verified before submission?**  
**A:** Every module (preprocessing, DT/RF training, IF calibration, SHAP additivity, rule/path fidelity, risk math, `AlertStore`, `SourceTracker`, Sankey, CSV validation, and `AppTest` 6-page workflows) is tested by **`275` passing pytest cases across `18` modules** (`0` failures, `0` skipped), live `HTTP 200` Streamlit startup (`smoke_test_streamlit.py`), and `6/6` verified artifact SHA-256 checksums.

**Q46. What is the honest academic contribution of this project?**  
**A:** Rather than inventing CART, Random Forest, Isolation Forest, or SHAP, our contribution lies in **leak-free systems engineering and rigorous empirical auditing**: separating known classification from budgeted outlier detection, exposing RF rare-class Botnet collapse and CICIDS2017 burst duplicates, reconciling Protocols A & B and H9's `DoS Hulk` skew, auditing SHAP additivity, and building a tested six-page Dark SOC analyst prototype.

---

## Section 8: Practical & Future Scope Questions (Q47–Q50)

**Q47. Why does `AlertStore` use `st.session_state` instead of a database right now?**  
**A:** To keep the student prototype lightweight, cross-platform, and zero-setup (`pip install -r requirements.txt` + `streamlit run`), while supporting persistent downstream workflows via CSV exports on Pages 2, 4, and 5. Migrating `AlertStore` to SQLite/PostgreSQL is an immediate future step.

**Q48. Why are desktop browser screenshots (`[FIGURE PLACEHOLDER 8.3]`) noted as pending?**  
**A:** Headless browser drivers (`playwright`, `selenium`, `pyppeteer`) are not installed in `.venv`. Rather than fabricating mock UI images, we verified all six pages and the Technical Settings drawer programmatically via `streamlit.testing.v1.AppTest` and live `HTTP 200` startup checks and transparently marked browser screenshots pending.

**Q49. Why is `pyarrow==26.0.0` included in `requirements.txt`?**  
**A:** All `12` processed CICIDS2017 train/validation/test/held-out dataset partitions under `dataset/processed/` are stored in Apache Parquet format and read/written by `pandas` via `pyarrow`. Pinning `pyarrow==26.0.0` alongside the other `12` exact `.venv` versions ensures complete reproducibility.

**Q50. If deployed into a real enterprise SOC later, what three steps would come next?**  
**A:** (1) Connect a live flow exporter like Zeek or Suricata via Kafka to our `PRIMARY_FEATURE_COLUMNS` schema, (2) pair flow scoring with Layer-7 WAF/DPI alerts to cover web payload blind spots, and (3) validate generalization on newer external datasets (e.g., UNSW-NB15 or temporal splits) with persistent database storage.
