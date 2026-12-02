# Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection

---

## Preliminary Pages & Administrative Details

```text
========================================================================================
[PROJECT REPORT TITLE]
EXPLAINABLE AI-BASED NETWORK INTRUSION DETECTION SYSTEM WITH KNOWN ATTACK
CLASSIFICATION AND ANOMALY DETECTION

A Project Report Submitted in Partial Fulfillment of the Requirements for the Degree of
[DEGREE_PLACEHOLDER: e.g., Bachelor of Technology / Bachelor of Engineering]
in
[DEPARTMENT_PLACEHOLDER: e.g., Department of Computer Science and Engineering / Cybersecurity]

By:
[CANDIDATE_NAME_PLACEHOLDER] ([ROLL_NUMBER_OR_STUDENT_ID_PLACEHOLDER])

Under the Guidance of:
[PROJECT_GUIDE_NAME_PLACEHOLDER] ([DESIGNATION_PLACEHOLDER])

[INSTITUTION_NAME_PLACEHOLDER]
[INSTITUTION_LOCATION_PLACEHOLDER]
[ACADEMIC_YEAR_OR_DATE_PLACEHOLDER: e.g., 2026-2027]
========================================================================================
```

> [!NOTE]
> **Institutional & Administrative Compliance Notice:**  
> Candidate identities, guide names, examination certificates, acknowledgments, and institutional details are maintained as explicit `[PLACEHOLDER]` fields to be completed prior to formal institutional binding.

---

### Certificate of Originality & Declaration

#### Certificate of the Guide
This is to certify that the project entitled **"Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection"** submitted by **`[CANDIDATE_NAME_PLACEHOLDER]`** (`[ROLL_NUMBER_PLACEHOLDER]`) in partial fulfillment of the requirements for the award of the degree of `[DEGREE_PLACEHOLDER]` in `[DEPARTMENT_PLACEHOLDER]` at `[INSTITUTION_NAME_PLACEHOLDER]` is an authentic work carried out under my supervision and guidance.

To the best of my knowledge, the matter embodied in this report has not been submitted elsewhere for the award of any degree or diploma.

**`[PROJECT_GUIDE_NAME_PLACEHOLDER]`**  
`[DESIGNATION_PLACEHOLDER]`, `[DEPARTMENT_PLACEHOLDER]`  
`[INSTITUTION_NAME_PLACEHOLDER]`  
Date: `[SUBMISSION_DATE_PLACEHOLDER]`

---

#### Candidate Declaration
I, **`[CANDIDATE_NAME_PLACEHOLDER]`**, declare that the project report entitled **"Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection"** represents my own independent work carried out under the guidance of `[PROJECT_GUIDE_NAME_PLACEHOLDER]`. All experimental results, system descriptions, derivations, and verification outcomes presented in this report have been reconciled against the source code, serialized artifacts, evaluation reports, and automated tests in this repository. External datasets, algorithms, tools, and literature are explicitly cited.

**`[CANDIDATE_NAME_PLACEHOLDER]`**  
`[ROLL_NUMBER_PLACEHOLDER]`, `[DEPARTMENT_PLACEHOLDER]`  
`[INSTITUTION_NAME_PLACEHOLDER]`  
Date: `[SUBMISSION_DATE_PLACEHOLDER]`

---

### Acknowledgments

I express my sincere gratitude to my project guide, **`[PROJECT_GUIDE_NAME_PLACEHOLDER]`**, for continuous technical guidance and constructive feedback throughout the design, validation, and documentation of this work.

I thank **`[HEAD_OF_DEPARTMENT_PLACEHOLDER]`**, Head of `[DEPARTMENT_PLACEHOLDER]`, and the academic leadership of `[INSTITUTION_NAME_PLACEHOLDER]` for providing the computing resources and academic environment required for this project.

I also acknowledge the Canadian Institute for Cybersecurity (CIC) at the University of New Brunswick for making the CICIDS2017 benchmark dataset [1] available to the research community.

`[CANDIDATE_NAME_PLACEHOLDER]`

---

## Abstract

Enterprise Security Operations Centers (SOCs) face a persistent operational tension between high false-alarm volumes, alert fatigue, and opaque machine learning outputs [7, 8, 9, 10]. Rule-based Network Intrusion Detection Systems (NIDS) reliably match known signatures but miss unfamiliar traffic patterns, whereas many supervised black-box classifiers achieve high aggregate accuracy at the cost of elevated false alarms on rare classes and limited interpretability. Regulatory transparency mandates, including the European Union AI Act [14] and GDPR Article 22 [15], further motivate human-understandable decision-support tools for security analysts.

This project presents the design, empirical evaluation, statistical validation, and operational implementation of an **Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)**. The system processes offline tabular network-flow CSV data over **76 canonical statistical flow features** extracted from the **CICIDS2017** benchmark [1] (`2,830,743` valid flow records), while strictly isolating 7 network telemetry attributes (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`) from model inputs. The detection architecture decouples known-attack classification from statistical anomaly detection:
- **Engine 1 (Supervised Operational Classifier):** A balanced CART Decision Tree [6] (`max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'`) trained on `1,803,098` flows across five operational classes (`Normal`, `Port Scan`, `DDoS`, `Brute Force`, `Botnet`). On the untouched test partition (`386,379` flows), the Decision Tree achieves **99.8649% accuracy**, **0.943336 Macro F1-score**, **0.998701 Weighted F1-score**, a **0.1417% normal false-positive rate** (`483` false alarms on `340,965` benign flows), and an offline CPU matrix batch latency of **0.0794 s** (`4,863,616` flows/s). Compared against a 30-tree Random Forest benchmark [5] (`98.9037%` accuracy, `0.805042` Macro F1, `0.992976` Weighted F1, `1.2339%` normal FPR, `1.4046 s` latency), the Decision Tree preserves rare **Botnet** detection (**75.37% F1**, `62.95%` precision) where Random Forest degrades (**14.12% F1**, `7.61%` precision with `3,522` false Botnet alarms). Paired statistical testing confirms this advantage across the full test set (McNemar $\chi^2 = 3,419.24$, $p < 10^{-300}$) and after removing `89,086` exact cross-split duplicate feature vectors ($N = 297,293$: `99.885%` vs. `99.365%` accuracy, $\chi^2 = 1,285.70$).
- **Engine 2 (Unsupervised Operational Anomaly Detector):** An Isolation Forest [4] (`100` trees, `max_samples=256`, `max_depth=8`) trained on `100,000` multi-day benign flows and calibrated at a 1.0% benign validation false-alarm budget ($\tau_{\text{raw}} = -0.134832$). On benign test traffic, it maintains a **0.9497% FPR** (`3,238 / 340,965`) and flags **22.88%** (`58,306 / 254,888`) of held-out unmodeled CICIDS2017 attack families (Dataset C; `22.98%` / `58,566` under split-calibration parity). In offline experimentation, hyperparameter Candidate H9 (`max_samples=2048`, `max_features=0.50`, $\tau_{\text{raw}} = -0.074220$) raises held-out Dataset C detection to **55.49%** (`141,448 / 254,888`) at a **0.9678% benign test FPR** with a `2.44x` CPU latency ratio; **DoS Hulk** accounts for `99.73%` of H9's net gain, while both detectors remain nearly blind to payload-level SQL Injection and Web Brute Force (`0.00%` at the 1.0% budget).
- **Multi-Perspective Explainability, Opt-In Hybrid Cascade & Modular Six-Page Dark SOC Dashboard:** For local flow inspection, XAI-NIDS combines deterministic Decision Tree boolean rule extraction, exact interventional `TreeExplainer` SHAP attributions [2, 3] (probability scale $\Delta P$; additivity verified on 500 validation flows with max error $1.4567 \times 10^{-7} < 10^{-4}$), and Isolation Forest leaf-corrected path-deviation profiles ($c(256) \approx 10.24869$). In addition, an experimentally validated **opt-in Hybrid Cascade** (`Decision Tree -> HistGradientBoostingClassifier g0.5`, gated at `max_prob < 1.0 - 1e-12`; `0.955325` Full Test Macro F1, `0.0874%` Normal FPR) is integrated as an explicit experimental sidebar mode without replacing the default Decision Tree or altering Isolation Forest; Stage-2 routed flow attributions use `TreeExplainer(model_output="raw")` strictly on the **raw log-odds / margin scale ($\Delta z$)**. These engines are operationalized inside a modular six-page **Modern Dark SOC** Streamlit dashboard (`Security Overview`, `Traffic Analysis`, `AI Detection & Explainability`, `Network Intelligence`, `Security Alerts`, `Model Performance`) with a collapsible Technical Settings & Documentation drawer, piecewise deterministic risk scoring (`0.0`–`100.0`), cumulative `AlertStore` triage, source profiling, and three-stage logical Sankey topology. The completed system is verified by **304 passing automated `pytest` cases across 21 modules** (`106.08 s`, `0` failed, `0` skipped), an HTTP `200` headless server health/root verification, and unchanged SHA-256 checksums across all serialized model and explainer artifacts.

---

## Master Table of Contents

```text
Preliminary Pages & Administrative Details
Abstract
Master Table of Contents
List of Tables
List of Figures
List of Acronyms & Abbreviations

Chapter 1: Introduction
  1.1 Introduction & Background Context
  1.2 Problem Statement
  1.3 Objectives
  1.4 Project Contributions & Scope Boundaries
  1.5 Organization of the Project Report

Chapter 2: Literature Review, Existing System & Research Gap
  2.1 Existing System Paradigms in Network Intrusion Detection
  2.2 Limitations of Existing System Approaches
  2.3 Machine Learning & Tree Ensembles in Netflow Analysis
  2.4 Explainable AI (XAI) in Cybersecurity
  2.5 Unsupervised Anomaly Detection & False-Alarm Calibration
  2.6 Critical Analysis of Cybersecurity Benchmark Datasets
  2.7 Research Gap & Motivation for the Proposed System

Chapter 3: Dataset Description & Acquisition
  3.1 Provenance & CICIDS2017 Benchmark Overview
  3.2 Testbed Environment & B-Profile Traffic Generation
  3.3 Dual-Archive Schema Comparison (GLF vs. MachineLearningCSV)
  3.4 Five-Day Capture Schedule & Raw Record Inventory
  3.5 Raw Class Distribution & Attack Taxonomy

Chapter 4: Data Preprocessing & Partition Integrity
  4.1 Column Normalization & 76-Feature Baseline Selection
  4.2 Metadata Isolation Policy
  4.3 Missing Values (Flow Bytes/s), Infinity Sanitization & Zero-Loss Imputation
  4.4 Five-Class Multiclass Harmonization Strategy
  4.5 Reconciled Stratified Train, Validation & Test Partitions
  4.6 Isolation of Held-Out Unmodeled Attack Families (Dataset C)
  4.7 Cross-Split Duplicate Feature Vectors & Group Entanglement Audit

Chapter 5: Proposed System & System Architecture
  5.1 Proposed System Overview
  5.2 System Architecture (Six-Tier Modular Design)
  5.3 Decoupled Dual-Engine Detection Core
  5.4 Post-Hoc Multi-Perspective Explainability Core
  5.5 Operational SOC Engine & Memory Safeguards

Chapter 6: Proposed Methodology & Detection Engines
  6.1 Proposed Methodology & End-to-End Pipeline
  6.2 Decision Tree Classifier (Operational Champion)
  6.3 Random Forest Benchmark (Offline Comparison)
  6.4 Isolation Forest Anomaly Detection & Threshold Calibration (Baseline & Candidate H9)
  6.5 Dual-Engine Inference & Analyst Triage Decision Logic

Chapter 7: Explainable AI, SHAP & Multi-Perspective Inspection
  7.1 Game-Theoretic Foundations & Shapley Axioms
  7.2 Interventional TreeExplainer Mechanics
  7.3 Stratified Background & Validation Sampling Strategy
  7.4 Mathematical Additivity Axiom Verification
  7.5 Global & Class-Wise SHAP Feature Attribution Analysis
  7.6 Native Decision Tree Rule Extraction & Isolation Forest Path Deviation
  7.7 Interpretive Boundaries (Non-Causal Guarantees)

Chapter 8: Risk Scoring, Alert Management & Dashboard Implementation
  8.1 Piecewise Deterministic Risk Scoring & Five Severity Categories
  8.2 Security Alert Lifecycle & Investigation History Management
  8.3 Repeated Malicious Source Profiling & Three-Stage Logical Topology
  8.4 Six-Page Modern Dark SOC Dashboard Implementation
  8.5 Sample CSV Fixtures, CSV Upload Validation & Rerun Hardening

Chapter 9: Experimental Setup, Results & Comparison of Models
  9.1 Experimental Setup, Software Stack & Evaluation Protocol
  9.2 Supervised Classification Results (Validation & Test Partitions)
  9.3 Comparison of Supervised Models & Rare-Class Botnet Analysis
  9.4 Paired Statistical Significance & Non-Overlapping Test Subset Validation
  9.5 Offline Matrix Throughput versus Production Line-Rate
  9.6 Unsupervised Novelty Detection Results (Baseline Protocols A & B)
  9.7 Comparison of Anomaly Models: Baseline vs. Candidate H9 (Offline Experimental)
  9.8 Phase 8B Hybrid Cascade Experimental Evaluation (`DT -> hgbc_regdeep_g0.5`)

Chapter 10: Testing and Validation
  10.1 Automated Regression Testing Framework
  10.2 Module-Level Unit, Explainability & SOC Component Testing
  10.3 Dashboard Consolidation, UI & Post-Phase 5 Regression Verification
  10.4 Live Streamlit Smoke Test & Artifact SHA-256 Verification
  10.5 Verification Boundaries (No Headless Browser Pixel Screenshots)

Chapter 11: Limitations & Future Enhancements
  11.1 System & Methodological Limitations
  11.2 Future Enhancements

Chapter 12: Conclusion
  12.1 Summary of Verified Accomplishments
  12.2 Operational Significance & Final Remarks

References
Appendices
  Appendix A: Complete 76 Statistical Flow Features Dictionary
  Appendix B: Modular Python & Dashboard Architecture Reference
  Appendix C: Reconciled Validation and Non-Overlapping Test Confusion Matrices
  Appendix D: Master 21-Module Automated Test Inventory (304 Tests)
  Appendix E: Hardware, Active Software Environment, Dataset & GitHub Setup Guide
```

---

### List of Tables

- **Table 3.1:** Comparative Archive Schema: `GeneratedLabelledFlows` (GLF) vs. `MachineLearningCSV` (ML)
- **Table 3.2:** Audited CICIDS2017 Five-Day Capture Schedule and File Inventory
- **Table 3.3:** Complete Raw Traffic Label Distribution Across `2,830,743` Valid Flows
- **Table 4.1:** Functional Categorization of the 76 Canonical Statistical Netflow Features
- **Table 4.2:** Reconciled Five-Class Stratification Across Train, Validation, and Test Partitions (Dataset A)
- **Table 4.3:** Inventory of Held-Out Attack Families (Dataset C, $N = 254,888$)
- **Table 4.4:** Cross-Partition Exact Feature-Vector Duplicate and Entity Overlap Summary
- **Table 6.1:** Verified Configurations of Operational and Experimental ML Artifacts
- **Table 6.2:** Combined Dual-Engine Inference & Exact Analyst Triage Outcomes (`dashboard/inference.py`)
- **Table 7.1:** SHAP Efficiency / Additivity Axiom Audit Across 500 Validation Flows
- **Table 7.2:** Top 10 Global Features Ranked by Mean Absolute SHAP Attribution
- **Table 8.1:** Piecewise Risk Scoring Weights (`CLASS_BASE_RISK`) and Severity Thresholds (`dashboard/risk_scoring.py`)
- **Table 8.2:** Consolidated Six-Page Modern Dark SOC Dashboard Navigation & Module Structure
- **Table 8.3:** Audited Dashboard Sample CSV Fixtures and Live Dual-Engine Summary Outputs
- **Table 9.1:** Decision Tree vs. Random Forest Performance Across Validation ($N=386,378$) and Test ($N=386,379$) Splits
- **Table 9.2:** Class-Wise Test Metrics Breakdown ($N = 386,379$)
- **Table 9.3:** Untouched Test Confusion Matrix — Champion Decision Tree ($N = 386,379$)
- **Table 9.4:** Untouched Test Confusion Matrix — Benchmark Random Forest ($N = 386,379$)
- **Table 9.5:** Paired Significance Tests & Cluster-Bootstrap 95% CIs (Full Test vs. Non-Overlapping $N = 297,293$)
- **Table 9.6:** Offline Batch Latency and In-Memory Matrix Throughput Comparison (`model_evaluation_metrics.json`)
- **Table 9.7:** Baseline Isolation Forest Protocols A and B — Benign Test FPR and Dataset C Reconciliation
- **Table 9.8:** Per-Family Novelty Detection Breakdown on Dataset C — Baseline IF (Protocols A & B) vs. Candidate H9
- **Table 9.9:** Benign False-Positive Rate Control Across Validation and Test Partitions (Baseline Split vs. Candidate H9)
- **Table 9.10:** Multi-Budget Operational Sweep on Dataset C (1.0%–3.0% FPR Budgets)
- **Table 9.11:** Warm CPU Batch Latency Comparison — Baseline IF vs. Candidate H9 (`PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`)
- **Table 9.12:** Phase 8B Hybrid Cascade (`DT -> hgbc_regdeep_g0.5`) Full Test ($N=386,379$) and Non-Overlapping Test ($N=297,293$) Summary
- **Table 10.1:** Master Automated Test Suite Scorecard Across 21 Test Modules (`304` Tests)
- **Table 10.2:** Protected Artifact Cryptographic Integrity Verification (SHA-256)
- **Table A.1:** Complete 76 Statistical Flow Features Dictionary
- **Table E.1:** Active `.venv` Reproducibility Environment & Pinned `requirements.txt` Audit

---

### List of Figures

- **Figure 5.1:** Six-Tier Modular XAI-NIDS System Architecture (Mermaid Schematic & Static Export `results/figures/fig_5_1_system_architecture.png`)
- **Figure 5.2:** Data Ingestion, Metadata Quarantine, Imputation & Partitioning Flowchart (Mermaid Schematic)
- **Figure 6.1:** Dual-Engine Detection & Exact Triage Routing Flow (Mermaid Schematic)
- **Figure 7.1:** Precomputed Global Mean `|SHAP|` Feature Importance Bar Plot (`results/shap/global_shap_bar_plot.png`) & Summary Plot (`results/shap/global_shap_summary_plot.png`)
- **Figure 7.2:** Precomputed Local SHAP Waterfall Attribution Plots Across Five Classes (`results/shap/local_explanation_*.png`)
- **Figure 7.3:** Post-Hoc Multi-Perspective Flow Inspector Pipeline (Mermaid Schematic)
- **Figure 8.1:** Security Alert Lifecycle State Diagram (`AlertStore`, `dashboard/alerts.py`)
- **Figure 8.2:** Three-Stage Logical Netflow Topology Sankey Structure (`dashboard/topology.py`)
- **`[FIGURE PLACEHOLDER 8.3]`:** Modern Dark SOC Six-Page Browser Screenshots (`results/phase5/dashboard_screenshots/` pending — Playwright/Selenium absent)
- **Figure 9.1:** Supervised Untouched Test Confusion Matrices & Class-Wise F1-Score (`results/figures/fig_9_1_supervised_comparison.png`)
- **Figure 9.2:** Active Baseline Isolation Forest vs. Offline Candidate H9 Held-Out, FPR & Latency Comparison (`results/figures/fig_9_2_baseline_vs_h9_comparison.png`)

---

### List of Acronyms & Abbreviations

| Acronym | Definition |
| :--- | :--- |
| **API** | Application Programming Interface |
| **B-Profile** | Behavior-Profile (Synthetic user background traffic generator in CICIDS2017) |
| **C2** | Command and Control |
| **CART** | Classification and Regression Trees [6] |
| **CI** | Confidence Interval |
| **CIC** | Canadian Institute for Cybersecurity |
| **CSV** | Comma-Separated Values |
| **DDoS** | Distributed Denial of Service |
| **DoS** | Denial of Service |
| **DOI** | Digital Object Identifier |
| **DPI** | Deep Packet Inspection |
| **FPR** | False Positive Rate |
| **GDPR** | General Data Protection Regulation (Regulation EU 2016/679) [15] |
| **GLF** | `GeneratedLabelledFlows` archive (CICIDS2017) |
| **IAT** | Inter-Arrival Time |
| **IF** | Isolation Forest [4] |
| **LIME** | Local Interpretable Model-agnostic Explanations |
| **ML** | Machine Learning |
| **MSS** | Maximum Segment Size |
| **NIC** | Network Interface Card |
| **NIDS** | Network Intrusion Detection System |
| **PCAP** | Packet Capture format |
| **RFC** | Request for Comments (IETF specification, e.g., RFC 1918 private addressing) |
| **RF** | Random Forest [5] |
| **ROC-AUC** | Area Under the Receiver Operating Characteristic Curve |
| **SHAP** | SHapley Additive exPlanations [2, 3] |
| **SOC** | Security Operations Center |
| **SQLi** | Structured Query Language Injection |
| **TCP / UDP** | Transmission Control Protocol / User Datagram Protocol |
| **UNB** | University of New Brunswick |
| **WAF** | Web Application Firewall |
| **wAP** | Prevalence-Weighted Average Precision |
| **XAI** | Explainable Artificial Intelligence |
| **XSS** | Cross-Site Scripting |

---

## Chapter 1: Introduction

### 1.1 Introduction & Background Context
Modern enterprise networks combine cloud services, remote access gateways, web applications, and distributed internal endpoints, resulting in rapidly expanding volumes of network telemetry. Security Operations Centers (SOCs) rely on Network Intrusion Detection Systems (NIDS) as an essential analytical layer for identifying reconnaissance, denial-of-service floods, brute-force authentication attempts, and botnet command-and-control activity.

However, SOC analysts routinely face **alert fatigue** caused by high volumes of low-fidelity alarms and limited diagnostic context [8, 9]. Empirical studies of operational SOC alert streams show that analysts spend substantial time manually correlating raw packet or flow statistics to separate true attacks from benign triggers [8, 9]. Without transparent justifications and strict false-alarm bounds, automated alerts lose analyst trust and operational utility [7, 10].

### 1.2 Problem Statement
Conventional intrusion detection deployments exhibit two structural limitations:
1. **Signature Blindness vs. False-Alarm Inflation:** Signature-based NIDS engines detect known byte patterns deterministically but miss unmodeled attack variations. Conversely, supervised machine learning classifiers can model complex statistical patterns across flow summaries, yet aggressive class-rebalancing in ensemble models can trigger thousands of false positives on normal traffic when rare attack classes represent less than 0.1% of flows.
2. **Lack of Actionable Interpretability:** Standard black-box models output predicted labels or uncalibrated probabilities without exposing which flow measurements drove the decision or how far a connection deviates from normal network baselines. At the same time, emerging governance frameworks such as the **European Union AI Act (Regulation EU 2024/1689)** [14] and **GDPR Article 22 (Regulation EU 2016/679)** [15] emphasize human oversight and explainability in high-impact automated decision systems.

### 1.3 Objectives
The project addresses these operational challenges through six engineering and research objectives:
1. **Leak-Free Netflow Ingestion & Preprocessing:** Construct a reproducible 76-feature statistical netflow pipeline over **CICIDS2017** [1] that isolates network telemetry identifiers (`Flow ID`, IPs, ports, timestamps) and labels from model inputs and preserves 100% of records through training-fitted median imputation.
2. **Decoupled Dual-Engine Detection:** Pair a fast supervised CART Decision Tree [6] (`Engine 1`) for five known attack categories with an unsupervised Isolation Forest [4] (`Engine 2`) calibrated to a strict 1.0% benign validation false-alarm budget for unmodeled outlier discovery.
3. **Comparative Benchmarking & Statistical Validation:** Benchmark the operational Decision Tree against a Random Forest [5] using paired significance tests and non-overlapping test subsets, and evaluate an offline hyperparameter candidate (**Candidate H9**) against the Baseline Isolation Forest across held-out attack families (**Dataset C**) without conflating operational and experimental roles.
4. **Verified Multi-Perspective Explainability:** Integrate three complementary flow-level explanations—native Decision Tree IF-THEN rule extraction, interventional `TreeExplainer` SHAP attributions [2, 3] verified against the mathematical efficiency/additivity axiom, and Isolation Forest path-deviation diagnostics—presented explicitly as non-causal model explanations.
5. **Modular Modern Dark SOC Dashboard:** Operationalize the backend inside a six-page Streamlit dashboard incorporating piecewise deterministic risk scoring, cumulative `AlertStore` triage lifecycles, repeated offender profiling, three-stage logical network topology, and a collapsible technical documentation drawer.
6. **Automated Regression & Integrity Verification:** Validate data hygiene, mathematical invariants, inference workflows, UI navigation/state persistence, and artifact SHA-256 checksums via an automated `pytest` regression suite and live HTTP startup verification.

### 1.4 Project Contributions & Scope Boundaries
Notice that this project does not claim to invent CART Decision Trees [6], Random Forests [5], Isolation Forests [4], or SHAP [2, 3]; rather, its contributions lie in architectural integration, rigorous empirical auditing, and operational software engineering:
- **Rare-Class False-Alarm Comparison:** Demonstrates on `386,379` test flows (and `297,293` non-overlapping flows) that a depth-constrained CART Decision Tree (`75.37%` Botnet F1, `0.1417%` normal FPR) outperforms a 30-tree Random Forest (`14.12%` Botnet F1, `1.2339%` normal FPR, `3,522` Botnet false positives) with a `17.68x` batch prediction speedup (`0.0794 s` vs. `1.4046 s`).
- **Dual-Protocol Unsupervised & Experimental Evaluation:** Reconciles Baseline Isolation Forest Dataset C detection across full-validation (`58,306 / 254,888 = 22.88%` at $\tau_{\text{raw}} = -0.134832$) and split-validation (`58,566 / 254,888 = 22.98%` at $\tau_{\text{raw}} = -0.134316$) calibration protocols, and benchmarks offline Candidate H9 (`141,448 / 254,888 = 55.49%` at `0.9678%` test benign FPR), transparently attributing `99.73%` of H9's net gain to `DoS Hulk`.
- **Axiomatically Audited Multi-Perspective XAI:** Verifies SHAP additivity within $10^{-4}$ ($\max \epsilon = 1.4567 \times 10^{-7}$) and unifies SHAP attributions with deterministic rule paths and tree isolation depths inside a standardized payload contract.
- **Six-Page Dark SOC Prototype & Hardened Ingestion:** Delivers a modular six-page Streamlit interface (`dashboard/views/*.py`) supporting 50-flow & 20-flow preloaded demonstrations, user-uploaded CSV validation (UTF-8/`cp1252` fallback + partial coercion diagnostics), an explicit opt-in **Experimental Hybrid Cascade** mode (`DT -> hgbc_regdeep_g0.5` when `max_prob < 1.0 - 1e-12`) with dual-scale SHAP (`ΔP` vs. `Δz`), `AlertStore` audit histories, and `304 / 304` passing regression tests across `21` modules.

**Strict Scope Boundaries:**
- XAI-NIDS analyzes **uploaded or preloaded tabular CSV netflow files** (up to `50,000` rows per batch); it does **not** perform live packet capture (PCAP sniffing), continuous streaming network monitoring, or automated firewall IP blocking.
- Dataset C tests **held-out CICIDS2017 attack families**, not guaranteed real-world zero-day detection.
- SHAP values, rule paths, and IF path-deviation scores describe internal model behavior; they are **non-causal**.
- Dashboard verification relies on Streamlit `AppTest` simulation and HTTP `200` server startup checks; headless browser pixel screenshots were not captured because `playwright`, `selenium`, and `pyppeteer` are absent from `.venv`.

### 1.5 Organization of the Project Report
Chapter 2 reviews existing intrusion detection systems, XAI literature, and benchmark datasets. Chapters 3 and 4 detail CICIDS2017 acquisition, preprocessing, partition reconciliation, and duplicate-vector auditing. Chapters 5 and 6 describe the system architecture, ML models, Candidate H9 experiment, and dual-engine triage. Chapters 7 and 8 present SHAP / multi-perspective explainability, risk scoring, alert management, and the six-page Dark SOC dashboard. Chapters 9 and 10 report experimental results, statistical validation, and test outcomes. Chapters 11 and 12 summarize limitations, future work, and conclusions, followed by References and Appendices A–E.

---

## Chapter 2: Literature Review, Existing System & Research Gap

### 2.1 Existing System Paradigms in Network Intrusion Detection
Network intrusion detection has evolved across three broad paradigms surveyed in recent literature [7, 10]:
1. **Signature- and Rule-Based NIDS:** Tools such as Snort, Suricata, and Zeek match packet headers or reassembled byte payloads against deterministic rule sets. They deliver low false-positive rates on matching rules but require continuous signature curation and fail when traffic is encrypted or structurally modified.
2. **Classical Statistical Anomaly Detection:** Early anomaly engines flag deviations from learned traffic thresholds (e.g., byte bursts or connection entropy) without labeled attack signatures, but natural heavy-tailed enterprise traffic often induces severe false-alarm volumes unless thresholds are explicitly budgeted [8, 9].
3. **Machine Learning Flow-Based NIDS:** Following flow exporters such as CICFlowMeter (`[TOOL-01]`), tabular classifiers ingest connection summary vectors (durations, packet size moments, inter-arrival times, TCP flags) [7, 10]. Tree-based learners—CART Decision Trees [6] and Random Forests [5]—remain widely used on netflow tables because split rules are invariant to monotonic feature scaling and run without GPU acceleration.

### 2.2 Limitations of Existing System Approaches
Prior systems exhibit four practical drawbacks documented across cybersecurity surveys [7, 8, 9, 10]:
- **Closed-World Assumption in Supervised Models:** Purely supervised classifiers can only assign labels from their training vocabulary; novel or unmodeled attack families are silently misclassified into known categories (often `Normal`).
- **False-Alarm Storms & Alert Fatigue:** Operational SOC studies by Chhetri et al. (2024) [8] and Yang et al. (2024) [9] demonstrate that high-volume, uncalibrated false positives quickly overwhelm Tier-1 analysts and lead to alert dismissal.
- **Rare-Class Instability Under Class Weighting:** Balancing heavily skewed datasets (e.g., <0.1% Botnet flows) across unpruned ensemble voters can inflate boundary false alarms by an order of magnitude.
- **Opaque Outputs Without Operational Workflow:** Many black-box ML prototypes stop at offline accuracy tables, providing neither feature-level explanations nor structured risk prioritization, alert state tracking, and host/port visualization.

### 2.3 Machine Learning & Tree Ensembles in Netflow Analysis
Breiman et al. (1984) formalized CART Decision Trees [6] using recursive Gini impurity partitioning, while Breiman (2001) introduced Random Forests [5] to reduce variance via bootstrap aggregation and random feature subspaces. Although Random Forests frequently improve accuracy on balanced datasets, extreme class imbalance (`>1,000:1`) in intrusion telemetry makes probability voting sensitivity critical—motivating direct empirical comparison rather than assuming ensemble dominance.

### 2.4 Explainable AI (XAI) in Cybersecurity
XAI surveys for traffic classification and intrusion detection [7, 10] highlight explainability as essential for analyst verification and regulatory accountability (e.g., EU AI Act [14] and GDPR Article 22 [15], cited here strictly as external transparency context). Model-agnostic methods like LIME suffer from stochastic perturbation variance, whereas **SHAP** (Lundberg & Lee, 2017 [2]), grounded in cooperative game theory (Shapley, 1953 [13]), uniquely satisfies local accuracy, missingness, and consistency properties. For tree models, **TreeExplainer** (Lundberg et al., 2020 [3]) computes exact Shapley attributions in polynomial time $O(T \cdot L \cdot D^2)$ instead of exponential sampling, eliminating approximation jitter.

### 2.5 Unsupervised Anomaly Detection & False-Alarm Calibration
Liu, Ting, and Zhou (2008) introduced **Isolation Forest** [4], exploiting the principle that rare statistical outliers are isolated closer to the root of random binary partitions than dense normal points. While Isolation Forest avoids the $O(N^3)$ kernel scaling bottleneck of One-Class SVMs on large datasets, default thresholds (`0.0`) fail in heavy-tailed netflow distributions. Calibrating score quantiles explicitly against a target benign false-alarm budget ($\le 1.0\%$) directly bridges algorithmic anomaly scoring with SOC capacity [8, 9].

### 2.6 Critical Analysis of Cybersecurity Benchmark Datasets
Benchmark evaluations have highlighted persistent dataset validity issues:
- **KDD Cup 99 / NSL-KDD:** Tavallaee et al. (2009) [12] documented ~78% training and ~75% test record duplication in KDD Cup 99 alongside outdated 1990s traffic distributions, proposing NSL-KDD as a deduplicated alternative.
- **UNSW-NB15:** Moustafa and Slay (2015) [11] synthesized modern protocol attacks via IXIA traffic generators at smaller scale (~2.54M packets/flows across synthetic fixtures).
- **CICIDS2017:** Sharafaldin, Lashkari, and Ghorbani (2018) [1] captured 5 days of physical testbed traffic combining B-Profile benign users with 14 attack types. Despite richer modern protocols, CICIDS2017 exhibits structural padding, encoding quirks, missing/infinite rate cells, single-day attack schedules, and cross-split burst duplicates—requiring strict preprocessing and held-out family isolation rather than uncritical row-wise accuracy reporting.

### 2.7 Research Gap & Motivation for the Proposed System
Synthesizing the reviewed literature reveals three actionable gaps that motivate XAI-NIDS:
1. **Fragmented Supervised vs. Unsupervised Pipelines:** Most academic NIDS studies optimize supervised classification or unsupervised anomaly detection separately rather than combining both engines with a calibrated false-alarm budget and transparent triage rules.
2. **Unverified Explainability Mechanics:** Studies rarely combine deterministic tree-rule traversal, anomaly tree path-deviation profiling, and axiomatically audited SHAP attributions (checking exact additivity tolerance and preventing metadata shortcut features).
3. **Lack of End-to-End SOC Workflow Prototyping:** Academic evaluations rarely bridge ML evaluation with deterministic risk scoring, cumulative alert triage state machines, source/target topology mapping, and automated UI/pipeline regression testing.

---

## Chapter 3: Dataset Description & Acquisition

### 3.1 Provenance & CICIDS2017 Benchmark Overview
XAI-NIDS uses the **CICIDS2017** benchmark dataset [1] published by the Canadian Institute for Cybersecurity (UNB; `https://www.unb.ca/cic/datasets/ids-2017.html`). Flows were extracted from five days of packet captures using **CICFlowMeter** (`[TOOL-01]`).

### 3.2 Testbed Environment & B-Profile Traffic Generation
The CICIDS2017 testbed separated an internal **Victim Network** (Windows and Linux hosts, domain controller, web/database servers) from an external **Attack Network** [1]. Background benign activity was generated via the **B-Profile system**, modeling 25 human users across HTTP, HTTPS, FTP, SSH, SMTP, POP3, and IMAP [1].

### 3.3 Dual-Archive Schema Comparison (GLF vs. MachineLearningCSV)
Two official ZIP archives reside in `dataset/raw/cicids2017/`. Table 3.1 compares their audited properties (`docs/dataset_source.md`, `docs/preprocessing_plan.md`).

| Dimension | `GeneratedLabelledFlows` (GLF) | `MachineLearningCSV` (ML) | Architectural Selection |
| :--- | :---: | :---: | :--- |
| **Archive Size / SHA-256 Prefix** | `283,876,488 B` (`7bdbef28...`) | `235,102,953 B` (`c3f26274...`) | Both retained for provenance |
| **Total Columns** | **85 columns** | 79 columns | GLF retains 6 essential SOC telemetry columns |
| **SOC Telemetry Columns** | `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Protocol`, `Timestamp` | Stripped (omitted) | **GLF selected** as primary ingestion source |
| **Common Target Port** | `Destination Port` | `Destination Port` | Quarantined from model features |
| **Raw Row Count** | `3,119,345` rows | `2,830,743` rows | GLF Thursday Morning has `288,602` empty padding lines |
| **Valid Data Rows** | **`2,830,743`** | **`2,830,743`** | Exact 100% valid-row match after dropping null labels |
| **Encoding** | Windows-1252 (`cp1252`) | UTF-8 (`\ufffd` replacement) | Read GLF with `encoding='cp1252'` |

**Table 3.1:** Comparative Archive Schema: `GeneratedLabelledFlows` (GLF) vs. `MachineLearningCSV` (ML).

### 3.4 Five-Day Capture Schedule & Raw Record Inventory
All captures span Monday, July 3, 2017 to Friday, July 7, 2017 across eight daily CSV files (Table 3.2).

| Capture Window (July 2017) | CSV File Name | Raw Rows (GLF) | Valid Records | Recorded Traffic Classes |
| :--- | :--- | :---: | :---: | :--- |
| **Monday** (03/07) | `Monday-WorkingHours.pcap_ISCX.csv` | 529,918 | **529,918** | `BENIGN` (529,918) |
| **Tuesday** (04/07) | `Tuesday-WorkingHours.pcap_ISCX.csv` | 445,909 | **445,909** | `BENIGN`, `FTP-Patator`, `SSH-Patator` |
| **Wednesday** (05/07) | `Wednesday-workingHours.pcap_ISCX.csv` | 692,703 | **692,703** | `BENIGN`, `DoS Hulk`, `GoldenEye`, `slowloris`, `Slowhttptest`, `Heartbleed` |
| **Thursday AM** (06/07) | `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 458,968 | **170,366** *(288,602 blank dropped)* | `BENIGN`, `Web Attack` (`Brute Force`, `XSS`, `Sql Injection`) |
| **Thursday PM** (06/07) | `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 288,602 | **288,602** | `BENIGN`, `Infiltration` |
| **Friday AM** (07/07) | `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 191,033 | **191,033** | `BENIGN`, `Bot` |
| **Friday PM 1** (07/07) | `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 286,467 | **286,467** | `BENIGN`, `PortScan` |
| **Friday PM 2** (07/07) | `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 225,745 | **225,745** | `BENIGN`, `DDoS` |
| **Total Corpus** | **8 CSV Files Across 5 Days** | **3,119,345** | **2,830,743** | **15 Raw Labels (1 Benign, 14 Attack Categories)** |

**Table 3.2:** Audited CICIDS2017 Five-Day Capture Schedule and File Inventory.

### 3.5 Raw Class Distribution & Attack Taxonomy
Table 3.3 lists the exact audited counts across all `2,830,743` valid records.

| Raw CSV Label | Valid Flows | % of Total | Project Partition Role |
| :--- | :---: | :---: | :--- |
| `BENIGN` | 2,273,097 | 80.3004% | Dataset A — `Normal` |
| `DoS Hulk` | 231,073 | 8.1630% | Dataset C — Held-Out |
| `PortScan` | 158,930 | 5.6144% | Dataset A — `Port Scan` |
| `DDoS` | 128,027 | 4.5227% | Dataset A — `DDoS` |
| `DoS GoldenEye` | 10,293 | 0.3636% | Dataset C — Held-Out |
| `FTP-Patator` | 7,938 | 0.2804% | Dataset A — `Brute Force` |
| `SSH-Patator` | 5,897 | 0.2083% | Dataset A — `Brute Force` |
| `DoS slowloris` | 5,796 | 0.2048% | Dataset C — Held-Out |
| `DoS Slowhttptest` | 5,499 | 0.1943% | Dataset C — Held-Out |
| `Bot` | 1,966 | 0.0695% | Dataset A — `Botnet` |
| `Web Attack – Brute Force` | 1,507 | 0.0532% | Dataset C — Held-Out |
| `Web Attack – XSS` | 652 | 0.0230% | Dataset C — Held-Out |
| `Infiltration` | 36 | 0.0013% | Dataset C — Held-Out |
| `Web Attack – Sql Injection` | 21 | 0.0007% | Dataset C — Held-Out |
| `Heartbleed` | 11 | 0.0004% | Dataset C — Held-Out |
| **Total Valid Flows** | **2,830,743** | **100.0000%** | **100% Preserved in 12 Parquet Files** |

**Table 3.3:** Complete Raw Traffic Label Distribution Across `2,830,743` Valid Flows.

---

## Chapter 4: Data Preprocessing & Partition Integrity

### 4.1 Column Normalization & 76-Feature Baseline Selection
`src/data_loader.py` strips leading/trailing header whitespace across all 85 GLF columns, eliminates `288,602` empty padding lines via `df[df['Label'].notna()]`, normalizes `cp1252` en-dashes (`0x96`) to ASCII hyphens (`-`), and drops the exact duplicate header `Fwd Header Length.1`. Separating `7` telemetry columns and `1` target `Label` leaves **76 canonical statistical flow features** (`PRIMARY_FEATURE_COLUMNS`, stored as `float32`), summarized in Table 4.1 and listed individually in Appendix A.

| Protocol Feature Group | Feature Count | Example Features | Analytical Significance |
| :--- | :---: | :--- | :--- |
| **Inter-Arrival Times (IAT)** | 17 | `Flow IAT Mean`, `Flow IAT Std`, `Fwd IAT Total`, `Bwd IAT Max` | Separates burst floods/beacons from interactive human pacing |
| **Packet Length & Segment Stats** | 16 | `Bwd Packet Length Min`, `Fwd Packet Length Max`, `Average Packet Size` | Distinguishes empty ACK/SYN probes from data transfers |
| **TCP Flag Counts** | 10 | `FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Count` | Captures scan handshakes and connection teardowns |
| **Active & Idle Times** | 8 | `Active Mean/Std/Max/Min`, `Idle Mean/Std/Max/Min` | Captures periodic beaconing and slow-loris hold durations |
| **Subflow & Bulk Aggregates** | 12 | `Subflow Fwd/Bwd Packets/Bytes`, `Fwd/Bwd Avg Bytes/Bulk` | Summarizes sustained unidirectional transfer sessions |
| **TCP Header & Window Metrics** | 7 | `min_seg_size_forward`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward` | Fingerprints TCP stack/window choices of scan or attack tools |
| **Flow Rates & Ratios** | 6 | `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Down/Up Ratio` | Quantifies transmission intensity and directional asymmetry |
| **Total Canonical Features** | **76** | Complete list in Appendix A (`Table A.1`) | Strictly aligned across train, validation, test, held-out & UI |

**Table 4.1:** Functional Categorization of the 76 Canonical Statistical Netflow Features.

### 4.2 Metadata Isolation Policy
Seven network telemetry fields—`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, and `Timestamp`—are extracted into parallel `*_metadata.parquet` files and never passed into supervised or unsupervised ML estimators. Excluding environmental identifiers prevents classifiers from memorizing static testbed host IP addresses or port numbers directly (`src/preprocessing.py`, `dashboard/inference.py`), though it does not eliminate inherent cross-split identical flow vectors (Section 4.7).

### 4.3 Missing Values (`Flow Bytes/s`), Infinity Sanitization & Zero-Loss Imputation
Across the `2,830,743` valid raw rows, invalid floating-point measurements arise exclusively from zero-duration division in two rate attributes (`docs/dataset_source.md` Section 6.3; `docs/preprocessing_plan.md` Section 4.4):
- **Missing (`NaN`) Cells:** Exactly **1,358 NaN cells** across **1,358 rows** (`409` in `BENIGN` / Dataset A; `949` in `DoS Hulk` / Dataset C), occurring **exclusively in `Flow Bytes/s`**. Every one of those `1,358` rows simultaneously contains an infinite value in `Flow Packets/s`.
- **Infinite Values (`+inf` / `-inf`):** Exactly **2,867 unique rows** (`1,918` in Dataset A, `949` in Dataset C) contain infinite values in `Flow Bytes/s` or `Flow Packets/s` (`1,509` inf-only rows + `1,358` NaN+inf rows). All remaining 74 numerical features in these rows are finite.
- **Zero-Loss Imputation Protocol (`src/preprocessing.py`):** `sanitize_infinities()` converts `+inf`/`-inf` to `NaN`, and `SimpleImputer(strategy='median')` is **fitted strictly on the `1,803,098`-row training partition** (`models/preprocessor.joblib`, zero max deviation against empirical training medians verified by `cross_split_duplicate_leakage_audit.md`). All `2,830,743` records (`100%` retention, including rare `Botnet` flows) are preserved.

### 4.4 Five-Class Multiclass Harmonization Strategy
Six raw CICIDS2017 labels (`2,575,855` flows, `90.9957%` of corpus) with sufficient representation form **Dataset A**: `Normal` (`BENIGN`), `Port Scan` (`PortScan`), `DDoS` (`DDoS`), `Brute Force` (`FTP-Patator` + `SSH-Patator`), and `Botnet` (`Bot`). Because CICIDS2017 attack campaigns were executed on single calendar windows (Tuesday Brute Force, Friday AM Botnet, Friday PM PortScan/DDoS), a day-based split leaves zero training samples for major classes; therefore stratified random splitting (`random_state=42`) was chosen for Dataset A, paired with held-out family isolation in Dataset C.

### 4.5 Reconciled Stratified Train, Validation & Test Partitions
Direct inspection of `dataset/processed/{train,val,test}_labels.parquet`, `models/preprocessor.joblib['metadata']`, and `results/reports/model_evaluation_metrics.json` yields the reconciled 70/15/15 split in Table 4.2. (Note: `12` snappy-compressed Parquet files occupy ~`429.4 MB` on disk with `0` NaN/Inf cells and exact row-index alignment.)

| Operational Class Label | Total Dataset A Flows | Train Partition (70%) | Validation Partition (15%) | Test Partition (15%, Untouched) |
| :--- | :---: | :---: | :---: | :---: |
| **Normal** | 2,273,097 | 1,591,167 | 340,965 | 340,965 |
| **Port Scan** | 158,930 | 111,251 | 23,839 | 23,840 |
| **DDoS** | 128,027 | 89,619 | 19,204 | 19,204 |
| **Brute Force** | 13,835 | 9,685 | 2,075 | 2,075 |
| **Botnet** | 1,966 | 1,376 | 295 | 295 |
| **Dataset A Total** | **2,575,855** | **1,803,098** | **386,378** | **386,379** |

**Table 4.2:** Reconciled Five-Class Stratification Across Train, Validation, and Test Partitions (Dataset A).

### 4.6 Isolation of Held-Out Unmodeled Attack Families (Dataset C)
The remaining **254,888 records** (`9.0043%` of valid flows) across nine unmodeled attack categories are quarantined in `heldout_*.parquet` (**Dataset C**, Table 4.3). Dataset C contains **zero benign flows** and is used exclusively to evaluate statistical novelty detection outside the supervised training repertoire.

| Held-Out Attack Category | Record Count | % of Dataset C | Primary Day | Behavioral / Protocol Profile |
| :--- | :---: | :---: | :--- | :--- |
| `DoS Hulk` | 231,073 | 90.6567% | Wednesday | High-rate HTTP GET/POST flood with randomized headers |
| `DoS GoldenEye` | 10,293 | 4.0382% | Wednesday | HTTP Keep-Alive connection-pool exhaustion |
| `DoS slowloris` | 5,796 | 2.2740% | Wednesday | Slow partial HTTP header transmission |
| `DoS Slowhttptest` | 5,499 | 2.1574% | Wednesday | Low-bandwidth slow HTTP body reads |
| `Web Attack - Brute Force` | 1,507 | 0.5912% | Thursday AM | HTTP POST form authentication guessing |
| `Web Attack - XSS` | 652 | 0.2558% | Thursday AM | Script payloads embedded in HTTP GET requests |
| `Infiltration` | 36 | 0.0141% | Thursday PM | Multi-stage exploitation and internal scanning |
| `Web Attack - Sql Injection` | 21 | 0.0082% | Thursday AM | SQL syntax injection inside standard HTTP parameters |
| `Heartbleed` | 11 | 0.0043% | Wednesday | OpenSSL TLS heartbeat buffer over-read (CVE-2014-0160) |
| **Total Dataset C** | **254,888** | **100.0000%** | **Multi-Day** | **Dedicated Unsupervised Held-Out Attack Benchmark** |

**Table 4.3:** Inventory of Held-Out Attack Families (Dataset C, $N = 254,888$).

### 4.7 Cross-Split Duplicate Feature Vectors & Group Entanglement Audit
An empirical leakage and duplicate audit (`results/experiments/cross_split_duplicate_leakage_audit.md`) verified that while row indices are 100% mutually exclusive and preprocessor fitting is leak-free, random row-wise splitting of automated netflow bursts creates exact 76-feature duplicate vectors across partitions (Table 4.4).

| Audit Metric | Train vs. Val | Train vs. Test | Train vs. Held-Out (C) | Analytical Impact |
| :--- | :---: | :---: | :---: | :--- |
| **Shared Unique 76-D Feature Vectors** | 32,514 | **32,735** | 107 | `107` Dataset C vectors match training `Normal` rows (`4,926` flows) |
| **Evaluation Records With Exact Train Twin** | `88,882` (`23.00%`) | **`89,086` (`23.06%`)** | `4,926` (`1.93%`) | `98.87%` (`23,570 / 23,840`) of test `Port Scan` flows duplicate train vectors |
| **Shared `Flow ID` / `Source IP` Entities** | `203,643` / `9,078` | `203,447` / `9,081` | — | Distinguishes an untouched benchmark split from independent external traffic |
| **Conflicting-Label Vector Types** | `107` | `121` | `107` | Single-packet or aborted handshakes create irreducible Bayes overlap |

**Table 4.4:** Cross-Partition Exact Feature-Vector Duplicate and Entity Overlap Summary.

Consequently, benchmark test scores (`99.8649%` DT accuracy) must be interpreted within the CICIDS2017 distribution and supplemented with non-overlapping subset validation (`Section 9.4`) and held-out family benchmarking (`Sections 9.6–9.7`).

---

## Chapter 5: Proposed System & System Architecture

### 5.1 Proposed System Overview
The proposed **XAI-NIDS** framework is a decoupled, dual-engine offline netflow analysis and SOC decision-support prototype. Rather than replacing human analysts or deploying an uncalibrated black-box classifier, the system:
1. Validates uploaded or preloaded CSV batches strictly against the 76-feature schema while quarantining 7 telemetry metadata columns and optional ground-truth `Label`.
2. Evaluates each flow in parallel using a fast CART Decision Tree (`Engine 1`) and a 1%-budget-calibrated Isolation Forest (`Engine 2`).
3. Computes a piecewise continuous risk score (`0.0`–`100.0`), five severity levels, four analyst triage states, cumulative deduplicated alerts, repeated source profiles, and three-stage logical network topologies.
4. Delivers on-demand, multi-perspective explanations (Decision Tree boolean rules, exact interventional SHAP attributions, and Isolation Forest path-deviation profiles) inside a consolidated **six-page Modern Dark SOC** Streamlit dashboard (`dashboard/app.py`, `dashboard/views/*.py`).

### 5.2 System Architecture (Six-Tier Modular Design)
Figure 5.1 depicts the current modular six-tier architecture aligned with the Phase 4–5 frontend redesign and Post-Phase 5 fixes.

```mermaid
flowchart TD
    subgraph T1["Tier 1: Offline CSV Ingestion & Hygiene"]
        CSV["Uploaded / Sample Netflow CSV\n(<= 50,000 rows)"] --> VAL["Schema Validation & Coercion\n(dashboard/inference.py)"]
        VAL --> META["7 Metadata Cols + Optional Label\n(Quarantined for SOC UI Only)"]
        VAL --> CLEAN["sanitize_infinities + Frozen SimpleImputer\n(models/preprocessor.joblib)"]
    end

    subgraph T2["Tier 2: 76-Feature Canonical Matrix"]
        CLEAN --> X76["76 Statistical Netflow Features (float32, 5,000-row chunks)"]
    end

    subgraph T3["Tier 3: Decoupled Dual-Engine Core"]
        X76 --> DT["Engine 1: Active Decision Tree\n(decision_tree.joblib, depth=20)"]
        X76 --> IF["Engine 2: Active Baseline Isolation Forest\n(isolation_forest.joblib, tau=-0.134832)"]
        X76 -. "Offline Benchmarks Only (Page 6)" .-> RF_H9["Random Forest (30 trees) & Candidate H9"]
    end

    subgraph T4["Tier 4: Post-Hoc Multi-Perspective XAI Core"]
        X76 --> RULES["DT Rule Extraction\n(src/rule_extraction.py)"]
        X76 --> SHAP["SHAP TreeExplainer\n(models/shap_explainer.joblib)"]
        X76 --> PATH["IF Leaf-Corrected Path Deviation\n(src/anomaly_detection.py)"]
        RULES & SHAP & PATH --> SVC["Unified Payload Service & SHA-256 Cache\n(src/explainability_services.py)"]
    end

    subgraph T5["Tier 5: SOC Operational Analytics (In-Memory)"]
        DT & IF --> TRI["4-State Triage & Piecewise Risk Engine\n(dashboard/risk_scoring.py)"]
        META & TRI --> ALERT["Cumulative AlertStore & Audit History\n(dashboard/alerts.py)"]
        META & TRI --> SRC["SourceTracker (RFC 1918 vs WAN)\n(dashboard/source_analysis.py)"]
        META & TRI --> TOPO["3-Stage Logical Sankey Topology\n(dashboard/topology.py)"]
    end

    subgraph T6["Tier 6: Six-Page Modern Dark SOC UI (dashboard/views/*.py)"]
        TRI & ALERT & SRC & TOPO & SVC & RF_H9 --> UI["1. Security Overview\n2. Traffic Analysis\n3. AI Detection & Explainability\n4. Network Intelligence\n5. Security Alerts\n6. Model Performance\n+ Technical Settings & Documentation Drawer"]
    end
```

**Figure 5.1:** Six-Tier Modular XAI-NIDS System Architecture (Aligned with Phase 4–5 Redesign).

![Figure 5.1: Static High-Resolution Six-Tier Modular XAI-NIDS System Architecture](../results/figures/fig_5_1_system_architecture.png)

*Figure 5.1 (Static Print/PDF Export):* High-resolution schematic (`results/figures/fig_5_1_system_architecture.png`, generated from `results/figures/source/generate_architecture_diagram.py` alongside editable Mermaid source `fig_5_1_system_architecture.mmd`) depicting offline CSV ingestion, strict metadata quarantine, active runtime engines vs. offline benchmarks, post-hoc XAI, and session-scoped six-page SOC analytics.

Figure 5.2 summarizes the preprocessing and data-partitioning workflow implemented in `src/data_loader.py` and `src/preprocessing.py`.

```mermaid
flowchart LR
    RAW["8 GLF Daily CSVs\n(3,119,345 raw rows, cp1252)"] --> DROP["Drop Null Labels\n(-288,602 empty padding lines)"]
    DROP --> STRIP["Strip Headers & Drop\nFwd Header Length.1"]
    STRIP --> SEP["Split 7 Telemetry Cols +\nLabel + 76 Numerical Features"]
    SEP --> PART{"Label Scope"}
    PART -->|"6 Known Labels (2,575,855)"| DA["Dataset A (70/15/15 Stratified)\nTrain 1,803,098 | Val 386,378 | Test 386,379"]
    PART -->|"9 Unmodeled Attacks (254,888)"| DC["Dataset C (Held-Out Novelty)\nheldout_*.parquet"]
    DA --> IMP["Fit Median Imputer Strictly on Train\n(models/preprocessor.joblib)"]
    IMP --> PARQ["Transform Train / Val / Test / Heldout\n-> 12 Parquet Files (~429.4 MB)"]
```

**Figure 5.2:** Data Ingestion, Metadata Quarantine, Imputation & Partitioning Flowchart.

### 5.3 Decoupled Dual-Engine Detection Core
Separating Engine 1 (supervised multiclass classifier) from Engine 2 (unsupervised outlier detector) preserves native probabilistic and anomaly signals until analyst triage. Offline benchmark models (`models/random_forest.joblib` and `models/experiments/if_candidate_H9.joblib`) remain decoupled from live batch scoring and are surfaced solely in Model Performance analytics (Page 6).

### 5.4 Post-Hoc Multi-Perspective Explainability Core
Because tree traversal and background-masked Shapley decomposition add per-flow computation, explanations run **on demand** in single-flow mode ($N=1$) via `explain_flow_comprehensive()` (`src/explainability_services.py`), keeping bulk inference latency low while caching flow explanations by SHA-256 vector fingerprint across Streamlit reruns.

### 5.5 Operational SOC Engine & Memory Safeguards
To run reliably on constrained host systems (~2 GB RAM budget for batch processing), `dashboard/inference.py` restricts CSV uploads to **`MAX_UPLOAD_ROWS = 50,000`** rows (`MAX_UPLOAD_ROWS` constant, line 58), computes batch predictions in **`DEFAULT_BATCH_SIZE = 5,000`** chunks (line 59), converts imputed blocks into contiguous `float32` NumPy arrays, and never refits preprocessors during inference.

---

## Chapter 6: Proposed Methodology & Detection Engines

### 6.1 Proposed Methodology & End-to-End Pipeline
During offline model construction (`Epoch 1`), the `1,803,098`-row training matrix trained both supervised classifiers (`src/model_training.py`), while `100,000` multi-day benign training rows fitted the Baseline Isolation Forest (`src/anomaly_detection.py`). All model selection and 1.0% threshold calibration used only the validation split (`386,378` flows, including `340,965` benign flows) before touching the `386,379`-row test split or the `254,888`-row Dataset C benchmark. During interactive dashboard usage (`Epoch 2`), validated CSV inputs pass identically through `sanitize_infinities()` $\to$ frozen `preprocessor.joblib.transform()` $\to$ dual-engine inference $\to$ piecewise risk scoring $\to$ `AlertStore`/`SourceTracker` ingestion.

### 6.2 Decision Tree Classifier (Operational Champion)
Engine 1 uses scikit-learn's **CART `DecisionTreeClassifier`** [6] (`models/decision_tree.joblib`), minimizing weighted Gini impurity $I_G(m) = 1 - \sum_{c=0}^{4} p_{m, c}^2$. Extreme class skew (`1,591,167` Normal vs. `1,376` Botnet in training) is addressed without discarding benign flows by setting `class_weight='balanced'` ($w_c = N / (C \cdot N_c)$) alongside structural regularization (`max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `random_state=42`). The serialized tree inspects root feature index `67` (`min_seg_size_forward <= 22.0`) and occupies **`35,221` bytes (`35.22 KB`)** on disk.

### 6.3 Random Forest Benchmark (Offline Comparison)
For comparative benchmarking (`src/model_training.py` lines 250–310), a **`RandomForestClassifier`** [5] (`models/random_forest.joblib`) was trained on the exact same `1,803,098` training partition using conservative memory parameters: **`n_estimators=30`**, **`max_depth=15`**, **`max_features='sqrt'`** ($\approx 9$ features/split), **`min_samples_split=10`**, **`min_samples_leaf=5`**, **`class_weight='balanced'`**, **`bootstrap=True`**, `n_jobs=1`, `random_state=42`. Its serialized file size is **`794,347` bytes (`794.35 KB`)**. Because validation and test evaluation revealed severe rare-class Botnet false-alarm inflation, Random Forest is retained strictly as an offline comparison benchmark.

### 6.4 Isolation Forest Anomaly Detection & Threshold Calibration (Baseline & Candidate H9)
Isolation Forest [4] isolates observations via random feature/value splits across $T = 100$ binary isolation trees (`bootstrap=False`, `contamination='auto'`, `random_state=42`). Normalized average path length $c(n) = 2H(n - 1) - 2(n - 1)/n$ converts mean observed depth $E(h(x))$ into an anomaly score $s(x, n) = 2^{-E(h(x))/c(n)}$. Scikit-learn's raw `decision_function(x)` returns $S(x) = 0.5 - s(x, n)$ (more negative = more anomalous), which the project also expresses in harmonized positive form $A(x) = -S(x)$ (higher = more anomalous).

- **Training Population (`100,000` Stratified Benign Flows):** Monday `23,344`; Tuesday `19,020`; Wednesday `19,359`; Thursday `20,065`; Friday `18,212` (`results/reports/isolation_forest_metrics.json`).
- **Operational Baseline Calibration — Protocol A (Full Validation Normal, $N=340,965$):** Serialized in `models/isolation_forest.joblib`, locking the 1.0% percentile threshold at **`-0.13483178615570068`** ($\tau_{\text{harm}} = +0.134832$). At this cutoff, $S(x) \le -0.134832$ (equivalently $A(x) \ge +0.134832$) triggers `Anomaly`.
- **Stage 2 Split-Calibration Parity — Protocol B & Offline Experimental Candidate H9:** During Stage 2 four-stage hyperparameter screening (`T0` raw features, `F0` all 76 features, `S0`–`S3` subspace ratios, `H0`–`H11` grid), benign validation flows were split 50/50 into calibration $\mathcal{V}_{\text{cal\_normal}}$ ($N=170,482$) and evaluation $\mathcal{V}_{\text{eval\_normal}}$ ($N=170,483$) subsets, creating a baseline parity cutoff of $\tau_{\text{raw}} = -0.13431595265865326$ ($\tau_A = +0.134316$). From the 12 `H`-series models (`results/experiments/stage2_hyperparameter_grid.md`), **Candidate H9** (`n_estimators=100`, `max_samples=2048`, `max_depth=11`, `max_features=0.50`, `c(2048)=14.40416`, calibrated $\tau_{\text{raw}} = -0.07422010600566864$ / $\tau_A = +0.074220$) achieved the highest weighted Average Precision (`wAP = 0.269529` vs. baseline `0.180011`) while obeying the $\le 1.0\%$ FPR gate. **Candidate H9 remains strictly an offline experimental benchmark candidate** in `models/experiments/if_candidate_H9.joblib`.

Table 6.1 consolidates all verified model specifications across operational and experimental artifacts.

| Artifact | Algorithm & Exact Parameters | Training Data | Threshold ($\tau_{\text{raw}}$) | Operational Status |
| :--- | :--- | :--- | :---: | :--- |
| `models/decision_tree.joblib` | CART `DecisionTreeClassifier`, `gini`, `max_depth=20`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'` | Dataset A Train (`1,803,098`) | Argmax probability | **Active Operational (Engine 1 Default)** |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | `HistGradientBoostingClassifier`, `max_iter=300`, `n_iter_=85`, `max_leaf_nodes=63`, `min_samples_leaf=30`, `l2=2.0`, `lr=0.06`, `gamma=0.5` | Dataset A Train (`1,803,098`) | Routed iff Stage-1 DT `max_prob < 1.0 - 1e-12`; decoded via `target_classes` | **Opt-In Experimental Cascade Stage 2** |
| `models/random_forest.joblib` | `RandomForestClassifier`, `n_estimators=30`, `max_depth=15`, `max_features='sqrt'`, `min_samples_split=10`, `min_samples_leaf=5`, `class_weight='balanced'` | Dataset A Train (`1,803,098`) | Argmax probability | **Offline Benchmark Only** (Page 6) |
| `models/isolation_forest.joblib` | `IsolationForest`, `n_estimators=100`, `max_samples=256` (depth 8), `max_features=1.0`, `contamination='auto'` | `100,000` benign Train flows (5 days) | **`-0.134832`** (Protocol A); `-0.134316` (Protocol B parity) | **Active Operational (Engine 2)** |
| `models/experiments/if_candidate_H9.joblib` | `IsolationForest`, `n_estimators=100`, `max_samples=2048` (depth 11), `max_features=0.50`, `contamination='auto'` | `100,000` benign Train flows (5 days) | **`-0.074220`** (Protocol B only) | **Offline Experimental Candidate Only** (Page 6) |

**Table 6.1:** Verified Configurations of Operational and Experimental ML Artifacts.

### 6.5 Dual-Engine Inference & Analyst Triage Decision Logic
`run_dashboard_inference()` (`dashboard/inference.py` lines 350–369) combines Engine 1's predicted class with Engine 2's threshold flag (`score <= -0.13483178615570068`) into four analyst triage states (Table 6.2 and Figure 6.1). Unlike earlier design drafts, **no probability cutoff (`0.70`) is applied** in triage routing.

| Decision Tree Output | Isolation Forest Flag | Exact Emitted `Analyst Triage Status` (`dashboard/inference.py`) | Operational Triage Interpretation |
| :--- | :--- | :--- | :--- |
| Known Attack (`pred != "Normal"`) | `Anomaly` ($S(x) \le \tau_{\text{raw}}$) | **`Confirmed Attack ({pred}) [High Severity]`** | Both signature match and statistical baseline outlier detected |
| Known Attack (`pred != "Normal"`) | `Normal` ($S(x) > \tau_{\text{raw}}$) | **`Attack Signature ({pred})`** | Signature matches known attack while flow volume sits in baseline |
| `Normal` | `Anomaly` ($S(x) \le \tau_{\text{raw}}$) | **`Suspicious Anomaly (Potential Zero-Day / Novelty)`** | Unmodeled statistical outlier flagged for triage (UI indicator, not verified zero-day proof) |
| `Normal` | `Normal` ($S(x) > \tau_{\text{raw}}$) | **`Benign Traffic`** | Consistent with normal baseline; Informational priority |

**Table 6.2:** Combined Dual-Engine Inference & Exact Analyst Triage Outcomes (`dashboard/inference.py`).

```mermaid
flowchart TD
    FLOW["76-Feature Flow Vector x"] --> DT["Engine 1: Decision Tree\nPredicts Class c & Confidence P"]
    FLOW --> IF["Engine 2: Isolation Forest\nFlags Anomaly iff S(x) <= -0.134832"]
    DT & IF --> CHK1{"c != Normal?"}
    CHK1 -->|Yes| CHK2{"Anomaly?"}
    CHK2 -->|Yes| S1["Confirmed Attack (c) [High Severity]"]
    CHK2 -->|No| S2["Attack Signature (c)"]
    CHK1 -->|No| CHK3{"Anomaly?"}
    CHK3 -->|Yes| S3["Suspicious Anomaly (Potential Zero-Day / Novelty)"]
    CHK3 -->|No| S4["Benign Traffic"]
```

**Figure 6.1:** Dual-Engine Detection & Exact Triage Routing Flow.

---

## Chapter 7: Explainable AI, SHAP & Multi-Perspective Inspection

### 7.1 Game-Theoretic Foundations & Shapley Axioms
SHAP [2] models a single netflow prediction as a cooperative game [13] over the $|F| = 76$ statistical flow features, assigning each feature $j$ its marginal contribution $\phi_{j, c}$ to class probability $P(Y = c \mid X)$:
$$\phi_{j, c} = \sum_{S \subseteq F \setminus \{j\}} \frac{|S|! (|F| - |S| - 1)!}{|F|!} \left[ v(S \cup \{j\}) - v(S) \right]$$

In Shapley's original 1953 formulation [13], the unique allocation is characterized by **three axioms**: *Symmetry*, *Carrier* (requiring both efficiency over any carrier subset $C$ and zero payoff for non-members), and *Additivity*. In modern machine learning literature [2], Carrier is standardly separated into *Efficiency (Local Accuracy)* and *Dummy (Null Player)*, yielding four properties: Efficiency ($\sum_{j=1}^{76} \phi_{i,j,c} + E[P(c)] = P(Y=c \mid X_i)$), Symmetry, Dummy, and Additivity [2, 13].

### 7.2 Interventional TreeExplainer Mechanics
Because model-agnostic Shapley estimation scales exponentially ($O(2^{76})$), XAI-NIDS uses **`shap.TreeExplainer`** [3] configured for the default Decision Tree with `model_output='probability'` and `feature_perturbation='interventional'`. Interventional perturbation breaks correlations between input features against an empirical background matrix in polynomial time $O(T \cdot L \cdot D^2)$ ($T = 1$, $D = 20$), eliminating stochastic sampling jitter (`models/shap_explainer.joblib`) and yielding probability-scale attributions ($\Delta P$). When a user opts into the experimental **Hybrid Cascade** mode and a flow is routed to Stage-2 `HistGradientBoostingClassifier` (`max_prob < 1.0 - 1e-12`), `shap 0.54.1` raises `NotImplementedError` for multiclass HGBC under `model_output='probability'`; therefore, Stage-2 routed flows use `shap.TreeExplainer(hgbc_model, model_output='raw')` (`tree_path_dependent`) and are explicitly presented on the **raw log-odds / margin scale ($\Delta z$)**—strictly separated from and never combined with Stage-1 $\Delta P$ values. **Scope boundary:** SHAP explains supervised classifiers (Engine 1 DT or Stage-2 HGBC); it does not explain Engine 2 (Isolation Forest).

### 7.3 Stratified Background & Validation Sampling Strategy
Two balanced samples (`random_state=42`) prevent class skew or test contamination (`docs/shap_explainability.md`, `results/shap/shap_execution_audit.json`):
- **Background Reference (`200` Training Flows):** `40` flows per class across all 5 modeled classes from `train_features.parquet`, yielding balanced expected base values (~`0.20` per class).
- **Audit Evaluation Sample (`500` Validation Flows):** `100` flows per class across all 5 classes from `val_features.parquet` (keeping `test_features.parquet` untouched), producing attribution tensor shape `(500, 76, 5)` in `1.229 s`.

### 7.4 Mathematical Additivity Axiom Verification
Evaluating $\epsilon_{i, c} = | (\sum_{j=1}^{76} \phi_{i, j, c} + E[P(c)]) - P(Y = c \mid X_i) |$ across all `500 × 5` instance-class pairs yields Table 7.1 (`results/shap/shap_execution_audit.json`).

| Verification Metric | Observed Empirical Value | Required Tolerance | Status |
| :--- | :---: | :---: | :--- |
| **Maximum Absolute Error ($\max \epsilon$)** | **`1.4567 × 10^-7`** (`1.456729e-07`) | `1.0 × 10^-4` | **PASSED** (3 orders below bound) |
| **Mean Absolute Error ($\bar{\epsilon}$)** | **`1.8510 × 10^-8`** (`1.850991e-08`) | `1.0 × 10^-4` | **PASSED** |
| **Evaluated Validation Sample** | `500` flows (`100` / class × `5` classes) | Complete sample | **`additivity_holds: true`** |

**Table 7.1:** SHAP Efficiency / Additivity Axiom Audit Across 500 Validation Flows.

### 7.5 Global & Class-Wise SHAP Feature Attribution Analysis
Table 7.2 ranks the top 10 features by mean absolute SHAP value across all `500` validation instances and 5 classes (`results/shap/global_feature_importance.csv`), alongside precomputed global and local visualizations in `results/shap/` (Figures 7.1 and 7.2).

| Rank | Feature Name | Mean `|SHAP|` | Relative Share | Protocol Significance |
| :---: | :--- | :---: | :---: | :--- |
| **1** | `min_seg_size_forward` | `0.080308` | **15.64%** | Minimum forward TCP segment/header length; distinguishes probe packets & options |
| **2** | `Bwd Packet Length Min` | `0.041348` | **8.05%** | Minimum server response size; separates empty ACKs from payload replies |
| **3** | `Init_Win_bytes_forward` | `0.037656` | **7.33%** | Client initial TCP window advertisement (OS/scanner stack indicator) |
| **4** | `Total Length of Bwd Packets` | `0.033656` | **6.55%** | Cumulative server outbound byte payload |
| **5** | `Fwd Packets/s` | `0.029534` | **5.75%** | Client transmission packet rate (flood vs. interactive traffic) |
| **6** | `Init_Win_bytes_backward` | `0.029531` | **5.75%** | Server initial TCP window advertisement |
| **7** | `Flow Bytes/s` | `0.026938` | **5.24%** | Aggregate bidirectional bandwidth intensity |
| **8** | `ACK Flag Count` | `0.024171` | **4.71%** | TCP ACK count separating incomplete probes from established sessions |
| **9** | `Total Length of Fwd Packets` | `0.022440` | **4.37%** | Cumulative client outbound byte payload |
| **10** | `Fwd Packet Length Max` | `0.021714` | **4.23%** | Maximum forward packet size |

**Table 7.2:** Top 10 Global Features Ranked by Mean Absolute SHAP Attribution.

![Global SHAP Feature Importance Bar Plot](../results/shap/global_shap_bar_plot.png)
![Global SHAP Summary Beeswarm Plot](../results/shap/global_shap_summary_plot.png)

**Figure 7.1:** Precomputed Global Mean `|SHAP|` Feature Importance Bar Plot and Summary Beeswarm Plot (`results/shap/global_shap_bar_plot.png`, `results/shap/global_shap_summary_plot.png`).

![Local SHAP Explanation - DDoS](../results/shap/local_explanation_ddos.png)
![Local SHAP Explanation - Botnet](../results/shap/local_explanation_botnet.png)

**Figure 7.2:** Representative Precomputed Local SHAP Waterfall Explanations for DDoS and Botnet Flows (with additional `normal`, `port_scan`, and `brute_force` plots stored in `results/shap/local_explanation_*.png`).

### 7.6 Native Decision Tree Rule Extraction & Isolation Forest Path Deviation
To provide full transparency across both engines, `src/explainability_services.py` unifies three explanation services (`docs/explainability_integration_contract.md`, Figure 7.3):
1. **Native Decision Tree Rule Extraction (`src/rule_extraction.py`):** Traverses the exact binary nodes from root (`min_seg_size_forward <= 22.0000`) to leaf, emitting ordered boolean conditions, leaf node ID, weighted/unweighted leaf proportions, and a plain-language IF-THEN summary.
2. **SHAP Feature Attributions (`src/shap_explainability.py`, `dashboard/explainability.py`):** Decomposes Stage-1 Decision Tree class probability shifts ($\Delta P$) relative to the 200-flow background reference, or—when opt-in Cascade routes a flow to Stage-2 HGBC—decomposes raw log-odds margins ($\Delta z$) via `TreeExplainer(model_output='raw')` with explicit unit separation, paired with plain-language descriptions across all 76 `FEATURE_DESCRIPTIONS`.
3. **Isolation Forest Path-Deviation Profile (`src/anomaly_detection.py`):** Traverses all 100 trees of the active Baseline Isolation Forest, computing leaf-size-corrected path lengths $h_i(x) = e_i(x) + c(n_{\text{leaf}})$ with baseline expected path length **`c(256) = 10.248689925634562`**, normalized path ratio $R(x) = \bar{h}(x) / c(256)$, harmonized score $A(x) = -S(x)$ vs. threshold $+0.134832$, and ranked features encountered most frequently along short isolation paths.

```mermaid
flowchart LR
    X1["Selected Flow Vector (1 x 76)"] --> R1["Service 1: DT Rule Extraction\n(Boolean Path & Leaf Purity)"]
    X1 --> R2["Service 2: SHAP TreeExplainer\n(Exact Probability Attributions)"]
    X1 --> R3["Service 3: IF Path Deviation\n(100-Tree Depth h(x) vs c(256)=10.24869)"]
    R1 & R2 & R3 --> COMP["explain_flow_comprehensive()\nJSON-Serializable Contract & SHA-256 UI Cache"]
```

**Figure 7.3:** Post-Hoc Multi-Perspective Flow Inspector Pipeline (`src/explainability_services.py`).

### 7.7 Interpretive Boundaries (Non-Causal Guarantees)
SHAP attributions, extracted tree rules, and Isolation Forest path ratios describe **how the trained models partition statistical netflow counters**. They do not establish physical causality, root software exploit vectors, Layer-7 payload semantics, or legal proof of malicious intent.

---

## Chapter 8: Risk Scoring, Alert Management & Dashboard Implementation

### 8.1 Piecewise Deterministic Risk Scoring & Five Severity Categories
Every analyzed flow receives a deterministic risk score $R \in [0.0, 100.0]$ computed in `compute_flow_risk()` (`dashboard/risk_scoring.py`, lines 39–158).

- **Outlier Normalization (`ANOMALY_NORMALIZATION_SCALE = 0.12`):** If `is_anomaly` (`anomaly_flag == "Anomaly"` or `iso_score <= threshold`), compute `outlier_dist = max(0.0, threshold - iso_score)` and `outlier_ratio = min(1.0, outlier_dist / 0.12)`.
- **Piecewise Scoring Branches:**
  1. **Branch A — Benign Baseline (`dt_pred == "Normal"` and not anomalous):**
     $$\text{raw\_score} = 5.0 \times (1.0 - 0.5 \times \text{conf}) \in [2.5, 5.0]$$
  2. **Branch B — Anomaly-Only Detection (`dt_pred == "Normal"` and `is_anomaly`):**
     $$\text{raw\_score} = 45.0 + 20.0 \times \text{outlier\_ratio} \in [45.0, 65.0]$$
     All anomaly-only detections are strictly bounded inside **Medium** severity so statistical outliers receive investigation without escalating to Critical without a signature match.
  3. **Branch C — Supervised Attack (`dt_pred != "Normal"`):**
     $$\text{supervised\_component} = \text{CLASS\_BASE\_RISK}[\text{dt\_pred}] \times \text{conf}$$
     If `is_anomaly` (dual-engine confirmed): $\text{raw\_score} = \text{supervised\_component} + (15.0 + 5.0 \times \text{outlier\_ratio})$. Otherwise (signature-only): $\text{raw\_score} = \text{supervised\_component}$.
- **Clamping:** $R = \text{round}(\max(0.0, \min(100.0, \text{raw\_score})), 1)$.

| Risk Parameter / Tier | Value / Range | UI Color (`dashboard/theme.py`) | Operational Handling Role |
| :--- | :---: | :---: | :--- |
| `CLASS_BASE_RISK` (`Botnet` / `DDoS`) | **`80.0`** | — | Highest supervised threat base weight |
| `CLASS_BASE_RISK` (`Brute Force`) | **`60.0`** | — | Credential attack threat weight |
| `CLASS_BASE_RISK` (`Port Scan`) | **`35.0`** | — | Reconnaissance threat weight |
| `CLASS_BASE_RISK` (`Normal`) | **`5.0`** | — | Benign baseline factor |
| **Critical** | **`85.0 – 100.0`** | Red (`#EF4444`) | Top analyst triage priority (`AlertStore` included) |
| **High** | **`70.0 – 84.9`** | Orange (`#F97316`) | Elevated investigation priority (`AlertStore` included) |
| **Medium** | **`40.0 – 69.9`** | Yellow (`#EAB308`) | Standard triage queue; bounds all anomaly-only detections |
| **Low** | **`15.0 – 39.9`** | Blue (`#3B82F6`) | Low-priority reconnaissance alert (`AlertStore` cutoff) |
| **Informational** | **`0.0 – 14.9`** | Grey (`#64748B`) | Routine baseline traffic; excluded from `AlertStore` |

**Table 8.1:** Piecewise Risk Scoring Weights (`CLASS_BASE_RISK`) and Severity Thresholds (`dashboard/risk_scoring.py`).

### 8.2 Security Alert Lifecycle & Investigation History Management
Flows with `Severity` in `ACTIONABLE_SEVERITIES` (`Low` through `Critical`, i.e. $R \ge 15.0$) enter the session-scoped `AlertStore` (`dashboard/alerts.py`) using a 16-character SHA-256 batch signature (`compute_batch_signature()`) to prevent duplicate ingestion across Streamlit reruns. Sequential IDs (`ALT-00001`, ...) are initialized with `analyst_status = "New"`.

Analysts can update individual or filtered bulk alert statuses across **`ANALYST_STATUSES = ("New", "Investigating", "Confirmed Threat", "False Positive")`** in `dashboard/views/security_alerts.py` (with guided UI progression from `New` $\to$ `Investigating`). Every single or bulk update records `{alert_id, timestamp, from_status, to_status, notes}` into `st.session_state["alert_history"]` preserving each alert's actual prior status (`L-3` fix). Notice in Figure 8.1 that `Confirmed Threat` is an analytical disposition recorded for human review and CSV ledger export—the system performs **no automated firewall blocking**.

```mermaid
stateDiagram-v2
    [*] --> New: Actionable Alert (Low..Critical) Generated
    New --> Investigating: Analyst Claims or Updates Alert
    Investigating --> ConfirmedThreat: Verified Malicious via Inspector / Context
    Investigating --> FalsePositive: Verified Benign / Outlier False Alarm
    New --> ConfirmedThreat: Direct Triage Transition Supported
    New --> FalsePositive: Direct Bulk/Single Dismissal
    ConfirmedThreat --> [*]: Logged & Available in CSV Alert Export
    FalsePositive --> [*]: Logged & Available in CSV Alert Export
```

**Figure 8.1:** Security Alert Lifecycle State Diagram (`AlertStore`, `dashboard/alerts.py`).

### 8.3 Repeated Malicious Source Profiling & Three-Stage Logical Topology
- **Malicious Source Tracking (`dashboard/source_analysis.py`):** `SourceTracker` aggregates cumulative flow statistics by `Source IP`, separates internal RFC 1918 LAN addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) from public WAN or loopback addresses, classifies repeated offenders via configurable threshold rules, and links session alerts per IP.
- **Logical Network Topology (`dashboard/topology.py`):** Constructs a three-stage Plotly Sankey diagram: **Stage 1 (`Source IP & Scope`) $\to$ Stage 2 (`Destination IP`) $\to$ Stage 3 (`Destination Port / Service`)**, aggregating long-tail nodes into `Other Sources`, `Other Targets`, and `Other Ports` (Figure 8.2). Private RFC 1918 addresses possess no real-world physical location; therefore the interface models logical communication topology and strictly avoids fabricated geographic coordinates.

```mermaid
flowchart LR
    S["Stage 1: Source IP & Scope\n(Private LAN / Public WAN / Loopback)"] --> D["Stage 2: Destination Host\n(Target IP Address)"]
    D --> P["Stage 3: Target Port & Service\n(e.g., Port 80 HTTP, Port 22 SSH)"]
```

**Figure 8.2:** Three-Stage Logical Netflow Topology Sankey Structure (`dashboard/topology.py`).

### 8.4 Six-Page Modern Dark SOC Dashboard Implementation
During Phase 4 (`docs/PHASE4_FRONTEND_REDESIGN_REPORT.md`), the earlier monolithic frontend was refactored into a modular **six-page Modern Dark SOC** application backed by `.streamlit/config.toml` and `dashboard/theme.py` (`#0B1120` canvas, `#111827` sidebar, `#172033` cards, `#14B8A6` teal accent, `#38BDF8` sky accent, `#334155` borders, `width="stretch"` responsive layout), plus a collapsible **Technical Settings & Documentation** drawer toggled from the sidebar (`show_tech_docs`, Table 8.2).

| Navigation Page / Drawer | Implementation Module | Consolidated Operational Functionality |
| :--- | :--- | :--- |
| **Page 1: Security Overview** | `dashboard/views/security_overview.py` | 5 live `[Current Batch]` / `[Session Queue]` KPI cards, Normal vs. Suspicious / Attack Category / Risk Severity dark Matplotlib charts, artifact readiness panel (incl. opt-in Stage 2 status), Recent Alerts summary, quick-load sample launcher. |
| **Page 2: Traffic Analysis** | `dashboard/views/traffic_analysis.py` | CSV uploader (UTF-8/`cp1252` fallback & partial coercion warnings) + 1-click **Load 50-Flow Sample** & **Load 20-Flow (76-Feature) Sample**, staged dataset diagnostics, explicit **Run Dual-Engine Analysis** trigger (respecting sidebar `Classification Mode`), searchable/filterable flow table, isolated ground-truth comparison expander, annotated CSV export, jump-to-explainability/NI/Alerts buttons. |
| **Page 3: AI Detection & Explainability** | `dashboard/views/ai_explainability.py` | Unified Multi-Perspective Flow Inspector with auto-explain on cross-page jump: Stage-1 Decision Tree rules (marked as routing trigger when escalated in Cascade mode), Dual-Scale SHAP (Stage-1 `ΔP` vs. Stage-2 HGBC `Δz` raw log-odds), Isolation Forest 100-tree path-deviation diagnostics, model disagreement banner, and Global/Class-Wise DT SHAP reference tabs. |
| **Page 4: Network Intelligence** | `dashboard/views/network_intelligence.py` | Combines source filtering, `SourceTracker` repeated-offender thresholds & IP drill-down (with direct flow-to-XAI jump), 3-stage Plotly Sankey topology with hover metadata, port concentration bar chart, connection triples table, RFC 1918 scope policy notice, and source profile CSV export. |
| **Page 5: Security Alerts** | `dashboard/views/security_alerts.py` | `AlertStore` KPI cards, day-first CICIDS2017 timeline plot, multi-criteria queue filters, O(1) `Flow Identifier` mapping, single & bulk status updates with investigation history table, explainability jump, and CSV alert ledger export. |
| **Page 6: Model Performance** | `dashboard/views/model_performance.py` | Dynamic Validation/Test DT vs. RF metrics with confusion matrices; active **Baseline Isolation Forest** status & Dataset C breakdown; clearly badged **Offline Experimental Benchmark Candidate (Candidate H9)** summary table & tabbed comparative charts. |
| **Drawer: Technical Settings & Documentation** | `dashboard/views/common.py` (`render_technical_documentation`) | Collapsible bottom `st.expander` with 5 tabs: 76-feature dictionary, active/opt-in/offline models & thresholds, risk/IF/SHAP formulas, dataset & metadata isolation rules, and active system versions. |

**Table 8.2:** Consolidated Six-Page Modern Dark SOC Dashboard Navigation & Module Structure.

> **`[FIGURE PLACEHOLDER 8.3]`:** Captured Desktop Browser Screenshots of the Six-Page Modern Dark SOC Dashboard and Technical Settings & Documentation Drawer (`01_security_overview_empty.png` through `09_technical_settings_drawer.png` as specified in `docs/PHASE5_PROMPT03_VISUAL_VERIFICATION_REPORT.md`). *Status:* Not captured because Playwright, Selenium, and Pyppeteer are not installed in `.venv`. *Intended Location:* Chapter 8, Section 8.4.

### 8.5 Sample CSV Fixtures, CSV Upload Validation & Rerun Hardening
Table 8.3 summarizes the two CSV sample files audited on disk (`dashboard/sample_flows.csv` and `dashboard/sample_76features_only.csv`) together with their exact live inference results.

| Sample File | Dimensions | Schema | Live Dual-Engine Outputs | Demonstration Role |
| :--- | :---: | :--- | :--- | :--- |
| `dashboard/sample_flows.csv` | **50 rows × 84 cols** | Full CICIDS2017 (`76` features + `7` telemetry metadata cols + `Label`) | `40` Dataset A Test flows (`8` per class) + `10` Dataset C Held-Out flows across **all 9 families** (`2` Infiltration, `1` Heartbleed, `1` DoS GoldenEye, `1` DoS Hulk, `1` DoS Slowhttptest, `1` DoS slowloris, `1` Web Brute Force, `1` Web XSS, `1` Web SQLi). Standard Mode: DT `Normal: 18`, `DDoS: 8`, `Port Scan: 8`, `Botnet: 8`, `Brute Force: 8`; IF `Anomaly: 15`, `Normal: 35`; Severity: `Critical: 4`, `High: 12`, `Medium: 19`, `Low: 6`, `Info: 9`; **`41` `AlertStore` alerts**. Opt-In Cascade routes `11 / 50` flows to Stage 2. | 1-click **Load 50-Flow Sample** batch demonstrating all 5 modeled classes, all 9 Dataset C families, all 4 triage states, and 5 severity tiers. |
| `dashboard/sample_76features_only.csv` | **20 rows × 76 cols** | Pure 76-feature baseline (`0` metadata cols, `0` `Label` col) | DT: `DDoS: 10`, `Port Scan: 10`; IF: `Normal: 20`; Severity: `High: 10`, `Low: 10` (`20` alerts; `5` flows routed under Cascade mode). | 1-click **Load 20-Flow (76-Feature) Sample** & automated minimal-schema ingestion fixture (`tests/test_dashboard_inference.py`, `tests/test_phase9a_csv_and_samples.py`). |

**Table 8.3:** Audited Dashboard Sample CSV Fixtures and Live Dual-Engine Summary Outputs.

Across Phases 2, 5, and 9A (`M-1`, `F-1`, `cp1252`), CSV ingestion in `dashboard/views/traffic_analysis.py` and `dashboard/inference.py` was hardened against zero-byte files, header-only files, malformed CSV syntax, Windows-1252 (`cp1252`) encoding fallback (`read_csv_with_encoding_fallback`), missing required features, extra unrelated columns, reordered columns, non-numeric string tokens (`pd.to_numeric(..., errors="coerce")` + per-column partial coercion diagnostics via `analyze_numeric_coercion()` + frozen median imputer), and >50,000-row uploads. Following the **Post-Phase 5 `F-1` fix** (`docs/POST_PHASE5_F1_CORRECTION_REPORT.md`), content-hashed `last_handled_upload_id` and `last_upload_error` tracking in `st.session_state` guarantees both that a newly uploaded invalid CSV clears any stale `staged_dataset` (`M-1`) and that loading the 50-flow or 20-flow sample while an earlier CSV remains in `st.file_uploader` executes cleanly when clicking **Run Dual-Engine Analysis**.

---

## Chapter 9: Experimental Setup, Results & Comparison of Models

### 9.1 Experimental Setup, Software Stack & Evaluation Protocol
All models, SHAP audits, and statistical validation scripts were executed on Windows 10/11 (x64, `16.0 GB` physical RAM, multi-core x86_64 CPU) inside `.venv` (`Python 3.13.7`, `scikit-learn 1.9.1`, `shap 0.54.1`, `streamlit 1.66.1`, `pyarrow 26.0.0`, `pandas 3.1.0`, `numpy 2.5.4`, `plotly 7.1.0`, `matplotlib 3.11.2`, `joblib 1.6.0`, `pytest 9.2.0`; full environment manifest in Appendix E). All `13` runtime and development dependencies—including `pyarrow==26.0.0`—are pinned with exact `==` versions in `requirements.txt`.

Supervised classification was evaluated on `val` ($N = 386,378$) and `test` ($N = 386,379$), plus the non-overlapping test subset ($N = 297,293$). Unsupervised anomaly detection strictly separates **Protocol A** (full `val_normal` calibration, active production cutoff `-0.134832`) from **Protocol B** (split $\mathcal{V}_{\text{cal\_normal}}$ calibration, `-0.134316` baseline vs. `-0.074220` Candidate H9) so measurements from different calibration methods are never conflated.

### 9.2 Supervised Classification Results (Validation & Test Partitions)
Table 9.1 reports the exact supervised metrics recorded in `results/reports/model_evaluation_metrics.json`, and Table 9.2 details per-class test performance ($N = 386,379$).

| Metric | Decision Tree (Val) | Decision Tree (Test) | Random Forest (Val) | Random Forest (Test) | Delta (DT - RF Test) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Samples ($N$)** | 386,378 | **386,379** | 386,378 | **386,379** | Identical split |
| **Accuracy** | `0.998789` (`99.88%`) | **`0.998649`** (`99.86%`) | `0.989531` (`98.95%`) | **`0.989037`** (`98.90%`) | **`+0.009612` (`+0.96%`)** |
| **Macro Precision** | `0.917740` (`91.77%`) | **`0.912421`** (`91.24%`) | `0.775940` (`77.59%`) | **`0.775884`** (`77.59%`) | **`+0.136537` (`+13.65%`)** |
| **Macro Recall** | `0.987185` (`98.72%`) | **`0.986791`** (`98.68%`) | `0.997086` (`99.71%`) | **`0.993301`** (`99.33%`) | `-0.006510` (`-0.65%`) |
| **Macro F1-Score** | `0.947124` (`94.71%`) | **`0.943336`** (`94.33%`) | `0.806331` (`80.63%`) | **`0.805042`** (`80.50%`) | **`+0.138294` (`+13.83%`)** |
| **Weighted F1-Score** | `0.998832` | **`0.998701`** | `0.993259` | **`0.992976`** | **`+0.005725`** |
| **Normal FPR** | `0.001290` (`0.129%`) | **`0.001417`** (`0.142%`) | `0.011828` (`1.183%`) | **`0.012339`** (`1.234%`) | **`~8.7x` lower FPR** |
| **Normal False Alarms** | `440` / `340,965` | **`483`** / `340,965` | `4,033` / `340,965` | **`4,207`** / `340,965` | **`-3,724` fewer alarms** |
| **Batch Latency (CPU)** | `0.0801 s` | **`0.0794 s`** (`0.079443 s`) | `1.3519 s` | **`1.4046 s`** (`1.404637 s`) | **`17.68x` faster** |
| **Offline Matrix Throughput** | `4,823,850 fps` | **`4,863,616 fps`** | `285,813 fps` | **`275,074 fps`** | Memory-resident float32 |

**Table 9.1:** Decision Tree vs. Random Forest Performance Across Validation and Test Splits (`results/reports/model_evaluation_metrics.json`). *(Note: Older project drafts reported `1.3539 s` / `285,386 fps` and `0.992983` Weighted F1 for Random Forest from an earlier timing snapshot; all numbers above match the persisted `model_evaluation_metrics.json` artifact.)*

| Class Label | Test Support | DT Precision | DT Recall | DT F1-Score | RF Precision | RF Recall | RF F1-Score | F1 Delta (DT - RF) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | 340,965 | 99.9891% | 99.8583% | **0.999237** | 99.9920% | 98.7661% | 0.993753 | +0.55% |
| **Port Scan** | 23,840 | 99.2876% | 99.9748% | 0.996301 | 99.2877% | 99.9790% | **0.996322** | -0.00% |
| **DDoS** | 19,204 | 99.8907% | 99.9531% | **0.999219** | 99.7972% | 99.9375% | 0.998673 | +0.05% |
| **Brute Force** | 2,075 | 94.0882% | 99.7108% | **0.968180** | 81.2574% | 99.6627% | 0.895238 | +7.29% |
| **Botnet** | 295 | **62.9545%** | 93.8983% | **0.753741** | 7.6076% | **98.3051%** | 0.141222 | **+61.25%** |

**Table 9.2:** Class-Wise Test Metrics Breakdown ($N = 386,379$, `results/reports/model_evaluation_metrics.json`).

### 9.3 Comparison of Supervised Models & Rare-Class Botnet Analysis
Tables 9.3 and 9.4 present the untouched test confusion matrices (`model_evaluation_metrics.json`, `confusion_matrix_selected_test.csv`).

| Actual \ Predicted | Normal | Port Scan | DDoS | Brute Force | Botnet | Total Actual |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | **340,482** | 171 | 21 | 128 | **163** | 340,965 |
| **Port Scan** | 4 | **23,834** | 0 | 2 | 0 | 23,840 |
| **DDoS** | 9 | 0 | **19,195** | 0 | 0 | 19,204 |
| **Brute Force** | 6 | 0 | 0 | **2,069** | 0 | 2,075 |
| **Botnet** | 18 | 0 | 0 | 0 | **277** | 295 |
| **Total Predicted** | 340,519 | 24,005 | 19,216 | 2,199 | **440** | **386,379** |

**Table 9.3:** Untouched Test Confusion Matrix — Champion Decision Tree (`N = 386,379`).

| Actual \ Predicted | Normal | Port Scan | DDoS | Brute Force | Botnet | Total Actual |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | **336,758** | 171 | 39 | 476 | **3,521** | 340,965 |
| **Port Scan** | 4 | **23,835** | 0 | 1 | 0 | 23,840 |
| **DDoS** | 11 | 0 | **19,192** | 0 | **1** | 19,204 |
| **Brute Force** | 7 | 0 | 0 | **2,068** | 0 | 2,075 |
| **Botnet** | 5 | 0 | 0 | 0 | **290** | 295 |
| **Total Predicted** | 336,785 | 24,006 | 19,231 | 2,545 | **3,812** | **386,379** |

**Table 9.4:** Untouched Test Confusion Matrix — Benchmark Random Forest (`N = 386,379`).

While both classifiers correctly identify over 99.9% of aggregate attack flows, Random Forest generates **3,522 false Botnet predictions** (`3,521` Normal + `1` DDoS), collapsing Botnet precision to **`7.61%`** (`290 / 3,812`) and normal FPR to `1.2339%` (`4,207` false alarms). By contrast, the Decision Tree restricts Botnet false alarms to `163` (`62.95%` precision, `75.37%` F1) and limits total benign alarms to `483` (`0.1417%` FPR). A reasonable explanatory hypothesis is that under `class_weight='balanced'` and shallow sub-tree averaging across 30 `sqrt(76)`-feature trees, benign boundary flows cross probability thresholds more readily than inside the single pruned CART partition (`max_depth=20`, `min_samples_leaf=5`).

![Figure 9.1: Supervised Untouched Test Confusion Matrices and Class-Wise F1-Score](../results/figures/fig_9_1_supervised_comparison.png)

**Figure 9.1:** Untouched Test Confusion Matrices (`(a)` Active Decision Tree, `(b)` Offline 30-Tree Random Forest) and `(c)` Class-Wise Test F1-Score Comparison ($N = 386,379$, `results/reports/model_evaluation_metrics.json`; exported via `results/figures/source/generate_experimental_figures.py`).

### 9.4 Paired Statistical Significance & Non-Overlapping Test Subset Validation
To test statistical significance on paired predictions and isolate the impact of the `89,086` duplicate test vectors (`Section 4.7`), paired validation was executed across both the full test split ($N = 386,379$) and the strictly non-overlapping test subset ($N = 297,293$, `results/experiments/paired_statistical_performance_validation.md` / `.json`, Table 9.5).

| Evaluation Protocol | DT Result | RF Result | Paired Comparison & Significance Test |
| :--- | :---: | :---: | :--- |
| **Full Test McNemar ($N=386,379$)** | `3,873` DT-only correct | `159` RF-only correct | Edwards $\chi^2 = \mathbf{3,419.24}$ ($p < 1.0 \times 10^{-300}$, exact binomial $p = 0.0$) |
| **Full Test Stratified Bootstrap ($B=2,000$)** | Acc `[0.998535, 0.998765]`<br>Macro F1 `[0.937564, 0.949293]` | Acc `[0.988713, 0.989378]`<br>Macro F1 `[0.803188, 0.807006]` | $\Delta_{\text{Acc}} = +0.9604\%$, 95% CI **`[+0.9284%, +0.9936%]`**<br>$\Delta_{\text{Macro F1}} = +13.83\%$, 95% CI **`[+13.2446%, +14.4366%]`** |
| **Full Test Cluster Bootstrap ($G=328,563$)** | Acc `[0.998463, 0.998813]`<br>Macro F1 `[0.935330, 0.950150]` | Acc `[0.988488, 0.989542]`<br>Macro F1 `[0.799122, 0.810521]` | SE wider (`1.62x`), zero still excluded:<br>$\Delta_{\text{Acc}}$ 95% CI **`[+0.9123%, +1.0155%]`**<br>$\Delta_{\text{Macro F1}}$ 95% CI **`[+13.1375%, +14.5961%]`** |
| **Non-Overlapping Subset ($N=297,293$)** | **Acc `99.885%`**, **Macro F1 `92.41%`**, Normal FPR `0.1097%` (`303`), Botnet F1 `0.700544` | Acc `99.365%`, Macro F1 `81.96%`, Normal FPR `0.6738%` (`1,862`), Botnet F1 `0.201961` | McNemar (`1,703` vs `156` discordant): $\chi^2 = \mathbf{1,285.70}$ ($p = 1.45 \times 10^{-281}$); $\Delta_{\text{Acc}}$ CI `[+0.4914%, +0.5500%]` |

**Table 9.5:** Paired Significance Tests & Cluster-Bootstrap 95% CIs (Full Test vs. Non-Overlapping $N = 297,293$).

Even after pruning all `89,086` feature-duplicate rows (`98.87%` of `Port Scan` test rows), the Decision Tree preserves `99.885%` accuracy, `92.41%` Macro F1, and a `6.1x` lower benign FPR (`0.1097%` vs. `0.6738%`), confirming that its advantage is not merely duplicate-lookup memorization. However, because random splitting still leaves shared `Flow ID`s and `Source IP`s across partitions, this subset remains a same-testbed evaluation rather than external temporal generalization.

### 9.5 Offline Matrix Throughput versus Production Line-Rate
Table 9.6 compares batch inference timings on `386,379` pre-extracted `float32` test vectors (`model_evaluation_metrics.json`).

| Classifier | Batch Latency (386,379 flows) | Per-Flow Latency | Offline Throughput | Disk Artifact Size |
| :--- | :---: | :---: | :---: | :---: |
| **Decision Tree (Active)** | **`0.0794 s`** (`0.079443 s`) | `0.206 µs` | **`4,863,616 flows/s`** | **35.22 KB** |
| **Random Forest (Benchmark)** | `1.4046 s` (`1.404637 s`) | `3.635 µs` | `275,074 flows/s` | 794.35 KB (`22.55x` larger) |

**Table 9.6:** Offline Batch Latency and In-Memory Matrix Throughput Comparison (`model_evaluation_metrics.json`).

This **`4,863,616 flows/s`** figure measures pure CPU inference over RAM-resident NumPy arrays. It **does not represent 10 Gbps wire-speed network monitoring throughput**, because production line-rate deployment incurs NIC packet capture, kernel transitions, TCP stream reassembly, and CICFlowMeter flow-feature computation before inference begins.

### 9.6 Unsupervised Novelty Detection Results (Baseline Protocols A & B)
Because Dataset C (`254,888` flows) contains solely held-out attack categories, detection figures represent **held-out attack-family novelty detection rates**, never classification accuracy, precision, recall, or F1. Table 9.7 reconciles the two baseline calibration protocols (`results/reports/isolation_forest_metrics.json`, `results/experiments/baseline_if_discrepancy_reconciliation.md`).

| Calibration Protocol | Calibration Data & Threshold ($\tau_{\text{raw}}$ / $\tau_A$) | Test Normal FPR ($N = 340,965$) | Dataset C Flagged ($N = 254,888$) | Role |
| :--- | :--- | :---: | :---: | :--- |
| **Protocol A (Canonical Active)** | Full `val_normal` ($N=340,965$): `-0.134832` / `+0.134832` | **`0.9497%`** (`3,238` alarms) | **`58,306` (`22.8751%` $\approx$ `22.88%`)** | Serialized in `models/isolation_forest.joblib` & active in dashboard |
| **Protocol B (Split-Cal Parity)** | $\mathcal{V}_{\text{cal\_normal}}$ ($N=170,482$): `-0.134316` / `+0.134316` | **`0.9643%`** (`3,288` alarms); $\mathcal{V}_{\text{eval}}$: `1.0230%` (`1,744`) | **`58,566` (`22.9772%` $\approx$ `22.98%`)** | Parity baseline for Stage 2 Candidate H9 comparisons |

**Table 9.7:** Baseline Isolation Forest Protocols A and B — Benign Test FPR and Dataset C Reconciliation.

The exact `260`-flow delta (`58,566 - 58,306`, `+0.1020 pp`) lies strictly inside $0.134316 \le \mathcal{A}(x) < 0.134832$ (`DoS Hulk: +240`, `DoS Slowhttptest: +19`, `DoS GoldenEye: +1`, `0` ties).

### 9.7 Comparison of Anomaly Models: Baseline vs. Candidate H9 (Offline Experimental)
Tables 9.8–9.11 present the verified comparison between **Baseline Isolation Forest** and offline experimental **Candidate H9** (`results/experiments/h9_heldout_evaluation.json`, `docs/PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`).

| Held-Out Attack Family | Support ($N$) | Baseline Protocol A (Canonical $\tau=-0.134832$) | Baseline Protocol B (Split $\tau=-0.134316$) | Candidate H9 Protocol B ($\tau=-0.074220$) | Delta H9 vs. Base Protocol B |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`DoS Hulk`** | 231,073 | `56,024` (`24.25%`) | `56,264` (`24.35%`) | **`138,922` (`60.12%`)** | **`+82,658` (`+35.77 pp`)** |
| **`DoS GoldenEye`** | 10,293 | `10` (`0.10%`) | `11` (`0.11%`) | **`276` (`2.68%`)** | `+265` (`+2.57 pp`) |
| **`DoS slowloris`** | 5,796 | **`1,191` (`20.55%`)** | **`1,191` (`20.55%`)** | `1,142` (`19.70%`) | `-49` (`-0.85 pp`) |
| **`DoS Slowhttptest`** | 5,499 | `1,060` (`19.28%`) | **`1,079` (`19.62%`)** | `1,071` (`19.48%`) | `-8` (`-0.15 pp`) |
| **`Web Attack - Brute Force`** | 1,507 | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00 pp`) |
| **`Web Attack - XSS`** | 652 | `0` (`0.00%`) | `0` (`0.00%`) | **`10` (`1.53%`)** | `+10` (`+1.53 pp`) |
| **`Infiltration`** | 36 | `10` (`27.78%`) | `10` (`27.78%`) | **`16` (`44.44%`)** | `+6` (`+16.67 pp`) |
| **`Web Attack - Sql Injection`** | 21 | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00%`) | `0` (`0.00 pp`) |
| **`Heartbleed`** | 11 | `11` (`100.00%`) | `11` (`100.00%`) | `11` (`100.00%`) | `0` (`0.00 pp`) |
| **Total Dataset C** | **254,888** | **`58,306` (`22.88%`)** | **`58,566` (`22.98%`)** | **`141,448` (`55.49%`)** | **`+82,882` (`+32.52 pp`)** |

**Table 9.8:** Per-Family Novelty Detection Breakdown on Dataset C — Baseline IF (Protocols A & B) vs. Candidate H9.

| Benign Evaluation Partition | Records ($N$) | Baseline (Split Threshold) | Candidate H9 (Budget Threshold) |
| :--- | :---: | :---: | :---: |
| $\mathcal{V}_{\text{cal\_normal}}$ (Calibration) | `170,482` | `1.0001%` (`1,705` alarms) | `1.0001%` (`1,705` alarms) |
| $\mathcal{V}_{\text{eval\_normal}}$ (Out-of-Sample Val) | `170,483` | `1.0230%` (`1,744` alarms) | **`0.9866%`** (`1,682` alarms) |
| Full Validation Normal | `340,965` | `1.0115%` (`3,449` alarms) | **`0.9934%`** (`3,387` alarms) |
| Independent Test Normal | `340,965` | **`0.9643%`** (`3,288` alarms) *(Protocol A: `0.9497%`)* | **`0.9678%`** (`3,300` alarms) |

**Table 9.9:** Benign False-Positive Rate Control Across Validation and Test Partitions (`PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md`).

| Operational Budget ($\alpha$) | Baseline Detection Rate (Split Cal.) | Candidate H9 Detection Rate | Delta (pp) |
| :---: | :---: | :---: | :---: |
| **1.0% Budget** | `22.98%` (`58,566`) | **`55.49%` (`141,448`)** | **`+32.52 pp`** |
| **1.5% Budget** | `39.93%` (`101,776`) | **`57.78%` (`147,273`)** | `+17.85 pp` |
| **2.0% Budget** | `54.58%` (`139,109`) | **`58.59%` (`149,338`)** | `+4.01 pp` |
| **3.0% Budget** | `57.28%` (`145,994`) | **`60.96%` (`155,392`)** | `+3.69 pp` |

**Table 9.10:** Multi-Budget Operational Sweep on Dataset C (`results/experiments/h9_heldout_evaluation.json`).

| Batch Size | Baseline IF Warm CPU Latency / Throughput | Candidate H9 Warm CPU Latency / Throughput | Latency Overhead (H9 / Base) |
| :--- | :---: | :---: | :---: |
| `5,000` flows (chunk) | `0.0445 s` (`112,261 fps`) | `0.0721 s` (`69,379 fps`) | `1.62x` |
| `50,000` flows (max UI) | `0.3483 s` (`143,557 fps`) | `0.8574 s` (`58,316 fps`) | `2.46x` |
| `254,888` flows (Dataset C) | `1.7093 s` (`149,116 fps`) | `4.1704 s` (`61,118 fps`) | **`2.44x`** |

**Table 9.11:** Warm CPU Batch Latency Comparison — Baseline IF vs. Candidate H9 *(hardware-specific stdout timing from `PHASE3_CANDIDATE_H9_BENCHMARK_REPORT.md` Section 7, `scratch/benchmark_h9_vs_baseline.py`)*.

**Scientific Interpretation:** Candidate H9 boosts aggregate Dataset C detection by `+32.52 pp` at the 1.0% FPR budget while holding benign test FPR below `1.0%` (`0.9678%`). However, **`DoS Hulk` represents `90.66%` of Dataset C and accounts for `99.73%` (`+82,658` of `+82,882`) of H9's net detection gain**. On the `23,815` non-Hulk flows combined, H9 gains `+224` flows (`9.67%` $\to$ `10.61%`), improving `DoS GoldenEye` (`+265`) and `Infiltration` (`+6`, micro-sample $N=36$) while slightly decreasing on slow-rate `DoS slowloris` (`-49`) and `DoS Slowhttptest` (`-8`). Moreover, **payload-level attacks remain effectively undetected**: `Web Attack - Sql Injection` (`0/21`) and `Web Attack - Brute Force` (`0/1,507`) stay at `0.00%` at the 1.0% budget (`Web Attack - XSS`: `10/652 = 1.53%` under H9), demonstrating that tabular netflow statistics cannot substitute for Deep Packet Inspection (DPI) or Web Application Firewalls (WAF).

![Figure 9.2: Baseline Isolation Forest vs. Offline Experimental Candidate H9 Multi-Panel Comparison](../results/figures/fig_9_2_baseline_vs_h9_comparison.png)

**Figure 9.2:** Multi-Panel Comparison of Active Baseline Isolation Forest (Protocols A & B) vs. Offline Experimental Benchmark Candidate H9 (`(a)` Dataset C Multi-Budget Detection `1.0%–3.0%`, `(b)` Benign Partition FPR Control vs. `1.00%` Ceiling, `(c)` Per-Family Dataset C Detection at `1.0%` Budget, `(d)` Warm CPU Batch Latency; generated from `results/reports/isolation_forest_metrics.json`, `results/experiments/h9_heldout_evaluation.json`, and verified Phase 3 timing logs via `results/figures/source/generate_experimental_figures.py`).

### 9.8 Phase 8B Hybrid Cascade Experimental Evaluation (`DT -> hgbc_regdeep_g0.5`)
In Phase 8B (`docs/PHASE8B_FINAL_CLOSURE_REPORT.md`, `results/experiments/phase8b_hybrid_cascade_test.json`), six `HistGradientBoostingClassifier` candidates were trained strictly on Dataset A `train` (`1,803,098` flows) and screened on `val` (`386,378` flows) before single-shot locked evaluation on Full Test (`N = 386,379`) and the Non-Overlapping Test subset (`N = 297,293`). Under the approved scalar uncertainty gate **`max_prob < 1.0 - 1e-12`**, the selected **Primary Cascade (`Frozen DT -> hgbc_regdeep_g0.5`, $\gamma = 0.5$, `85` iterations, `1.14 MB` combined)** routed only uncertain Stage-1 flows (`4.23%` Full Test / `1.53%` Non-Overlap) and satisfied all six pre-registered promotion gates (`G-FPR-Test`, `G-FPR-NonOv`, `G1-Effect`, `G2-Stat`, `G3-Route`, `G4-Compute`), as summarized in Table 9.12:

| Comparator & Partition | Accuracy | Macro F1 | Normal FA (`FPR %`) | Botnet F1 (`P / R`) | Routed (`%`) | Batch Latency / Speed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Frozen DT (Default)** — Full (`386,379`) | `99.8649%` | `0.943336` | `483` (`0.1417%`) | `0.7537` (`0.6295 / 0.9390`) | `0%` | `0.0951 s` (`4.06M fps`) |
| **Standalone HGBC `g0.0`** — Full (`386,379`) | `99.9229%` | `0.955272` | `198` (`0.0581%`) | `0.7815` (`0.8612 / 0.7153`) | `100%` | `29.0416 s` (`13.3k fps`) |
| **Primary Cascade `g0.5`** — Full (`386,379`) | **`99.9117%`** | **`0.955325`** (`+1.20 pp`) | **`298` (`0.0874%`)** | **`0.7834`** (`0.6791 / 0.9254`) | **`4.23%`** | **`0.9010 s` (`429k fps`)** |
| **Frozen DT (Default)** — Non-Ov (`297,293`) | `99.8850%` | `0.924070` | `303` (`0.1097%`) | `0.7005` (`0.5676 / 0.9147`) | `0%` | `0.0747 s` (`3.98M fps`) |
| **Standalone HGBC `g0.0`** — Non-Ov (`297,293`) | `99.9573%` | `0.937987` | `29` (`0.0105%`) | `0.7049` (`0.8323 / 0.6114`) | `100%` | `21.0725 s` (`14.1k fps`) |
| **Primary Cascade `g0.5`** — Non-Ov (`297,293`) | **`99.9432%`** | **`0.942085`** (`+1.80 pp`) | **`126` (`0.0456%`)** | **`0.7297`** (`0.6156 / 0.8957`) | **`1.53%`** | **`0.2801 s` (`1.06M fps`)** |

**Table 9.12:** Phase 8B Hybrid Cascade (`DT -> hgbc_regdeep_g0.5`) Full Test ($N=386,379$) and Non-Overlapping Test ($N=297,293$) Summary (`results/experiments/phase8b_hybrid_cascade_test.json`).

**Key Analytical Findings:** Compared against Standalone `g0.0` (whose Botnet recall drops to `71.53%` Full / `61.14%` Non-Overlap with non-significant $\Delta\text{Botnet F1}$ vs. DT, $p = 0.199$ / $0.844$), **Primary Cascade `g0.5`** retains `92.54%` Full / `89.57%` Non-Overlap Botnet recall (slightly below DT's `93.90%` / `91.47%` while improving precision from `62.95%` $\to$ `67.91%`) and achieves statistically significant gains across both Macro F1 (`+1.20 pp` Full, `+1.80 pp` Non-Overlap, `p < 0.0005`) and Botnet F1 (`+2.96 pp` Full `p < 0.0005`, `+2.92 pp` Non-Overlap `p = 0.001`) while reducing Normal false alarms (`483 -> 298` Full, `303 -> 126` Non-Overlap). In Phase 9C, this cascade was wired into the dashboard strictly as an **opt-in experimental mode**, leaving the Champion Decision Tree as default and Baseline Isolation Forest unchanged.

---

## Chapter 10: Testing and Validation

### 10.1 Automated Regression Testing Framework
Every pipeline stage, mathematical invariant, SOC module, and UI workflow is verified via **`pytest 9.2.0`** under `pytest.ini`. Following completion of the Phase 4 redesign, Phase 5 corrections (`M-1`, `M-2`, `L-3`), the Post-Phase 5 `F-1` fix, Phase 9A CSV/sample upgrades, Phase 9B usability fixes, and Phase 9C opt-in Hybrid Cascade integration, the complete suite comprises **304 test cases across 21 test modules**.

### 10.2 Module-Level Unit, Explainability & SOC Component Testing
- **Core Pipeline (`src/`):** `test_preprocessing.py` (20 tests), `test_data_loader.py` (11), `test_model_training.py` (6), `test_anomaly_detection.py` (7), and `test_shap_explainability.py` (6) verify schema alignment, infinity sanitization, training-only median imputation, threshold calibration, and SHAP additivity.
- **Explainability Fidelity (`src/` & `dashboard/`):** `test_explainability_improvements.py` (21) and `test_explanation_fidelity_validation.py` (27) validate `compute_c_factor()`, path-deviation ratios, sign harmonization, exact Decision Tree boolean rule reconstruction, and single-flow boundary consistency.
- **SOC Analytics (`dashboard/`):** `test_risk_scoring.py` (25), `test_alerts.py` (23), `test_source_analysis.py` (22), `test_topology.py` (18), `test_model_comparison.py` (15), `test_dashboard_inference.py` (16), `test_dashboard_explainability.py` (9), and `test_dashboard_multiperspective_explainability.py` (13) verify deterministic risk bounds, `AlertStore` deduplication/mutations, RFC 1918 scope mapping, Sankey hierarchy ordering, CSV edge cases, and SHA-256 explanation caching.

### 10.3 Dashboard Consolidation, UI & Phase 9A–9C Regression Verification
`test_dashboard_e2e.py` (18), `test_phase4_dashboard_ui.py` (7), `test_phase5_dashboard_corrections.py` (11), `test_phase9a_csv_and_samples.py` (12), `test_phase9b_dashboard_fixes.py` (8), and `test_phase9c_hybrid_cascade.py` (9) execute simulated multi-page Streamlit `AppTest` workflows across all six consolidated pages (`Security Overview` through `Model Performance`) and the Technical Settings & Documentation drawer. Tests verify session-state persistence, `M-1`/`F-1` upload state safety, `cp1252` fallback & partial numeric-coercion warnings, enriched Dataset C sample coverage, day-first CICIDS2017 alert timeline parsing, Page 6 dynamic Validation/Test consistency, cross-page auto-SHAP navigation, and Phase 9C opt-in Cascade mode switching + dual-scale (`ΔP` vs. `Δz`) SHAP compatibility.

Execution of `.\.venv\Scripts\python.exe -m pytest -q` after the final Phase 9C edit produced **`304 passed in 106.08s (0:01:46)`** with `0` failures and `0` skipped tests (Table 10.1 and Appendix D).

| Test Subsystem Category | Modules Included | Test Count | Verification Result |
| :--- | :--- | :---: | :---: |
| **Data Ingestion, Preprocessing & Training** | `test_data_loader.py`, `test_preprocessing.py`, `test_model_training.py`, `test_anomaly_detection.py` | 44 | **PASSED (`44/44`)** |
| **Explainability Core & Fidelity Validation** | `test_shap_explainability.py`, `test_explainability_improvements.py`, `test_explanation_fidelity_validation.py` | 54 | **PASSED (`54/54`)** |
| **SOC Risk, Alerts, Source & Topology Modules** | `test_risk_scoring.py`, `test_alerts.py`, `test_source_analysis.py`, `test_topology.py`, `test_model_comparison.py` | 103 | **PASSED (`103/103`)** |
| **Dashboard Inference, UI Consolidation & Phase 9A–9C** | `test_dashboard_inference.py`, `test_dashboard_explainability.py`, `test_dashboard_multiperspective_explainability.py`, `test_dashboard_e2e.py`, `test_phase4_dashboard_ui.py`, `test_phase5_dashboard_corrections.py`, `test_phase9a_csv_and_samples.py`, `test_phase9b_dashboard_fixes.py`, `test_phase9c_hybrid_cascade.py` | 103 | **PASSED (`103/103`)** |
| **Total Automated Suite** | **21 Modules (Full File Breakdown in Appendix D)** | **304** | **PASSED (`304/304`, `106.08 s`)** |

**Table 10.1:** Master Automated Test Suite Scorecard Across 21 Test Modules (`304` Tests).

### 10.4 Live Streamlit Smoke Test & Artifact SHA-256 Verification
- **Server Startup (Headless HTTP Probe):** Launching `.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.headless true --server.port 8519` returned HTTP `200 ok` on `/_stcore/health` and HTTP `200` on `/`, followed by clean process termination.
- **Cryptographic Artifact Preservation:** SHA-256 checksums across all six Phase 3 baseline/benchmark `.joblib` files and the Phase 8B Stage-2 opt-in experimental artifact (`models/experiments/hgbc_regdeep_g0.5.joblib`) are verified in Table 10.2.

| Serialized Artifact | Verified SHA-256 Checksum | Integrity Status |
| :--- | :--- | :---: |
| `models/decision_tree.joblib` | `AF8FAB2FA6B4F0384627AD6A9D7D9232E0607153F92FD2F537765FB013240CC5` | Exact Match |
| `models/experiments/hgbc_regdeep_g0.5.joblib` | `D47529493AF014F8902BD66C56931339A748E132EE345BB5856414ADF1913BF8` | Exact Match (Phase 8B Lock) |
| `models/isolation_forest.joblib` | `2DC28C0F547D74391F69F56F199CEAA7E4768673DB06278DC94A2B2EA67C5E87` | Exact Match |
| `models/preprocessor.joblib` | `E92C14DEB718C28E2A87DF91D36D672696A7A42271DF4E486E7E842702A04408` | Exact Match |
| `models/random_forest.joblib` | `130D38413C4627606470E419079D343F12A7942292C637490BC1518E5490158A` | Exact Match |
| `models/shap_explainer.joblib` | `00DA4DD3310BC632B7CBFB92E0D4205FA22E0BC94BEA18028D370037F43E7683` | Exact Match |
| `models/experiments/if_candidate_H9.joblib` | `A5AF7A872F3C88E5C9BFA82D697553D56D033C6A71209C8CD040B8594A3E2338` | Exact Match |

**Table 10.2:** Protected Artifact Cryptographic Integrity Verification (SHA-256).

### 10.5 Verification Boundaries (No Headless Browser Pixel Screenshots)
All dashboard UI assertions were executed via Streamlit's official `AppTest` framework plus live HTTP `200` socket probing. Headless browser DOM pixel screenshots (Playwright / Selenium / Pyppeteer) were not executed because those libraries are absent from `.venv`.

---

## Chapter 11: Limitations & Future Enhancements

### 11.1 System & Methodological Limitations
1. **Offline Batch CSV Ingestion (No Live Capture or Continuous Monitoring):** XAI-NIDS processes uploaded or preloaded netflow CSV batches (`<= 50,000` rows); it does not perform live NIC packet capture or continuous streaming monitoring.
2. **Decision-Support Only (No Automated Prevention):** The SOC interface logs analyst triage states (`New -> Investigating -> Confirmed Threat / False Positive`) and exports CSVs; it issues zero automated IP blocks, TCP resets, or firewall updates.
3. **Held-Out Testbed Evaluation vs. Zero-Day Guarantees:** Dataset C measures novelty detection against nine historical CICIDS2017 attack families, not guaranteed detection of arbitrary real-world zero-days. Moreover, Candidate H9 remains an offline experimental benchmark, and `99.73%` of its Dataset C gain derives from `DoS Hulk` (`90.66%` of Dataset C).
4. **Payload Blindness on Application-Layer Web Attacks:** Operating on 76 transport/flow counters yields `0.00%` detection on `Web Attack - Sql Injection` and `Web Attack - Brute Force` at the 1.0% FPR budget (`1.53%` on `Web Attack - XSS` under H9), confirming that statistical netflow detection cannot replace Layer-7 DPI or WAF inspection.
5. **Cross-Split Duplicate Vectors & Single-Dataset Scope:** Random row-wise splitting leaves `89,086` (`23.06%`) test flows with identical training feature vectors and overlapping `Flow ID`s/`Source IP`s (`results/experiments/cross_split_duplicate_leakage_audit.md`), distinguishing this untouched test split from independent external enterprise evaluation. In addition, statistical flow features remain theoretically vulnerable to adversarial packet padding or timing mimicry `[REF-15-ADVERSARIAL-FLOWS]`.
6. **Offline Matrix Throughput vs. Line Rate:** Reported CPU matrix speed (`4,863,616` fps DT) excludes packet acquisition, TCP reassembly, and flow-feature extraction overhead.
7. **Non-Causal Explanations & Logical Topology:** SHAP, DT rules, and IF path-deviation scores describe internal model mechanics rather than physical root causality. Network topology avoids fabricated geolocation for non-routable RFC 1918 addresses.
8. **Session-Only Storage & Visual Testing Gaps:** `AlertStore` and `SourceTracker` reside in `st.session_state` (cleared on server/session reset unless exported via CSV); and desktop browser pixel screenshots (`[FIGURE PLACEHOLDER 8.3]`) remain pending because headless browser drivers are absent in `.venv`. (All `13` runtime/test packages including `pyarrow==26.0.0` are now pinned in `requirements.txt`.)

### 11.2 Future Enhancements
1. **Streaming NetFlow Integration:** Couple the 76-feature validator (`src/preprocessing.py::PRIMARY_FEATURE_COLUMNS`) to Zeek or Suricata via Apache Kafka for continuous near-real-time event streams.
2. **Hybrid Flow + Payload Representation:** Combine statistical flow vectors with lightweight payload inspection or WAF telemetry to address Layer-7 SQLi/XSS blind spots.
3. **Persistent Alert Database & Analyst Feedback:** Back `AlertStore` and `alert_history` with SQLite/PostgreSQL storage and feed verified analyst labels into periodic threshold auditing.
4. **Independent Cross-Dataset & Controlled Promotion Evaluation:** Validate trained models on newer datasets (e.g., UNSW-NB15 [11] or temporal splits) and conduct controlled operational reviews before deciding whether to promote Candidate H9 or the opt-in Hybrid Cascade (`DT -> hgbc_regdeep_g0.5`) beyond experimental status.
5. **Headless Browser E2E Visual Suite & Clean-Environment Install Verification:** Configure Playwright or Selenium pixel checks for all six dashboard views and execute a standalone clean-virtualenv `pip install -r requirements.txt` verification.

---

## Chapter 12: Conclusion

### 12.1 Summary of Verified Accomplishments
This project designed, evaluated, mathematically verified, and operationalized **XAI-NIDS**, a decoupled dual-engine netflow intrusion detection and SOC decision-support prototype grounded in the **CICIDS2017** benchmark (`2,830,743` valid flows across `76` sanitized statistical features):
- Built a zero-loss, metadata-isolated preprocessing pipeline separating `7` network telemetry identifiers and `Label` from model inputs (`0` rows dropped, `1,358` `Flow Bytes/s` NaNs and `2,867` inf-affected rows imputed via training medians).
- Demonstrated empirically and statistically that a regularized CART Decision Tree (`99.8649%` accuracy, `0.943336` Macro F1, `75.37%` Botnet F1, `0.1417%` normal FPR, `0.0794 s` batch latency) outperforms a 30-tree Random Forest (`98.9037%` accuracy, `0.805042` Macro F1, `14.12%` Botnet F1, `1.2339%` normal FPR) across full test (`McNemar` $\chi^2 = 3,419.24$) and non-overlapping test subsets ($N = 297,293$, $\chi^2 = 1,285.70$).
- Calibrated an active Baseline Isolation Forest at a strict `1.0%` benign false-alarm budget ($\tau_{\text{raw}} = -0.134832$), achieving `0.9497%` benign test FPR and `22.88%` held-out novelty detection on Dataset C (`22.98%` under split-calibration parity), alongside an offline experimental benchmark of Candidate H9 (`55.49%` Dataset C detection, `0.9678%` test benign FPR, `99.73%` of gain on `DoS Hulk`).
- Integrated three complementary explanation mechanisms—native Decision Tree boolean rule extraction, interventional `TreeExplainer` SHAP attributions (additivity error $\le 1.4567 \times 10^{-7}$), and Isolation Forest path-deviation profiles ($c(256) = 10.24869$)—into a modular **six-page Modern Dark SOC** Streamlit dashboard with piecewise risk scoring, cumulative alert triage, source profiling, and logical topology mapping.
- Verified full system reliability across **`304 / 304` automated `pytest` tests** (`21` modules, `106.08 s`, `0` failed, `0` skipped), live headless HTTP `200` server startup, and seven unchanged artifact SHA-256 hashes, while integrating the Phase 8B **Hybrid Cascade (`DT -> hgbc_regdeep_g0.5`)** strictly as an explicit opt-in experimental dashboard mode with dual-scale SHAP (`ΔP` vs. `Δz`).

### 12.2 Operational Significance & Final Remarks
Effective intrusion detection in operational SOCs requires balancing detection coverage, strict false-alarm control, and analyst transparency. XAI-NIDS demonstrates that pairing compact, interpretable supervised models with budget-calibrated anomaly scoring, non-causal multi-perspective explanations, and clean SOC workflows provides a practical, reproducible foundation for explainable network security triage while respecting clear operational boundaries.

---

## References

> [!NOTE]
> **Bibliographic Status:** `[1]`–`[15]` are verified against publisher/official records documented in `docs/literature_reference_inventory.md`. `[TOOL-01]` (`CICFlowMeter`) is retained as an unresolved software tool attribution pending author preference on an archival paper citation, and `[REF-15-ADVERSARIAL-FLOWS]` remains an explicit placeholder for optional student curation.

1. I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018)*, Funchal, Madeira, Portugal, 2018, pp. 108–116. Official dataset portal: `https://www.unb.ca/cic/datasets/ids-2017.html`.
2. S. M. Lundberg and S.-I. Lee, "A Unified Approach to Interpreting Model Predictions," in *Advances in Neural Information Processing Systems (NeurIPS 2017)*, vol. 30, 2017, pp. 4765–4774.
3. S. M. Lundberg, G. Erion, H. Chen, A. DeGrave, J. M. Prutkin, B. Nair, R. Katz, J. Himmelfarb, N. Bansal, and S.-I. Lee, "From local explanations to global understanding with explainable AI for trees," *Nature Machine Intelligence*, vol. 2, no. 1, pp. 56–67, Jan. 2020.
4. F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," in *Proceedings of the 2008 Eighth IEEE International Conference on Data Mining (ICDM 2008)*, Pisa, Italy, 2008, pp. 413–422.
5. L. Breiman, "Random Forests," *Machine Learning*, vol. 45, no. 1, pp. 5–32, Oct. 2001.
6. L. Breiman, J. Friedman, C. J. Stone, and R. A. Olshen, *Classification and Regression Trees*, Boca Raton, FL, USA: CRC Press / Wadsworth & Brooks/Cole, 1984.
7. IEEE Communications Society, "A Survey on Explainable Artificial Intelligence for Internet Traffic Classification and Prediction, and Intrusion Detection," *IEEE Communications Surveys & Tutorials*, vol. 27, no. 5, 2025, doi: `10.1109/COMST.2024.3504955`. *(Individual author list recorded as confirmed in IEEE Xplore catalog per `docs/literature_reference_inventory.md`).*
8. Chhetri et al., "Towards Human-AI Teaming to Mitigate Alert Fatigue in Security Operations Centres," *ACM Transactions on Internet Technology*, vol. 24, no. 3, 2024, doi: `10.1145/3670009`.
9. L. Yang et al., "True Attacks, Attack Attempts, or Benign Triggers? An Empirical Measurement of Network Alerts in a Security Operations Center," in *Proceedings of the 33rd USENIX Security Symposium*, Aug. 2024, pp. 1525–1542. Record: `https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin`.
10. "A comprehensive analysis of explainable AI-driven machine learning techniques for network intrusion detection systems," *High-Confidence Computing*, Elsevier, published online Jul. 29, 2026, doi: `10.1016/j.hcc.2026.100423`. *(Authors confirmed in ScienceDirect record per `docs/literature_reference_inventory.md`).*
11. N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems," in *Proceedings of the 2015 Military Communications and Information Systems Conference (MilCIS)*, 2015, pp. 1–6, doi: `10.1109/MilCIS.2015.7348942`.
12. M. Tavallaee, E. Bagheri, W. Lu, and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," in *Proceedings of the 2009 IEEE Symposium on Computational Intelligence for Security and Defense Applications (CISDA)*, 2009, pp. 1–6, doi: `10.1109/CISDA.2009.5356528`.
13. L. S. Shapley, "A Value for n-Person Games," in *Contributions to the Theory of Games*, vol. II, H. W. Kuhn and A. W. Tucker, Eds., Princeton, NJ, USA: Princeton University Press, 1953, pp. 307–318, doi: `10.1515/9781400881970-018`.
14. European Parliament and Council of the European Union, "Regulation (EU) 2024/1689 of 13 June 2024 laying down harmonised rules on artificial intelligence (Artificial Intelligence Act)," *Official Journal of the European Union*, 2024. URL: `https://eur-lex.europa.eu/eli/reg/2024/1689`.
15. European Parliament and Council of the European Union, "Regulation (EU) 2016/679 on the protection of natural persons with regard to the processing of personal data (GDPR)," Article 22, *Official Journal of the European Union*, vol. L 119, pp. 1–88, 2016. URL: `https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32016R0679`.
16. `[TOOL-01]` Canadian Institute for Cybersecurity (CIC), "CICFlowMeter Network Traffic Feature Extraction Tool (V3/V4)," University of New Brunswick (UNB). Software page: `https://www.unb.ca/cic/research/applications.html#cicflowmeter`. *(Unresolved software reference: formal archival paper citation left open for departmental confirmation).*
17. `[REF-15-ADVERSARIAL-FLOWS]` *[OPEN CITATION PLACEHOLDER — Author, Year, Title, Venue TBD]* Peer-reviewed study examining adversarial flow padding and timing evasion against tabular ML network intrusion detectors.

---

## Appendices

### Appendix A: Complete 76 Statistical Flow Features Dictionary

Table A.1 catalogs the complete canonical baseline (`src/data_loader.py::PRIMARY_FEATURE_COLUMNS`, index `0` to `75`), stored as `float32`.

| No. | Feature Name in Dataset | Domain / Protocol Category | Mathematical & Network Definition |
| :---: | :--- | :--- | :--- |
| 1 | `Flow Duration` | Flow Rates / Timing | Total elapsed time of the bidirectional network flow in microseconds. |
| 2 | `Total Fwd Packets` | Volume Metrics | Total number of packets transmitted in the forward (client to server) direction. |
| 3 | `Total Backward Packets` | Volume Metrics | Total number of packets transmitted in the backward (server to client) direction. |
| 4 | `Total Length of Fwd Packets` | Payload Metrics | Cumulative total byte volume of payloads transmitted in forward packets. |
| 5 | `Total Length of Bwd Packets` | Payload Metrics | Cumulative total byte volume of payloads transmitted in backward packets. |
| 6 | `Fwd Packet Length Max` | Packet Length Stats | Maximum packet payload size observed in forward direction (bytes). |
| 7 | `Fwd Packet Length Min` | Packet Length Stats | Minimum packet payload size observed in forward direction (bytes). |
| 8 | `Fwd Packet Length Mean` | Packet Length Stats | Arithmetic mean of forward packet payload lengths. |
| 9 | `Fwd Packet Length Std` | Packet Length Stats | Standard deviation of forward packet payload lengths. |
| 10 | `Bwd Packet Length Max` | Packet Length Stats | Maximum packet payload size observed in backward direction (bytes). |
| 11 | `Bwd Packet Length Min` | Packet Length Stats | Minimum packet payload size observed in backward direction (bytes). |
| 12 | `Bwd Packet Length Mean` | Packet Length Stats | Arithmetic mean of backward packet payload lengths. |
| 13 | `Bwd Packet Length Std` | Packet Length Stats | Standard deviation of backward packet payload lengths. |
| 14 | `Flow Bytes/s` | Throughput Metrics | Flow byte transmission rate: total bidirectional bytes divided by duration. |
| 15 | `Flow Packets/s` | Throughput Metrics | Flow packet transmission rate: total bidirectional packets divided by duration. |
| 16 | `Flow IAT Mean` | Inter-Arrival Time | Arithmetic mean of elapsed times between consecutive packets in the flow. |
| 17 | `Flow IAT Std` | Inter-Arrival Time | Standard deviation of packet inter-arrival times across the flow. |
| 18 | `Flow IAT Max` | Inter-Arrival Time | Maximum inter-arrival time between two consecutive packets. |
| 19 | `Flow IAT Min` | Inter-Arrival Time | Minimum inter-arrival time between two consecutive packets. |
| 20 | `Fwd IAT Total` | Forward IAT | Total accumulated time between packets sent in the forward direction. |
| 21 | `Fwd IAT Mean` | Forward IAT | Arithmetic mean of forward direction packet inter-arrival times. |
| 22 | `Fwd IAT Std` | Forward IAT | Standard deviation of forward direction packet inter-arrival times. |
| 23 | `Fwd IAT Max` | Forward IAT | Maximum inter-arrival time between forward packets. |
| 24 | `Fwd IAT Min` | Forward IAT | Minimum inter-arrival time between forward packets. |
| 25 | `Bwd IAT Total` | Backward IAT | Total accumulated time between packets sent in the backward direction. |
| 26 | `Bwd IAT Mean` | Backward IAT | Arithmetic mean of backward direction packet inter-arrival times. |
| 27 | `Bwd IAT Std` | Backward IAT | Standard deviation of backward direction packet inter-arrival times. |
| 28 | `Bwd IAT Max` | Backward IAT | Maximum inter-arrival time between backward packets. |
| 29 | `Bwd IAT Min` | Backward IAT | Minimum inter-arrival time between backward packets. |
| 30 | `Fwd PSH Flags` | TCP Flag Counts | Number of times the TCP Push (PSH) flag was set in forward packets. |
| 31 | `Bwd PSH Flags` | TCP Flag Counts | Number of times the TCP Push (PSH) flag was set in backward packets. |
| 32 | `Fwd URG Flags` | TCP Flag Counts | Number of times the TCP Urgent (URG) flag was set in forward packets. |
| 33 | `Bwd URG Flags` | TCP Flag Counts | Number of times the TCP Urgent (URG) flag was set in backward packets. |
| 34 | `Fwd Header Length` | Header Size Stats | Total header byte size of all forward packets. |
| 35 | `Bwd Header Length` | Header Size Stats | Total header byte size of all backward packets. |
| 36 | `Fwd Packets/s` | Flow Rates | Packet transmission frequency in the forward direction (packets/second). |
| 37 | `Bwd Packets/s` | Flow Rates | Packet transmission frequency in the backward direction (packets/second). |
| 38 | `Min Packet Length` | Combined Packet Stats | Minimum payload size observed across all bidirectional packets. |
| 39 | `Max Packet Length` | Combined Packet Stats | Maximum payload size observed across all bidirectional packets. |
| 40 | `Packet Length Mean` | Combined Packet Stats | Mean payload size across all bidirectional packets. |
| 41 | `Packet Length Std` | Combined Packet Stats | Standard deviation of packet payload sizes across the entire flow. |
| 42 | `Packet Length Variance` | Combined Packet Stats | Variance of packet payload sizes across the entire flow. |
| 43 | `FIN Flag Count` | TCP Flag Counts | Cumulative count of TCP FIN flags observed in the connection. |
| 44 | `SYN Flag Count` | TCP Flag Counts | Cumulative count of TCP SYN flags observed in the connection. |
| 45 | `RST Flag Count` | TCP Flag Counts | Cumulative count of TCP RST (Reset) flags observed in the connection. |
| 46 | `PSH Flag Count` | TCP Flag Counts | Cumulative count of TCP PSH flags observed across bidirectional packets. |
| 47 | `ACK Flag Count` | TCP Flag Counts | Cumulative count of TCP ACK flags observed across bidirectional packets. |
| 48 | `URG Flag Count` | TCP Flag Counts | Cumulative count of TCP URG flags observed across bidirectional packets. |
| 49 | `CWE Flag Count` | TCP Flag Counts | Count of TCP Congestion Window Reduced (CWR) / CWE flags. |
| 50 | `ECE Flag Count` | TCP Flag Counts | Count of TCP ECN-Echo (ECE) flags. |
| 51 | `Down/Up Ratio` | Ratio Metrics | Ratio of backward packets (download) to forward packets (upload). |
| 52 | `Average Packet Size` | Packet Length Stats | Average packet payload size: total byte length divided by total packets. |
| 53 | `Avg Fwd Segment Size` | Segment Metrics | Average segment size observed in forward direction (equals `Fwd Packet Length Mean`). |
| 54 | `Avg Bwd Segment Size` | Segment Metrics | Average segment size observed in backward direction (equals `Bwd Packet Length Mean`). |
| 55 | `Fwd Avg Bytes/Bulk` | Bulk Metrics | Average byte volume per bulk state in forward transmission. |
| 56 | `Fwd Avg Packets/Bulk` | Bulk Metrics | Average packet count per bulk state in forward transmission. |
| 57 | `Fwd Avg Bulk Rate` | Bulk Metrics | Average bulk data transmission rate in forward direction. |
| 58 | `Bwd Avg Bytes/Bulk` | Bulk Metrics | Average byte volume per bulk state in backward transmission. |
| 59 | `Bwd Avg Packets/Bulk` | Bulk Metrics | Average packet count per bulk state in backward transmission. |
| 60 | `Bwd Avg Bulk Rate` | Bulk Metrics | Average bulk data transmission rate in backward direction. |
| 61 | `Subflow Fwd Packets` | Subflow Metrics | Average number of packets in a subflow in forward direction. |
| 62 | `Subflow Fwd Bytes` | Subflow Metrics | Average byte payload in a subflow in forward direction. |
| 63 | `Subflow Bwd Packets` | Subflow Metrics | Average number of packets in a subflow in backward direction. |
| 64 | `Subflow Bwd Bytes` | Subflow Metrics | Average byte payload in a subflow in backward direction. |
| 65 | `Init_Win_bytes_forward` | Window Metrics | Initial TCP receiver window advertisement in the forward direction. |
| 66 | `Init_Win_bytes_backward` | Window Metrics | Initial TCP receiver window advertisement in the backward direction. |
| 67 | `act_data_pkt_fwd` | Data Packet Metrics | Count of forward packets containing at least 1 byte of application payload. |
| 68 | `min_seg_size_forward` | Header Size Metrics | Minimum TCP segment/header size observed in forward packets (bytes). *(DT Root Node 0 split <= 22.0)*. |
| 69 | `Active Mean` | Active/Idle Stats | Arithmetic mean of time a flow was active before going idle. |
| 70 | `Active Std` | Active/Idle Stats | Standard deviation of active times. |
| 71 | `Active Max` | Active/Idle Stats | Maximum duration of active transmission. |
| 72 | `Active Min` | Active/Idle Stats | Minimum duration of active transmission. |
| 73 | `Idle Mean` | Active/Idle Stats | Arithmetic mean of time a flow was idle before resuming activity. |
| 74 | `Idle Std` | Active/Idle Stats | Standard deviation of idle times. |
| 75 | `Idle Max` | Active/Idle Stats | Maximum idle duration observed between bursts. |
| 76 | `Idle Min` | Active/Idle Stats | Minimum idle duration observed between bursts. |

**Table A.1:** Complete 76 Statistical Flow Features Dictionary.

---

### Appendix B: Modular Python & Dashboard Architecture Reference

- **Core Pipeline & Explainability Package (`src/`):**
  - `src/data_loader.py`: Chunked CSV ingestion, `cp1252` handling, duplicate header cleanup, `PRIMARY_FEATURE_COLUMNS` and `METADATA_COLUMNS` definitions.
  - `src/preprocessing.py`: `sanitize_infinities()`, median imputer fitting/transform (`models/preprocessor.joblib`), 5-class harmonization, stratified 70/15/15 and Dataset C partitioning.
  - `src/model_training.py`: Supervised Decision Tree (`max_depth=20`) and Random Forest (`n_estimators=30`, `max_depth=15`) training, evaluation, and serialization.
  - `src/anomaly_detection.py`: Multi-day benign Isolation Forest training, 1.0% threshold calibration, exact `compute_c_factor()`, and tree path-deviation profiling.
  - `src/shap_explainability.py`: Stage-1 interventional `TreeExplainer` ($\Delta P$), Stage-2 HGBC raw-margin `TreeExplainer` ($\Delta z$, `create_hgbc_raw_tree_explainer()`, `generate_hgbc_raw_shap_explanation()`), 200/500 stratified sampling, additivity verification, and global/local plotting.
  - `src/rule_extraction.py`: Native Decision Tree root-to-leaf boolean path traversal (`extract_decision_tree_rules()`).
  - `src/explainability_services.py`: Unified three-perspective and dual-stage local explanation contracts (`explain_flow_comprehensive()`, `explain_cascade_flow_comprehensive()`, `to_serializable_dict()`).
- **Dashboard Core & Six-Page Dark SOC UI (`dashboard/`):**
  - `dashboard/app.py`: Entrypoint, cached artifact/report loading, sidebar navigation, `Classification Mode` toggle (`Standard Production` default vs. `Experimental Cascade`), session telemetry, Technical Settings & Documentation drawer trigger.
  - `dashboard/theme.py` & `.streamlit/config.toml`: Dark SOC visual styling, severity badge helpers, and responsive metric cards.
  - `dashboard/inference.py`, `dashboard/risk_scoring.py`, `dashboard/alerts.py`, `dashboard/source_analysis.py`, `dashboard/topology.py`, `dashboard/explainability.py`, `dashboard/model_comparison.py`: Batch inference & opt-in Cascade routing, `cp1252` fallback & coercion diagnostics, piecewise risk scoring, `AlertStore` with day-first timeline parsing, `SourceTracker`, 3-stage Sankey topology, dual-scale SHAP/XAI bridge, and DT/RF/Baseline/H9 benchmark tables & charts.
  - `dashboard/views/`: `common.py`, `security_overview.py`, `traffic_analysis.py`, `ai_explainability.py`, `network_intelligence.py`, `security_alerts.py`, `model_performance.py`.

---

### Appendix C: Reconciled Validation and Non-Overlapping Test Confusion Matrices

#### 1. Champion Decision Tree — Validation Split ($N = 386,378$, `model_evaluation_metrics.json`)
```text
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              340,525                  146               24                    122                148        340,965
Actual PortScan                  4               23,835                0                      0                  0         23,839
Actual DDoS                      3                    0           19,201                      0                  0         19,204
Actual BruteForce                2                    1                0                  2,072                  0          2,075
Actual Botnet                   18                    0                0                      0                277            295
Total Predicted            340,552               23,982           19,225                  2,194                425        386,378
```
- Accuracy: **`0.998789`** | Macro F1: **`0.947124`** | Normal FPR: **`0.001290`** (`440` false alarms) | Botnet Prec: **`65.18%`** | Botnet F1: **`0.769444`**

#### 2. Benchmark Random Forest — Validation Split ($N = 386,378$, `model_evaluation_metrics.json`)
```text
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              336,932                  143               42                    495              3,353        340,965
Actual PortScan                  3               23,836                0                      0                  0         23,839
Actual DDoS                      4                    0           19,200                      0                  0         19,204
Actual BruteForce                5                    0                0                  2,070                  0          2,075
Actual Botnet                    0                    0                0                      0                295            295
Total Predicted            336,944               23,979           19,242                  2,565              3,648        386,378
```
- Accuracy: **`0.989531`** | Macro F1: **`0.806331`** | Normal FPR: **`0.011828`** (`4,033` false alarms) | Botnet Prec: **`8.09%`** | Botnet F1: **`0.149632`**

#### 3. Non-Overlapping Test Subset ($N = 297,293$, `paired_statistical_performance_validation.md`)
- **Decision Tree:** Normal `[276024, 10, 21, 125, 147]`; PortScan `[4, 264, 0, 2, 0]`; DDoS `[9, 0, 19190, 0, 0]`; BruteForce `[6, 0, 0, 1280, 0]`; Botnet `[18, 0, 0, 0, 193]`.
- **Random Forest:** Normal `[274465, 10, 39, 190, 1623]`; PortScan `[4, 265, 0, 1, 0]`; DDoS `[10, 0, 19189, 0, 0]`; BruteForce `[7, 0, 0, 1279, 0]`; Botnet `[5, 0, 0, 0, 206]`.

*(Full Test confusion matrices are presented in Chapter 9, Tables 9.3 and 9.4).*

---

### Appendix D: Master 21-Module Automated Test Inventory (304 Tests)

Verified via `.\.venv\Scripts\python.exe -m pytest -q` (`304 passed in 106.08s`, `0` failed, `0` skipped) and `--collect-only`:

| Test Module | Subsystem Covered | Test Count | Status |
| :--- | :--- | :---: | :---: |
| `tests/test_preprocessing.py` | Sanitization, median imputation, feature alignment, leakage prevention | 20 | **PASSED** |
| `tests/test_data_loader.py` | Chunked GLF ingestion, `cp1252`, duplicate header drop | 11 | **PASSED** |
| `tests/test_model_training.py` | Supervised training, balanced weights, evaluation metrics | 6 | **PASSED** |
| `tests/test_anomaly_detection.py` | Multi-day IF training, 1% threshold calibration, scoring | 7 | **PASSED** |
| `tests/test_shap_explainability.py` | Interventional `TreeExplainer`, additivity axiom verification | 6 | **PASSED** |
| `tests/test_explainability_improvements.py` | Leaf correction `c(n)`, IF path deviation, score harmonization | 21 | **PASSED** |
| `tests/test_explanation_fidelity_validation.py` | Rule fidelity, probability reconstruction, boundary checks | 27 | **PASSED** |
| `tests/test_risk_scoring.py` | Piecewise risk scoring, bounds, severity categorization | 25 | **PASSED** |
| `tests/test_alerts.py` | `AlertStore` deduplication, status updates, CSV export | 23 | **PASSED** |
| `tests/test_source_analysis.py` | `SourceTracker`, RFC 1918 scope, repeated offenders | 22 | **PASSED** |
| `tests/test_topology.py` | 3-stage Sankey topology, port concentration, geo policy | 18 | **PASSED** |
| `tests/test_model_comparison.py` | DT/RF/Baseline IF/Dataset C benchmark helpers | 15 | **PASSED** |
| `tests/test_dashboard_inference.py` | Schema validation, 9 CSV edge cases, batch inference | 16 | **PASSED** |
| `tests/test_dashboard_explainability.py` | SHAP visualizers, 76-feature descriptions, narratives | 9 | **PASSED** |
| `tests/test_dashboard_multiperspective_explainability.py` | Unified payload service, SHA-256 caching, graceful degradation | 13 | **PASSED** |
| `tests/test_dashboard_e2e.py` | Multi-page analyst workflows & session persistence | 18 | **PASSED** |
| `tests/test_phase4_dashboard_ui.py` | 6-page Modern Dark SOC UI, Technical Docs drawer, Candidate H9 helpers | 7 | **PASSED** |
| `tests/test_phase5_dashboard_corrections.py` | `M-1`, `M-2`, `L-3`, and all 5 `F-1` uploader-vs-sample regression cases | 11 | **PASSED** |
| `tests/test_phase9a_csv_and_samples.py` | UTF-8/`cp1252` fallback, partial numeric coercion, enriched samples & 76-feature loader | 12 | **PASSED** |
| `tests/test_phase9b_dashboard_fixes.py` | Day-first alert timeline parsing, Page 6 Val/Test switch, auto-SHAP jump & escaping | 8 | **PASSED** |
| `tests/test_phase9c_hybrid_cascade.py` | Opt-in Hybrid Cascade routing (`1.0 - 1e-12`), `target_classes` decoding, dual-scale SHAP & fallback | 9 | **PASSED** |
| **Total** | **21 Automated Test Modules** | **304** | **304 / 304 PASSED (106.08 s)** |

---

### Appendix E: Hardware, Active Software Environment, Dataset & GitHub Setup Guide

| Environment Component | Verified Version / Configuration in `.venv` | Status in `requirements.txt` |
| :--- | :--- | :--- |
| **Operating System & CPU** | Microsoft Windows (`Windows-10-10.0.19045-SP0`), x86_64 multi-core, `16.0 GB` RAM | — |
| **Python Runtime** | **`3.13.7`** (64-bit) inside `.venv` | — |
| **`scikit-learn`** | **`1.9.1`** | Pinned (`scikit-learn==1.9.1`) |
| **`shap`** | **`0.54.1`** | Pinned (`shap==0.54.1`) |
| **`streamlit`** | **`1.66.1`** | Pinned (`streamlit==1.66.1`) |
| **`pyarrow`** | **`26.0.0`** (Apache Parquet I/O) | Pinned (`pyarrow==26.0.0`) |
| **`pandas` / `numpy`** | **`3.1.0`** / **`2.5.4`** | Pinned (`pandas==3.1.0`, `numpy==2.5.4`) |
| **`plotly` / `matplotlib` / `seaborn`** | **`7.1.0`** / **`3.11.2`** / **`0.13.2`** | Pinned (`plotly==7.1.0`, `matplotlib==3.11.2`, `seaborn==0.13.2`) |
| **`joblib` / `pytest`** | **`1.6.0`** / **`9.2.0`** | Pinned (`joblib==1.6.0`, `pytest==9.2.0`) |
| **`jupyter` / `ipykernel`** | **`1.1.1`** / **`7.4.0`** | Pinned (`jupyter==1.1.1`, `ipykernel==7.4.0`) |

**Table E.1:** Active `.venv` Reproducibility Environment & Pinned `requirements.txt` Audit (`13` Exact `==` Pins).

#### Repository Setup, Execution & Verification Commands
1. **Environment Activation & Launch:**
   ```powershell
   .\.venv\Scripts\Activate.ps1
   .\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
   ```
   Navigate to `http://localhost:8501`. Without external CICIDS2017 Parquet files, users can immediately load **`dashboard/sample_flows.csv`** (`50×84`) via **Load 50-Flow Sample**, **`dashboard/sample_76features_only.csv`** (`20×76`) via **Load 20-Flow (76-Feature) Sample**, or switch between **Standard Production (Decision Tree)** and **Experimental Cascade (`DT -> HGBC g0.5`)** in the sidebar.
2. **Dataset Reproduction (If Rebuilding Excluded Data Directories):**
   Because `.gitignore` excludes `dataset/raw/*` and `dataset/processed/*` (~3 GB combined), download `GeneratedLabelledFlows.zip` (and optionally `MachineLearningCSV.zip`) into `dataset/raw/cicids2017/` from UNB CIC (`https://cicresearch.ca/CICDataset/CIC-IDS-2017/`) and execute the preprocessing pipeline (`src/data_loader.py` + `src/preprocessing.py`) to regenerate the 12 Parquet files in `dataset/processed/`.
3. **Full Test & Server Verification:**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -q
   .\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.headless true --server.port 8501
   ```
