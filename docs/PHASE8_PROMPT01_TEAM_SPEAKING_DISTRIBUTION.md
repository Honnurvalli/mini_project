# Phase 8 — Prompt 01: Team Presentation & Viva Speaking Distribution

**Project:** Explainable AI-Based Network Intrusion Detection System with Known Attack Classification and Anomaly Detection (`XAI-NIDS`)  
**Team Size:** `4` Members (`Team Member 1`–`Team Member 4` — placeholders intentionally retained without inventing names)  
**Target Duration:** `14 Minutes` Presentation + Live Demo (`~3.5 min/member`) + `5–6 Minutes` Viva Q&A  

---

## 1. Continuous Narrative & Slide Allocation Matrix

| Team Member | Core Ownership Area | Assigned Slides | Presentation Time | Smooth Transition / Handoff Cue |
| :--- | :--- | :--- | :---: | :--- |
| **Team Member 1** | **Problem Context, Research Gap, Dataset & Preprocessing** | **Slides 1–5 & Slide 7** (`Title`, `NIDS Intro`, `Problem`, `Research Gap`, `Objectives & Boundaries`, `CICIDS2017 & Preprocessing`) | `~3.5 min` | *"Now that we have cleaned 2.83 million flows and isolated IPs from the 76 numerical features, Team Member 2 will explain our decoupled six-tier architecture and dual-engine models."* |
| **Team Member 2** | **System Architecture, ML Engines, Risk Scoring & Alerts** | **Slide 6, Slide 8 & Slide 10** *(Architecture Overview)* (`6-Tier Architecture`, `DT/RF/IF & Triage Matrix`, `Dark SOC Module Structure`) | `~3.0 min` | *"With dual-engine detections and risk scores computed cleanly, Team Member 3 will explain how XAI opens these decisions up and what our benchmark experiments proved."* |
| **Team Member 3** | **Explainable AI (SHAP / Rules / Path Deviation), Benchmarks & Limitations** | **Slide 9 & Slides 11–15** (`Multi-Perspective XAI`, `DT vs. RF Results`, `Baseline IF vs. Candidate H9`, `Advantages`, `Limitations & Scope`, `Conclusion`) | `~3.5 min` | *"To see every layer working together in practice—from sample CSV ingestion to SHAP explanations, alerts, and H9 charts—Team Member 4 will now lead the live SOC dashboard demonstration."* |
| **Team Member 4** | **Live 6-Page Modern Dark SOC Dashboard Demonstration** | **Live Demo Steps 1–9** (`Overview`, `Traffic Analysis` 50-flow sample, `AI Explainability` Flow `#8` & `#6`, `Network Intelligence` Sankey, `Security Alerts` triage, `Model Performance` Page 6 & `Technical Docs` drawer) | `~4.0 min` | *"That concludes our end-to-end live walkthrough of all six SOC pages. All four of us are now ready to answer your questions."* |

*(Note on Slide Sequencing during delivery: Present **Slides 1–6** (`Member 1` + `Member 2`) $\to$ **Slide 7** (`Member 1`) $\to$ **Slide 8** (`Member 2`) $\to$ **Slide 9** (`Member 3`) $\to$ **Slide 10** (`Member 2` intro to UI) $\to$ **Slides 11–15** (`Member 3`) $\to$ **Live Demo** (`Member 4`), OR place **Slide 7** right before **Slide 6** if `Member 1` delivers Slides `1–7` continuously before `Member 2` takes Slides `8, 6, 10`! Putting Slides `1–5` + `7` together as `1–6` reordered before Architecture avoids speaker ping-ponging—see clean Single-Pass Sequence below.)*

---

## 2. Recommended Single-Pass Delivery Order (Zero Back-and-Forth Switching)

To give each member one uninterrupted speaking block with seamless narrative flow:

1. **Block 1 — Team Member 1 (`Slides 1–6` ~3.5 min):**
   - Covers: Title, NIDS Background, Problem Statement, Research Gap, Objectives/Scope Boundaries, and **CICIDS2017 Dataset & 76-Feature Preprocessing** (`1,358` NaNs in `Flow Bytes/s`, `7` metadata columns quarantined, Dataset A vs. Dataset C, duplicate audit disclosure).
   - *Handoff to Member 2:* Explains how the prepared 76-feature matrix enters the six-tier system architecture.
2. **Block 2 — Team Member 2 (`Slides 7–9` ~3.0 min):**
   - Covers: **Six-Tier System Architecture** (`Figure 5.1`), **Dual-Engine Detection Models** (Active Decision Tree, Offline `30`-tree RF, Active 1%-budget Baseline IF, Combined 4-State Triage Logic), and **Risk Scoring (`0–100`, 5 Tiers), `AlertStore` Lifecycle (`New -> Investigating -> Confirmed Threat / False Positive`) & 6-Page Dark SOC Design**.
   - *Handoff to Member 3:* Hands over to explain how analysts audit model outputs via XAI and what empirical experiments proved.
3. **Block 3 — Team Member 3 (`Slides 10–15` ~3.5 min):**
   - Covers: **Multi-Perspective Explainable AI** (DT Rules, SHAP `TreeExplainer` `1.4567e-7` additivity, IF path deviation $c(256)=10.24869$, non-causal boundary), **DT vs. RF Supervised Results** (`Figure 9.1`, Botnet F1 `0.7537` vs `0.1412`, McNemar & $N=297,293$ non-overlapping subset), **Baseline IF vs. Offline Candidate H9** (`Figure 9.2`, `DoS Hulk` `99.73%`, Web SQLi/BF `0.00%`, `2.44x` CPU latency), **Software Verification (`275/275` tests)**, **Limitations & Future Scope**, and **Conclusion**.
   - *Handoff to Member 4:* Launches the live dashboard demo.
4. **Block 4 — Team Member 4 (`Live Demo Steps 1–9` ~4.0 min):**
   - Executes the complete [Live Demo Guide](PHASE8_PROMPT01_LIVE_DEMO_GUIDE.md) cleanly on `http://localhost:8501`, narrating every click, showing `50`-flow ingestion (`44` alerts, `Flow #8` Critical DDoS, `Flow #6` Medium Suspicious Anomaly), opening DT/SHAP/IF explanations, RFC 1918 Sankey topology, updating alert status to `Investigating`, comparing Candidate H9 on Page 6, and opening the `Technical Settings & Docs` drawer.

---

## 3. Viva Question Bank Primary & Backup Ownership

*(Every member should study all `50` questions in `docs/PHASE8_PROMPT01_VIVA_QUESTION_BANK.md`; primary lead assignments ensure confident, fast responses during viva without awkward silences.)*

| Member | Primary Question Categories (`VIVA_QUESTION_BANK.md`) | Backup For | Must-Know Signature Answers |
| :--- | :--- | :--- | :--- |
| **Team Member 1** | Q1–Q12 (`NIDS Basics`, `CICIDS2017`, `GLF vs ML`, `NaN/Inf Imputation`, `Metadata Quarantine`, `Dataset A vs C`, `Duplicate Audit`) | Team Member 2 | Why `1,358` NaNs occurred in `Flow Bytes/s`; why `7` metadata attributes were quarantined; `23.06%` duplicate test vector caveat. |
| **Team Member 2** | Q13–Q19 (`CART DT`, `RF Benchmark`, `Isolation Forest`) & Q27–Q33 (`Risk Formula`, `5 Severity Tiers`, `AlertStore`, `RFC 1918 Scope`, `F-1/M-1`) | Team Member 4 | Why `Decision Tree` beat `Random Forest` (`Botnet` false alarms); piecewise `[45.0, 65.0]` anomaly-only bound; why no live capture or auto-blocking exists. |
| **Team Member 3** | Q20–Q26 (`XAI`, `SHAP TreeExplainer`, `Additivity Error`, `DT Rules`, `IF Path Deviation`) & Q34–Q46 (`Macro F1`, `Protocol A vs B`, `McNemar`, `Candidate H9`, `Web Attack Blindness`) | Team Member 1 | Why `22.88%` vs `22.98%` differ (`260` flows); why H9 stays offline (`99.73%` `DoS Hulk`, `2.44x` latency, `0.00%` SQLi); `4.86M fps` vs 10 Gbps caveat. |
| **Team Member 4** | Q47–Q50 (`Session State`, `Screenshots Boundary`, `pyarrow Pin`, `Deployment Roadmap`) & all Live UI / Page 1–6 implementation questions | Team Member 3 | Where each chart/table lives (`dashboard/views/*.py`); `sample_flows.csv` (`50×84`) vs `sample_76features_only.csv` (`20×76`); `275 / 275` automated tests (`AppTest` + `HTTP 200`). |

---

## 4. Team Coordination Reminders Before Review

1. **Insert Team Member Names & Roll Numbers** into Slide 1 of the future PowerPoint deck and replace `[PLACEHOLDER]` fields in `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` prior to formal submission.
2. **Never Over-Claim Under Viva Pressure:** If a reviewer asks *"Can this catch any zero-day attack live on a 10 Gbps network?"*, answer honestly and clearly: *"No — it is an offline CSV prototype validated on nine held-out CICIDS2017 attack families; real-world zero-days or Layer-7 SQL injection payloads require complementary DPI/WAF and streaming ingestion."* Reviewers reward scientific honesty.
