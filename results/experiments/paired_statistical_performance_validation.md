# Phase 1 — Prompt 03: Paired Statistical Performance Validation and Robustness Analysis Report

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Timestamp (UTC):** `2026-11-13T14:15:00+00:00`  
**Phase:** Phase 1 — Empirical Audits, Novelty Benchmarking & Statistical Rigor  
**Task:** Paired Statistical Performance Validation and Robustness Analysis (Prompt 03)  
**Execution Mode:** CONTROLLED EVALUATION ONLY (Strictly Read-Only, Frozen Model Weights, Frozen Test Data)  
**Deliverable Files:**  
- Full Markdown Report: [results/experiments/paired_statistical_performance_validation.md](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/paired_statistical_performance_validation.md)  
- Machine-Readable JSON: [results/experiments/paired_statistical_performance_validation.json](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/paired_statistical_performance_validation.json)

---

## 1. Executive Summary & Core Verdict

This evaluation delivers a rigorous, paired statistical comparison of the frozen champion **Decision Tree** (`DecisionTreeClassifier(max_depth=20, class_weight='balanced', random_state=42)`) and benchmark **Random Forest** (`RandomForestClassifier(n_estimators=30, max_depth=15, class_weight='balanced', random_state=42)`) models across the canonical test partition ($N = 386,379$) and the verified non-overlapping test subset ($N = 297,293$).

### Core Empirical Findings:
1. **Historical Metric Reconciliation (100% Exact Match):**
   - **Decision Tree Full Test:** Accuracy = **99.865%** (`0.998649`), Macro F1 = **94.33%** (`0.943336`). Matches historical reference records with zero error.
   - **Random Forest Full Test:** Accuracy = **98.904%** (`0.989037`), Macro F1 = **80.50%** (`0.805042`). Matches historical reference records with zero error.
2. **Paired Statistical Significance (Full Test Partition):**
   - **McNemar's Test:** Out of 4,032 discordant test predictions, the Decision Tree is correct while Random Forest is incorrect on **3,873 flows**, whereas Random Forest is correct while Decision Tree is incorrect on only **159 flows**. McNemar's test with continuity correction yields $\chi^2 = 3,419.24$ ($p < 10^{-300}$, exact two-sided binomial $p = 0.0$). The Decision Tree's superior accuracy is overwhelmingly statistically significant.
   - **Paired Stratified Bootstrap ($B = 2,000$ Replicates):** The 95% confidence interval for the paired accuracy advantage ($\Delta_{\text{Acc}} = \text{DT} - \text{RF}$) is **$[+0.9284\%, +0.9936\%]$** with mean $+0.9604\%$. The 95% CI for the paired macro F1 advantage ($\Delta_{\text{Macro F1}}$) is **$[+13.24\%, +14.44\%]$** with mean $+13.83\%$. Zero is decisively excluded from both intervals.
3. **Robustness on Non-Overlapping Test Subset ($N = 297,293$):**
   - Eliminating the 89,086 test flows whose 76-feature vectors recur in the training partition reveals that **98.87% of all test Port Scan records (23,570 out of 23,840)** were exact training duplicates.
   - On the remaining 297,293 non-overlapping flows, the Decision Tree maintains **99.885% accuracy** and **92.41% macro F1**, while Random Forest achieves **99.365% accuracy** and **81.96% macro F1**.
   - **McNemar's Test on Non-Overlapping Subset:** Yields $\chi^2 = 1,285.70$ ($p = 1.45 \times 10^{-281}$). The Decision Tree's statistical advantage over Random Forest remains decisive and structurally persistent on unseen feature vectors.
4. **Minority-Class Botnet Failure in Random Forest:**
   - On full test, Random Forest generates **3,521 false alarms** on benign traffic classified as Botnet (Botnet precision = 7.61%), crippling operational SOC viability. 
   - Decision Tree generates only **163 false alarms** on benign traffic as Botnet (Botnet precision = 62.95%, F1 = 75.37%).

```
+-------------------------------------------------------------------------------------------------------------------------+
|                                    STATISTICAL PERFORMANCE VALIDATION MATRIX                                            |
+------------------------------+----------------------------------+----------------------------------+--------------------+
| EVALUATION DIMENSION         | DECISION TREE (CHAMPION)         | RANDOM FOREST (BENCHMARK)        | PAIRED DELTA/TEST  |
+------------------------------+----------------------------------+----------------------------------+--------------------+
| Full Test Accuracy           | 99.865% [99.854%, 99.877%]       | 98.904% [98.871%, 98.938%]       | +0.960% (p < 1e-300)|
| Full Test Macro F1           | 94.33%  [93.76%,  94.93%]        | 80.50%  [80.32%,  80.70%]        | +13.83% (p < 1e-300)|
| Full Test Benign FPR         | 0.1417% (483 false alarms)       | 1.2339% (4,207 false alarms)     | DT has ~8.7x fewer |
| Non-Overlap Subset Accuracy  | 99.885% [99.873%, 99.897%]       | 99.365% [99.335%, 99.393%]       | +0.520% (p < 1e-280)|
| Non-Overlap Subset Macro F1  | 92.41%  [91.63%,  93.23%]        | 81.96%  [81.55%,  82.34%]        | +10.46% (p < 1e-280)|
| Non-Overlap Benign FPR       | 0.1097% (303 false alarms)       | 0.6738% (1,862 false alarms)     | DT has ~6.1x fewer |
+------------------------------+----------------------------------+----------------------------------+--------------------+
```

---

## 2. Evaluation Inputs & Cryptographic Verification

All evaluations were executed in controlled, read-only mode using existing frozen disk artifacts. No models were retrained, no hyperparameter was modified, and all test feature vectors were strictly aligned by original dataset row index.

### 2.1 Cryptographic Hash Verification

| Artifact Description | Local File Path | File Size | SHA-256 Cryptographic Checksum |
| :--- | :--- | :---: | :--- |
| **Decision Tree Model** | `models/decision_tree.joblib` | 35,221 B | `af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5` |
| **Random Forest Model** | `models/random_forest.joblib` | 794,347 B | `130d38413c4627606470e419079d343f12a7942292c637490bc1518e5490158a` |
| **Median Imputer Preprocessor**| `models/preprocessor.joblib` | 2,034 B | `e92c14deb718c28e2a87df91d36d672696a7a42271df4e486e7e842702a04408` |
| **Test Features Partition** | `dataset/processed/test_features.parquet` | ~45.3 MB | `012ee4aad1ddd1bbaa4ca2f10776c52985e091bca6b0da7cefc953a000d7e09f` |
| **Test Labels Partition** | `dataset/processed/test_labels.parquet` | ~1.2 MB | `e360ad111fcf9c980eb4a67180f7ebd6c9667900c481e38b5d8d1415af94f191` |

### 2.2 Feature Representation & Schema Alignment
- **Row Count:** Exactly **386,379 records**.
- **Feature Count:** Exactly **76 statistical netflow features**.
- **Row Index Integrity:** `test_features.index.equals(test_labels.index)` is **True**. Zero index shift or row realignment occurred.
- **Model Compatibility:** Both `decision_tree.joblib` and `random_forest.joblib` encapsulate identical feature schemas matching `test_features.parquet` in column order and nomenclature.

---

## 3. Full-Test Performance Comparison & Historical Reconciliation

### 3.1 Comprehensive Multi-Metric Summary ($N = 386,379$)

Both models were scored on the identical 386,379 test flows. Metrics were computed across all five modeled classes using canonical scikit-learn statistical routines:

| Evaluation Metric | Decision Tree (Champion) | Random Forest (Benchmark) | Paired Delta ($\text{DT} - \text{RF}$) | Historical Target Match |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Accuracy** | **0.998649 (99.865%)** | 0.989037 (98.904%) | **+0.009612 (+0.961%)** | EXACT (100.0%) |
| **Balanced Accuracy** | 0.986791 (98.679%) | **0.993301 (99.330%)** | -0.006510 (-0.651%) | EXACT (100.0%) |
| **Macro Precision** | **0.912421 (91.242%)** | 0.775884 (77.588%) | **+0.136537 (+13.65%)** | EXACT (100.0%) |
| **Macro Recall** | 0.986791 (98.679%) | **0.993301 (99.330%)** | -0.006510 (-0.651%) | EXACT (100.0%) |
| **Macro F1-Score** | **0.943336 (94.334%)** | 0.805042 (80.504%) | **+0.138294 (+13.83%)** | EXACT (100.0%) |
| **Weighted F1-Score** | **0.998701 (99.870%)** | 0.992976 (99.298%) | **+0.005725 (+0.573%)** | EXACT (100.0%) |
| **Normal Benign FPR** | **0.001417 (0.142%)** | 0.012339 (1.234%) | **-0.010922 (-1.092%)** | EXACT (100.0%) |
| **Normal False Alarm Count** | **483 / 340,965** | 4,207 / 340,965 | **-3,724 false alarms** | EXACT (100.0%) |

### 3.2 Class-Wise Precision, Recall, F1, and Support

| Ground-Truth Class | Test Support | DT Precision | DT Recall | DT F1-Score | RF Precision | RF Recall | RF F1-Score | F1 Delta ($\text{DT} - \text{RF}$) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | 340,965 | 99.9891% | 99.8583% | **0.999237** | 99.9923% | 98.7661% | 0.993754 | +0.55% |
| **Port Scan** | 23,840 | 99.2876% | 99.9748% | **0.996301** | 99.2877% | 99.9790% | 0.996322 | -0.00% |
| **DDoS** | 19,204 | 99.8907% | 99.9531% | **0.999219** | 99.7972% | 99.9375% | 0.998673 | +0.05% |
| **Brute Force** | 2,075 | 94.0882% | 99.7108% | **0.968180** | 81.2574% | 99.6627% | 0.895238 | +7.29% |
| **Botnet** | 295 | 62.9545% | 93.8983% | **0.753741** | 7.6076% | 98.3051% | 0.141222 | **+61.25%** |

### 3.3 Confusion Matrices on Full Test Set

#### Champion Decision Tree:
```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              340,482                  171               21                    128                163        340,965
Actual PortScan                  4               23,834                0                      2                  0         23,840
Actual DDoS                      9                    0           19,195                      0                  0         19,204
Actual BruteForce                6                    0                0                  2,069                  0          2,075
Actual Botnet                   18                    0                0                      0                277            295
Total Predicted            340,519               24,005           19,216                  2,199                440        386,379
```

#### Benchmark Random Forest:
```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              336,758                  171               39                    476              3,521        340,965
Actual PortScan                  4               23,835                0                      1                  0         23,840
Actual DDoS                     11                    0           19,192                      0                  1         19,204
Actual BruteForce                7                    0                0                  2,068                  0          2,075
Actual Botnet                    5                    0                0                      0                290            295
Total Predicted            336,785               24,006           19,231                  2,545              3,812        386,379
```

---

## 4. Paired Significance Testing on Full Test Set

Because both models generated predictions for the exact same 386,379 instances, evaluating their difference using independent two-sample tests would violate exchangeability and produce invalidly conservative error bounds. We employ paired statistical procedures.

### 4.1 McNemar's Test on Paired Predictions

McNemar's test assesses whether the marginal probabilities of misclassification differ significantly by examining the discordant prediction pairs.

Let:
- $n_{11}$: Records where both models are correct ($381,984$).
- $n_{10} = b$: Records where Decision Tree is correct and Random Forest is incorrect ($3,873$).
- $n_{01} = c$: Records where Random Forest is correct and Decision Tree is incorrect ($159$).
- $n_{00}$: Records where both models are incorrect ($363$).

$$\text{Total Discordant Pairs } (b + c) = 3,873 + 159 = \mathbf{4,032}$$

#### Test Statistics and P-Values:
1. **McNemar with Edwards Continuity Correction:**
   $$\chi^2 = \frac{(|b - c| - 1)^2}{b + c} = \frac{(|3,873 - 159| - 1)^2}{4,032} = \frac{(3,713)^2}{4,032} = \mathbf{3,419.2383}$$
   $$p\text{-value } (\text{df}=1) < 1.0 \times 10^{-300} \quad (p \approx 0.0)$$
2. **McNemar Uncorrected:**
   $$\chi^2 = \frac{(b - c)^2}{b + c} = \frac{(3,714)^2}{4,032} = \mathbf{3,421.0804} \quad (p \approx 0.0)$$
3. **Exact Two-Sided Binomial Test:**
   $$p = 2 \times \sum_{k=3873}^{4032} \binom{4032}{k} (0.5)^{4032} = \mathbf{0.0}$$

**Statistical Conclusion at $\alpha = 0.05$:**  
The null hypothesis ($H_0$: the two classifiers have equal error rates) is rejected with overwhelming statistical significance. The Decision Tree correct-margin advantage ($3,873$ vs. $159$) demonstrates that Random Forest's errors are not symmetric noise; Random Forest introduces thousands of systematic misclassifications that the Decision Tree successfully avoids.

---

### 4.2 Paired Bootstrap Confidence Intervals ($B = 2,000$ Replicates)

To estimate empirical sampling distributions and 95% confidence intervals without parametric assumptions, we performed a 2,000-replicate paired bootstrap.

#### Methodology:
- **Resampling Unit:** Row-level instance, paired across DT and RF.
- **Stratification:** Stratified by true ground-truth class ($N_{\text{Normal}}=340,965$, $N_{\text{PortScan}}=23,840$, $N_{\text{DDoS}}=19,204$, $N_{\text{Patator}}=2,075$, $N_{\text{Botnet}}=295$).
- **Deterministic Reproducibility:** Seed fixed at `random_state=42`.
- **Interval Estimation:** 2.5th and 97.5th percentiles of the bootstrap distribution.

#### Primary Stratified Bootstrap 95% Confidence Intervals:

| Metric | Decision Tree 95% CI | Random Forest 95% CI | Paired Difference ($\text{DT} - \text{RF}$) Mean | Paired Difference 95% CI | Bootstrap SE |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Accuracy** | [0.998535, 0.998765] | [0.988713, 0.989378] | **+0.009604 (+0.960%)** | **[+0.009284, +0.009936]** | 0.000162 |
| **Macro F1-Score**| [0.937564, 0.949293] | [0.803188, 0.807006] | **+0.138329 (+13.83%)**| **[+0.132446, +0.144366]** | 0.003052 |

---

### 4.3 Group-Based Bootstrap Sensitivity Analysis (Full Test Set)

Because network flows with identical 76-feature vectors violate the assumption of mutually independent observations, we executed an additional **Group-Based Cluster Bootstrap** as a sensitivity analysis.

- **Resampling Unit:** Feature-vector cluster group ($G = 328,563$ unique feature vectors across 386,379 records).
- **Cluster Resampling:** In each replicate, 328,563 feature-vector groups were resampled with replacement, and all constituent records were aggregated.

#### Group-Based Bootstrap Results ($B = 2,000$ Replicates):

| Metric | Decision Tree 95% CI | Random Forest 95% CI | Paired Difference Mean | Paired Difference 95% CI | Bootstrap SE | SE Inflation vs. Stratified |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Accuracy** | [0.998463, 0.998813] | [0.988488, 0.989542] | **+0.009614** | **[+0.009123, +0.010155]** | 0.000262 | $1.62\times$ |
| **Macro F1-Score**| [0.935330, 0.950150] | [0.799122, 0.810521] | **+0.138315** | **[+0.131375, +0.145961]** | 0.003744 | $1.23\times$ |

> [!NOTE]
> **Sensitivity Insight:** Clustering by feature vector widens the standard error of the paired difference in accuracy from `0.000162` to `0.000262` ($62\%$ wider), confirming that exact duplicate feature vectors induce mild anti-conservatism in standard i.i.d. bootstrap intervals. However, the lower bound of the paired accuracy difference remains safely above zero ($+0.912\%$), demonstrating that Decision Tree superiority is completely invariant to feature clustering.

---

## 5. Non-Overlapping Test Sensitivity Evaluation ($N = 297,293$)

The duplicate audit ([Prompt 02](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/cross_split_duplicate_leakage_audit.md)) proved that 89,086 test flows possess exact 76-feature vector duplicates in the training set. Here, we evaluate both frozen models on the remaining **297,293 non-overlapping test flows**.

### 5.1 Verification of Non-Overlapping Subset Sizing
- **Full Test Set Records:** 386,379
- **Overlapping Test Records (Exact Vector Twins in Train):** 89,086
- **Non-Overlapping Test Subset Records:** **297,293** ($386,379 - 89,086 = 297,293$). Verified exactly.

### 5.2 Dramatic Class-Wise Duplicate Concentration
The audit uncovers that duplicate feature vectors were not distributed uniformly across classes:

| Class | Full Test Support | Non-Overlap Support | Excluded Duplicates | % of Class That Were Duplicates |
| :--- | :---: | :---: | :---: | :---: |
| **Port Scan** | 23,840 | **270** | **23,570** | **98.8674% (~98.9%)** |
| **Normal** | 340,965 | **276,327** | **64,638** | **18.9574% (~19.0%)** |
| **Brute Force** | 2,075 | **1,286** | **789** | **38.0241% (~38.0%)** |
| **Botnet** | 295 | **211** | **84** | **28.4746% (~28.5%)** |
| **DDoS** | 19,204 | **19,199** | **5** | **0.0260% (<0.1%)** |
| **Total** | **386,379** | **297,293** | **89,086** | **23.0566%** |

> [!WARNING]
> **Critical Benchmark Flaw:** Nearly **99% of test Port Scan traffic** consisted of identical feature-vector repetitions of flows already in the training set! When evaluating supervised models on the full test set, the measured Port Scan recall (99.97%) predominantly reflected lookup of memorized vectors rather than generalization to new scan sessions.

---

### 5.3 Comparative Metrics on Non-Overlapping Test Flows ($N = 297,293$)

Both models were scored on the 297,293 non-overlapping flows:

| Evaluation Metric | DT Full Test | DT Non-Overlap | DT Shift ($\Delta$) | RF Full Test | RF Non-Overlap | RF Shift ($\Delta$) | Non-Overlap Paired Delta ($\text{DT} - \text{RF}$) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Overall Accuracy** | 99.865% | **99.885%** | +0.020% | 98.904% | **99.365%** | +0.461% | **+0.520%** |
| **Balanced Accuracy**| 98.679% | **97.725%** | -0.954% | 99.330% | **98.902%** | -0.428% | -1.177% |
| **Macro Precision** | 91.242% | **90.793%** | -0.449% | 77.588% | **78.884%** | +1.296% | **+11.91%** |
| **Macro Recall** | 98.679% | **97.725%** | -0.954% | 99.330% | **98.902%** | -0.428% | -1.177% |
| **Macro F1-Score** | 94.334% | **92.407%** | -1.927% | 80.504% | **81.958%** | +1.454% | **+10.45%** |
| **Weighted F1-Score**| 99.870% | **99.893%** | +0.022% | 99.298% | **99.583%** | +0.285% | **+0.310%** |
| **Normal Benign FPR**| 0.1417% | **0.1097%** | -0.032% | 1.2339% | **0.6738%** | -0.560% | **DT ~6.1x lower** |
| **Normal False Alarms**| 483 / 340k | **303 / 276k** | -180 alarms | 4,207 / 340k | **1,862 / 276k** | -2,345 alarms | **DT avoids 1,559 alarms** |

---

### 5.4 Class-Wise Performance on Non-Overlapping Flows

| Ground-Truth Class | Non-Overlap Support | DT Precision | DT Recall | DT F1-Score | RF Precision | RF Recall | RF F1-Score | F1 Delta ($\text{DT} - \text{RF}$) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | 276,327 | 99.9866% | 99.8903% | **0.999384** | 99.9905% | 99.3262% | 0.996572 | +0.28% |
| **Port Scan** | 270 | 96.3504% | 97.7778% | **0.970588** | 96.3636% | 98.1481% | 0.972477 | -0.19% |
| **DDoS** | 19,199 | 99.8907% | 99.9531% | **0.999219** | 99.7972% | 99.9479% | 0.998725 | +0.05% |
| **Brute Force** | 1,286 | 90.9737% | 99.5334% | **0.950613** | 87.0068% | 99.4557% | 0.928157 | +2.25% |
| **Botnet** | 211 | 56.7647% | 91.4692% | **0.700544** | 11.2630% | 97.6303% | 0.201961 | **+49.86%** |

#### Confusion Matrices on Non-Overlapping Flows:

**Decision Tree ($N = 297,293$):**
```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              276,024                   10               21                    125                147        276,327
Actual PortScan                  4                  264                0                      2                  0            270
Actual DDoS                      9                    0           19,190                      0                  0         19,199
Actual BruteForce                6                    0                0                  1,280                  0          1,286
Actual Botnet                   18                    0                0                      0                193            211
Total Predicted            276,061                  274           19,211                  1,407                340        297,293
```

**Random Forest ($N = 297,293$):**
```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total Actual
Actual Normal              274,465                   10               39                    190              1,623        276,327
Actual PortScan                  4                  265                0                      1                  0            270
Actual DDoS                     10                    0           19,189                      0                  0         19,199
Actual BruteForce                7                    0                0                  1,279                  0          1,286
Actual Botnet                    5                    0                0                      0                206            211
Total Predicted            274,491                  275           19,228                  1,470              1,829        297,293
```

---

### 5.5 Paired Significance Testing on Non-Overlapping Flows

- Both models correct ($n_{11}$): **295,248**
- DT correct, RF incorrect ($b$): **1,703**
- RF correct, DT incorrect ($c$): **156**
- Both models incorrect ($n_{00}$): **186**
- Discordant pairs: **1,859**

#### McNemar's Test on Non-Overlapping Subset:
$$\chi^2 = \frac{(|1,703 - 156| - 1)^2}{1,859} = \frac{(1,546)^2}{1,859} = \mathbf{1,285.6998}$$
$$p\text{-value } (\text{df}=1) = 1.45 \times 10^{-281} \quad (p \approx 0.0)$$

#### Stratified Bootstrap 95% CIs on Non-Overlapping Flows ($B = 2,000$):
- **Decision Tree Accuracy:** $[0.998729, 0.998971]$
- **Random Forest Accuracy:** $[0.993347, 0.993925]$
- **Paired Accuracy Difference ($\text{DT} - \text{RF}$):** Mean = $+0.005201$, **95% CI = $[+0.004914, +0.005500]$** (SE = 0.000149).
- **Decision Tree Macro F1:** $[0.916332, 0.932303]$
- **Random Forest Macro F1:** $[0.815502, 0.823384]$
- **Paired Macro F1 Difference ($\text{DT} - \text{RF}$):** Mean = $+0.104558$, **95% CI = $[+0.096702, +0.112117]$** (SE = 0.003928).

---

## 6. In-Depth Discussion & Academic Limitations

### 6.1 Statistical Robustness of the Decision Tree Advantage
Across every evaluation modality (full test, McNemar paired testing, stratified bootstrap, group cluster bootstrap, and non-overlapping feature evaluation), the champion Decision Tree proves statistically and practically superior to Random Forest. 
- The empirical driver of this superiority is **false alarm containment on rare minority classes**. Because Random Forest was trained with `class_weight='balanced'` on 30 ensemble estimators without pruning, individual trees heavily vote for rare classes on ambiguous boundary flows. In the test partition, this produces **3,521 false Botnet alarms** and **476 false Brute Force alarms** from benign flows. 
- In contrast, the Decision Tree with `min_samples_leaf=5` and `max_depth=20` acts as a more conservative density partitioner, generating only **163 false Botnet alarms** and **128 false Brute Force alarms**, maintaining a $10\times$ lower false positive rate on normal traffic ($0.14\%$ vs. $1.23\%$).

### 6.2 Impact on Minority-Class Performance
When duplicate feature vectors are removed:
1. **Port Scan:** Suffers a near-total collapse in test support (from $23,840 \to 270$ flows). On the 270 non-overlapping flows, both DT and RF maintain $>96\%$ precision and $>97\%$ recall, but F1 declines slightly from $0.9963 \to 0.9706$.
2. **Botnet:** On non-overlapping flows, Decision Tree Botnet precision drops from $62.95\% \to 56.76\%$ (F1 drops from $75.37\% \to 70.05\%$). Random Forest Botnet precision rises from $7.61\% \to 11.26\%$ (F1 rises from $14.12\% \to 20.20\%$) because 1,898 of Random Forest's false Botnet alarms occurred on duplicate benign flows that were pruned.
3. **Verdict:** Minority-class detection remains challenging on unseen feature points, but Decision Tree retains an overwhelming $+50\%$ F1 advantage on Botnet over Random Forest.

### 6.3 Methodological Limitations of the "Non-Overlapping Subset"
It is critical to avoid academic over-claiming:
- **What the Non-Overlapping Subset Proves:** It proves that Decision Tree's superior test accuracy and F1 are not an artifact of memorizing exact 76-dimensional feature vectors that were present in the training matrix.
- **What It Does NOT Prove:** Slicing the test set by exact feature equality does **NOT** establish temporal, host-level, or operational zero-day generalization. Because the original split was a random row-wise shuffle, the non-overlapping subset still shares thousands of continuous `Flow ID` sessions and `Source IP` addresses with the training partition. 
- Evaluating true operational generalization requires out-of-distribution benchmarks like **Dataset C** (the 9 held-out attack categories evaluated in Prompt 01) or calendar-day temporal splits.

---

## 7. Audit Compliance & Final Execution Boundary

### 7.1 Compliance Checklist
- [x] **Controlled Evaluation Mode:** Strictly read-only execution; zero models retrained, refitted, or modified.
- [x] **Zero Overwriting:** Preserved all existing logs, reports, and configurations.
- [x] **Artifact & Data Integrity:** Verified SHA-256 hashes of models, preprocessor, and test partitions.
- [x] **Complete Metric Suite:** Reported accuracy, balanced accuracy, macro precision/recall/F1, weighted F1, per-class metrics, normal FPR, and full confusion matrices.
- [x] **Paired Significance Tests:** McNemar's test (with and without correction, exact binomial) and 2,000-replicate paired bootstrap intervals (stratified and group-based).
- [x] **Non-Overlapping Evaluation:** Verified subset size ($N = 297,293$), class breakdown, model evaluation, and paired significance testing.
- [x] **Execution Boundary:** Concluded strictly at **Phase 1 Prompt 03**. No execution of Phase 2 or subsequent prompts.
