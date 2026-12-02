# CICIDS2017 Dataset Source, Acquisition, and Storage Inventory

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Status:** Acquired, Extracted, Audited, and Preprocessed into 12 Verified Parquet Partitions  
**Date:** November 2026  

---

## 1. Official Publisher and Benchmark Attribution

- **Publisher:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB), Fredericton, NB, Canada.
- **Official Dataset Information Page:** `https://www.unb.ca/cic/datasets/ids-2017.html`
- **Official Download Portal:** `https://cicresearch.ca/CICDataset/CIC-IDS-2017/`
- **Academic Benchmark Citation:**
  > I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018)*, Funchal, Madeira, Portugal, 2018, pp. 108–116.

---

## 2. Downloaded Archive Inventory and Storage Locations

Both official ZIP distribution archives were downloaded and are preserved in their original form under the project directory `dataset/raw/cicids2017/`:

| Official Archive File Name | Exact File Size (Bytes) | Size (MB) | SHA-256 Checksum | Archive Contents & Schema Role |
| :--- | :---: | :---: | :--- | :--- |
| `GeneratedLabelledFlows.zip` | **283,876,488 bytes** | 270.7 MB | `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a` | Contains **85 columns** (includes 6 essential SOC telemetry columns: `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Protocol`, `Timestamp`). **Primary source for SOC context.** |
| `MachineLearningCSV.zip` | **235,102,953 bytes** | 224.2 MB | `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928` | Contains **79 columns** (telemetry stripped, leaves 76 flow features + `Destination Port` + `Fwd Header Length.1` duplicate + `Label`). Used for schema cross-verification. |

Storage Path: `C:\Users\User\OneDrive\Documents\Explainable_AI_NIDS\dataset\raw\cicids2017\`

---

## 3. Extracted Raw CSV Files Inventory

Each archive extracts into eight daily capture CSV files corresponding to the 5-day collection window (Monday, July 3, 2017 through Friday, July 7, 2017):

| Capture Day & Window | File Name on Disk | Extracted Size (`GeneratedLabelledFlows`) | Extracted Size (`MachineLearningCSV`) | Total Raw Records | Valid Data Records | Recorded Traffic Categories |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Monday** (03/07/2017) | `Monday-WorkingHours.pcap_ISCX.csv` | 268,649,908 bytes | 176,927,918 bytes | 529,918 | **529,918** | `BENIGN` (100% normal baseline) |
| **Tuesday** (04/07/2017) | `Tuesday-WorkingHours.pcap_ISCX.csv` | 174,696,560 bytes | 135,078,995 bytes | 445,909 | **445,909** | `BENIGN`, `FTP-Patator`, `SSH-Patator` |
| **Wednesday** (05/07/2017) | `Wednesday-workingHours.pcap_ISCX.csv` | 285,642,925 bytes | 225,166,395 bytes | 692,703 | **692,703** | `BENIGN`, `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris`, `DoS Slowhttptest`, `Heartbleed` |
| **Thursday Morning** (06/07/2017) | `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 92,030,223 bytes | 52,023,263 bytes | 458,968 | **170,366** *(288,602 padding dropped)* | `BENIGN`, `Web Attack – Brute Force`, `Web Attack – XSS`, `Web Attack – Sql Injection` |
| **Thursday Afternoon** (06/07/2017) | `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 108,723,183 bytes | 83,102,436 bytes | 288,602 | **288,602** | `BENIGN`, `Infiltration` |
| **Friday Morning** (07/07/2017) | `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 75,386,737 bytes | 58,316,725 bytes | 191,033 | **191,033** | `BENIGN`, `Bot` |
| **Friday Early Afternoon** (07/07/2017) | `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 101,874,777 bytes | 76,906,168 bytes | 286,467 | **286,467** | `PortScan`, `BENIGN` |
| **Friday Late Afternoon** (07/07/2017) | `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 96,101,069 bytes | 77,123,859 bytes | 225,745 | **225,745** | `DDoS`, `BENIGN` |
| **Total Corpus** | **8 Files across 5 Days** | **1,203,105,382 bytes** (~1.20 GB) | **1,028,241,759 bytes** (~1.03 GB) | **3,119,345** | **2,830,743** | **15 Traffic Categories (1 Benign, 14 Attacks)** |

---

## 4. Valid Record Count and Target Population Breakdown

Across all eight capture sessions, data hygiene verification confirmed exactly **2,830,743 valid network flow records**:

```text
Total Valid Dataset: 2,830,743 flows (100.0%)
├── Dataset A (5 Modeled Supervised Classes): 2,575,855 flows (90.9957%)
└── Dataset C (9 Held-Out Unmodeled Attack Families): 254,888 flows (9.0043%)
```

### 4.1 Dataset A: Five Modeled Supervised Classes ($N = 2,575,855$)
- **`Normal`:** 2,273,097 records (88.2463% of Dataset A; 80.3004% of total dataset).
- **`Port Scan`:** 158,930 records (6.1699% of Dataset A; 5.6144% of total dataset).
- **`DDoS`:** 128,027 records (4.9703% of Dataset A; 4.5227% of total dataset).
- **`Brute Force`:** 13,835 records (`FTP-Patator`: 7,938; `SSH-Patator`: 5,897; 0.5371% of Dataset A).
- **`Botnet`:** 1,966 records (`Bot`: 1,966; 0.0763% of Dataset A).

### 4.2 Dataset C: Nine Held-Out Unmodeled Attack Families ($N = 254,888$)
Strictly sequestered from supervised training to evaluate unsupervised novelty detection on attacks excluded from the classifier's repertoire:
- `DoS Hulk`: 231,073 records (8.1630%)
- `DoS GoldenEye`: 10,293 records (0.3636%)
- `DoS slowloris`: 5,796 records (0.2048%)
- `DoS Slowhttptest`: 5,499 records (0.1943%)
- `Web Attack – Brute Force`: 1,507 records (0.0532%)
- `Web Attack – XSS`: 652 records (0.0230%)
- `Infiltration`: 36 records (0.0013%)
- `Web Attack – Sql Injection`: 21 records (0.0007%)
- `Heartbleed`: 11 records (0.0004%)

---

## 5. Processed Parquet Partitions Inventory

The preprocessing pipeline partitioned the dataset into 12 Apache Parquet files stored in `dataset/processed/`, occupying approximately **429.4 MB** on disk:

| Partition Role | Features File (`float32`) | Labels File (`int8`) | Metadata File (`string`/`int`) | Flow Count | Partition Split % |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **Training (70%)** | `train_features.parquet` (230.4 MB) | `train_labels.parquet` (10.8 MB) | `train_metadata.parquet` (44.5 MB) | **1,803,098** | 70.0000% of Dataset A |
| **Validation (15%)**| `val_features.parquet` (52.8 MB) | `val_labels.parquet` (2.3 MB) | `val_metadata.parquet` (11.5 MB) | **386,378** | 15.0000% of Dataset A |
| **Test (15%, Untouched)** | `test_features.parquet` (52.9 MB) | `test_labels.parquet` (2.3 MB) | `test_metadata.parquet` (11.5 MB) | **386,379** | 15.0000% of Dataset A |
| **Held-Out Novelty (Dataset C)** | `heldout_features.parquet` (26.8 MB) | `heldout_labels.parquet` (1.5 MB) | `heldout_metadata.parquet` (3.0 MB) | **254,888** | 100% of Dataset C |
| **Total Processed** | **4 Features Parquet Files** | **4 Labels Parquet Files** | **4 Metadata Parquet Files** | **2,830,743** | **12 Files (~429.4 MB)** |

---

## 6. Data Quality Audit: Structural Defects and Numerical Sanitization

### 6.1 Thursday Morning GLF Structural Padding Defect
In `GeneratedLabelledFlows/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`, the file contains 458,968 total lines. The first 170,366 lines contain valid flow records. The remaining **288,602 trailing lines** consist entirely of empty comma delimiters (`",,,,,..."`) with null labels, exactly matching the row count of Thursday Afternoon. Ingestion applies `df[df['Label'].notna()]`, eliminating all 288,602 blank rows while preserving all 170,366 valid flows.

### 6.2 Character Encoding
GLF files are encoded in Windows-1252 (`cp1252`). Reading with UTF-8 triggers `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x96` (the en-dash `–` in `Web Attack \x96 Brute Force`). Ingestion specifies `encoding='cp1252'` and normalizes labels to standard ASCII hyphens (`-`).

### 6.3 Disjoint Defect Audit of Invalid Numerical Values

Across all 2,830,743 valid records, invalid numerical values occur exclusively in two rate attributes (`Flow Bytes/s` and `Flow Packets/s`) due to zero-duration flows (`bytes / 0` or `packets / 0`). To ensure strict accounting precision, cell-level counts and row-level counts are formally distinguished:

1. **Total NaN Cells:** Exactly **1,358 cells** across the entire corpus. Missing values occur exclusively in `Flow Bytes/s`; no other feature column contains NaNs.
2. **Rows Containing NaN Values:** Exactly **1,358 rows** (0.0480% of corpus). Each of these 1,358 rows contains exactly one NaN cell in `Flow Bytes/s`, and simultaneously contains an infinite value in `Flow Packets/s`.
   - 409 rows belong to `BENIGN` (inside Dataset A).
   - 949 rows belong to `DoS Hulk` (inside Dataset C).
   - 0 rows in any other attack category contain NaNs.
3. **Rows Containing Infinite Values (`inf` / `-inf`):** Exactly **2,867 rows** (0.1013% of corpus) contain at least one infinite value in `Flow Bytes/s` or `Flow Packets/s`.
   - 1,918 rows belong to Dataset A: `BENIGN` (1,777), `PortScan` (126), `Bot` (10), `FTP-Patator` (3), `DDoS` (2).
   - 949 rows belong to Dataset C: `DoS Hulk` (949).
   - *Cell-Level Precision Note:* The historical audit verified that 2,867 rows contain at least one infinite value. The exact total count of individual infinite cells across all columns was not separately established in historical logs (as infinite-only rows may contain infinity in `Flow Bytes/s`, `Flow Packets/s`, or both). Therefore, 2,867 is strictly a count of affected rows, not a total count of infinite cells.
4. **Rows Containing BOTH NaN and Infinite Values (Overlap):** Exactly **1,358 rows** (0.0480% of corpus).
   - All 409 `BENIGN` rows with missing `Flow Bytes/s` also have infinite `Flow Packets/s`.
   - All 949 `DoS Hulk` rows with missing `Flow Bytes/s` also have infinite `Flow Packets/s`.
   - The 1,358 figure represents overlapping rows that contain both a NaN cell in `Flow Bytes/s` and an infinite cell in `Flow Packets/s`.
5. **Disjoint Breakdown of Affected Rows:**
   - Rows containing Missing `Flow Bytes/s` only: **0 rows**.
   - Rows containing BOTH Missing and Infinite values: **1,358 rows** (409 in Dataset A; 949 in Dataset C).
   - Rows containing Infinite values only: **1,509 rows** (all 1,509 in Dataset A; 0 in Dataset C).
   - **Total Unique Affected Rows with at least one invalid value:** $1,358 + 1,509 = \mathbf{2,867}$ **rows**.
     - **Dataset A unique affected rows:** $409 + 1,509 = \mathbf{1,918}$ **rows**.
     - **Dataset C unique affected rows:** $949 + 0 = \mathbf{949}$ **rows**.
6. **Zero Completely NaN Rows:**
   - In all 2,867 unique affected rows, invalid values occur in at most 2 rate features. The remaining **74 features are completely valid, finite numerical measurements**.
7. **Imputation Preservation Result (Zero Rows Lost):**
   - The preprocessing pipeline replaces positive and negative infinity with `NaN` and applies median imputation fitted strictly on the training partition (`train_features.parquet`).
   - Consequently, **100% of records in Dataset A (2,575,855) and Dataset C (254,888) are preserved**, retaining every single flow of the rare attack classes (`Bot` with 1,966 records and `Brute Force` with 13,835 records). Exactly **zero rows were lost during preprocessing**.
