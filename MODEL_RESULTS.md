# Model Training Results — CICIDS2017

## Dataset
- **CICIDS2017 (MachineLearningCSV)** — Canadian Institute for Cybersecurity,
  University of New Brunswick: https://www.unb.ca/cic/datasets/ids-2017.html
- 8 CSV files, **2,830,743 labelled flows** (BENIGN + 14 attack types:
  DoS Hulk, PortScan, DDoS, DoS GoldenEye, FTP-Patator, SSH-Patator,
  DoS slowloris, DoS Slowhttptest, Bot, Web Attack Brute Force/XSS/SQL
  Injection, Infiltration, Heartbleed).

## Method
- CICIDS2017 columns mapped to the project's 15 live flow features
  (see `backend/train_model.py` docstring for the exact mapping), so the
  trained model runs directly in the dashboard.
- Stratified random sample of **600,000 flows**
  (481,395 BENIGN / 118,605 attack).
- Train/test split: **450,000 train / 150,000 held-out test** (stratified,
  random_state = 42).
- **Random Forest**: 200 trees, min_samples_leaf = 2,
  class_weight = balanced_subsample.

## Results (held-out test set, 150,000 flows)
| Metric | Value |
|---|---|
| Accuracy | **99.60%** |
| Precision (attack) | **98.78%** |
| Recall (attack) | **99.21%** |
| F1-score (attack) | **99.00%** |
| False positive rate | 0.30% |
| False negative rate | 0.79% |

Confusion matrix: TN = 119,987 · FP = 362 · FN = 235 · TP = 29,416

Charts are in the `results/` folder (confusion matrix, metrics,
feature importance — all black and white).

## Retrain it yourself
1. Download `MachineLearningCSV.zip` from the official CIC page above
   and unzip it (you get a `MachineLearningCVE` folder with 8 CSVs).
2. In the backend terminal (venv active):
   ```
   py train_model.py --dataset C:\path\to\MachineLearningCVE --max-rows 600000
   ```
3. Restart the backend: `py app.py`

The trained model (`backend/model/model.pkl`, 16.7 MB) and its metadata
are included in this package, so retraining is optional.
