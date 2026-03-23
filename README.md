# 🔐 ML-Based Network Anomaly Detection & Classification

[![Kaggle](https://img.shields.io/badge/Kaggle-Notebook-blue?logo=kaggle)](https://kaggle.com)
[![Python](https://img.shields.io/badge/Python-3.10+-green?logo=python)](https://python.org)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.x-orange?logo=tensorflow)](https://tensorflow.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **IIT Kharagpur | CS Term Project | 2025–26**

A machine learning system that detects and classifies network intrusions using a Multi-Layer Perceptron (MLP) neural network trained on CIC-IDS2017 and UNSW-NB15 datasets.

---

## 👥 Team Members

| Name | Roll Number | Contribution |
|------|-------------|--------------|
| Durgesh Pratap Singh | 25CS60R78 | Model Architecture, Training Pipeline, Evaluation |
| Shivansh Maurya | 25CS60R57 | Data Preprocessing, Feature Engineering, EDA |
| Shivam Rana | 25CS60R76 | Real-time Detection, Literature Survey, Documentation |

---

## 📋 Project Overview

This project builds a full ML pipeline for network intrusion detection:

1. **Binary Classification** — Anomaly Detection (Normal vs. Attack)
2. **Multi-class Classification** — Attack Type Identification (DoS, Probe, R2L, U2R, etc.)
3. **Real-time Detection** — Live packet analysis via Scapy or PCAP replay

---

## 🗂️ Repository Structure

```
network-anomaly-detection/
├── network_anomaly_detection.ipynb   # Main Kaggle notebook (run this!)
├── realtime_detector.py              # Real-time detection script
├── README.md                         # This file
├── requirements.txt                  # Python dependencies
└── outputs/
    ├── eda_distribution.png
    ├── feature_importance.png
    ├── binary_evaluation.png
    ├── multiclass_evaluation.png
    └── results_comparison.png
```

---

## 🚀 Quick Start on Kaggle

### Step 1: Open Kaggle
Go to [kaggle.com](https://kaggle.com) → **+ New Notebook**

### Step 2: Add Datasets
Click **Add Data** (right panel) and search for:
- `cicids2017` → Add **CIC-IDS-2017**
- `mrwellsdavid/unsw-nb15` → Add **UNSW-NB15**

> ⚠️ If datasets are unavailable, the notebook auto-generates synthetic data for demo.

### Step 3: Upload Notebook
Upload `network_anomaly_detection.ipynb` to your Kaggle notebook.

### Step 4: Enable GPU
Settings → **Accelerator → GPU T4 x2** (optional, speeds up training)

### Step 5: Run All Cells
**Run All** → Outputs appear inline with plots and metrics.

---

## 💻 Local Setup (VS Code / Ubuntu)

```bash
# Clone repository
git clone https://github.com/YOUR_USERNAME/network-anomaly-detection.git
cd network-anomaly-detection

# Create virtual environment
python -m venv venv
source venv/bin/activate          # Linux/Mac
# venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt

# Run notebook locally
jupyter notebook network_anomaly_detection.ipynb
```

---

## 🧠 Model Architecture

### Binary MLP (Anomaly Detection)
```
Input (20 features)
    ↓
Dense(256) + BatchNorm + Dropout(0.3)
    ↓
Dense(128) + BatchNorm + Dropout(0.3)
    ↓
Dense(64)  + Dropout(0.2)
    ↓
Dense(32)
    ↓
Dense(1, sigmoid)  →  P(attack)
```

### Multi-class MLP (Attack Classification)
```
Input (20 features)
    ↓
Dense(512) + BatchNorm + Dropout(0.4)
    ↓
Dense(256) + BatchNorm + Dropout(0.3)
    ↓
Dense(128) + BatchNorm + Dropout(0.3)
    ↓
Dense(64)  + Dropout(0.2)
    ↓
Dense(N_classes, softmax)  →  Attack Type
```

---

## 📊 Datasets

| Dataset | Samples | Features | Attack Types |
|---------|---------|----------|--------------|
| CIC-IDS2017 | ~2.8M | 78 | 14 (DoS, DDoS, Brute Force, etc.) |
| UNSW-NB15 | ~2.5M | 49 | 9 (Normal, Fuzzers, Exploits, etc.) |

---

## 🔬 Feature Engineering

- **Feature extraction**: Flow-based (duration, byte counts, packet rates, flags)
- **Feature selection**: SelectKBest with ANOVA F-test (top 20 features)
- **Normalization**: StandardScaler (zero mean, unit variance)
- **Class imbalance**: SMOTE oversampling on training set

---

## 📈 Results (Expected)

| Task | Accuracy | F1-Score | ROC-AUC |
|------|----------|----------|---------|
| Binary (Anomaly) | ~97–99% | ~0.97 | ~0.99 |
| Multi-class | ~93–96% | ~0.94 | N/A |

> Actual results depend on dataset used. Synthetic demo achieves similar ranges.

---

## 🔴 Real-time Detection

```bash
# Simulation mode (no root required)
python realtime_detector.py --mode simulate --flows 30

# Replay a PCAP file
python realtime_detector.py --mode pcap --file capture.pcap

# Live capture (requires root/admin)
sudo python realtime_detector.py --mode live --interface eth0
```

---

## 📦 Requirements

```
tensorflow>=2.10
scikit-learn>=1.2
imbalanced-learn>=0.10
pandas>=1.5
numpy>=1.23
matplotlib>=3.6
seaborn>=0.12
scapy>=2.5        # for real-time detection only
```

---

## 📚 References

1. Sharafaldin et al. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. ICISSP.
2. Moustafa & Slay (2015). *UNSW-NB15: A comprehensive data set for network intrusion detection systems*. MilCIS.
3. Goodfellow et al. (2016). *Deep Learning*. MIT Press.
4. Liu et al. (2019). *Machine learning and deep learning methods for intrusion detection systems*. Applied Sciences.
5. Ferrag et al. (2020). *Deep learning for cyber security intrusion detection*. Journal of Information Security.

---

## 📄 License

MIT License — see [LICENSE](LICENSE)
