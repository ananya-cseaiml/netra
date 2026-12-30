# NETRA — Beginner Demonstration & Viva Explanation Guide

## 1. How to Explain NETRA in 60 Seconds
"NETRA stands for *ML-Powered Intelligent Network Traffic Monitoring and Management System*. Traditional monitoring tools only tell you *what* happened after a link slows down. NETRA uses three distinct Machine Learning models to:
1. **Classify** traffic into Interactive, Streaming, or File Transfer (Random Forest Classifier),
2. **Detect** unusual statistical behavior (Isolation Forest), and
3. **Predict** future link utilization and congestion before it occurs (Random Forest Regressor).

Then, an intelligent recommendation engine combines those outputs to suggest safe, human-reviewed QoS priority rules."

## 2. The 3 ML Models Explained Simply
| Model | Purpose | Why Chosen | Evaluation Metrics | Split Strategy |
|---|---|---|---|---|
| **Random Forest Classifier** | Classifies flows into Interactive, Streaming, or File Transfer | Robust on mixed tabular network features, resistant to overfitting, outputs class probabilities | Accuracy, Precision, Recall, F1-score, Confusion Matrix | Stratified 80/20 split |
| **Isolation Forest** | Spots unusual packet rates, flow durations, or asymmetric bursts | Works without needing attack labels during training; isolates rare points in fewer random splits | Precision, Recall, F1, False-Positive Rate (when labeled) | Trained strictly on normal flows |
| **Random Forest Regressor** | Forecasts upcoming link utilization % | Captures nonlinear traffic bursts using lagged time windows | MAE, RMSE, R² | Strict chronological 80/20 split (no future leakage) |

## 3. Recommended Live Demo Flow (5 Minutes)
1. **Overview Dashboard**: Show the 10 KPIs and point out the synthetic dataset disclosure banner.
2. **Traffic Classification**: Enter a sample streaming flow in the tester and show the probability breakdown + confusion matrix.
3. **Anomaly Detection**: Drag the sensitivity slider lower/higher and click *Apply Threshold* to show how False-Positive Rate and flagged anomaly counts respond live. Explain why an anomaly is NOT automatically a confirmed cyberattack.
4. **Congestion Prediction**: Show the chronological Actual vs Predicted curve and 6-step future forecast.
5. **Suspicious Network Flows**: Filter by `High Risk`, sort by `Anomaly`, and click a row to open the slide-over inspector.
6. **Network Management**: Show the explainable QoS & bandwidth policies (High / Normal / Background) and confirm they are recommendation-only.
7. **Dataset Management**: Upload a custom CSV or `.pcap` file (even a small 30-row CSV) to demonstrate live cleaning, feature extraction, and automatic retraining.
8. **ML Model Evaluation**: Show real test-set metrics, feature importances, and click *Retrain All Models*.

## 4. Documented Dataset Support
- **ISCX VPN-nonVPN 2016** (`VoIP`, `Chat`, `Browsing`, `Video`, `Audio`, `FT`, `P2P`, `Email`) — mapped explicitly into NETRA's 3 categories.
- **CIC-IDS2017** (`Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Flow Bytes/s`, `Flow Packets/s`, `Label`) — microsecond durations and infinite values are automatically normalized.
- **Standard `.pcap` files** — parsed using libpcap headers only (Ethernet + IPv4 + TCP/UDP/ICMP); packet payloads are discarded immediately.
