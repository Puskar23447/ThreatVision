# ThreatVision

### Network Threat Detection & Behavioural Anomaly Analysis

ThreatVision is a Python-based cybersecurity prototype designed to analyse offline network packet captures (PCAP), identify suspicious traffic patterns, perform machine-learning-based anomaly analysis, and generate investigation reports.

## Key Features

- Offline network packet analysis using Scapy.
- TCP and UDP protocol statistics.
- Source and destination IP analysis.
- TCP SYN-based port-scan pattern detection.
- Explainable heuristic risk scoring.
- Isolation Forest anomaly detection.
- Network traffic visualisation using Matplotlib.
- JSON-based analysis reports.
- Automated HTML investigation report generation.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming |
| Scapy | PCAP packet analysis |
| NumPy | Numerical processing |
| Pandas | Data analysis dependency |
| Scikit-learn | Machine learning |
| Matplotlib | Data visualisation |

## Project Structure

```text
ThreatVision/
├── src/
│   ├── generate_sample.py
│   ├── analyzer.py
│   ├── detector.py
│   ├── ml_detector.py
│   ├── visualizer.py
│   └── report_generator.py
├── samples/
├── data/
├── reports/
├── tests/
├── screenshots/
├── demo/
├── .gitignore
└── README.md
```

## Installation

```bash
git clone https://github.com/Puskar23447/ThreatVision.git
cd ThreatVision

python3 -m venv venv
source venv/bin/activate

pip install scapy pandas numpy scikit-learn matplotlib
```

## Usage

Generate synthetic demonstration traffic:

```bash
python src/generate_sample.py
```

Run packet analysis:

```bash
python src/analyzer.py
```

Run rule-based threat detection:

```bash
python src/detector.py
```

Run machine learning anomaly analysis:

```bash
python src/ml_detector.py
```

Generate visualisations:

```bash
python src/visualizer.py
```

Generate the HTML investigation report:

```bash
python src/report_generator.py
```

Open the report:

```bash
xdg-open reports/investigation_report.html
```

## Detection Methodology

**Rule-based detection:** Identifies possible TCP port scanning by examining the number of distinct destination ports contacted by a source IP on a target IP through SYN packets.

**Machine learning:** Uses Isolation Forest to examine traffic features such as packet count, TCP/UDP counts, unique destination ports, SYN count, and packet size.

**Risk scoring:** Applies a heuristic score based on the number of distinct ports contacted. It is not a probability of compromise.

## Current Limitations

- Initial testing uses synthetic PCAP traffic.
- The port-scan detection logic uses a simple threshold.
- The machine learning demonstration has very limited observations and requires validation on representative datasets.
- An anomaly does not necessarily indicate malicious activity.
- The current version supports offline PCAP analysis, not live network monitoring.

## Ethical Use

Use ThreatVision only to analyse network traffic you own or are explicitly authorised to inspect.

## Project Information

- **Project:** ThreatVision
- **Category:** Cybersecurity / Network Security / Machine Learning
- **Status:** Initial academic prototype
- **Author:** Pushkar Shete
