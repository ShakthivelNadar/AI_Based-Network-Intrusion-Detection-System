
## System Architecture & Components
| Component | File Path | Role & Functionality |
| :--- | :--- | :--- |
| **Web Dashboard** | app.py | analytics charts, system diagnostics, and CSV log export |
| **Packet Capture GUI** | gui/main_gui.py | Tkinter control console for live packet streaming, BPF filtering, and deep header inspection |
| **Packet Sniffer** | core/live_sniffer.py | Captures raw IPv4, TCP, UDP, and ICMP frames via Scapy |
| **Threat Classifier** | core/threat_classifier.py | Evaluates packet anomalies, assigns risk severity tiers, and logs to `logs/alerts.json` |
| **Model Trainer** | train.py | Offline machine learning training script for intrusion classification |

## Dataset
Due to GitHub's file size restrictions, the training and evaluation CSV datasets ('~8 GB') are hosted externally on Google Drive:

* **Download Dataset ('data/'):** [Google Drive - NIDS CSV Datasets](https://drive.google.com/file/d/1tGsdQsd96_nli1oWMbBdiaFwXjmm-YaJ/view?usp=sharing)
* After downloading, extract the 'data/' folder directly into the root directory of this project ('AI-NIDS1/data/') if you wish to re-run 'train.py'.
*The main AI-NIDS folder should look like this below image.
  <img width="1065" height="437" alt="Screenshot 2026-12-02 094040" src="https://github.com/user-attachments/assets/107c336a-7a9b-454d-b684-1f053ae92e93" />

## Setup for Kali Linux
### 1. Clone the Repository
```bash
git clone the repo link
cd network-based-intrusion-detection-system
```

### 2. Create Virtual Environment & Install Required Libraries
```bash
python3 -m venv venv
source venv/bin/activate  
pip install scapy scikit-learn pandas numpy streamlit plotly reportlab psutil
```

### 3. Run the Dashboard & Capture Console
Open two terminals inside the project directory:
### Terminal 1 (Web Dashboard):
```bash
source venv/bin/activate
streamlit run app.py
```
Access dashboard at: `http://localhost:8501`

### Terminal 2 (Live Packet Sniffer GUI):
```bash
venv/bin/python3 
gui/main_gui.py
```

## Features of this Project
1.Real-Time Packet Sniffing (core/live_sniffer.py): Live packet capture across host interfaces (eth0, wlan0) using Scapy, supporting IPv4, TCP, UDP, and ICMP traffic with custom BPF filtering.

2.Desktop Capture Console (gui/main_gui.py): A dark-themed Tkinter GUI featuring:
Start, stop, and session reset controls alongside live metrics (total packets, duration, packet rate in pkts/s, volume in KB, and flagged anomalies).

3.Live scrolling packet stream table with IP/protocol search and multi-criteria filtering (ALL, ONLY ANOMALY, BENIGN ONLY, TCP/UDP/ICMP ONLY, PORT SCANNING, BRUTE FORCE, VOLUMETRIC DOS, WEB PAYLOADS, and CRITICAL / HIGH SEVERITY).

4.Deep Packet Inspection side panel displaying source/destination IPs, transport ports, protocol tags, and risk flags for any selected packet.

5.Threat Classification Engine (core/threat_classifier.py): Evaluates incoming packet attributes (byte volumes, port patterns, and protocols) using machine learning (train.py / Scikit-Learn) and heuristic rules to categorize threats, assign risk tiers (Critical, High, Medium, Low), and calculate confidence scores.

6.Non-Blocking JSON Data Bridge (logs/alerts.json): Connects the desktop capture console to the web dashboard, logging captured traffic and alerts continuously without slowing down packet ingestion.
7.Interactive Web Dashboard (app.py): Built with Streamlit and Plotly, auto-refreshing to display:
* Executive KPI cards (Captured Packets, Critical/High Threats, Medium Anomalies, Normal/Benign traffic, Active Source IPs) and live CPU/RAM system diagnostics (psutil).
* Analytical charts tracking Live Traffic Volume & Threat Rate timelines, Threat Severity Ratio, Top Active Source Endpoints, and Protocol/Attack Category breakdowns.
* Real-Time Security Alerts Log table with color-coded severity and status badges, plus raw CSV log export.

---

## Disclaimer

> **For educational use only.**
> This tool is developed strictly for academic research, learning, and authorized network security monitoring. Do not capture traffic on networks without explicit permission.
