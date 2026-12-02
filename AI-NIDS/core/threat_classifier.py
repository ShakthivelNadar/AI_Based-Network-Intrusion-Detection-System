import json
import os
from datetime import datetime

class ThreatClassifierAlertEngine:
    def __init__(self, log_path="logs/alerts.json"):
        self.log_path = log_path
        self.alert_counter = 0
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

    def classify_and_alert(self, pkt_data, ml_pred=0):
        self.alert_counter += 1
        
        # Rule-based and ML Threat Classification
        proto = pkt_data.get('protocol', 'OTHER')
        dst_port = pkt_data.get('dst_port', 0)
        byte_cnt = pkt_data.get('byte_count', 0)

        # Classify Severity & Category based on rules & ML prediction
        if ml_pred == 1 or byte_cnt > 12000:
            severity = "Critical"
            category = "Volumetric DoS / Anomaly"
        elif dst_port in [21, 22, 23, 3389] and proto == "TCP":
            severity = "High"
            category = "Port Scan / Brute Force"
        elif dst_port in [80, 443, 8080] and byte_cnt > 2500:
            severity = "Medium"
            category = "Suspicious Web Payload"
        else:
            severity = "Low"
            category = "Standard Traffic"

        # Record exact local host machine timestamp
        local_time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        alert_record = {
            "Alert ID": f"ALT-{self.alert_counter:05d}",
            "Timestamp": local_time_str,
            "Source IP": pkt_data.get('src_ip', '0.0.0.0'),
            "Destination IP": pkt_data.get('dst_ip', '0.0.0.0'),
            "Protocol": proto,
            "Alert Category": category,
            "Severity": severity,
            "Status": "Logged"
        }

        # Write alert record to shared JSON bridge for Streamlit Dashboard
        self._write_to_log(alert_record)

        return alert_record

    def _write_to_log(self, record):
        try:
            alerts = []
            if os.path.exists(self.log_path) and os.path.getsize(self.log_path) > 0:
                with open(self.log_path, 'r') as f:
                    try:
                        alerts = json.load(f)
                    except json.JSONDecodeError:
                        alerts = []

            alerts.append(record)

            # Cap retained alerts at 100,000 records so dashboard metric passes 1,000 smoothly
            if len(alerts) > 100000:
                alerts = alerts[-100000:]

            with open(self.log_path, 'w') as f:
                json.dump(alerts, f, indent=2)
        except Exception as e:
            print(f"[!] Error writing alert to log: {e}")