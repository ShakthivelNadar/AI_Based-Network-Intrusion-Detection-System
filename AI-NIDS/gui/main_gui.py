import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
from datetime import datetime
import joblib
import numpy as np
import os
import sys

# Ensure core project imports work
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from core.live_sniffer import LiveNetworkSniffer
from core.threat_classifier import ThreatClassifierAlertEngine

class CorporateNIDSGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Intrusion Detection & Packet Analysis Console")
        self.root.geometry("1380x820")
        self.root.configure(bg="#0b0f19")

        # Initialize ML Engines & Sniffer
        self.alert_engine = ThreatClassifierAlertEngine()
        self.sniffer = LiveNetworkSniffer(interface="eth0", callback=self.on_packet_captured)
        self.load_models()

        # Operational State & Real-Time Metrics
        self.packet_counter = 0
        self.suspicious_counter = 0
        self.total_bytes = 0
        self.recent_pkt_times = []
        self.start_time = None
        self.elapsed_offset = 0
        self.is_capturing = False

        # Store full list of packet items for filtering
        self.all_packet_items = []

        self._apply_styles()
        self._build_layout()
        self._start_clock()
        self._start_rate_calculator()

    def load_models(self):
        try:
            self.model = joblib.load('models/random_forest.pkl')
            self.scaler = joblib.load('models/scaler.pkl')
            self.model_loaded = True
        except Exception:
            self.model_loaded = False

    def _apply_styles(self):
        self.style = ttk.Style()
        self.style.theme_use("clam")
        
        # Muted Corporate Treeview Styling
        self.style.configure("Treeview",
            background="#111827",
            foreground="#d1d5db",
            fieldbackground="#111827",
            rowheight=25,
            font=("Consolas", 9)
        )
        self.style.configure("Treeview.Heading",
            background="#1f2937",
            foreground="#9ca3af",
            font=("Arial", 8, "bold")
        )
        self.style.map("Treeview",
            background=[('selected', '#374151')],
            foreground=[('selected', '#ffffff')]
        )

    def _build_layout(self):
        # 1. Top Status Bar
        top_bar = tk.Frame(self.root, bg="#111827", pady=6, padx=15)
        top_bar.pack(fill=tk.X)

        tk.Label(top_bar, text="Interface:", font=("Arial", 8, "bold"), fg="#6b7280", bg="#111827").pack(side=tk.LEFT)
        self.lbl_top_iface = tk.Label(top_bar, text=" eth0 (192.168.41.128)", font=("Arial", 8), fg="#38bdf8", bg="#111827")
        self.lbl_top_iface.pack(side=tk.LEFT, padx=(0, 20))

        tk.Label(top_bar, text="Status:", font=("Arial", 8, "bold"), fg="#6b7280", bg="#111827").pack(side=tk.LEFT)
        self.lbl_top_status = tk.Label(top_bar, text=" IDLE", font=("Arial", 8, "bold"), fg="#f59e0b", bg="#111827")
        self.lbl_top_status.pack(side=tk.LEFT, padx=(0, 20))

        tk.Label(top_bar, text="Engine:", font=("Arial", 8, "bold"), fg="#6b7280", bg="#111827").pack(side=tk.LEFT)
        tk.Label(top_bar, text=" Scikit-Learn RF / Isolation Forest", font=("Arial", 8), fg="#d1d5db", bg="#111827").pack(side=tk.LEFT)

        self.lbl_clock = tk.Label(top_bar, text="", font=("Consolas", 9), fg="#9ca3af", bg="#111827")
        self.lbl_clock.pack(side=tk.RIGHT)

        # 2. Control Panel
        ctrl_frame = tk.Frame(self.root, bg="#111827", pady=10, padx=15, highlightbackground="#1f2937", highlightthickness=1)
        ctrl_frame.pack(fill=tk.X, padx=15, pady=8)

        tk.Label(ctrl_frame, text="Capture & Filtering Controls", font=("Arial", 11, "bold"), fg="#f3f4f6", bg="#111827").grid(row=0, column=0, columnspan=4, sticky="w", pady=(0,6))

        tk.Label(ctrl_frame, text="NETWORK INTERFACE", font=("Arial", 7, "bold"), fg="#6b7280", bg="#111827").grid(row=1, column=0, sticky="w", padx=5)
        self.cb_iface = ttk.Combobox(ctrl_frame, values=["eth0 (192.168.41.128)", "lo (127.0.0.1)", "wlan0"], width=24)
        self.cb_iface.current(0)
        self.cb_iface.grid(row=2, column=0, padx=5, sticky="w")

        tk.Label(ctrl_frame, text="BPF FILTER EXPRESSION", font=("Arial", 7, "bold"), fg="#6b7280", bg="#111827").grid(row=1, column=1, sticky="w", padx=15)
        self.ent_filter = tk.Entry(ctrl_frame, bg="#1f2937", fg="#f3f4f6", insertbackground="white", width=40, relief="flat")
        self.ent_filter.insert(0, "net 192.168.0.0/16 and (tcp or udp or icmp)")
        self.ent_filter.grid(row=2, column=1, padx=15, sticky="w")

        btn_box = tk.Frame(ctrl_frame, bg="#111827")
        btn_box.grid(row=2, column=3, sticky="e", padx=10)

        self.btn_start = tk.Button(btn_box, text="Start Capture", font=("Arial", 9, "bold"), bg="#15803d", fg="#ffffff", activebackground="#166534", command=self.start_monitoring, relief="flat", padx=12, pady=4)
        self.btn_start.pack(side=tk.LEFT, padx=4)

        self.btn_stop = tk.Button(btn_box, text="Stop Capture", font=("Arial", 9, "bold"), bg="#b91c1c", fg="#ffffff", activebackground="#991b1b", command=self.stop_monitoring, state=tk.DISABLED, relief="flat", padx=12, pady=4)
        self.btn_stop.pack(side=tk.LEFT, padx=4)

        self.btn_clear = tk.Button(btn_box, text="Reset Session", font=("Arial", 9, "bold"), bg="#374151", fg="#ffffff", activebackground="#4b5563", command=self.reset_session, relief="flat", padx=12, pady=4)
        self.btn_clear.pack(side=tk.LEFT, padx=4)

        # 3. Metric Tiles
        metrics_frame = tk.Frame(self.root, bg="#0b0f19", pady=2, padx=15)
        metrics_frame.pack(fill=tk.X)

        self.lbl_status_val = self._create_tile(metrics_frame, "Capture State", "IDLE", value_color="#f59e0b")
        self.lbl_pkts_val = self._create_tile(metrics_frame, "Total Packets", "0")
        self.lbl_dur_val = self._create_tile(metrics_frame, "Duration", "00:00:00")
        self.lbl_rate_val = self._create_tile(metrics_frame, "Live Rate", "0 pkts/s")
        self.lbl_data_val = self._create_tile(metrics_frame, "Volume", "0.00 KB")
        self.lbl_susp_val = self._create_tile(metrics_frame, "Flagged Anomaly", "0", value_color="#f87171")

        # 4. Main Panel (Filter Bar + Table + Inspector)
        main_pane = tk.Frame(self.root, bg="#0b0f19", padx=15, pady=5)
        main_pane.pack(fill=tk.BOTH, expand=True)

        left_frame = tk.Frame(main_pane, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        # Filter Toolbar
        filter_toolbar = tk.Frame(left_frame, bg="#1f2937", pady=6, padx=10)
        filter_toolbar.pack(fill=tk.X)

        tk.Label(filter_toolbar, text="🔍 Search IP / Proto:", font=("Arial", 8, "bold"), fg="#9ca3af", bg="#1f2937").pack(side=tk.LEFT, padx=(0, 4))
        self.ent_search = tk.Entry(filter_toolbar, bg="#111827", fg="#f3f4f6", insertbackground="white", width=22, relief="flat")
        self.ent_search.pack(side=tk.LEFT, padx=(0, 15))
        self.ent_search.bind("<KeyRelease>", self.apply_gui_filter)

        tk.Label(filter_toolbar, text="Filter Mode:", font=("Arial", 8, "bold"), fg="#9ca3af", bg="#1f2937").pack(side=tk.LEFT, padx=(0, 4))
        self.filter_var = tk.StringVar(value="ALL")
        self.cb_view_filter = ttk.Combobox(filter_toolbar, textvariable=self.filter_var, values=["ALL", "ONLY ANOMALY", "NEW PACKETS", "BENIGN ONLY"], width=14, state="readonly")
        self.cb_view_filter.pack(side=tk.LEFT)
        self.cb_view_filter.bind("<<ComboboxSelected>>", self.apply_gui_filter)

        # Table
        cols = ("No.", "Time", "Source IP", "Destination IP", "Protocol", "Bytes", "Category", "Prediction", "Severity")
        self.tree = ttk.Treeview(left_frame, columns=cols, show="headings", selectmode="browse")
        
        col_widths = [50, 85, 115, 115, 65, 60, 140, 85, 75]
        for c, w in zip(cols, col_widths):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor=tk.CENTER)

        self.tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.tree.bind("<<TreeviewSelect>>", self.on_packet_selected)

        # Right Panel: Inspector
        right_frame = tk.Frame(main_pane, bg="#111827", width=420, highlightbackground="#1f2937", highlightthickness=1)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)
        right_frame.pack_propagate(False)

        insp_top = tk.Frame(right_frame, bg="#1f2937", pady=8, padx=10)
        insp_top.pack(fill=tk.X)
        tk.Label(insp_top, text="Deep Packet Inspection", font=("Arial", 10, "bold"), fg="#38bdf8", bg="#1f2937").pack(side=tk.LEFT)

        self.txt_inspect = tk.Text(right_frame, bg="#0b0f19", fg="#cbd5e1", font=("Consolas", 9), relief="flat", padx=10, pady=10)
        self.txt_inspect.pack(fill=tk.BOTH, expand=True)
        self.txt_inspect.insert(tk.END, "Select a packet from the live stream to inspect transport headers, payload attributes, and machine learning risk flags.")

        # 5. Status Footer
        bottom_pane = tk.Frame(self.root, bg="#0b0f19", padx=15, pady=5)
        bottom_pane.pack(fill=tk.X, side=tk.BOTTOM)

        sys_box = tk.Frame(bottom_pane, bg="#111827", pady=6, padx=10, highlightbackground="#1f2937", highlightthickness=1)
        sys_box.pack(fill=tk.X)

        status_line = "Network Interface: Active   |   Sniffer Engine: Scapy   |   ML Pipeline: Scikit-Learn   |   Alert Storage: logs/alerts.json"
        tk.Label(sys_box, text=status_line, font=("Consolas", 8), fg="#9ca3af", bg="#111827").pack(anchor="w")

    def _create_tile(self, parent, title, default_val, value_color="#38bdf8"):
        box = tk.Frame(parent, bg="#111827", padx=12, pady=5, highlightbackground="#1f2937", highlightthickness=1)
        box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        tk.Label(box, text=title, font=("Arial", 7, "bold"), fg="#6b7280", bg="#111827").pack(anchor="w")
        lbl_val = tk.Label(box, text=default_val, font=("Consolas", 11, "bold"), fg=value_color, bg="#111827")
        lbl_val.pack(anchor="w")
        return lbl_val

    def _start_clock(self):
        # Precise local host machine time
        now_str = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        self.lbl_clock.config(text=now_str)
        self.root.after(1000, self._start_clock)

    def _start_rate_calculator(self):
        now = time.time()
        self.recent_pkt_times = [t for t in self.recent_pkt_times if now - t <= 1.0]
        current_rate = len(self.recent_pkt_times)
        
        if self.is_capturing:
            self.lbl_rate_val.config(text=f"{current_rate} pkts/s")
        else:
            self.lbl_rate_val.config(text="0 pkts/s")
            
        self.root.after(500, self._start_rate_calculator)

    def start_monitoring(self):
        selected_iface = self.cb_iface.get().strip()
        iface_name = selected_iface.split()[0]
        self.sniffer.interface = iface_name
        self.lbl_top_iface.config(text=f" {selected_iface}")
        self.is_capturing = True
        self.start_time = time.time() - self.elapsed_offset
        self.sniffer.start()
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.lbl_status_val.config(text="RUNNING", fg="#16a34a")
        self.lbl_top_status.config(text=" CAPTURING", fg="#16a34a")
        self.update_timer()

    def stop_monitoring(self):
        self.is_capturing = False
        if self.start_time:
            self.elapsed_offset = time.time() - self.start_time
        self.sniffer.stop()
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.lbl_status_val.config(text="STOPPED", fg="#dc2626")
        self.lbl_top_status.config(text=" PAUSED", fg="#dc2626")

    def reset_session(self):
        confirm = messagebox.askyesno(
            "Reset Capture Session",
            "Are you sure you want to clear current session logs?\n\nThis will reset counters and clear the packet table.",
            icon='warning'
        )
        if confirm:
            if self.is_capturing:
                self.stop_monitoring()

            self.packet_counter = 0
            self.suspicious_counter = 0
            self.total_bytes = 0
            self.recent_pkt_times = []
            self.start_time = None
            self.elapsed_offset = 0
            self.all_packet_items.clear()

            self.lbl_status_val.config(text="IDLE", fg="#f59e0b")
            self.lbl_top_status.config(text=" IDLE", fg="#f59e0b")
            self.lbl_pkts_val.config(text="0")
            self.lbl_dur_val.config(text="00:00:00")
            self.lbl_rate_val.config(text="0 pkts/s")
            self.lbl_data_val.config(text="0.00 KB")
            self.lbl_susp_val.config(text="0")

            for item in self.tree.get_children():
                self.tree.delete(item)

            self.txt_inspect.delete("1.0", tk.END)
            self.txt_inspect.insert(tk.END, "Select a packet from the live stream to inspect transport headers, payload attributes, and machine learning risk flags.")

    def update_timer(self):
        if self.is_capturing and self.start_time:
            elapsed = int(time.time() - self.start_time)
            hrs, rem = divmod(elapsed, 3600)
            mins, secs = divmod(rem, 60)
            self.lbl_dur_val.config(text=f"{hrs:02d}:{mins:02d}:{secs:02d}")
            self.root.after(1000, self.update_timer)

    def on_packet_captured(self, pkt_data):
        now = time.time()
        self.packet_counter += 1
        self.recent_pkt_times.append(now)
        
        bytes_count = pkt_data.get('byte_count', 64)
        self.total_bytes += bytes_count

        if self.model_loaded:
            raw_feats = np.array([[pkt_data['flow_duration'], pkt_data['pkt_count'], 0, bytes_count, 1500, pkt_data['src_port']]])
            try:
                scaled = self.scaler.transform(raw_feats)
                pred = self.model.predict(scaled)[0]
            except Exception:
                pred = 0
        else:
            pred = 0

        alert = self.alert_engine.classify_and_alert(pkt_data, ml_pred=pred)
        
        if alert["Severity"] in ["Medium", "High", "Critical"]:
            self.suspicious_counter += 1

        self.root.after(0, self.add_packet_to_table, pkt_data, alert, bytes_count)

    def add_packet_to_table(self, pkt_data, alert, bytes_count):
        # Precise host machine timestamp with milliseconds
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        pred_label = "Benign" if alert["Severity"] == "Low" else "Anomaly"
        sev_label = "Low" if alert["Severity"] == "Low" else alert["Severity"]
        category_str = alert["Alert Category"]

        row_values = (
            self.packet_counter,
            timestamp,
            pkt_data['src_ip'],
            pkt_data['dst_ip'],
            pkt_data['protocol'],
            bytes_count,
            category_str,
            pred_label,
            sev_label
        )

        item_id = self.tree.insert("", 0, values=row_values)
        self.all_packet_items.append((item_id, row_values))

        self.apply_gui_filter()

        if len(self.all_packet_items) > 500:
            oldest_id, _ = self.all_packet_items.pop(0)
            if self.tree.exists(oldest_id):
                self.tree.delete(oldest_id)

        self.lbl_pkts_val.config(text=f"{self.packet_counter:,}")
        
        if self.total_bytes > (1024 * 1024):
            self.lbl_data_val.config(text=f"{self.total_bytes / (1024*1024):.2f} MB")
        else:
            self.lbl_data_val.config(text=f"{self.total_bytes / 1024:.2f} KB")

        self.lbl_susp_val.config(text=f"{self.suspicious_counter:,}")

    def apply_gui_filter(self, event=None):
        search_query = self.ent_search.get().lower().strip()
        filter_mode = self.filter_var.get()

        for item_id, values in self.all_packet_items:
            if not self.tree.exists(item_id):
                continue

            p_no, p_time, src, dst, proto, bytes_cnt, category, pred, sev = values

            matches_search = True
            if search_query:
                combined_str = f"{p_no} {src} {dst} {proto} {category} {pred} {sev}".lower()
                matches_search = search_query in combined_str

            matches_mode = True
            if filter_mode == "ONLY ANOMALY" and pred == "Benign":
                matches_mode = False
            elif filter_mode == "BENIGN ONLY" and pred != "Benign":
                matches_mode = False
            elif filter_mode == "NEW PACKETS" and int(p_no) < (self.packet_counter - 30):
                matches_mode = False

            if matches_search and matches_mode:
                self.tree.reattach(item_id, '', '0')
            else:
                self.tree.detach(item_id)

    def on_packet_selected(self, event):
        selected = self.tree.selection()
        if not selected:
            return
        
        values = self.tree.item(selected[0])['values']
        if not values:
            return

        p_no, p_time, src, dst, proto, length, category, pred, sev = values

        insp_text = f"""=== PACKET #{p_no} SUMMARY ===
Host Machine Time : {p_time}
Source Host       : {src}
Destination       : {dst}
Protocol          : {proto}
Frame Size        : {length} Bytes

--- CLASSIFICATION ENGINE ---
Detection Flag    : {category}
ML Prediction     : {pred}
Assigned Risk     : {sev}

--- TRANSPORT & HEADER METRICS ---
Layer 3 / 4       : IPv4 / {proto}
IP Header Len     : 20 Bytes
State Action      : Logged to logs/alerts.json

--- INCIDENT SUMMARY ---
Flow details registered by the active packet capture module matching local system clock. Real-time metrics and historical logs are updated on the analytics dashboard.
"""
        self.txt_inspect.delete("1.0", tk.END)
        self.txt_inspect.insert(tk.END, insp_text)

if __name__ == '__main__':
    root = tk.Tk()
    app = CorporateNIDSGUI(root)
    root.mainloop()
