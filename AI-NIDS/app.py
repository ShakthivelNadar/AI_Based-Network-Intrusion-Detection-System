import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import json
import os
import time
import psutil
from datetime import datetime, timedelta, timezone
import io
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
import ipaddress
import requests

# Page Configuration
st.set_page_config(
    page_title="Network Intrusion Detection & Analytics Monitor",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Dark Theme CSS
st.markdown("""
<style>
    .stApp {
        background-color: #0b0f19 !important;
        color: #e2e8f0 !important;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    
    .block-container {
        padding-top: 3.5rem !important;
        padding-bottom: 1rem !important;
        padding-left: 1.5rem !important;
        padding-right: 1.5rem !important;
    }

    .metric-card {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 6px;
        padding: 12px 14px;
    }
    
    .metric-title {
        color: #94a3b8;
        font-size: 0.72rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    .metric-value {
        color: #f8fafc;
        font-size: 1.5rem;
        font-weight: 700;
        margin-top: 2px;
    }

    .metric-sub {
        font-size: 0.75rem;
        margin-top: 2px;
        font-weight: 500;
    }

    .badge-live { background-color: #166534; color: #86efac; padding: 2px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: 600; }
    .badge-critical { background-color: #991b1b; color: #fca5a5; padding: 2px 6px; border-radius: 4px; font-size: 0.7rem; font-weight: 600; }
    .badge-high { background-color: #9a3412; color: #fed7aa; padding: 2px 6px; border-radius: 4px; font-size: 0.7rem; font-weight: 600; }
    .badge-medium { background-color: #854d0e; color: #fef08a; padding: 2px 6px; border-radius: 4px; font-size: 0.7rem; font-weight: 600; }
    .badge-low { background-color: #1e3a8a; color: #bfdbfe; padding: 2px 6px; border-radius: 4px; font-size: 0.7rem; font-weight: 600; }

    .nids-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 0.8rem;
    }
    .nids-table th {
        color: #94a3b8;
        background-color: #1f2937;
        text-align: left;
        padding: 8px;
        font-size: 0.7rem;
        text-transform: uppercase;
    }
    .nids-table td {
        padding: 8px;
        border-bottom: 1px solid #1f2937;
        color: #cbd5e1;
    }
</style>
""", unsafe_allow_html=True)

# Helper function to read live alerts from logs/alerts.json
def load_live_alerts():
    log_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs', 'alerts.json')
    if os.path.exists(log_file) and os.path.getsize(log_file) > 0:
        try:
            with open(log_file, 'r') as f:
                data = json.load(f)
                if data:
                    return pd.DataFrame(data)
        except Exception:
            pass

    return pd.DataFrame(columns=[
        'Alert ID', 'Timestamp', 'Source IP', 'Destination IP', 
        'Protocol', 'Alert Category', 'Severity', 'Status'
    ])

@st.cache_data
def generate_pdf_bytes(df):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(letter))
    styles = getSampleStyleSheet()
    elements = [
        Paragraph("AI-NIDS Security Alert Report", styles["Title"]),
        Spacer(1, 12),
    ]

    if df.empty:
        elements.append(Paragraph("No alerts recorded.", styles["Normal"]))
    else:
        preview_df = df.head(500).astype(str)
        table_data = [list(preview_df.columns)] + preview_df.values.tolist()
        table = Table(table_data, repeatRows=1)
        table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
            ])
        )
        elements.append(table)
    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()

# Helper function to build empty figure placeholder with hidden axes
def build_empty_figure(message="Waiting for live packet stream..."):
    fig = go.Figure()
    fig.add_annotation(
        text=message,
        xref="paper", yref="paper",
        x=0.5, y=0.5, showarrow=False,
        font=dict(color="#64748b", size=13, family="Consolas")
    )
    fig.update_layout(
        template='plotly_dark',
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        xaxis=dict(visible=False),
        yaxis=dict(visible=False)
    )
    return fig

def reset_alerts_log():
    log_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs', 'alerts.json')
    with open(log_file, 'w') as f:
        json.dump([], f)
    st.cache_data.clear()

def is_public_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_reserved)
    except ValueError:
        return False

@st.cache_data(ttl=3600, show_spinner=False)
def geolocate_ips(ip_list):
    results = []
    # Limit to 40 unique public IPs per batch to stay well under free API limits
    for ip in ip_list[:40]:
        try:
            resp = requests.get(
                f"http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon",
                timeout=3
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    results.append({
                        "Source IP": ip,
                        "Country": data.get("country", "Unknown"),
                        "City": data.get("city", "Unknown"),
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                    })
        except Exception:
            continue
    return pd.DataFrame(results)

def build_geo_attack_map(df):
    if df.empty or "Source IP" not in df.columns:
        return build_empty_figure("No source IP data available for geolocation")

    public_ips = sorted({ip for ip in df["Source IP"].dropna().astype(str).unique() if is_public_ip(ip)})
    if not public_ips:
        return build_empty_figure("Only private/local IPs detected — no public coordinates to plot")

    geo_df = geolocate_ips(public_ips)
    if geo_df.empty:
        return build_empty_figure("Geolocation lookup unavailable (offline or rate-limited)")

    # Aggregate packet counts and worst severity per IP
    severity_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    temp_df = df[df["Source IP"].isin(public_ips)].copy()
    temp_df["sev_rank"] = temp_df["Severity"].map(severity_rank).fillna(1)

    agg_df = (
        temp_df.groupby("Source IP", as_index=False)
        .agg(Packets=("Source IP", "count"), max_rank=("sev_rank", "max"))
    )
    rank_to_sev = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}
    agg_df["Severity"] = agg_df["max_rank"].map(rank_to_sev)

    map_df = geo_df.merge(agg_df, on="Source IP", how="inner")
    if map_df.empty:
        return build_empty_figure("No matching geolocated records")

    color_map = {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#facc15",
        "Low": "#22c55e",
    }

    fig = px.scatter_geo(
        map_df,
        lat="lat",
        lon="lon",
        color="Severity",
        size="Packets",
        size_max=22,
        color_discrete_map=color_map,
        category_orders={"Severity": ["Critical", "High", "Medium", "Low"]},
        hover_name="Source IP",
        hover_data={"Country": True, "City": True, "Packets": True, "lat": False, "lon": False},
        projection="natural earth",
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=0, r=0, t=10, b=0),
        height=380,
        geo=dict(
            bgcolor="rgba(0,0,0,0)",
            showland=True,
            landcolor="#1e293b",
            showocean=True,
            oceancolor="rgba(0,0,0,0)",
            showcountries=True,
            countrycolor="#334155",
            coastlinecolor="#475569",
            showframe=False,
        ),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=0.02,
            xanchor="left",
            x=0.02,
            title=None,
        ),
    )
    return fig

df_alerts = load_live_alerts()

# Fetch Live System Resources via psutil
cpu_usage = psutil.cpu_percent(interval=None) / 100.0
ram_usage = psutil.virtual_memory().percent / 100.0

# ----------------- SIDEBAR -----------------
with st.sidebar:
    st.markdown("### 🛡️ **Network Security Monitor**")
    st.caption("AI-Powered Intrusion Detection System")
    st.markdown("<hr style='margin: 10px 0; border-color: #1f2937;'>", unsafe_allow_html=True)
    
    st.markdown("📊 **Overview Dashboard**")
    st.markdown("📡 Live Traffic Analyzer")
    st.markdown("⚠️ Incident Logs")
    st.markdown("📁 Dataset Configurations")
    st.markdown("⚙️ System Status")

    st.markdown("<hr style='margin: 15px 0; border-color: #1f2937;'>", unsafe_allow_html=True)
    st.markdown("#### **System Diagnostics**")
    
    st.markdown("<small style='color:#22c55e;'>● Sniffer (Scapy): Active</small>", unsafe_allow_html=True)
    st.markdown("<small style='color:#22c55e;'>● ML Inference Engine: Loaded</small>", unsafe_allow_html=True)
    st.markdown("<small style='color:#22c55e;'>● Log Sink (JSON): Connected</small>", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    
    # Dynamic Resource Progress Bars
    st.caption(f"CPU Utilization: {int(cpu_usage * 100)}%")
    st.progress(min(max(cpu_usage, 0.0), 1.0))
    
    st.caption(f"RAM Utilization: {int(ram_usage * 100)}%")
    st.progress(min(max(ram_usage, 0.0), 1.0))

# ----------------- TOP HEADER -----------------
h_col1, h_col2 = st.columns([2, 1.5])
with h_col1:
    st.markdown("### **Network Traffic & Intrusion Overview** &nbsp; <span class='badge-live'>● LIVE MONITORING</span>", unsafe_allow_html=True)
    st.caption("Real-time packet metadata analysis & machine learning threat classification")

with h_col2:
    ist = timezone(timedelta(hours=5, minutes=30))
    host_time_str = datetime.now(ist).strftime("%d %b %Y - %H:%M:%S")
    st.markdown(f"<div style='text-align: right; font-size: 0.8rem; color: #94a3b8;'>Host Machine Time<br><b>{host_time_str}</b></div>", unsafe_allow_html=True)
    
    if not df_alerts.empty:
        btn_col1, btn_col2, btn_col3 = st.columns(3)
        timestamp_str = datetime.now(ist).strftime('%Y%m%d_%H%M%S')

        with btn_col1:
            st.download_button(
                label="Export CSV",
                data=df_alerts.to_csv(index=False).encode('utf-8'),
                file_name=f"nids_alerts_{timestamp_str}.csv",
                mime="text/csv",
                use_container_width=True
            )

        with btn_col2:
            pdf_data = generate_pdf_bytes(df_alerts)
            st.download_button(
                label="Export PDF",
                data=pdf_data,
                file_name=f"nids_alerts_{timestamp_str}.pdf",
                mime="application/pdf",
                use_container_width=True
            )
            
        with btn_col3:
            if st.button("Reset", use_container_width=True):
                reset_alerts_log()
                st.rerun()
                
st.markdown("<div style='margin-bottom: 10px;'></div>", unsafe_allow_html=True)

# ----------------- TOP METRIC CARDS -----------------
m1, m2, m3, m4, m5 = st.columns(5)

total_logs = len(df_alerts)
critical_count = len(df_alerts[df_alerts['Severity'] == 'Critical']) if total_logs > 0 else 0
high_count = len(df_alerts[df_alerts['Severity'] == 'High']) if total_logs > 0 else 0
medium_count = len(df_alerts[df_alerts['Severity'] == 'Medium']) if total_logs > 0 else 0
normal_count = len(df_alerts[df_alerts['Severity'] == 'Low']) if total_logs > 0 else 0

with m1:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">Captured Packets</div>
        <div class="metric-value">{total_logs:,}</div>
        <div class="metric-sub" style="color: #38bdf8;">Total Processed</div>
    </div>
    """, unsafe_allow_html=True)

with m2:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">Critical / High Threats</div>
        <div class="metric-value">{critical_count + high_count:,}</div>
        <div class="metric-sub" style="color: #f87171;">Action Required</div>
    </div>
    """, unsafe_allow_html=True)

with m3:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">Medium Anomaly</div>
        <div class="metric-value">{medium_count:,}</div>
        <div class="metric-sub" style="color: #facc15;">Under Review</div>
    </div>
    """, unsafe_allow_html=True)

with m4:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">Normal / Benign</div>
        <div class="metric-value">{normal_count:,}</div>
        <div class="metric-sub" style="color: #4ade80;">Standard Traffic</div>
    </div>
    """, unsafe_allow_html=True)

with m5:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-title">Active Source IPs</div>
        <div class="metric-value">{df_alerts['Source IP'].nunique() if total_logs > 0 else 0}</div>
        <div class="metric-sub" style="color: #94a3b8;">Unique Endpoints</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ----------------- ROW 1 CHARTS -----------------
c_col1, c_col2 = st.columns([2, 1])

with c_col1:
    with st.container(border=True):
        st.markdown("##### 📈 Live Traffic Volume & Threat Rate")
        if total_logs > 0:
            df_alerts['Time_Sec'] = pd.to_datetime(df_alerts['Timestamp'], errors='coerce').dt.floor('s')
            timeline_df = df_alerts.groupby(['Time_Sec', 'Severity']).size().reset_index(name='Count')

            fig_traffic = px.line(
                timeline_df, x='Time_Sec', y='Count', color='Severity',
                template='plotly_dark',
                color_discrete_map={'Low': '#3b82f6', 'Medium': '#eab308', 'High': '#ea580c', 'Critical': '#dc2626'}
            )
            fig_traffic.update_layout(
                height=240, margin=dict(l=10, r=10, t=10, b=10),
                paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=False), yaxis=dict(showgrid=True, gridcolor='#1f2937')
            )
        else:
            fig_traffic = build_empty_figure("Awaiting packet capture from GUI console...")
            fig_traffic.update_layout(height=240)

        st.plotly_chart(fig_traffic, use_container_width=True, key="chart_traffic")

with c_col2:
    with st.container(border=True):
        st.markdown("##### 🍩 Threat Severity Ratio")
        if total_logs > 0:
            sev_counts = df_alerts['Severity'].value_counts().reset_index()
            sev_counts.columns = ['Severity', 'Count']
            fig_sev = px.pie(
                sev_counts, values='Count', names='Severity', hole=0.55,
                color='Severity',
                color_discrete_map={'Low': '#3b82f6', 'Medium': '#eab308', 'High': '#ea580c', 'Critical': '#dc2626'}
            )
            fig_sev.update_layout(
                template='plotly_dark', height=240, margin=dict(l=5, r=5, t=10, b=10),
                paper_bgcolor='rgba(0,0,0,0)', showlegend=True
            )
        else:
            fig_sev = build_empty_figure("No active threats logged")
            fig_sev.update_layout(height=240)

        st.plotly_chart(fig_sev, use_container_width=True, key="chart_severity")

st.markdown("<br>", unsafe_allow_html=True)

# ----------------- ROW 2 CHARTS -----------------
r2_col1, r2_col2 = st.columns(2)

# --------------- GEOLOCATION ATTACK MAP ---------------
with st.container(border=True):
    st.markdown("##### 🌍 Attack Source Geolocation")
    geo_fig = build_geo_attack_map(df_alerts)
    st.plotly_chart(geo_fig, use_container_width=True, key="chart_geo_map")

st.markdown("<div style='margin-bottom: 10px;'></div>", unsafe_allow_html=True)

with r2_col1:
    with st.container(border=True):
        st.markdown("##### 📊 Top 10 Active Source Endpoints")
        if total_logs > 0:
            top_ips = df_alerts['Source IP'].value_counts().head(10).reset_index()
            top_ips.columns = ['Source IP', 'Packets']
            fig_ips = px.bar(
                top_ips, x='Packets', y='Source IP', orientation='h',
                template='plotly_dark', color='Packets',
                color_continuous_scale=['#1e3a8a', '#3b82f6', '#38bdf8']
            )
            fig_ips.update_layout(
                height=240, margin=dict(l=10, r=10, t=10, b=10),
                paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=True, gridcolor='#1f2937'), yaxis=dict(showgrid=False, autorange="reversed")
            )
        else:
            fig_ips = build_empty_figure("No source endpoints detected")
            fig_ips.update_layout(height=240)

        st.plotly_chart(fig_ips, use_container_width=True, key="chart_source_ips")

with r2_col2:
    with st.container(border=True):
        st.markdown("##### 🎯 Most Targeted Network Protocols")
        if total_logs > 0:
            proto_counts = df_alerts['Protocol'].value_counts().reset_index()
            proto_counts.columns = ['Protocol', 'Count']
            fig_proto = px.pie(
                proto_counts, values='Count', names='Protocol',
                template='plotly_dark',
                color_discrete_sequence=['#3b82f6', '#0284c7', '#14b8a6', '#8b5cf6']
            )
            fig_proto.update_layout(
                height=240, margin=dict(l=5, r=5, t=10, b=10),
                paper_bgcolor='rgba(0,0,0,0)', showlegend=True
            )
        else:
            fig_proto = build_empty_figure("No protocol data available")
            fig_proto.update_layout(height=240)

        st.plotly_chart(fig_proto, use_container_width=True, key="chart_protocols")

st.markdown("<br>", unsafe_allow_html=True)

# --------------- ROW 3 CHARTS (50/50) ---------------
r3_col1, r3_col2 = st.columns(2)

with r3_col1:
    with st.container(border=True):
        st.markdown("##### 🛡️ Attack Category Distribution")
        if total_logs > 0:
            cat_counts = df_alerts['Alert Category'].value_counts().reset_index()
            cat_counts.columns = ['Alert Category', 'Count']
            fig_cat = px.bar(
                cat_counts, x='Alert Category', y='Count',
                template='plotly_dark', color='Count',
                color_continuous_scale=['#1e3a8a', '#3b82f6', '#f97316']
            )
            fig_cat.update_layout(
                height=240, margin=dict(l=10, r=10, t=10, b=10),
                paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
                xaxis=dict(showgrid=False), yaxis=dict(showgrid=True, gridcolor='#1f2937')
            )
        else:
            fig_cat = build_empty_figure("No attack categories logged")
            fig_cat.update_layout(height=240)

        st.plotly_chart(fig_cat, use_container_width=True, key="chart_attack_cat")

with r3_col2:
    with st.container(border=True):
        st.markdown("##### 📈 Anomaly Accumulation")
        if total_logs > 0:
            anom_df = df_alerts[df_alerts['Severity'] != 'Low'].copy()
            if not anom_df.empty:
                anom_df['Time_Sec'] = pd.to_datetime(anom_df['Timestamp'], errors='coerce').dt.floor('s')
                anom_counts = anom_df.groupby('Time_Sec').size().reset_index(name='New_Anomalies')
                anom_counts = anom_counts.sort_values('Time_Sec')
                anom_counts['Cumulative'] = anom_counts['New_Anomalies'].cumsum()

                fig_anom = px.area(
                    anom_counts, x='Time_Sec', y='Cumulative',
                    template='plotly_dark',
                    color_discrete_sequence=['#f97316']
                )
                fig_anom.update_layout(
                    height=240, margin=dict(l=10, r=10, t=10, b=10),
                    paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)',
                    xaxis=dict(showgrid=False), yaxis=dict(showgrid=True, gridcolor='#1f2937')
                )
            else:
                fig_anom = build_empty_figure("No anomalies recorded yet")
                fig_anom.update_layout(height=240)
        else:
            fig_anom = build_empty_figure("No anomalies recorded yet")
            fig_anom.update_layout(height=240)

        st.plotly_chart(fig_anom, use_container_width=True, key="chart_anomaly_accum")

with r3_col3:
   with st.container(border=True):
    st.markdown("##### 🧪 Threat Severity Matrix")
    if total_logs > 0:
        matrix_df = df_alerts.groupby(['Protocol', 'Severity']).size().unstack(fill_value=0)
        fig_matrix = px.imshow(
            matrix_df,
            text_auto=True,
            aspect="auto",
            template="plotly_dark",
            color_continuous_scale=['#111827', '#1e3a8a', '#3b82f6', '#eab308', '#dc2626']
        )
        fig_matrix.update_layout(
            height=240,
            margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)'
        )
    else:
        fig_matrix = build_empty_figure("No threat severity data logged")
        fig_matrix.update_layout(height=240)

    st.plotly_chart(fig_matrix, use_container_width=True, key="chart_severity_matrix")

st.markdown("<br>", unsafe_allow_html=True)

# ----------------- BOTTOM TABLE: RECENT INCIDENTS -----------------
st.markdown("##### Live Incident Investigation Log")

if total_logs > 0:
    table_rows = ""
    for _, row in df_alerts.tail(10).iloc[::-1].iterrows():
        sev_str = str(row.get('Severity', 'Low')).lower()
        
        if sev_str == 'critical':
            sev_class = 'badge-critical'
        elif sev_str == 'high':
            sev_class = 'badge-high'
        elif sev_str == 'medium':
            sev_class = 'badge-medium'
        else:
            sev_class = 'badge-low'
        
        alert_id = row.get('Alert ID', 'ALT-00000')
        timestamp = str(row.get('Timestamp', ''))
        src_ip = row.get('Source IP', '0.0.0.0')
        dst_ip = row.get('Destination IP', '0.0.0.0')
        proto = row.get('Protocol', 'TCP')
        category = row.get('Alert Category', 'Standard Traffic')
        severity = row.get('Severity', 'Low')

        table_rows += f"""<tr><td><b style="color:#38bdf8;">{alert_id}</b></td><td><small style="color:#94a3b8;">{timestamp}</small></td><td><code>{src_ip}</code></td><td><code>{dst_ip}</code></td><td>{proto}</td><td><b>{category}</b></td><td><span class="{sev_class}">{severity}</span></td><td><span style="color:#22c55e;">Logged</span></td></tr>"""
        
    table_html = f"""<table class="nids-table"><thead><tr><th>ALERT ID</th><th>TIMESTAMP</th><th>SOURCE IP</th><th>DESTINATION IP</th><th>PROTOCOL</th><th>DETECTION CATEGORY</th><th>SEVERITY</th><th>STATUS</th></tr></thead><tbody>{table_rows}</tbody></table>"""
    st.markdown(table_html, unsafe_allow_html=True)
else:
    st.info("No active alerts captured yet. Start live sniffing in your GUI window to populate the dashboard.")

st.markdown("<br><div style='text-align: left; font-size: 0.75rem; color: #64748b;'>● Active Ingestion Stream: logs/alerts.json &nbsp;•&nbsp; Refresh Interval: 2 seconds</div>", unsafe_allow_html=True)

# Auto-refresh loop
time.sleep(2)
st.rerun()
