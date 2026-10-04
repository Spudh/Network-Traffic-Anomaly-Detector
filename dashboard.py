"""
MODULE C: THE DASHBOARD (Admin Panel)
Creates a visual security center with Streamlit.

Features:
- Real-time packet monitoring
- Traffic over time chart (NEW)
- Top Talkers table (NEW)
- Bandwidth monitoring (NEW)
- PCAP export (NEW)
- GeoIP world map
- Threat level indicators
- IP blacklist/whitelist management
- Configurable alert sensitivity
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import threading
import time
from sniffer import NetworkSniffer
from detector import ThreatDetector
from config_manager import Config, setup_logging

# Load configuration
config = Config()

# Page configuration
st.set_page_config(
    page_title="🔒 Digital Security Camera",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS - Modern Dark Theme
st.markdown("""
<style>
    * {
        margin: 0;
        padding: 0;
    }
    
    /* Main theme colors */
    :root {
        --primary: #667eea;
        --secondary: #764ba2;
        --danger: #ff6b6b;
        --warning: #ffd93d;
        --success: #6bcf7f;
        --dark-bg: #0f172a;
        --card-bg: #1e293b;
        --border: #334155;
    }
    
    /* Main header with gradient */
    .main-header {
        font-size: 2.5rem;
        font-weight: 900;
        text-align: center;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0.5rem;
        letter-spacing: -1px;
    }
    
    .subtitle {
        text-align: center;
        color: #94a3b8;
        font-size: 0.95rem;
        margin-bottom: 2rem;
    }
    
    /* Stats Cards - Modern Design */
    .stat-card {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border: 1px solid #334155;
        padding: 1.5rem;
        border-radius: 1rem;
        margin-bottom: 1rem;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
        transition: all 0.3s ease;
    }
    
    .stat-card:hover {
        border-color: #667eea;
        box-shadow: 0 0 20px rgba(102, 126, 234, 0.2);
        transform: translateY(-2px);
    }
    
    .stat-value {
        font-size: 2rem;
        font-weight: 700;
        color: #667eea;
        margin: 0.5rem 0;
    }
    
    .stat-label {
        color: #94a3b8;
        font-size: 0.85rem;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    /* Threat Level Indicators */
    .threat-safe {
        background: linear-gradient(135deg, #0f4620 0%, #1a5e31 100%);
        color: #86efac;
        padding: 1.5rem;
        border-radius: 1rem;
        font-weight: bold;
        text-align: center;
        border: 1px solid #22c55e;
        box-shadow: 0 0 20px rgba(34, 197, 94, 0.2);
    }
    
    .threat-suspicious {
        background: linear-gradient(135deg, #664400 0%, #8b5a00 100%);
        color: #fcd34d;
        padding: 1.5rem;
        border-radius: 1rem;
        font-weight: bold;
        text-align: center;
        border: 1px solid #fbbf24;
        box-shadow: 0 0 20px rgba(251, 191, 36, 0.2);
    }
    
    .threat-danger {
        background: linear-gradient(135deg, #7f1d1d 0%, #991b1b 100%);
        color: #fca5a5;
        padding: 1.5rem;
        border-radius: 1rem;
        font-weight: bold;
        text-align: center;
        border: 1px solid #f87171;
        box-shadow: 0 0 20px rgba(248, 113, 113, 0.2);
    }
    
    .threat-critical {
        background: linear-gradient(135deg, #ff0000 0%, #cc0000 100%);
        color: white;
        padding: 1.5rem;
        border-radius: 1rem;
        font-weight: bold;
        text-align: center;
        border: 1px solid #ff3333;
        box-shadow: 0 0 30px rgba(255, 0, 0, 0.5);
        animation: pulse 1s infinite;
    }
    
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.8; }
    }
    
    /* Alert box */
    .alert-box {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border-left: 4px solid #667eea;
        padding: 1rem;
        border-radius: 0.75rem;
        margin-bottom: 0.75rem;
        border: 1px solid #334155;
        transition: all 0.2s ease;
    }
    
    .alert-box:hover {
        border-left-color: #ff6b6b;
        box-shadow: 0 0 15px rgba(255, 107, 107, 0.15);
    }
    
    .alert-title {
        font-weight: 600;
        color: #f1f5f9;
        margin-bottom: 0.25rem;
    }
    
    .alert-text {
        color: #cbd5e1;
        font-size: 0.875rem;
        line-height: 1.4;
    }
    
    /* Section headers */
    .section-header {
        color: #f1f5f9;
        font-size: 1.25rem;
        font-weight: 700;
        margin-bottom: 1rem;
        padding-bottom: 0.5rem;
        border-bottom: 2px solid #334155;
    }
    
    /* Divider */
    hr {
        border: none;
        border-top: 1px solid #334155;
        margin: 2rem 0;
    }
    
    /* Footer */
    .footer {
        text-align: center;
        color: #64748b;
        padding: 3rem 0 1rem;
        border-top: 1px solid #334155;
    }
    
    .footer p {
        margin: 0.5rem 0;
    }
    
    /* Buttons - Custom styling */
    [data-testid="baseButton-primary"] {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%) !important;
        border: none !important;
    }
    
    /* Table styling */
    [data-testid="dataframe"] {
        color: #f1f5f9 !important;
    }
    
    /* Success badge */
    .success-badge {
        display: inline-block;
        background: linear-gradient(135deg, #0f4620 0%, #1a5e31 100%);
        color: #86efac;
        padding: 0.25rem 0.75rem;
        border-radius: 0.5rem;
        font-size: 0.8rem;
        font-weight: 600;
        border: 1px solid #22c55e;
    }
    
    .danger-badge {
        display: inline-block;
        background: linear-gradient(135deg, #7f1d1d 0%, #991b1b 100%);
        color: #fca5a5;
        padding: 0.25rem 0.75rem;
        border-radius: 0.5rem;
        font-size: 0.8rem;
        font-weight: 600;
        border: 1px solid #f87171;
    }
    
    /* Top talkers table row */
    .talker-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 0.5rem 0.75rem;
        background: rgba(30, 41, 59, 0.6);
        border-radius: 0.5rem;
        margin-bottom: 0.4rem;
        border: 1px solid #1e293b;
        transition: all 0.2s ease;
    }
    
    .talker-row:hover {
        border-color: #667eea;
        background: rgba(30, 41, 59, 0.9);
    }
    
    .talker-ip {
        color: #e2e8f0;
        font-weight: 600;
        font-family: 'Courier New', monospace;
        font-size: 0.85rem;
    }
    
    .talker-stats {
        color: #94a3b8;
        font-size: 0.8rem;
    }
    
    /* Bandwidth card */
    .bandwidth-card {
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        border: 1px solid #334155;
        padding: 1rem 1.5rem;
        border-radius: 1rem;
        text-align: center;
    }
    
    .bandwidth-value {
        font-size: 1.5rem;
        font-weight: 700;
        color: #a78bfa;
    }
    
    .bandwidth-label {
        color: #94a3b8;
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
</style>
""", unsafe_allow_html=True)

# Session State initialization
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = NetworkSniffer(config)
    st.session_state.detector = ThreatDetector(config)
    st.session_state.is_running = False
    st.session_state.sniff_thread = None
    st.session_state.packets_history = []
    st.session_state.threat_history = []
    st.session_state.packet_ids = set()  # FIX: O(1) lookup for duplicate detection

sniffer = st.session_state.sniffer
detector = st.session_state.detector

# Main header
st.markdown('<h1 class="main-header">🔒 DIGITAL SECURITY CAMERA</h1>', unsafe_allow_html=True)
st.markdown('<p class="subtitle">Real-Time Network Traffic Monitoring & Threat Detection</p>', unsafe_allow_html=True)

# Sidebar - Control Panel
st.sidebar.markdown("## ⚙️ **CONTROL PANEL**")

# Status indicator
status_col1, status_col2 = st.sidebar.columns([3, 1])
with status_col1:
    status_text = "🟢 ACTIVE" if st.session_state.is_running else "🔴 INACTIVE"
    st.markdown(f"**Status:** {status_text}")

st.sidebar.divider()

# Start/Stop buttons
if not st.session_state.is_running:
    if st.sidebar.button("▶️ START MONITORING", type="primary", use_container_width=True, key="start_btn"):
        st.session_state.is_running = True
        
        # Start sniffer in background
        def run_sniffer():
            sniffer.start_sniffing(interface=None, packet_count=0)
        
        st.session_state.sniff_thread = threading.Thread(target=run_sniffer, daemon=True)
        st.session_state.sniff_thread.start()
        
        st.sidebar.success("✅ Network sniffer started!")
        st.rerun()
else:
    if st.sidebar.button("⏹️ STOP MONITORING", type="secondary", use_container_width=True, key="stop_btn"):
        sniffer.stop_sniffing()
        st.session_state.is_running = False
        st.sidebar.warning("⏸️ Network sniffer stopped.")
        st.rerun()

st.sidebar.divider()

# Display Options
with st.sidebar.expander("👁️ VIEW OPTIONS", expanded=False):
    auto_refresh = st.checkbox("🔄 Auto Refresh (5 sec)", value=True, key="auto_refresh")
    show_raw_packets = st.checkbox("📦 Show Packet Details", value=False, key="show_packets")
    show_alerts = st.checkbox("🚨 Show Recent Alerts", value=True, key="show_alerts")

# IP Management
with st.sidebar.expander("🛡️ IP MANAGEMENT", expanded=False):
    st.markdown("### Add/Remove IPs")
    ip_input = st.text_input("IP Address:", placeholder="192.168.1.1", key="ip_input")
    
    col1, col2 = st.columns(2)
    with col1:
        if st.button("✅ WHITELIST", use_container_width=True, key="btn_whitelist"):
            if ip_input:
                detector.add_to_whitelist(ip_input)
                st.success(f"✅ {ip_input} whitelisted")
            else:
                st.error("Please enter an IP")
    
    with col2:
        if st.button("🚫 BLACKLIST", use_container_width=True, key="btn_blacklist"):
            if ip_input:
                detector.add_to_blacklist(ip_input, "Manual blocking")
                st.success(f"🚫 {ip_input} blacklisted")
            else:
                st.error("Please enter an IP")
    
    st.markdown("---")
    st.markdown(f"**Whitelisted IPs:** {len(detector.whitelist)}")
    st.markdown(f"**Blacklisted IPs:** {len(detector.blacklist)}")

# Settings - NOW FUNCTIONAL
with st.sidebar.expander("⚙️ ADVANCED SETTINGS", expanded=False):
    alert_sensitivity = st.slider("Alert Sensitivity", 1, 10, 5, key="alert_sensitivity",
                                   help="Higher = more sensitive (detects smaller anomalies)")
    max_history = st.slider("Max History Size", 100, 1000, 
                             config.get('dashboard', 'max_packet_history', default=500),
                             step=100, key="max_history",
                             help="Maximum number of packets to keep in memory")
    
    # Apply sensitivity to detector thresholds
    detector.update_thresholds(alert_sensitivity)

# Main content area
if not st.session_state.is_running:
    # Starting screen
    st.markdown("""
    <div style='background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
                border: 1px solid #334155;
                border-radius: 1rem;
                padding: 2rem;
                text-align: center;
                margin-bottom: 2rem;'>
        <h2 style='color: #667eea; margin-bottom: 1rem;'>🎯 Ready to Monitor?</h2>
        <p style='color: #cbd5e1; font-size: 1.1rem;'>
            Click the <strong style='color: #667eea;'>START MONITORING</strong> button in the left panel to begin analyzing network traffic.
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("""
        <h3 style='color: #f1f5f9; margin-bottom: 1rem;'>📋 Requirements</h3>
        """, unsafe_allow_html=True)
        
        requirements = [
            "✅ Administrator privileges",
            "✅ Python 3.8+",
            "✅ Scapy library installed",
            "✅ Npcap (Windows) or WinPcap",
            "✅ Network connectivity"
        ]
        
        for req in requirements:
            st.markdown(f"<p style='color: #cbd5e1;'>{req}</p>", unsafe_allow_html=True)
    
    with col2:
        st.markdown("""
        <h3 style='color: #f1f5f9; margin-bottom: 1rem;'>🎯 Attack Detection</h3>
        """, unsafe_allow_html=True)
        
        attacks = [
            "🚨 <strong>SYN Flood (DDoS)</strong> - Excessive SYN packets",
            "🔍 <strong>Port Scanning</strong> - Sequential port connection attempts",
            "📊 <strong>Packet Flooding</strong> - Abnormal traffic volume",
            "🌐 <strong>DNS Amplification</strong> - DNS reflection attack",
            "📡 <strong>UDP Flood</strong> - UDP-based volumetric attack",
            "🚫 <strong>Blacklist Blocking</strong> - IP-based protection",
            "⏱️ <strong>Time-based Analysis</strong> - Pattern detection"
        ]
        
        for attack in attacks:
            st.markdown(f"<p style='color: #cbd5e1;'>{attack}</p>", unsafe_allow_html=True)
else:
    # Get statistics first
    stats = sniffer.get_statistics()
    recent_packets = sniffer.get_recent_packets(max_count=100)
    bandwidth = sniffer.get_bandwidth_info()
    
    # Analyze recent packets (FIX: O(1) duplicate detection with set)
    for packet in recent_packets:
        pkt_id = f"{packet['timestamp']}_{packet['src_ip']}_{packet['dst_ip']}_{packet.get('dst_port', '')}"
        if pkt_id not in st.session_state.packet_ids:
            st.session_state.packet_ids.add(pkt_id)
            threat = detector.analyze_packet(packet)
            st.session_state.packets_history.append(packet)
            
            if threat:
                st.session_state.threat_history.append(threat)
    
    # FIX: Limit packet history size based on config
    if len(st.session_state.packets_history) > max_history:
        overflow = len(st.session_state.packets_history) - max_history
        st.session_state.packets_history = st.session_state.packets_history[overflow:]
        # Also trim the packet_ids set (keep only recent)
        recent_ids = set()
        for pkt in st.session_state.packets_history[-max_history:]:
            pid = f"{pkt['timestamp']}_{pkt['src_ip']}_{pkt['dst_ip']}_{pkt.get('dst_port', '')}"
            recent_ids.add(pid)
        st.session_state.packet_ids = recent_ids
    
    # Overall threat level
    threat_level = detector.get_threat_level()
    threat_info = detector.THREAT_LEVELS[threat_level]
    
    # Top metrics with modern cards
    st.markdown('<h3 class="section-header">📊 Live Statistics</h3>', unsafe_allow_html=True)
    
    col1, col2, col3, col4, col5 = st.columns(5)
    
    metrics_data = [
        {
            "col": col1,
            "label": "Total Packets",
            "value": f"{stats['total_packets']:,}",
            "icon": "📦",
            "delta": f"+{len(recent_packets)}" if recent_packets else "0"
        },
        {
            "col": col2,
            "label": "Packets/Sec",
            "value": f"{len(recent_packets) // 5}" if recent_packets else "0",
            "icon": "⚡",
            "delta": "Real-time"
        },
        {
            "col": col3,
            "label": "Bandwidth",
            "value": bandwidth['total_formatted'],
            "icon": "📶",
            "delta": f"↓{bandwidth['received_formatted']}"
        },
        {
            "col": col4,
            "label": "Active Threats",
            "value": len(detector.alerts),
            "icon": "🚨",
            "delta": "High" if len(detector.alerts) > 10 else "Normal"
        },
        {
            "col": col5,
            "label": "Blocked IPs",
            "value": len(detector.blacklist),
            "icon": "🚫",
            "delta": "Protected"
        }
    ]
    
    for metric in metrics_data:
        with metric["col"]:
            st.markdown(f"""
            <div class="stat-card">
                <div class="stat-label">{metric['icon']} {metric['label']}</div>
                <div class="stat-value">{metric['value']}</div>
                <div style="color: #64748b; font-size: 0.85rem; margin-top: 0.5rem;">{metric['delta']}</div>
            </div>
            """, unsafe_allow_html=True)
    
    st.divider()
    
    # Threat Level Indicator - Large and prominent
    st.markdown('<h3 class="section-header">🎯 System Threat Level</h3>', unsafe_allow_html=True)
    
    threat_class = f"threat-{threat_level.lower()}"
    st.markdown(
        f'<div class="{threat_class}">{threat_info["emoji"]} <strong>THREAT LEVEL: {threat_level}</strong><br><small>System Status: {threat_level}</small></div>',
        unsafe_allow_html=True
    )
    
    st.divider()
    
    # ============================================
    # NEW: Traffic Over Time Chart
    # ============================================
    st.markdown('<h3 class="section-header">📈 Traffic Over Time</h3>', unsafe_allow_html=True)
    
    traffic_data = sniffer.get_traffic_history()
    if traffic_data and len(traffic_data) > 1:
        traffic_df = pd.DataFrame(traffic_data)
        
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=traffic_df['time'],
            y=traffic_df['packets_per_sec'],
            mode='lines+markers',
            name='Packets/sec',
            line=dict(color='#667eea', width=2, shape='spline'),
            marker=dict(size=4, color='#667eea'),
            fill='tozeroy',
            fillcolor='rgba(102, 126, 234, 0.1)',
            hovertemplate='<b>%{x}</b><br>%{y:.1f} pkt/s<extra></extra>'
        ))
        
        fig.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font=dict(color='#cbd5e1'),
            height=300,
            margin=dict(l=40, r=20, t=20, b=40),
            xaxis=dict(
                showgrid=True,
                gridcolor='rgba(51, 65, 85, 0.5)',
                title='Time',
                title_font=dict(size=12)
            ),
            yaxis=dict(
                showgrid=True,
                gridcolor='rgba(51, 65, 85, 0.5)',
                title='Packets/sec',
                title_font=dict(size=12)
            ),
            hovermode='x unified'
        )
        
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("⏳ Collecting traffic data... Chart will appear in a few seconds.")
    
    # Two column layout
    col_left, col_right = st.columns([2, 1], gap="large")
    
    with col_left:
        # Protocol Distribution Pie Chart
        st.markdown('<h3 class="section-header">📊 Protocol Distribution</h3>', unsafe_allow_html=True)
        
        if stats['protocol_stats']:
            protocol_df = pd.DataFrame(
                list(stats['protocol_stats'].items()),
                columns=['Protocol', 'Count']
            )
            
            fig = px.pie(
                protocol_df,
                values='Count',
                names='Protocol',
                hole=0.4,
                color_discrete_sequence=['#667eea', '#764ba2', '#f87171', '#fbbf24', '#34d399'],
                title="Network Traffic by Protocol"
            )
            fig.update_layout(
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                font=dict(color='#cbd5e1'),
                title_font=dict(size=16),
                height=400
            )
            fig.update_traces(textposition='inside', textinfo='percent+label', textfont=dict(color='white'))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("⏳ Waiting for network data...")
        
        # Live Packet Stream
        st.markdown('<h3 class="section-header">🔴 Live Packet Stream</h3>', unsafe_allow_html=True)
        
        if show_raw_packets and recent_packets:
            packet_df = pd.DataFrame(recent_packets[-20:])  # Last 20 packets
            display_cols = [c for c in ['timestamp', 'src_ip', 'dst_ip', 'protocol', 'dst_port', 'length'] if c in packet_df.columns]
            st.dataframe(
                packet_df[display_cols],
                use_container_width=True,
                hide_index=True
            )
            st.caption(f"Showing last 20 packets (Total: {len(recent_packets)})")
        else:
            st.markdown("""
            <div style='background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
                        border: 1px solid #334155;
                        padding: 2rem;
                        border-radius: 1rem;
                        text-align: center;'>
                <p style='color: #94a3b8; font-size: 1rem;'>📦 Packet details are hidden</p>
                <small style='color: #64748b;'>Enable "Show Packet Details" in the left panel to view raw data</small>
            </div>
            """, unsafe_allow_html=True)
    
    with col_right:
        # ============================================
        # NEW: Top Talkers
        # ============================================
        st.markdown('<h3 class="section-header">🏆 Top Talkers</h3>', unsafe_allow_html=True)
        
        top_talkers = sniffer.get_top_talkers(
            config.get('dashboard', 'top_talkers_count', default=10)
        )
        
        if top_talkers:
            for i, talker in enumerate(top_talkers[:8]):
                rank_emoji = ["🥇", "🥈", "🥉"][i] if i < 3 else f"#{i+1}"
                is_blocked = talker['ip'] in detector.blacklist
                ip_color = "#ff6b6b" if is_blocked else "#e2e8f0"
                badge = ' <span class="danger-badge">BLOCKED</span>' if is_blocked else ""
                
                st.markdown(f"""
                <div class="talker-row">
                    <div>
                        <span style="margin-right: 0.5rem;">{rank_emoji}</span>
                        <span class="talker-ip" style="color: {ip_color};">{talker['ip']}</span>{badge}
                    </div>
                    <div class="talker-stats">{talker['packets']:,} pkt · {talker['bytes_formatted']}</div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("⏳ Waiting for traffic data...")
        
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Recent Alarms
        st.markdown('<h3 class="section-header">🚨 Recent Threats</h3>', unsafe_allow_html=True)
        
        recent_alerts = detector.get_alerts(8)
        if recent_alerts:
            for alert in recent_alerts:
                emoji = detector.THREAT_LEVELS[alert['level']]['emoji']
                
                st.markdown(f"""
                <div class="alert-box">
                    <div class="alert-title">{emoji} {alert['type']} - {alert['level']}</div>
                    <div class="alert-text">
                        🌐 <strong>{alert['ip']}</strong><br>
                        🕐 {alert['timestamp']}<br>
                        💬 {alert['message']}
                    </div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.markdown("""
            <div style='background: linear-gradient(135deg, #0f4620 0%, #1a5e31 100%);
                        border: 1px solid #22c55e;
                        padding: 1.5rem;
                        border-radius: 1rem;
                        text-align: center;'>
                <strong style='color: #86efac; font-size: 1.1rem;'>✅ No threats detected!</strong><br>
                <small style='color: #6ee7b7;'>System is secure and operating normally</small>
            </div>
            """, unsafe_allow_html=True)
        
        # Suspicious IPs
        st.markdown('<h3 class="section-header">🔍 Suspicious IPs</h3>', unsafe_allow_html=True)
        
        if stats['suspicious_ips']:
            for sus_ip in stats['suspicious_ips'][:5]:
                st.markdown(f"""
                <div class="alert-box" style="border-left-color: #fbbf24;">
                    <div class="alert-title">⚠️ {sus_ip['ip']}</div>
                    <div class="alert-text">{sus_ip['threat']}</div>
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("✅ No suspicious activity detected!")
    
    st.divider()
    
    # 🌍 GeoIP World Map
    st.markdown('<h3 class="section-header">🌍 Global Threat Map</h3>', unsafe_allow_html=True)
    
    # Manuel refresh butonu
    col1, col2, col3 = st.columns([2, 1, 1])
    with col2:
        if st.button("🔄 Refresh Locations", use_container_width=True):
            # Tüm public IP'leri al ve sorgula
            all_ips = list(detector.ip_activity.keys())
            public_ips = [ip for ip in all_ips if not (ip.startswith(('192.168.', '10.', '172.')) or ip in ['127.0.0.1', '::1'])]
            
            if public_ips:
                st.info(f"🌍 {len(public_ips)} IP sorgulanıyor...")
                batch_size = config.get('geoip', 'max_batch_query', default=10)
                for ip in public_ips[:batch_size]:
                    detector.get_ip_location(ip)
                time.sleep(2)
                st.rerun()
            else:
                st.warning("⚠️ Public IP bulunamadı")
    
    with col3:
        public_count = len([ip for ip in detector.ip_activity.keys() 
                           if not (ip.startswith(('192.168.', '10.', '172.')) or ip in ['127.0.0.1', '::1'])])
        st.metric("Public IPs", public_count)
    
    ip_locations = detector.get_all_ip_locations()
    
    if ip_locations and len(ip_locations) > 0:
        map_df = pd.DataFrame(ip_locations)
        map_df = map_df[(map_df['latitude'] != 0.0) & (map_df['longitude'] != 0.0)]
        
        if not map_df.empty:
            # Tehdit durumuna göre renklendirme
            map_df['status'] = map_df['ip'].apply(
                lambda x: '🚫 BLOCKED' if x in detector.blacklist else '✅ Active'
            )
            map_df['color'] = map_df['ip'].apply(
                lambda x: '#ff6b6b' if x in detector.blacklist else '#667eea'
            )
            
            # Plotly scatter_geo haritası
            fig = go.Figure()
            
            # Active IPs (mavi)
            active = map_df[~map_df['ip'].isin(detector.blacklist)]
            if not active.empty:
                fig.add_trace(go.Scattergeo(
                    lon=active['longitude'],
                    lat=active['latitude'],
                    text=active.apply(
                        lambda r: f"<b>{r['ip']}</b><br>{r['city']}, {r['country']}<br>Status: {r['status']}", 
                        axis=1
                    ),
                    mode='markers',
                    marker=dict(size=8, color='#667eea', line=dict(width=1, color='white')),
                    name='Active IPs',
                    hovertemplate='%{text}<extra></extra>'
                ))
            
            # Blocked IPs (kırmızı)
            blocked = map_df[map_df['ip'].isin(detector.blacklist)]
            if not blocked.empty:
                fig.add_trace(go.Scattergeo(
                    lon=blocked['longitude'],
                    lat=blocked['latitude'],
                    text=blocked.apply(
                        lambda r: f"<b>{r['ip']}</b><br>{r['city']}, {r['country']}<br>Status: {r['status']}", 
                        axis=1
                    ),
                    mode='markers',
                    marker=dict(size=15, color='#ff6b6b', symbol='x', line=dict(width=2, color='white')),
                    name='Blocked IPs',
                    hovertemplate='%{text}<extra></extra>'
                ))
            
            fig.update_layout(
                title={'text': f'🌍 Detected IP Locations ({len(map_df)} total)', 'font': {'size': 18, 'color': '#cbd5e1'}},
                geo=dict(
                    projection_type='natural earth',
                    showland=True,
                    landcolor='#1e293b',
                    oceancolor='#0f172a',
                    showcountries=True,
                    countrycolor='#334155',
                    coastlinecolor='#475569',
                    bgcolor='#0f172a'
                ),
                paper_bgcolor='rgba(0,0,0,0)',
                height=500,
                showlegend=True,
                legend=dict(bgcolor='rgba(30,41,59,0.8)', bordercolor='#334155', borderwidth=1)
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # İstatistikler
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("📍 Unique Locations", len(map_df))
            with col2:
                st.metric("🌏 Countries", map_df['country'].nunique())
            with col3:
                st.metric("🚫 Blocked", len(blocked) if not blocked.empty else 0)
        else:
            st.info("⏳ Waiting for geolocation data...")
    else:
        st.markdown("""
        <div style='background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
                    border: 1px solid #334155; padding: 2rem; border-radius: 1rem; text-align: center;'>
            <p style='color: #94a3b8;'>🌍 No IP locations detected yet</p>
            <small style='color: #64748b;'>IP addresses will appear as they are detected</small>
        </div>
        """, unsafe_allow_html=True)
    
    st.divider()
    
    # Blacklist Table
    st.markdown('<h3 class="section-header">🚫 Blocked IPs (Blacklist)</h3>', unsafe_allow_html=True)
    
    if detector.blacklist:
        blacklist_df = pd.DataFrame(
            [{'IP Address': ip, 'Status': '🚫 BLOCKED'} for ip in list(detector.blacklist)[:10]]
        )
        st.dataframe(blacklist_df, use_container_width=True, hide_index=True)
        
        col1, col2, col3 = st.columns(3)
        with col1:
            if st.button("🗑️ CLEAR BLACKLIST", use_container_width=True):
                detector.blacklist.clear()
                st.success("✅ Blacklist cleared!")
                st.rerun()
        
        with col2:
            st.metric("Total Blocked", len(detector.blacklist))
        
        with col3:
            st.metric("Shown", min(10, len(detector.blacklist)))
    else:
        st.markdown("""
        <div style='background: linear-gradient(135deg, #0f4620 0%, #1a5e31 100%);
                    border: 1px solid #22c55e;
                    padding: 1.5rem;
                    border-radius: 1rem;
                    text-align: center;'>
            <p style='color: #86efac; font-weight: bold;'>✅ Blacklist is empty</p>
            <small style='color: #6ee7b7;'>No IPs have been blocked yet</small>
        </div>
        """, unsafe_allow_html=True)
    
    # Report Download & Actions
    st.divider()
    st.markdown('<h3 class="section-header">📥 Actions & Export</h3>', unsafe_allow_html=True)
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if st.button("📄 DOWNLOAD REPORT", use_container_width=True):
            detector.export_report("security_report.json")
            st.success("✅ Report saved as 'security_report.json'!")
    
    with col2:
        if st.button("💾 EXPORT PCAP", use_container_width=True):
            pcap_file = sniffer.export_pcap()
            if pcap_file:
                st.success(f"✅ PCAP saved: {pcap_file}")
            else:
                st.warning("⚠️ No packets to export or PCAP disabled")
    
    with col3:
        if st.button("🧹 CLEAN OLD DATA", use_container_width=True):
            detector.clear_old_data(hours=1)
            st.success("✅ Deleted data older than 1 hour!")
    
    with col4:
        if st.button("📊 REFRESH STATS", use_container_width=True):
            st.rerun()

# Footer
st.divider()
st.markdown("""
<div class="footer">
    <p><strong>🔒 Digital Security Camera</strong></p>
    <p style="color: #64748b; font-size: 0.9rem;">Real-Time Network Monitoring | Powered by Scapy + Streamlit</p>
    <p style="color: #475569; font-size: 0.85rem; margin-top: 1rem;">⚠️ For authorized security testing only</p>
</div>
""", unsafe_allow_html=True)

# Auto refresh
if auto_refresh and st.session_state.is_running:
    time.sleep(config.get('dashboard', 'auto_refresh_seconds', default=5))
    st.rerun()
