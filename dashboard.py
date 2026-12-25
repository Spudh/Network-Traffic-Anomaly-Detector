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

import csv
import io
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import threading
import time
from sniffer import NetworkSniffer
from detector import ThreatDetector, is_public_ip
from config_manager import Config, setup_logging
from session_store import SessionStore

# Load configuration
config = Config()


@st.cache_resource
def get_session_store():
    return SessionStore(config)


session_store = get_session_store()
if 'session_store' not in st.session_state:
    st.session_state.session_store = session_store


def build_session_summary(sniffer, detector):
    stats = sniffer.get_statistics()
    session_ips = detector.get_ip_activity_ips()
    return {
        'packet_count': stats['total_packets'],
        'captured_bytes': stats['bytes_captured'],
        'packets_per_second_at_stop': stats['packets_per_second'],
        'protocol_stats': stats['protocol_stats'],
        'top_talkers': sniffer.get_top_talkers(config.get('dashboard', 'top_talkers_count', default=10)),
        'threat_level': detector.get_threat_level(),
        'alerts': detector.get_alerts(50),
        'app_blacklist': detector.get_blacklist(),
        'locations': detector.get_ip_locations_for(session_ips),
        'dropped_display_packets': stats['dropped_display_packets'],
    }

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
APP_STATE_VERSION = 1
if st.session_state.get('app_state_version') != APP_STATE_VERSION:
    old_sniffer = st.session_state.get('sniffer')
    old_thread = st.session_state.get('sniff_thread')
    old_detector = st.session_state.get('detector')
    if old_sniffer and hasattr(old_sniffer, 'stop_sniffing'):
        old_sniffer.stop_sniffing()
    if old_thread and old_thread.is_alive():
        old_thread.join(timeout=1.5)

    new_detector = ThreatDetector(config)
    if old_detector:
        new_detector.whitelist.update(getattr(old_detector, 'whitelist', set()))
        new_detector.blacklist.update(getattr(old_detector, 'blacklist', set()))
    st.session_state.detector = new_detector
    st.session_state.sniffer = NetworkSniffer(config)
    st.session_state.is_running = False
    st.session_state.sniff_thread = None
    st.session_state.current_session_id = None
    st.session_state.is_stopping = False
    st.session_state.app_state_version = APP_STATE_VERSION

if 'detector' not in st.session_state:
    st.session_state.detector = ThreatDetector(config)
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = NetworkSniffer(config)
    st.session_state.is_running = False
    st.session_state.sniff_thread = None
if 'current_session_id' not in st.session_state:
    st.session_state.current_session_id = None
if 'is_stopping' not in st.session_state:
    st.session_state.is_stopping = False

sniffer = st.session_state.sniffer
detector = st.session_state.detector
sniffer.packet_callback = detector.analyze_packet
sniffer.packet_storage_callback = session_store.record_packet


def finish_current_session(status):
    session_id = st.session_state.current_session_id
    if session_id is None:
        return
    session_store.finish_session(session_id, build_session_summary(sniffer, detector), status=status)
    sniffer.storage_session_id = None
    st.session_state.current_session_id = None
    st.session_state.last_saved_session_id = session_id
    st.session_state.saved_session_selector = session_id
    st.session_state.is_stopping = False

if (st.session_state.is_running and not sniffer.is_running
        and st.session_state.sniff_thread is not None
        and not st.session_state.sniff_thread.is_alive()):
    st.session_state.is_running = False
    finish_current_session('failed' if sniffer.last_error else 'stopped')
    if sniffer.last_error:
        st.sidebar.error(sniffer.last_error)

# Main header
st.markdown('<h1 class="main-header">🔒 DIGITAL SECURITY CAMERA</h1>', unsafe_allow_html=True)
st.markdown('<p class="subtitle">Real-Time Network Traffic Monitoring & Threat Detection</p>', unsafe_allow_html=True)

# Sidebar - Control Panel
st.sidebar.markdown("## ⚙️ **CONTROL PANEL**")

# Status indicator
status_col1, status_col2 = st.sidebar.columns([3, 1])
with status_col1:
    status_text = (
        "🟠 STOPPING" if st.session_state.is_stopping
        else "🟢 ACTIVE" if st.session_state.is_running
        else "🔴 INACTIVE"
    )
    st.markdown(f"**Status:** {status_text}")

st.sidebar.divider()

# Start/Stop buttons
if not st.session_state.is_running:
    if st.sidebar.button("▶️ START MONITORING", type="primary", width="stretch", key="start_btn"):
        try:
            detector.reset_session()
            sniffer.reset_statistics()
            session_id = session_store.start_session()
        except Exception as error:
            st.sidebar.error(f"Could not start saved session: {error}")
            st.stop()
        st.session_state.current_session_id = session_id
        st.session_state.last_saved_session_id = None
        st.session_state.is_stopping = False
        sniffer.storage_session_id = session_id
        st.session_state.is_running = True
        
        # Start sniffer in background
        def run_sniffer():
            sniffer.start_sniffing(interface=None, packet_count=0)
        
        st.session_state.sniff_thread = threading.Thread(target=run_sniffer, daemon=True)
        st.session_state.sniff_thread.start()
        
        st.sidebar.success("✅ Network sniffer started!")
        st.rerun()
else:
    if st.sidebar.button("⏹️ STOP MONITORING", type="secondary", width="stretch", key="stop_btn"):
        sniffer.stop_sniffing()
        if st.session_state.sniff_thread and st.session_state.sniff_thread.is_alive():
            st.session_state.sniff_thread.join(timeout=1.5)
        if st.session_state.sniff_thread and st.session_state.sniff_thread.is_alive():
            st.session_state.is_stopping = True
            st.sidebar.info("Finishing packet writes before saving this session...")
        else:
            finish_current_session('stopped')
            st.session_state.is_running = False
            st.sidebar.success("Session saved to local history.")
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
    st.caption("The app's internal list only; this does not change Windows Firewall rules.")
    ip_input = st.text_input("IP Address:", placeholder="192.168.1.1", key="ip_input")
    
    col1, col2 = st.columns(2)
    with col1:
        if st.button("✅ WHITELIST", width="stretch", key="btn_whitelist"):
            if ip_input:
                detector.add_to_whitelist(ip_input)
                st.success(f"✅ {ip_input} whitelisted")
            else:
                st.error("Please enter an IP")
    
    with col2:
        if st.button("🚫 BLACKLIST", width="stretch", key="btn_blacklist"):
            if ip_input:
                detector.add_to_blacklist(ip_input, "Manual blocking")
                st.success(f"🚫 {ip_input} blacklisted")
            else:
                st.error("Please enter an IP")
    
    st.markdown("---")
    st.markdown(f"**Whitelisted IPs:** {len(detector.get_whitelist())}")
    st.markdown(f"**App blacklist entries:** {len(detector.get_blacklist())}")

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
            "✅ Python 3.9+",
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
            "🚫 <strong>Blacklist tagging</strong> - App-local tracking, not firewall enforcement",
            "⏱️ <strong>Time-based Analysis</strong> - Pattern detection"
        ]
        
        for attack in attacks:
            st.markdown(f"<p style='color: #cbd5e1;'>{attack}</p>", unsafe_allow_html=True)
else:
    # Get statistics first
    stats = sniffer.get_statistics()
    recent_packets = sniffer.get_recent_packets()
    bandwidth = sniffer.get_bandwidth_info()
    sniffer.set_display_queue_limit(max_history)
    
    # Overall threat level
    threat_level = detector.get_threat_level()
    threat_info = detector.THREAT_LEVELS[threat_level]
    alert_count = detector.get_alert_count()
    blacklist_ips = set(detector.get_blacklist())
    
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
            "label": "Packets/Sec (5s avg)",
            "value": f"{stats['packets_per_second']:.1f}",
            "icon": "⚡",
            "delta": "Recent captured packets"
        },
        {
            "col": col3,
            "label": "Captured Data",
            "value": bandwidth['captured_formatted'],
            "icon": "📶",
            "delta": "Packet sizes including headers"
        },
        {
            "col": col4,
            "label": "Alert Events",
            "value": alert_count,
            "icon": "🚨",
            "delta": "Stored detections"
        },
        {
            "col": col5,
            "label": "App Blacklist",
            "value": len(blacklist_ips),
            "icon": "🚫",
            "delta": "Not firewall enforcement"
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
        f'<div class="{threat_class}">{threat_info["emoji"]} <strong>DETECTION STATUS: {threat_level}</strong><br><small>Based on configured rules and recent alerts</small></div>',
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
        
        st.plotly_chart(fig, width="stretch")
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
            st.plotly_chart(fig, width="stretch")
        else:
            st.info("⏳ Waiting for network data...")
        
        # Live Packet Stream
        st.markdown('<h3 class="section-header">🔴 Live Packet Stream</h3>', unsafe_allow_html=True)
        if stats['dropped_display_packets']:
            st.caption(
                f"Display details omitted {stats['dropped_display_packets']:,} older packets to stay within the memory limit. "
                "Aggregate counters and detection still process every captured packet."
            )
        
        if show_raw_packets and recent_packets:
            packet_df = pd.DataFrame(recent_packets[-20:])  # Last 20 packets
            display_cols = [c for c in ['timestamp', 'src_ip', 'dst_ip', 'protocol', 'dst_port', 'length'] if c in packet_df.columns]
            st.dataframe(
                packet_df[display_cols],
                width="stretch",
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
                is_blacklisted = talker['ip'] in blacklist_ips
                ip_color = "#ff6b6b" if is_blacklisted else "#e2e8f0"
                badge = ' <span class="danger-badge">APP BLACKLIST</span>' if is_blacklisted else ""
                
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
        
        if show_alerts:
            st.markdown('<h3 class="section-header">🚨 Recent Detection Alerts</h3>', unsafe_allow_html=True)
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
                st.info("No configured detection rule has triggered in the retained alert window.")
        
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
        if st.button("🔄 Refresh Locations", width="stretch"):
            # Tüm public IP'leri al ve sorgula
            all_ips = detector.get_ip_activity_ips()
            public_ips = [ip for ip in all_ips if is_public_ip(ip)]
            
            if public_ips:
                st.info(f"🌍 Queueing lookups for up to {len(public_ips)} public IPs...")
                batch_size = config.get('geoip', 'max_batch_query', default=10)
                queued = sum(detector.queue_ip_location(ip) for ip in public_ips[:batch_size])
                st.success(f"Queued {queued} new GeoIP lookups. Results appear as they complete.")
            else:
                st.warning("⚠️ Public IP bulunamadı")
    
    with col3:
        public_count = sum(is_public_ip(ip) for ip in detector.get_ip_activity_ips())
        st.metric("Public IPs", public_count)
    
    ip_locations = detector.get_ip_locations_for(detector.get_ip_activity_ips())
    
    if ip_locations and len(ip_locations) > 0:
        map_df = pd.DataFrame(ip_locations)
        map_df = map_df[(map_df['latitude'] != 0.0) & (map_df['longitude'] != 0.0)]
        
        if not map_df.empty:
            # Tehdit durumuna göre renklendirme
            map_df['status'] = map_df['ip'].apply(
                lambda x: '🚫 App blacklist' if x in blacklist_ips else '✅ Observed'
            )
            map_df['color'] = map_df['ip'].apply(
                lambda x: '#ff6b6b' if x in blacklist_ips else '#667eea'
            )
            
            # Plotly scatter_geo haritası
            fig = go.Figure()
            
            # Active IPs (mavi)
            active = map_df[~map_df['ip'].isin(blacklist_ips)]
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
            
            # Red markers indicate app-local blacklist entries, not firewall blocks.
            blacklisted = map_df[map_df['ip'].isin(blacklist_ips)]
            if not blacklisted.empty:
                fig.add_trace(go.Scattergeo(
                    lon=blacklisted['longitude'],
                    lat=blacklisted['latitude'],
                    text=blacklisted.apply(
                        lambda r: f"<b>{r['ip']}</b><br>{r['city']}, {r['country']}<br>Status: {r['status']}", 
                        axis=1
                    ),
                    mode='markers',
                    marker=dict(size=15, color='#ff6b6b', symbol='x', line=dict(width=2, color='white')),
                    name='App blacklist',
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
            
            st.plotly_chart(fig, width="stretch")
            
            # İstatistikler
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("📍 Located IPs", len(map_df))
            with col2:
                st.metric("🌏 Countries", map_df['country'].nunique())
            with col3:
                st.metric("🚫 App blacklist", len(blacklisted))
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
    st.markdown('<h3 class="section-header">🚫 App Blacklist</h3>', unsafe_allow_html=True)
    
    blacklist_ips = detector.get_blacklist()
    if blacklist_ips:
        blacklist_df = pd.DataFrame(
            [{'IP Address': ip, 'Status': '🚫 APP BLACKLIST'} for ip in blacklist_ips[:10]]
        )
        st.dataframe(blacklist_df, width="stretch", hide_index=True)
        
        col1, col2, col3 = st.columns(3)
        with col1:
            if st.button("🗑️ CLEAR BLACKLIST", width="stretch"):
                detector.clear_blacklist()
                st.success("✅ Blacklist cleared!")
                st.rerun()
        
        with col2:
            st.metric("App blacklist entries", len(blacklist_ips))
        
        with col3:
            st.metric("Shown", min(10, len(blacklist_ips)))
    else:
        st.markdown("""
        <div style='background: linear-gradient(135deg, #0f4620 0%, #1a5e31 100%);
                    border: 1px solid #22c55e;
                    padding: 1.5rem;
                    border-radius: 1rem;
                    text-align: center;'>
            <p style='color: #86efac; font-weight: bold;'>✅ Blacklist is empty</p>
            <small style='color: #6ee7b7;'>No IPs are on the app's internal list</small>
        </div>
        """, unsafe_allow_html=True)
    
    # Report Download & Actions
    st.divider()
    st.markdown('<h3 class="section-header">📥 Actions & Export</h3>', unsafe_allow_html=True)
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if st.button("📄 DOWNLOAD REPORT", width="stretch"):
            detector.export_report("security_report.json")
            st.success("✅ Report saved as 'security_report.json'!")
    
    with col2:
        if st.button("💾 EXPORT PCAP", width="stretch"):
            dropped_before_export = sniffer.get_pcap_status()['dropped_since_export']
            pcap_file = sniffer.export_pcap()
            if pcap_file:
                st.success(f"✅ PCAP saved: {pcap_file}")
                if dropped_before_export:
                    st.warning(
                        f"This file omits {dropped_before_export:,} packets skipped at the PCAP memory cap."
                    )
            else:
                st.warning("⚠️ No packets to export or PCAP disabled")
        pcap_status = sniffer.get_pcap_status()
        if pcap_status['enabled'] and pcap_status['dropped_since_export']:
            st.warning(
                f"PCAP memory cap reached; {pcap_status['dropped_since_export']:,} packets since the last export were not buffered."
            )
        elif pcap_status['enabled']:
            st.caption(
                f"PCAP buffer: {pcap_status['buffered_formatted']} / "
                f"{sniffer._format_bytes(pcap_status['max_bytes'])}"
            )
        else:
            st.caption("PCAP capture is disabled in config.yaml.")
    
    with col3:
        if st.button("🧹 CLEAN OLD DATA", width="stretch"):
            detector.clear_old_data(hours=1)
            st.success("✅ Deleted data older than 1 hour!")
    
    with col4:
        if st.button("📊 REFRESH STATS", width="stretch"):
            st.rerun()

if not st.session_state.is_running:
    st.divider()
    st.markdown('<h3 class="section-header">🗂️ Saved Monitoring Sessions</h3>', unsafe_allow_html=True)
    saved_sessions = session_store.list_sessions()
    if not saved_sessions:
        st.info("No saved sessions yet. Start monitoring, then stop it to archive the run here.")
    else:
        session_ids = [item['id'] for item in saved_sessions]
        selected_session_id = st.session_state.get('saved_session_selector')
        if selected_session_id not in session_ids:
            selected_session_id = st.session_state.get('last_saved_session_id')
            if selected_session_id not in session_ids:
                selected_session_id = session_ids[0]
            st.session_state.saved_session_selector = selected_session_id

        session_labels = {
            item['id']: (
                f"#{item['id']} · {item['started_at'][:19].replace('T', ' ')} · "
                f"{item['status']} · {item['packet_count']:,} packets"
            )
            for item in saved_sessions
        }
        selected_session_id = st.selectbox(
            "Choose a saved run",
            options=session_ids,
            format_func=lambda session_id: session_labels[session_id],
            key='saved_session_selector'
        )
        saved_session = session_store.get_session(selected_session_id)
        if saved_session:
            summary = saved_session['summary']
            st.caption(
                f"Started {saved_session['started_at']} · "
                f"Ended {saved_session['ended_at'] or 'not recorded'} · "
                f"Status: {saved_session['status']}. Packet payloads are not stored."
            )
            if saved_session['dropped_packet_events']:
                st.warning(
                    f"{saved_session['dropped_packet_events']:,} packet metadata rows were omitted "
                    "because of the storage queue or per-session row limit."
                )

            history_cols = st.columns(4)
            history_cols[0].metric("Captured packets", f"{saved_session['packet_count']:,}")
            history_cols[1].metric("Captured data", sniffer._format_bytes(saved_session['captured_bytes']))
            history_cols[2].metric("Stored packet rows", f"{saved_session['stored_packet_events']:,}")
            history_cols[3].metric("Detection alerts", len(summary.get('alerts', [])))

            protocol_stats = summary.get('protocol_stats', {})
            if protocol_stats:
                protocol_df = pd.DataFrame(
                    [{'Protocol': protocol, 'Count': count} for protocol, count in protocol_stats.items()]
                )
                history_fig = px.pie(
                    protocol_df,
                    values='Count',
                    names='Protocol',
                    hole=0.4,
                    title='Saved Protocol Distribution',
                    color_discrete_sequence=['#667eea', '#764ba2', '#f87171', '#fbbf24', '#34d399']
                )
                history_fig.update_layout(height=360)
                st.plotly_chart(history_fig, width='stretch', key=f"history_protocol_{selected_session_id}")

            saved_talkers = summary.get('top_talkers', [])
            if saved_talkers:
                st.markdown("#### Top Talkers")
                st.dataframe(pd.DataFrame(saved_talkers), width='stretch', hide_index=True)

            saved_alerts = summary.get('alerts', [])
            if saved_alerts:
                st.markdown("#### Detection Alerts")
                alert_columns = ['timestamp', 'type', 'level', 'ip', 'message']
                alert_rows = [{key: alert.get(key) for key in alert_columns} for alert in saved_alerts]
                st.dataframe(pd.DataFrame(alert_rows), width='stretch', hide_index=True)

            packet_events = session_store.get_packet_events(selected_session_id, limit=100)
            st.markdown("#### Recent Packet Metadata")
            st.caption("Showing up to the latest 100 stored rows; packet payloads are intentionally excluded.")
            if packet_events:
                packet_df = pd.DataFrame(packet_events)
                st.dataframe(packet_df, width='stretch', hide_index=True)
                csv_buffer = io.StringIO()
                writer = csv.DictWriter(csv_buffer, fieldnames=list(packet_events[0].keys()))
                writer.writeheader()
                writer.writerows(packet_events)
                st.download_button(
                    "⬇️ DOWNLOAD PACKET METADATA CSV",
                    data=csv_buffer.getvalue(),
                    file_name=f"session_{selected_session_id}_packets.csv",
                    mime='text/csv',
                    width='stretch',
                    key=f"download_session_{selected_session_id}"
                )
            else:
                st.info("No packet metadata rows were retained for this session.")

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
if st.session_state.is_stopping:
    time.sleep(0.25)
    st.rerun()
elif auto_refresh and st.session_state.is_running:
    time.sleep(config.get('dashboard', 'auto_refresh_seconds', default=5))
    st.rerun()
