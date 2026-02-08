"""
MODULE C: THE DASHBOARD (Admin Panel)
Creates a visual security center with Streamlit.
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

# Page configuration
st.set_page_config(
    page_title="🔒 Digital Security Camera",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        text-align: center;
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #667eea;
    }
    .threat-safe {
        background-color: #d4edda;
        color: #155724;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        text-align: center;
    }
    .threat-suspicious {
        background-color: #fff3cd;
        color: #856404;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        text-align: center;
    }
    .threat-danger {
        background-color: #f8d7da;
        color: #721c24;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        text-align: center;
    }
    .threat-critical {
        background-color: #ff0000;
        color: white;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        text-align: center;
        animation: blink 1s infinite;
    }
    @keyframes blink {
        50% { opacity: 0.5; }
    }
</style>
""", unsafe_allow_html=True)

# Session State initialization
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = NetworkSniffer()
    st.session_state.detector = ThreatDetector()
    st.session_state.is_running = False
    st.session_state.sniff_thread = None
    st.session_state.packets_history = []
    st.session_state.threat_history = []

sniffer = st.session_state.sniffer
detector = st.session_state.detector

# Main header
st.markdown('<h1 class="main-header">🔒 DIGITAL SECURITY CAMERA</h1>', unsafe_allow_html=True)
st.markdown("### Real-Time Network Traffic Monitoring and Threat Detection System")

# Sidebar - Control Panel
st.sidebar.title("⚙️ Control Panel")

# Start/Stop buttons
if not st.session_state.is_running:
    if st.sidebar.button("🚀 Start Sniffer", type="primary", use_container_width=True):
        st.session_state.is_running = True
        
        # Start sniffer in background
        def run_sniffer():
            sniffer.start_sniffing(interface=None, packet_count=0)
        
        st.session_state.sniff_thread = threading.Thread(target=run_sniffer, daemon=True)
        st.session_state.sniff_thread.start()
        
        st.sidebar.success("✅ Sniffer started!")
        st.rerun()
else:
    if st.sidebar.button("⏹️ Stop Sniffer", type="secondary", use_container_width=True):
        sniffer.stop_sniffing()
        st.session_state.is_running = False
        st.sidebar.warning("⏸️ Sniffer stopped.")
        st.rerun()

st.sidebar.divider()

# Settings
st.sidebar.subheader("🎚️ Settings")
auto_refresh = st.sidebar.checkbox("🔄 Auto Refresh (5 sec)", value=True)
show_raw_packets = st.sidebar.checkbox("📦 Show Raw Packet Data", value=False)

st.sidebar.divider()

# Whitelist/Blacklist Management
st.sidebar.subheader("🛡️ IP Management")
ip_input = st.sidebar.text_input("IP Address:")
col1, col2 = st.sidebar.columns(2)
with col1:
    if st.button("✅ Add to Whitelist", use_container_width=True):
        if ip_input:
            detector.add_to_whitelist(ip_input)
            st.sidebar.success(f"✅ {ip_input} added to whitelist")
with col2:
    if st.button("🚫 Add to Blacklist", use_container_width=True):
        if ip_input:
            detector.add_to_blacklist(ip_input, "Manual blocking")
            st.sidebar.success(f"🚫 {ip_input} added to blacklist")

# Main content area
if not st.session_state.is_running:
    # Starting screen
    st.info("ℹ️ **Click the 'Start Sniffer' button on the left to begin.**")
    st.warning("⚠️ **WARNING:** This program requires administrator privilegesz!")
    
    with st.expander("📖 How to Use?"):
        st.markdown("""
        1. **Run VS Code as Administrator** (Right-click → "Run as administrator")
        2. Install required libraries in Terminal: `pip install -r requirements.txt`
        3. Make sure Npcap/WinPcap is installed (Required for Scapy)
        4. Click the "Start Sniffer" button on the left
        5. Monitor your network traffic in real-time!
        
        **Detected Attacks:**
        - 🚨 **SYN Flood (DDoS)**: Excessive SYN packet transmission
        - 🔍 **Port Scanning**: Sequential connection attempts to multiple ports
        - 📊 **Packet Flooding**: Abnormally high packet traffic
        """)
else:
    # Get statistics
    stats = sniffer.get_statistics()
    recent_packets = sniffer.get_recent_packets(max_count=100)
    
    # Analyze recent packets
    for packet in recent_packets:
        if packet not in st.session_state.packets_history:
            threat = detector.analyze_packet(packet)
            st.session_state.packets_history.append(packet)
            
            if threat:
                st.session_state.threat_history.append(threat)
    
    # Overall threat level
    threat_level = detector.get_threat_level()
    threat_info = detector.THREAT_LEVELS[threat_level]
    
    # Top metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            label="📦 Total Packets",
            value=f"{stats['total_packets']:,}",
            delta=f"+{len(recent_packets)}" if recent_packets else "0"
        )
    
    with col2:
        st.metric(
            label="⚡ Packets/Second",
            value=f"{len(recent_packets) // 5}" if recent_packets else "0"
        )
    
    with col3:
        st.metric(
            label="🚨 Active Alarms",
            value=len(detector.alerts),
            delta="High" if len(detector.alerts) > 10 else "Normal",
            delta_color="inverse"
        )
    
    with col4:
        st.metric(
            label="🚫 Blacklist",
            value=len(detector.blacklist)
        )
    
    st.divider()
    
    # Threat Level Indicator
    threat_class = f"threat-{threat_level.lower()}"
    st.markdown(
        f'<div class="{threat_class}">{threat_info["emoji"]} THREAT LEVEL: {threat_level}</div>',
        unsafe_allow_html=True
    )
    
    st.divider()
    
    # Two column layout
    col_left, col_right = st.columns([2, 1])
    
    with col_left:
        # Protocol Distribution Pie Chart
        st.subheader("📊 Protocol Distribution")
        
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
                color_discrete_sequence=px.colors.sequential.RdBu
            )
            fig.update_traces(textposition='inside', textinfo='percent+label')
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No data yet...")
        
        # Live Packet Stream
        st.subheader("🔴 Live Packet Stream")
        
        if show_raw_packets and recent_packets:
            packet_df = pd.DataFrame(recent_packets[-20:])  # Last 20 packets
            st.dataframe(
                packet_df[['timestamp', 'src_ip', 'dst_ip', 'protocol', 'dst_port']],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("📦 Raw packet data hidden. Change settings on the left to view.")
    
    with col_right:
        # Recent Alarms
        st.subheader("🚨 Recent Alarms")
        
        recent_alerts = detector.get_alerts(5)
        if recent_alerts:
            for alert in recent_alerts:
                emoji = detector.THREAT_LEVELS[alert['level']]['emoji']
                
                with st.container():
                    st.markdown(f"""
                    <div style='background-color: #2b2b2b; padding: 1rem; border-radius: 0.5rem; margin-bottom: 0.5rem; border-left: 4px solid red;'>
                        <strong>{emoji} {alert['type']}</strong><br>
                        <small>🌐 IP: {alert['ip']}</small><br>
                        <small>🕐 {alert['timestamp']}</small><br>
                        <small>💬 {alert['message']}</small>
                    </div>
                    """, unsafe_allow_html=True)
        else:
            st.success("✅ No alarms yet!")
        
        # Suspicious IPs
        st.subheader("🔍 Suspicious IPs")
        
        if stats['suspicious_ips']:
            for sus_ip in stats['suspicious_ips'][:5]:
                st.warning(f"⚠️ **{sus_ip['ip']}**\n\n{sus_ip['threat']}")
        else:
            st.success("✅ No suspicious activity!")
    
    st.divider()
    
    # Blacklist Table
    st.subheader("🚫 Blacklist - Blocked IPs")
    
    if detector.blacklist:
        blacklist_df = pd.DataFrame(
            [{'IP Address': ip, 'Status': '🚫 Blocked'} for ip in detector.blacklist]
        )
        st.dataframe(blacklist_df, use_container_width=True, hide_index=True)
        
        if st.button("🗑️ Clear Blacklist"):
            detector.blacklist.clear()
            st.success("✅ Blacklist cleared!")
            st.rerun()
    else:
        st.info("No IPs in blacklist.")
    
    # Report Download
    st.divider()
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("📄 Download Security Report"):
            detector.export_report("security_report.json")
            st.success("✅ Report saved as 'security_report.json'!")
    
    with col2:
        if st.button("🧹 Clean Old Data"):
            detector.clear_old_data(hours=1)
            st.success("✅ Deleted data older than 1 hour!")

# Footer
st.divider()
st.markdown("""
<div style='text-align: center; color: #888; padding: 2rem;'>
    <p>🔒 <strong>Digital Security Camera</strong> | Scapy + Streamlit + AI</p>
    <p><small>⚠️ For educational purposes only. Do not use on unauthorized networks!</small></p>
</div>
""", unsafe_allow_html=True)

# Auto refresh
if auto_refresh and st.session_state.is_running:
    time.sleep(5)
    st.rerun()
