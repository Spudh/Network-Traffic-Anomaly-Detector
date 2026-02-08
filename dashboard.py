"""
MODÜL C: THE DASHBOARD (Yönetici Paneli)
Streamlit ile görsel bir güvenlik merkezi oluşturur.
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

# Sayfa yapılandırması
st.set_page_config(
    page_title="🔒 Dijital Güvenlik Kamerası",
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

# Session State başlangıcı
if 'sniffer' not in st.session_state:
    st.session_state.sniffer = NetworkSniffer()
    st.session_state.detector = ThreatDetector()
    st.session_state.is_running = False
    st.session_state.sniff_thread = None
    st.session_state.packets_history = []
    st.session_state.threat_history = []

sniffer = st.session_state.sniffer
detector = st.session_state.detector

# Ana başlık
st.markdown('<h1 class="main-header">🔒 DİJİTAL GÜVENLİK KAMERASI</h1>', unsafe_allow_html=True)
st.markdown("### Gerçek Zamanlı Ağ Trafiği İzleme ve Tehdit Tespit Sistemi")

# Sidebar - Kontrol Paneli
st.sidebar.title("⚙️ Kontrol Paneli")

# Başlat/Durdur butonları
if not st.session_state.is_running:
    if st.sidebar.button("🚀 Snifferi Başlat", type="primary", use_container_width=True):
        st.session_state.is_running = True
        
        # Arka planda sniffer'ı başlat
        def run_sniffer():
            sniffer.start_sniffing(interface=None, packet_count=0)
        
        st.session_state.sniff_thread = threading.Thread(target=run_sniffer, daemon=True)
        st.session_state.sniff_thread.start()
        
        st.sidebar.success("✅ Sniffer başlatıldı!")
        st.rerun()
else:
    if st.sidebar.button("⏹️ Snifferi Durdur", type="secondary", use_container_width=True):
        sniffer.stop_sniffing()
        st.session_state.is_running = False
        st.sidebar.warning("⏸️ Sniffer durduruldu.")
        st.rerun()

st.sidebar.divider()

# Ayarlar
st.sidebar.subheader("🎚️ Ayarlar")
auto_refresh = st.sidebar.checkbox("🔄 Otomatik Yenileme (5 sn)", value=True)
show_raw_packets = st.sidebar.checkbox("📦 Ham Paket Verilerini Göster", value=False)

st.sidebar.divider()

# Whitelist/Blacklist Yönetimi
st.sidebar.subheader("🛡️ IP Yönetimi")
ip_input = st.sidebar.text_input("IP Adresi:")
col1, col2 = st.sidebar.columns(2)
with col1:
    if st.button("✅ Whitelist'e Ekle", use_container_width=True):
        if ip_input:
            detector.add_to_whitelist(ip_input)
            st.sidebar.success(f"✅ {ip_input} whitelist'e eklendi")
with col2:
    if st.button("🚫 Blacklist'e Ekle", use_container_width=True):
        if ip_input:
            detector.add_to_blacklist(ip_input, "Manuel engelleme")
            st.sidebar.success(f"🚫 {ip_input} blacklist'e eklendi")

# Ana içerik bölgesi
if not st.session_state.is_running:
    # Başlama ekranı
    st.info("ℹ️ **Başlamak için soldaki 'Snifferi Başlat' butonuna tıklayın.**")
    st.warning("⚠️ **UYARI:** Bu program yönetici (Administrator) yetkisi gerektirir!")
    
    with st.expander("📖 Nasıl Kullanılır?"):
        st.markdown("""
        1. **VS Code'u Yönetici Olarak Çalıştırın** (Sağ tık → "Yönetici olarak çalıştır")
        2. Terminal'de gerekli kütüphaneleri yükleyin: `pip install -r requirements.txt`
        3. Npcap/WinPcap kurulu olduğundan emin olun (Scapy için gerekli)
        4. Soldaki "Snifferi Başlat" butonuna tıklayın
        5. Ağ trafiğinizi gerçek zamanlı izleyin!
        
        **Tespit Edilen Saldırılar:**
        - 🚨 **SYN Flood (DDoS)**: Aşırı SYN paketi gönderimi
        - 🔍 **Port Scanning**: Birden fazla porta ardışık bağlantı denemesi
        - 📊 **Packet Flooding**: Anormal yüksek paket trafiği
        """)
else:
    # İstatistikleri al
    stats = sniffer.get_statistics()
    recent_packets = sniffer.get_recent_packets(max_count=100)
    
    # Son paketleri analiz et
    for packet in recent_packets:
        if packet not in st.session_state.packets_history:
            threat = detector.analyze_packet(packet)
            st.session_state.packets_history.append(packet)
            
            if threat:
                st.session_state.threat_history.append(threat)
    
    # Genel tehdit seviyesi
    threat_level = detector.get_threat_level()
    threat_info = detector.THREAT_LEVELS[threat_level]
    
    # Üst metrikler
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric(
            label="📦 Toplam Paket",
            value=f"{stats['total_packets']:,}",
            delta=f"+{len(recent_packets)}" if recent_packets else "0"
        )
    
    with col2:
        st.metric(
            label="⚡ Paket/Saniye",
            value=f"{len(recent_packets) // 5}" if recent_packets else "0"
        )
    
    with col3:
        st.metric(
            label="🚨 Aktif Alarm",
            value=len(detector.alerts),
            delta="Yüksek" if len(detector.alerts) > 10 else "Normal",
            delta_color="inverse"
        )
    
    with col4:
        st.metric(
            label="🚫 Blacklist",
            value=len(detector.blacklist)
        )
    
    st.divider()
    
    # Tehdit Seviyesi Göstergesi
    threat_class = f"threat-{threat_level.lower()}"
    st.markdown(
        f'<div class="{threat_class}">{threat_info["emoji"]} TEHDİT SEVİYESİ: {threat_level}</div>',
        unsafe_allow_html=True
    )
    
    st.divider()
    
    # İki sütunlu layout
    col_left, col_right = st.columns([2, 1])
    
    with col_left:
        # Protokol Dağılımı Pasta Grafik
        st.subheader("📊 Protokol Dağılımı")
        
        if stats['protocol_stats']:
            protocol_df = pd.DataFrame(
                list(stats['protocol_stats'].items()),
                columns=['Protokol', 'Sayı']
            )
            
            fig = px.pie(
                protocol_df,
                values='Sayı',
                names='Protokol',
                hole=0.4,
                color_discrete_sequence=px.colors.sequential.RdBu
            )
            fig.update_traces(textposition='inside', textinfo='percent+label')
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Henüz veri yok...")
        
        # Canlı Paket Akışı
        st.subheader("🔴 Canlı Paket Akışı")
        
        if show_raw_packets and recent_packets:
            packet_df = pd.DataFrame(recent_packets[-20:])  # Son 20 paket
            st.dataframe(
                packet_df[['timestamp', 'src_ip', 'dst_ip', 'protocol', 'dst_port']],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("📦 Ham paket verileri gizli. Görmek için soldaki ayarları değiştirin.")
    
    with col_right:
        # Son Alarmlar
        st.subheader("🚨 Son Alarmlar")
        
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
            st.success("✅ Henüz alarm yok!")
        
        # Şüpheli IP'ler
        st.subheader("🔍 Şüpheli IP'ler")
        
        if stats['suspicious_ips']:
            for sus_ip in stats['suspicious_ips'][:5]:
                st.warning(f"⚠️ **{sus_ip['ip']}**\n\n{sus_ip['threat']}")
        else:
            st.success("✅ Şüpheli aktivite yok!")
    
    st.divider()
    
    # Blacklist Tablosu
    st.subheader("🚫 Blacklist - Engellenen IP'ler")
    
    if detector.blacklist:
        blacklist_df = pd.DataFrame(
            [{'IP Adresi': ip, 'Durum': '🚫 Engellendi'} for ip in detector.blacklist]
        )
        st.dataframe(blacklist_df, use_container_width=True, hide_index=True)
        
        if st.button("🗑️ Blacklist'i Temizle"):
            detector.blacklist.clear()
            st.success("✅ Blacklist temizlendi!")
            st.rerun()
    else:
        st.info("Blacklist'te IP yok.")
    
    # Rapor İndirme
    st.divider()
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("📄 Güvenlik Raporu İndir"):
            detector.export_report("security_report.json")
            st.success("✅ Rapor 'security_report.json' olarak kaydedildi!")
    
    with col2:
        if st.button("🧹 Eski Verileri Temizle"):
            detector.clear_old_data(hours=1)
            st.success("✅ 1 saatten eski veriler temizlendi!")

# Footer
st.divider()
st.markdown("""
<div style='text-align: center; color: #888; padding: 2rem;'>
    <p>🔒 <strong>Dijital Güvenlik Kamerası</strong> | Scapy + Streamlit + AI</p>
    <p><small>⚠️ Sadece eğitim amaçlıdır. Yetkisiz ağlarda kullanmayın!</small></p>
</div>
""", unsafe_allow_html=True)

# Otomatik yenileme
if auto_refresh and st.session_state.is_running:
    time.sleep(5)
    st.rerun()
