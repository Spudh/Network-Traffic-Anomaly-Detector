"""
MODÜL A: THE SNIFFER (Veri Toplayıcı Ajan)
Bu modül ağ kartından geçen tüm paketleri yakalar ve analiz için hazırlar.

Features:
- Real-time packet capture via Scapy
- Protocol detection (TCP/UDP/ICMP/DNS)
- TCP flag analysis (SYN, ACK, FIN, RST)
- Bandwidth tracking (bytes in/out)
- PCAP export support
- Thread-safe statistics
"""

from scapy.all import sniff, IP, TCP, UDP, DNS, wrpcap
from datetime import datetime
from collections import defaultdict, deque
import threading
import queue
import os
import logging

from config_manager import Config, setup_logging

# Setup logging
logger = logging.getLogger('security_camera.sniffer')


class NetworkSniffer:
    """
    Ağ trafiğini dinleyen ve paketleri analiz eden sınıf.
    
    Features:
        - Real-time packet capture
        - Protocol & flag analysis
        - Bandwidth monitoring
        - Traffic rate tracking
        - PCAP file export
    """
    
    def __init__(self, config: Config = None):
        self.config = config or Config()
        
        self.packet_queue = queue.Queue()
        self.packet_count = 0
        self.protocol_stats = defaultdict(int)
        
        # FIX: ip_connections artık düzgün bir dict yapısı kullanıyor
        self.ip_connections = defaultdict(lambda: {
            'ports': set(),
            'last_seen': None
        })
        
        self.syn_packets = defaultdict(int)
        self.ack_packets = defaultdict(int)
        self.is_running = False
        self.lock = threading.Lock()
        
        # Bandwidth tracking (NEW)
        self.bytes_sent = 0
        self.bytes_received = 0
        self.bandwidth_history = deque(maxlen=300)  # Son 5 dk (saniye bazlı)
        self._last_bandwidth_check = datetime.now()
        self._last_bytes = 0
        
        # Traffic rate tracking (NEW - for time series chart)
        self.traffic_history = deque(maxlen=self.config.get('dashboard', 'traffic_chart_window', default=300))
        self._rate_counter = 0
        self._rate_last_time = datetime.now()
        
        # Top Talkers tracking (NEW)
        self.ip_packet_counts = defaultdict(int)  # {ip: packet_count}
        self.ip_byte_counts = defaultdict(int)     # {ip: total_bytes}
        
        # PCAP export (NEW)
        self._pcap_packets = []
        self._pcap_lock = threading.Lock()
        self._pcap_enabled = self.config.get('pcap', 'enabled', default=True)
        self._pcap_dir = self.config.get('pcap', 'output_dir', default='captures/')
        self._pcap_max_size = self.config.get('pcap', 'max_file_size_mb', default=50) * 1024 * 1024
        
        if self._pcap_enabled:
            os.makedirs(self._pcap_dir, exist_ok=True)
        
    def packet_handler(self, packet):
        """
        Her yakalanan paketi işler.
        
        Toplanan Bilgiler:
        - Zaman damgası
        - Kaynak IP
        - Hedef IP
        - Protokol (TCP/UDP/ICMP/DNS)
        - Port numaraları
        - TCP Bayrakları (SYN, ACK, FIN, RST)
        - Paket boyutu (bytes)
        """
        try:
            if IP in packet:
                timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                packet_len = len(packet)
                
                packet_info = {
                    'timestamp': timestamp,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': 'Unknown',
                    'src_port': None,
                    'dst_port': None,
                    'flags': None,
                    'dns_is_response': False,
                    'length': packet_len
                }
                
                # TCP Protokolü
                if TCP in packet:
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    packet_info['flags'] = packet[TCP].flags
                    
                    with self.lock:
                        # SYN ve ACK sayaçlarını güncelle (DDoS tespiti için)
                        if packet[TCP].flags & 0x02:  # SYN flag
                            self.syn_packets[src_ip] += 1
                        if packet[TCP].flags & 0x10:  # ACK flag
                            self.ack_packets[dst_ip] += 1
                        
                        # Port Scanning tespiti için veriyi topla
                        conn = self.ip_connections[src_ip]
                        conn['ports'].add(packet[TCP].dport)
                        conn['last_seen'] = datetime.now()
                
                # UDP Protokolü
                elif UDP in packet:
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    
                    # DNS detection
                    if DNS in packet:
                        packet_info['protocol'] = 'DNS'
                        packet_info['dns_is_response'] = bool(packet[DNS].qr)
                
                # İstatistikleri güncelle
                with self.lock:
                    self.packet_count += 1
                    self.protocol_stats[packet_info['protocol']] += 1
                    
                    # Bandwidth tracking
                    self.bytes_received += packet_len
                    
                    # Top Talkers
                    self.ip_packet_counts[src_ip] += 1
                    self.ip_byte_counts[src_ip] += packet_len
                    
                    # Traffic rate tracking (per-second)
                    self._rate_counter += 1
                    now = datetime.now()
                    elapsed = (now - self._rate_last_time).total_seconds()
                    if elapsed >= 1.0:
                        self.traffic_history.append({
                            'time': now.strftime("%H:%M:%S"),
                            'packets_per_sec': self._rate_counter / elapsed,
                            'timestamp': now
                        })
                        self._rate_counter = 0
                        self._rate_last_time = now
                
                # Paketi kuyruğa ekle (Dashboard için)
                self.packet_queue.put(packet_info)
                
                # PCAP export - raw paketleri sakla
                if self._pcap_enabled:
                    with self._pcap_lock:
                        self._pcap_packets.append(packet)
                
        except Exception as e:
            logger.error(f"Paket işleme hatası: {e}")
    
    def start_sniffing(self, interface=None, packet_count=0):
        """
        Ağ dinlemeyi başlatır.
        
        Args:
            interface: Dinlenecek ağ arayüzü (None = tüm arayüzler)
            packet_count: Kaç paket yakalanacak (0 = sınırsız)
        """
        self.is_running = True
        logger.info(f"Sniffer başlatıldı | Interface: {interface or 'Tüm Arayüzler'}")
        
        try:
            # Scapy ile paket yakalama (Layer 3 modu - daha uyumlu)
            from scapy.all import conf
            conf.use_pcap = True  # Npcap kullan
            
            sniff(
                iface=interface,
                prn=self.packet_handler,
                store=False,
                count=packet_count,
                stop_filter=lambda x: not self.is_running
            )
        except PermissionError:
            logger.critical("Bu işlem yönetici (Administrator) yetkisi gerektiriyor!")
            logger.info("Çözüm: VS Code'u 'Yönetici olarak çalıştır' ile açın.")
        except Exception as e:
            logger.error(f"Sniffer hatası: {e}")
    
    def stop_sniffing(self):
        """Ağ dinlemeyi durdurur."""
        self.is_running = False
        logger.info("Sniffer durduruldu.")
    
    def get_statistics(self):
        """
        Toplanan istatistikleri döndürür.
        
        Returns:
            dict: Paket sayısı, protokol dağılımı, şüpheli IP'ler, bandwidth bilgisi
        """
        with self.lock:
            # Port scanning şüphelilerini tespit et
            suspicious_ips = []
            current_time = datetime.now()
            
            for ip, data in self.ip_connections.items():
                port_count = len(data['ports'])
                
                # FIX: last_seen None kontrolü eklendi
                if data['last_seen'] is None:
                    continue
                    
                time_diff = (current_time - data['last_seen']).total_seconds()
                
                # 1 dakika içinde 20'den fazla farklı porta bağlantı
                threshold_ports = self.config.get('thresholds', 'port_scan_port_count', default=20)
                threshold_time = self.config.get('thresholds', 'port_scan_time_window', default=60)
                
                if port_count > threshold_ports and time_diff < threshold_time:
                    suspicious_ips.append({
                        'ip': ip,
                        'port_count': port_count,
                        'threat': 'Port Scanning'
                    })
            
            # SYN Flood şüphelilerini tespit et
            threshold_syn = self.config.get('thresholds', 'syn_flood_syn_count', default=100)
            
            for ip, syn_count in self.syn_packets.items():
                ack_count = self.ack_packets.get(ip, 0)
                
                if syn_count > threshold_syn and ack_count < 5:
                    suspicious_ips.append({
                        'ip': ip,
                        'syn_count': syn_count,
                        'ack_count': ack_count,
                        'threat': 'SYN Flood (DDoS)'
                    })
            
            return {
                'total_packets': self.packet_count,
                'protocol_stats': dict(self.protocol_stats),
                'suspicious_ips': suspicious_ips,
                'syn_packets': dict(self.syn_packets),
                'ack_packets': dict(self.ack_packets),
                'bytes_received': self.bytes_received,
                'bytes_sent': self.bytes_sent,
            }
    
    def get_recent_packets(self, max_count=50):
        """
        Son yakalanan paketleri döndürür.
        
        Args:
            max_count: Maksimum paket sayısı
            
        Returns:
            list: Paket bilgileri listesi
        """
        packets = []
        try:
            while not self.packet_queue.empty() and len(packets) < max_count:
                packets.append(self.packet_queue.get_nowait())
        except queue.Empty:
            pass
        
        return packets
    
    def get_traffic_history(self):
        """
        Traffic rate history (packets/sec over time).
        
        Returns:
            list: List of {time, packets_per_sec} dicts
        """
        with self.lock:
            return list(self.traffic_history)
    
    def get_top_talkers(self, count=10):
        """
        En çok paket gönderen IP'leri döndürür.
        
        Args:
            count: Kaç IP döndürülecek
            
        Returns:
            list: [{ip, packets, bytes}, ...] sıralı liste
        """
        with self.lock:
            sorted_ips = sorted(
                self.ip_packet_counts.items(),
                key=lambda x: x[1],
                reverse=True
            )[:count]
            
            return [
                {
                    'ip': ip,
                    'packets': pkt_count,
                    'bytes': self.ip_byte_counts.get(ip, 0),
                    'bytes_formatted': self._format_bytes(self.ip_byte_counts.get(ip, 0))
                }
                for ip, pkt_count in sorted_ips
            ]
    
    def export_pcap(self, filename=None):
        """
        Yakalanan paketleri PCAP dosyasına kaydeder.
        
        Args:
            filename: Dosya adı (None = otomatik oluşturulur)
            
        Returns:
            str: Kaydedilen dosyanın yolu, veya None
        """
        if not self._pcap_enabled:
            logger.warning("PCAP export devre dışı.")
            return None
        
        with self._pcap_lock:
            if not self._pcap_packets:
                logger.info("Kaydedilecek paket yok.")
                return None
            
            if filename is None:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = os.path.join(self._pcap_dir, f"capture_{timestamp}.pcap")
            
            try:
                wrpcap(filename, self._pcap_packets)
                packet_count = len(self._pcap_packets)
                self._pcap_packets.clear()
                logger.info(f"PCAP kaydedildi: {filename} ({packet_count} paket)")
                return filename
            except Exception as e:
                logger.error(f"PCAP kaydetme hatası: {e}")
                return None
    
    @staticmethod
    def _format_bytes(bytes_val):
        """Byte değerini okunabilir formata çevirir."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if bytes_val < 1024:
                return f"{bytes_val:.1f} {unit}"
            bytes_val /= 1024
        return f"{bytes_val:.1f} TB"
    
    def get_bandwidth_info(self):
        """
        Bandwidth istatistiklerini döndürür.
        
        Returns:
            dict: Total bytes, formatted values
        """
        with self.lock:
            return {
                'total_bytes': self.bytes_received + self.bytes_sent,
                'bytes_received': self.bytes_received,
                'bytes_sent': self.bytes_sent,
                'total_formatted': self._format_bytes(self.bytes_received + self.bytes_sent),
                'received_formatted': self._format_bytes(self.bytes_received),
                'sent_formatted': self._format_bytes(self.bytes_sent),
            }


# Test için ana fonksiyon
if __name__ == "__main__":
    import time
    
    # Setup logging
    setup_logging()
    
    print("=" * 60)
    print("🔒 DİJİTAL GÜVENLİK KAMERASI - SNIFFER MODÜLÜ")
    print("=" * 60)
    
    sniffer = NetworkSniffer()
    
    # Arka planda dinlemeyi başlat
    sniff_thread = threading.Thread(
        target=sniffer.start_sniffing,
        args=(None, 0),  # Tüm arayüzler, sınırsız
        daemon=True
    )
    sniff_thread.start()
    
    try:
        # 30 saniye boyunca istatistikleri göster
        for i in range(30):
            time.sleep(1)
            stats = sniffer.get_statistics()
            bandwidth = sniffer.get_bandwidth_info()
            
            print(f"\n📊 İstatistikler (t={i+1}s):")
            print(f"   Toplam Paket: {stats['total_packets']}")
            print(f"   Protokoller: {stats['protocol_stats']}")
            print(f"   Bandwidth: {bandwidth['total_formatted']}")
            
            # Top Talkers
            top = sniffer.get_top_talkers(5)
            if top:
                print(f"   🏆 Top Talkers:")
                for t in top:
                    print(f"      {t['ip']}: {t['packets']} pkt ({t['bytes_formatted']})")
            
            if stats['suspicious_ips']:
                print(f"\n⚠️ ŞÜPHELİ AKTİVİTE TESPİT EDİLDİ!")
                for threat in stats['suspicious_ips']:
                    print(f"   🚨 {threat}")
    
    except KeyboardInterrupt:
        print("\n\n⏹️ Kullanıcı tarafından durduruldu.")
    
    finally:
        # PCAP export
        pcap_file = sniffer.export_pcap()
        if pcap_file:
            print(f"📁 PCAP dosyası: {pcap_file}")
        
        sniffer.stop_sniffing()
        print("\n✅ Program sonlandı.")
