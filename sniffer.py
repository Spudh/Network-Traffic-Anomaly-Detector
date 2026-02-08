"""
MODÜL A: THE SNIFFER (Veri Toplayıcı Ajan)
Bu modül ağ kartından geçen tüm paketleri yakalar ve analiz için hazırlar.
"""

from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
from collections import defaultdict
import threading
import queue

class NetworkSniffer:
    """
    Ağ trafiğini dinleyen ve paketleri analiz eden sınıf.
    """
    
    def __init__(self):
        self.packet_queue = queue.Queue()
        self.packet_count = 0
        self.protocol_stats = defaultdict(int)
        self.ip_connections = defaultdict(lambda: defaultdict(set))  # {ip: {ports: set()}}
        self.syn_packets = defaultdict(int)  # SYN paket sayacı
        self.ack_packets = defaultdict(int)  # ACK paket sayacı
        self.is_running = False
        self.lock = threading.Lock()
        
    def packet_handler(self, packet):
        """
        Her yakalanan paketi işler.
        
        Toplanan Bilgiler:
        - Zaman damgası
        - Kaynak IP
        - Hedef IP
        - Protokol (TCP/UDP/ICMP)
        - Port numaraları
        - TCP Bayrakları (SYN, ACK, FIN, RST)
        """
        try:
            if IP in packet:
                timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                protocol = packet[IP].proto
                
                packet_info = {
                    'timestamp': timestamp,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': 'Unknown',
                    'src_port': None,
                    'dst_port': None,
                    'flags': None,
                    'length': len(packet)
                }
                
                # TCP Protokolü
                if TCP in packet:
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    packet_info['flags'] = packet[TCP].flags
                    
                    # SYN ve ACK sayaçlarını güncelle (DDoS tespiti için)
                    with self.lock:
                        if packet[TCP].flags & 0x02:  # SYN flag
                            self.syn_packets[src_ip] += 1
                        if packet[TCP].flags & 0x10:  # ACK flag
                            self.ack_packets[dst_ip] += 1
                        
                        # Port Scanning tespiti için veriyi topla
                        self.ip_connections[src_ip]['ports'].add(packet[TCP].dport)
                        self.ip_connections[src_ip]['last_seen'] = datetime.now()
                
                # UDP Protokolü
                elif UDP in packet:
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                
                # İstatistikleri güncelle
                with self.lock:
                    self.packet_count += 1
                    self.protocol_stats[packet_info['protocol']] += 1
                
                # Paketi kuyruğa ekle (Dashboard için)
                self.packet_queue.put(packet_info)
                
        except Exception as e:
            print(f"⚠️ Paket işleme hatası: {e}")
    
    def start_sniffing(self, interface=None, packet_count=0):
        """
        Ağ dinlemeyi başlatır.
        
        Args:
            interface: Dinlenecek ağ arayüzü (None = tüm arayüzler)
            packet_count: Kaç paket yakalanacak (0 = sınırsız)
        """
        self.is_running = True
        print(f"🎯 Sniffer başlatıldı...")
        print(f"📡 Interface: {interface if interface else 'Tüm Arayüzler'}")
        print(f"⚡ Paketler dinleniyor...\n")
        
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
            print("❌ HATA: Bu işlem yönetici (Administrator) yetkisi gerektiriyor!")
            print("💡 Çözüm: VS Code'u 'Yönetici olarak çalıştır' ile açın.")
        except Exception as e:
            print(f"❌ Sniffer hatası: {e}")
    
    def stop_sniffing(self):
        """Ağ dinlemeyi durdurur."""
        self.is_running = False
        print("\n🛑 Sniffer durduruldu.")
    
    def get_statistics(self):
        """
        Toplanan istatistikleri döndürür.
        
        Returns:
            dict: Paket sayısı, protokol dağılımı, şüpheli IP'ler
        """
        with self.lock:
            # Port scanning şüphelilerini tespit et
            suspicious_ips = []
            current_time = datetime.now()
            
            for ip, data in self.ip_connections.items():
                port_count = len(data['ports'])
                time_diff = (current_time - data['last_seen']).total_seconds()
                
                # 1 dakika içinde 20'den fazla farklı porta bağlantı
                if port_count > 20 and time_diff < 60:
                    suspicious_ips.append({
                        'ip': ip,
                        'port_count': port_count,
                        'threat': 'Port Scanning'
                    })
            
            # SYN Flood şüphelilerini tespit et
            for ip, syn_count in self.syn_packets.items():
                ack_count = self.ack_packets.get(ip, 0)
                
                # 100'den fazla SYN ama 5'ten az ACK
                if syn_count > 100 and ack_count < 5:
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
                'ack_packets': dict(self.ack_packets)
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


# Test için ana fonksiyon
if __name__ == "__main__":
    import time
    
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
            
            print(f"\n📊 İstatistikler (t={i+1}s):")
            print(f"   Toplam Paket: {stats['total_packets']}")
            print(f"   Protokoller: {stats['protocol_stats']}")
            
            if stats['suspicious_ips']:
                print(f"\n⚠️ ŞÜPHELİ AKTİVİTE TESPİT EDİLDİ!")
                for threat in stats['suspicious_ips']:
                    print(f"   🚨 {threat}")
    
    except KeyboardInterrupt:
        print("\n\n⏹️ Kullanıcı tarafından durduruldu.")
    
    finally:
        sniffer.stop_sniffing()
        print("\n✅ Program sonlandı.")
