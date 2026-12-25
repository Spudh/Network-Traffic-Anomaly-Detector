"""
MODÜL B: THE BRAIN (Anormallik Tespit Motoru)
Bu modül, sniffer'dan gelen verileri analiz ederek siber saldırıları tespit eder.

Detection Capabilities:
- SYN Flood (DDoS) detection
- Port Scanning detection
- Packet Flooding detection
- DNS Amplification detection (NEW)
- UDP Flood detection (NEW)
- Automatic IP blacklist/whitelist management
- GeoIP location mapping
"""

from datetime import datetime, timedelta
from collections import defaultdict
import ipaddress
import json
import threading
import requests
import time
import logging

from config_manager import Config, setup_logging

# Setup logging
logger = logging.getLogger('security_camera.detector')


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class ThreatDetector:
    """
    Ağ trafiğinde anormallikleri ve saldırıları tespit eden zeki motor.
    """
    
    # Tehdit Seviyeleri
    THREAT_LEVELS = {
        'SAFE': {'level': 0, 'color': 'green', 'emoji': '✅'},
        'SUSPICIOUS': {'level': 1, 'color': 'yellow', 'emoji': '⚠️'},
        'DANGER': {'level': 2, 'color': 'orange', 'emoji': '🔥'},
        'CRITICAL': {'level': 3, 'color': 'red', 'emoji': '🚨'}
    }
    
    def __init__(self, config: Config = None):
        self.config = config or Config()
        
        self.alerts = []
        self.blacklist = set()  # Engellenecek IP'ler
        self.whitelist = set(['127.0.0.1', '::1'])  # Güvenli IP'ler (localhost)
        
        # GeoIP cache - IP konum bilgileri
        self.ip_locations = {}
        self.location_lock = threading.Lock()
        self.geoip_query_lock = threading.Lock()
        self.last_geoip_query = 0  # Rate limiting için
        
        # Zaman bazlı takip için
        self.ip_activity = defaultdict(lambda: {
            'syn_count': 0,
            'ack_count': 0,
            'ports_accessed': set(),
            'first_seen': None,
            'last_seen': None,
            'packet_count': 0,
            'udp_count': 0,
            'dns_response_count': 0,
        })
        
        # Config'den eşik değerlerini al
        self.thresholds = {
            'syn_flood_syn_count': self.config.get('thresholds', 'syn_flood_syn_count', default=100),
            'syn_flood_ack_ratio': self.config.get('thresholds', 'syn_flood_ack_ratio', default=0.05),
            'port_scan_port_count': self.config.get('thresholds', 'port_scan_port_count', default=20),
            'port_scan_time_window': self.config.get('thresholds', 'port_scan_time_window', default=60),
            'packet_flood_count': self.config.get('thresholds', 'packet_flood_count', default=500),
            'packet_flood_time': self.config.get('thresholds', 'packet_flood_time', default=1),
            'dns_amplification_threshold': self.config.get('thresholds', 'dns_amplification_threshold', default=50),
            'dns_amplification_time': self.config.get('thresholds', 'dns_amplification_time', default=10),
            'udp_flood_count': self.config.get('thresholds', 'udp_flood_count', default=300),
            'udp_flood_time': self.config.get('thresholds', 'udp_flood_time', default=5),
        }
        
        # Max alerts from config
        self._max_alerts = self.config.get('dashboard', 'max_alerts', default=100)
    
    def update_thresholds(self, sensitivity: int):
        """
        Dashboard slider'ından gelen sensitivity değerine göre eşik değerlerini günceller.
        
        Args:
            sensitivity: 1-10 arası hassasiyet değeri (10 = en hassas)
        """
        # Sensitivity arttıkça threshold'lar düşer (daha hassas tespit)
        multiplier = 1.0 + (5 - sensitivity) * 0.15  # sensitivity=5 → 1.0x, sensitivity=10 → 0.25x
        multiplier = max(0.25, min(2.0, multiplier))
        
        base = self.config.thresholds
        self.thresholds['syn_flood_syn_count'] = int(base.get('syn_flood_syn_count', 100) * multiplier)
        self.thresholds['port_scan_port_count'] = int(base.get('port_scan_port_count', 20) * multiplier)
        self.thresholds['packet_flood_count'] = int(base.get('packet_flood_count', 500) * multiplier)
        self.thresholds['udp_flood_count'] = int(base.get('udp_flood_count', 300) * multiplier)
        self.thresholds['dns_amplification_threshold'] = int(base.get('dns_amplification_threshold', 50) * multiplier)
        
        logger.info(f"Threshold'lar güncellendi | Sensitivity: {sensitivity} | Multiplier: {multiplier:.2f}")
    
    def analyze_packet(self, packet_info):
        """
        Her paketi analiz eder ve şüpheli aktiviteleri tespit eder.
        
        Args:
            packet_info: Sniffer'dan gelen paket bilgileri
            
        Returns:
            dict: Tespit edilen tehdit bilgileri (varsa)
        """
        src_ip = packet_info['src_ip']
        
        # Whitelist kontrolü
        if src_ip in self.whitelist:
            return None
        
        # Blacklist kontrolü
        if src_ip in self.blacklist:
            return {
                'type': 'BLOCKED',
                'ip': src_ip,
                'reason': 'IP blacklist içinde',
                'level': 'CRITICAL'
            }
        
        # IP aktivitesini güncelle
        activity = self.ip_activity[src_ip]
        current_time = datetime.now()
        
        if activity['first_seen'] is None:
            activity['first_seen'] = current_time
            # Yeni IP tespit edildi - arka planda konum sorgula
            if self.config.get('geoip', 'enabled', default=True):
                threading.Thread(target=self.get_ip_location, args=(src_ip,), daemon=True).start()
        
        activity['last_seen'] = current_time
        activity['packet_count'] += 1
        
        # TCP bayraklarını analiz et
        if packet_info['protocol'] == 'TCP' and packet_info['flags']:
            flags = packet_info['flags']
            
            # SYN flag kontrolü
            if flags & 0x02:  # SYN
                activity['syn_count'] += 1
            
            # ACK flag kontrolü
            if flags & 0x10:  # ACK
                activity['ack_count'] += 1
            
            # Port bilgisini kaydet
            if packet_info['dst_port']:
                activity['ports_accessed'].add(packet_info['dst_port'])
        
        # UDP tracking
        if packet_info['protocol'] in ('UDP', 'DNS'):
            activity['udp_count'] += 1
        
        # DNS response tracking
        if packet_info['protocol'] == 'DNS' and packet_info.get('dns_is_response', False):
            activity['dns_response_count'] += 1
        
        # Tehdit analizi yap
        threats = []
        
        # ============================================
        # SENARYO 1: SYN FLOOD (DDoS) TESPİTİ
        # ============================================
        threat = self._detect_syn_flood(src_ip, activity)
        if threat:
            threats.append(threat)
        
        # ============================================
        # SENARYO 2: PORT SCANNING TESPİTİ
        # ============================================
        threat = self._detect_port_scan(src_ip, activity, current_time)
        if threat:
            threats.append(threat)
        
        # ============================================
        # SENARYO 3: PACKET FLOODING TESPİTİ
        # ============================================
        threat = self._detect_packet_flood(src_ip, activity, current_time)
        if threat:
            threats.append(threat)
        
        # ============================================
        # SENARYO 4: DNS AMPLIFICATION TESPİTİ (NEW)
        # ============================================
        threat = self._detect_dns_amplification(src_ip, activity, current_time)
        if threat:
            threats.append(threat)
        
        # ============================================
        # SENARYO 5: UDP FLOOD TESPİTİ (NEW)
        # ============================================
        threat = self._detect_udp_flood(src_ip, activity, current_time)
        if threat:
            threats.append(threat)
        
        # En yüksek seviyedeki tehdidi döndür
        if threats:
            max_threat = max(threats, key=lambda x: self.THREAT_LEVELS[x['level']]['level'])
            self._add_alert(max_threat)
            
            # Critical tehditleri otomatik blacklist'e ekle
            if max_threat['level'] == 'CRITICAL':
                self.add_to_blacklist(src_ip, max_threat['type'])
            
            return max_threat
        
        return None
    
    def _detect_syn_flood(self, ip, activity):
        """
        SYN Flood saldırısını tespit eder.
        
        Mantık: Eğer bir IP adresi çok fazla SYN paketi gönderiyorsa
        ama ACK almıyorsa, DDoS saldırısı olabilir.
        """
        syn_count = activity['syn_count']
        ack_count = activity['ack_count']
        
        if syn_count > self.thresholds['syn_flood_syn_count']:
            ack_ratio = ack_count / syn_count if syn_count > 0 else 0
            
            if ack_ratio < self.thresholds['syn_flood_ack_ratio']:
                logger.warning(f"SYN Flood tespit edildi: {ip} | SYN: {syn_count} | ACK: {ack_count}")
                return {
                    'type': 'SYN_FLOOD',
                    'ip': ip,
                    'level': 'CRITICAL',
                    'details': {
                        'syn_count': syn_count,
                        'ack_count': ack_count,
                        'ratio': round(ack_ratio * 100, 2)
                    },
                    'message': f'⚠️ DDoS Saldırısı! {ip} adresi {syn_count} SYN paketi gönderdi, sadece {ack_count} ACK aldı.'
                }
        
        return None
    
    def _detect_port_scan(self, ip, activity, current_time):
        """
        Port Scanning saldırısını tespit eder.
        
        Mantık: Bir IP adresi kısa sürede çok sayıda farklı porta
        bağlanmaya çalışıyorsa, açık port arıyor olabilir.
        """
        port_count = len(activity['ports_accessed'])
        time_window = (current_time - activity['first_seen']).total_seconds()
        
        if port_count > self.thresholds['port_scan_port_count']:
            if time_window < self.thresholds['port_scan_time_window']:
                logger.warning(f"Port Scan tespit edildi: {ip} | {port_count} port | {time_window:.0f}s")
                return {
                    'type': 'PORT_SCAN',
                    'ip': ip,
                    'level': 'DANGER',
                    'details': {
                        'port_count': port_count,
                        'time_window': round(time_window, 2),
                        'ports': list(activity['ports_accessed'])[:10]  # İlk 10 port
                    },
                    'message': f'🔍 Port Tarama Tespiti! {ip} adresi {time_window:.0f} saniye içinde {port_count} farklı porta erişmeye çalıştı.'
                }
        
        return None
    
    def _detect_packet_flood(self, ip, activity, current_time):
        """
        Paket bombardımanını tespit eder.
        
        Mantık: Çok kısa sürede aşırı fazla paket gönderimi.
        """
        time_diff = (current_time - activity['first_seen']).total_seconds()
        
        if time_diff < self.thresholds['packet_flood_time']:
            if activity['packet_count'] > self.thresholds['packet_flood_count']:
                logger.warning(f"Packet Flood tespit edildi: {ip} | {activity['packet_count']} pkt | {time_diff:.2f}s")
                return {
                    'type': 'PACKET_FLOOD',
                    'ip': ip,
                    'level': 'SUSPICIOUS',
                    'details': {
                        'packet_count': activity['packet_count'],
                        'time_window': round(time_diff, 2)
                    },
                    'message': f'📊 Yüksek Trafik! {ip} adresi {time_diff:.2f} saniyede {activity["packet_count"]} paket gönderdi.'
                }
        
        return None
    
    def _detect_dns_amplification(self, ip, activity, current_time):
        """
        DNS Amplification saldırısını tespit eder. (NEW)
        
        Mantık: Kısa sürede çok fazla DNS yanıt paketi alınması.
        Bu, saldırganın sahte kaynak IP ile büyük DNS sorguları
        yaparak hedefi DNS yanıtlarıyla boğması anlamına gelir.
        """
        dns_count = activity['dns_response_count']
        time_diff = (current_time - activity['first_seen']).total_seconds()
        
        if time_diff < self.thresholds['dns_amplification_time']:
            if dns_count > self.thresholds['dns_amplification_threshold']:
                logger.warning(f"DNS Amplification tespit edildi: {ip} | {dns_count} DNS pkt | {time_diff:.2f}s")
                return {
                    'type': 'DNS_AMPLIFICATION',
                    'ip': ip,
                    'level': 'DANGER',
                    'details': {
                        'dns_count': dns_count,
                        'time_window': round(time_diff, 2)
                    },
                    'message': f'🌐 DNS Amplification! {ip} adresinden {time_diff:.0f} saniyede {dns_count} DNS yanıtı alındı.'
                }
        
        return None
    
    def _detect_udp_flood(self, ip, activity, current_time):
        """
        UDP Flood saldırısını tespit eder. (NEW)
        
        Mantık: Kısa sürede aşırı miktarda UDP paketi gönderimi.
        """
        udp_count = activity['udp_count']
        time_diff = (current_time - activity['first_seen']).total_seconds()
        
        if time_diff < self.thresholds['udp_flood_time']:
            if udp_count > self.thresholds['udp_flood_count']:
                logger.warning(f"UDP Flood tespit edildi: {ip} | {udp_count} UDP pkt | {time_diff:.2f}s")
                return {
                    'type': 'UDP_FLOOD',
                    'ip': ip,
                    'level': 'DANGER',
                    'details': {
                        'udp_count': udp_count,
                        'time_window': round(time_diff, 2)
                    },
                    'message': f'📡 UDP Flood! {ip} adresi {time_diff:.0f} saniyede {udp_count} UDP paketi gönderdi.'
                }
        
        return None
    
    def _add_alert(self, threat):
        """Alarm listesine yeni tehdit ekler."""
        alert = {
            **threat,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        self.alerts.append(alert)
        
        # Max alert sayısını config'den al
        if len(self.alerts) > self._max_alerts:
            self.alerts = self.alerts[-self._max_alerts:]
    
    def add_to_blacklist(self, ip, reason="Manual block"):
        """IP adresini blacklist'e ekler."""
        self.blacklist.add(ip)
        logger.warning(f"Blacklist'e eklendi: {ip} | Sebep: {reason}")
    
    def remove_from_blacklist(self, ip):
        """IP adresini blacklist'ten çıkarır."""
        if ip in self.blacklist:
            self.blacklist.remove(ip)
            logger.info(f"Blacklist'ten çıkarıldı: {ip}")
    
    def add_to_whitelist(self, ip):
        """IP adresini whitelist'e ekler."""
        self.whitelist.add(ip)
        logger.info(f"Whitelist'e eklendi: {ip}")
    
    def get_ip_location(self, ip):
        """
        IP adresinin coğrafi konumunu bulur (GeoIP).
        
        Args:
            ip: IP adresi
            
        Returns:
            dict: Konum bilgileri {'ip', 'city', 'country', 'latitude', 'longitude'}
        """
        if not is_public_ip(ip):
            return None
        
        # Cache kontrolü
        with self.location_lock:
            if ip in self.ip_locations:
                return self.ip_locations[ip]
        
        # Reserve each request start atomically so concurrent packet threads honor the limit.
        rate_limit = self.config.get('geoip', 'rate_limit_seconds', default=1.5)
        with self.geoip_query_lock:
            time_since_last = time.time() - self.last_geoip_query
            if time_since_last < rate_limit:
                time.sleep(rate_limit - time_since_last)
            self.last_geoip_query = time.time()

        logger.debug(f"GeoIP sorgulanıyor: {ip}")
        
        # Servis 1: ip-api.com (En güvenilir, ücretsiz, limit: 45/dakika)
        try:
            response = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    location = {
                        'ip': ip,
                        'city': data.get('city', 'Unknown'),
                        'region': data.get('regionName', 'Unknown'),
                        'country': data.get('country', 'Unknown'),
                        'latitude': float(data.get('lat', 0.0)),
                        'longitude': float(data.get('lon', 0.0))
                    }
                    
                    if location['latitude'] != 0.0 and location['longitude'] != 0.0:
                        with self.location_lock:
                            self.ip_locations[ip] = location
                        logger.info(f"GeoIP bulundu: {ip} → {location['city']}, {location['country']}")
                        return location
        except Exception as e:
            logger.debug(f"ip-api.com hatası ({ip}): {str(e)[:80]}")
        
        # Servis 2: ipapi.co (Fallback)
        try:
            response = requests.get(f'https://ipapi.co/{ip}/json/', timeout=5)
            if response.status_code == 200:
                data = response.json()
                if 'error' not in data:
                    location = {
                        'ip': ip,
                        'city': data.get('city', 'Unknown'),
                        'region': data.get('region', 'Unknown'),
                        'country': data.get('country_name', 'Unknown'),
                        'latitude': float(data.get('latitude', 0.0)),
                        'longitude': float(data.get('longitude', 0.0))
                    }
                    
                    if location['latitude'] != 0.0 and location['longitude'] != 0.0:
                        with self.location_lock:
                            self.ip_locations[ip] = location
                        logger.info(f"GeoIP bulundu: {ip} → {location['city']}, {location['country']}")
                        return location
        except Exception as e:
            logger.debug(f"ipapi.co hatası ({ip}): {str(e)[:80]}")
        
        logger.debug(f"GeoIP bulunamadı: {ip}")
        return None
    
    def get_all_ip_locations(self):
        """Tüm IP konumlarını döndürür."""
        with self.location_lock:
            return list(self.ip_locations.values())
    
    def get_threat_level(self):
        """
        Genel tehdit seviyesini hesaplar.
        
        Returns:
            str: 'SAFE', 'SUSPICIOUS', 'DANGER', 'CRITICAL'
        """
        recent_alerts = [a for a in self.alerts 
                        if (datetime.now() - datetime.strptime(a['timestamp'], "%Y-%m-%d %H:%M:%S")).total_seconds() < 60]
        
        if not recent_alerts:
            return 'SAFE'
        
        # En yüksek seviyeyi bul
        levels = [self.THREAT_LEVELS[a['level']]['level'] for a in recent_alerts]
        max_level = max(levels)
        
        for name, data in self.THREAT_LEVELS.items():
            if data['level'] == max_level:
                return name
        
        return 'SAFE'
    
    def get_alerts(self, count=10):
        """
        Son alarmları döndürür.
        
        Args:
            count: Döndürülecek alarm sayısı
            
        Returns:
            list: Alarm listesi (en yeni başta)
        """
        return self.alerts[-count:][::-1]
    
    def get_blacklist(self):
        """Blacklist'teki IP listesini döndürür."""
        return list(self.blacklist)
    
    def clear_old_data(self, hours=1):
        """
        Eski verileri temizler (Bellek optimizasyonu).
        
        Args:
            hours: Kaç saat öncesinin verisi silinecek
        """
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        ips_to_remove = []
        for ip, activity in self.ip_activity.items():
            if activity['last_seen'] and activity['last_seen'] < cutoff_time:
                ips_to_remove.append(ip)
        
        for ip in ips_to_remove:
            del self.ip_activity[ip]
        
        if ips_to_remove:
            logger.info(f"Eski veri temizlendi: {len(ips_to_remove)} IP kaydı silindi.")
    
    def export_report(self, filename="security_report.json"):
        """
        Güvenlik raporunu JSON formatında dışa aktarır.
        
        Args:
            filename: Rapor dosya adı
        """
        report = {
            'generated_at': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'threat_level': self.get_threat_level(),
            'total_alerts': len(self.alerts),
            'blacklist': list(self.blacklist),
            'recent_alerts': self.get_alerts(20),
            'thresholds': self.thresholds
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Güvenlik raporu kaydedildi: {filename}")


# Test için ana fonksiyon
if __name__ == "__main__":
    setup_logging()
    
    print("=" * 60)
    print("🧠 DİJİTAL GÜVENLİK KAMERASI - DETECTOR MODÜLÜ")
    print("=" * 60)
    
    detector = ThreatDetector()
    
    # Test senaryoları
    print("\n📋 TEST SENARYOLARI\n")
    
    # Senaryo 1: Normal Trafik
    print("1️⃣ Normal trafik simülasyonu...")
    for i in range(5):
        packet = {
            'src_ip': '192.168.1.100',
            'protocol': 'TCP',
            'dst_port': 443,
            'flags': 0x02  # SYN
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"   {result['message']}")
    
    # Senaryo 2: SYN Flood Saldırısı
    print("\n2️⃣ SYN Flood saldırısı simülasyonu...")
    for i in range(150):
        packet = {
            'src_ip': '185.220.101.50',  # Şüpheli IP
            'protocol': 'TCP',
            'dst_port': 80,
            'flags': 0x02  # SYN
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"   {result['message']}")
            break
    
    # Senaryo 3: Port Scanning
    print("\n3️⃣ Port Scanning simülasyonu...")
    for port in range(20, 45):  # 25 farklı port
        packet = {
            'src_ip': '45.142.120.10',  # Şüpheli IP
            'protocol': 'TCP',
            'dst_port': port,
            'flags': 0x02  # SYN
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"   {result['message']}")
            break
    
    # Senaryo 4: DNS Amplification (NEW)
    print("\n4️⃣ DNS Amplification simülasyonu...")
    for i in range(60):
        packet = {
            'src_ip': '8.8.8.8',
            'protocol': 'DNS',
            'dst_port': 53,
            'flags': None
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"   {result['message']}")
            break
    
    # Senaryo 5: UDP Flood (NEW)
    print("\n5️⃣ UDP Flood simülasyonu...")
    for i in range(350):
        packet = {
            'src_ip': '198.51.100.1',
            'protocol': 'UDP',
            'dst_port': 5060,
            'flags': None
        }
        result = detector.analyze_packet(packet)
        if result:
            print(f"   {result['message']}")
            break
    
    # Sonuçları göster
    print("\n\n" + "=" * 60)
    print("📊 SONUÇ RAPORU")
    print("=" * 60)
    print(f"\n🎯 Genel Tehdit Seviyesi: {detector.get_threat_level()}")
    print(f"\n🚨 Toplam Alarm: {len(detector.alerts)}")
    print(f"🚫 Blacklist'teki IP Sayısı: {len(detector.blacklist)}")
    
    if detector.blacklist:
        print(f"\n📋 Engellenen IP'ler:")
        for ip in detector.blacklist:
            print(f"   • {ip}")
    
    print("\n📄 Son 5 Alarm:")
    for alert in detector.get_alerts(5):
        emoji = detector.THREAT_LEVELS[alert['level']]['emoji']
        print(f"   {emoji} [{alert['timestamp']}] {alert['type']} - {alert['ip']}")
    
    # Rapor dışa aktarma
    detector.export_report()
    
    print("\n✅ Test tamamlandı.")
