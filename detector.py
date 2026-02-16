"""
MODÜL B: THE BRAIN (Anormallik Tespit Motoru)
Bu modül, sniffer'dan gelen verileri analiz ederek siber saldırıları tespit eder.
"""

from datetime import datetime, timedelta
from collections import defaultdict
import json
import threading
import requests
import time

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
    
    def __init__(self):
        self.alerts = []
        self.blacklist = set()  # Engellenecek IP'ler
        self.whitelist = set(['127.0.0.1', '::1'])  # Güvenli IP'ler (localhost)
        
        # GeoIP cache - IP konum bilgileri
        self.ip_locations = {}
        self.location_lock = threading.Lock()
        self.last_geoip_query = 0  # Rate limiting için
        
        # Zaman bazlı takip için
        self.ip_activity = defaultdict(lambda: {
            'syn_count': 0,
            'ack_count': 0,
            'ports_accessed': set(),
            'first_seen': None,
            'last_seen': None,
            'packet_count': 0
        })
        
        # Saldırı eşik değerleri
        self.thresholds = {
            'syn_flood_syn_count': 100,      # 100'den fazla SYN
            'syn_flood_ack_ratio': 0.05,     # SYN'e göre %5'ten az ACK
            'port_scan_port_count': 20,      # 20'den fazla farklı port
            'port_scan_time_window': 60,     # 60 saniye içinde
            'packet_flood_count': 500,       # Saniyede 500 paket
            'packet_flood_time': 1           # 1 saniye içinde
        }
    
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
    
    def _add_alert(self, threat):
        """Alarm listesine yeni tehdit ekler."""
        alert = {
            **threat,
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        self.alerts.append(alert)
        
        # Son 100 alarmı tut
        if len(self.alerts) > 100:
            self.alerts = self.alerts[-100:]
    
    def add_to_blacklist(self, ip, reason="Manual block"):
        """IP adresini blacklist'e ekler."""
        self.blacklist.add(ip)
        print(f"🚫 {ip} adresi blacklist'e eklendi. Sebep: {reason}")
    
    def remove_from_blacklist(self, ip):
        """IP adresini blacklist'ten çıkarır."""
        if ip in self.blacklist:
            self.blacklist.remove(ip)
            print(f"✅ {ip} adresi blacklist'ten çıkarıldı.")
    
    def add_to_whitelist(self, ip):
        """IP adresini whitelist'e ekler."""
        self.whitelist.add(ip)
        print(f"✅ {ip} adresi whitelist'e eklendi.")
    
    def get_ip_location(self, ip):
        """
        IP adresinin coğrafi konumunu bulur (GeoIP).
        
        Args:
            ip: IP adresi
            
        Returns:
            dict: Konum bilgileri {'ip', 'city', 'country', 'latitude', 'longitude'}
        """
        # Private/Local IP'leri atla
        if ip in ['127.0.0.1', '::1'] or ip.startswith(('192.168.', '10.', '172.')):
            return None
        
        # Cache kontrolü
        with self.location_lock:
            if ip in self.ip_locations:
                return self.ip_locations[ip]
        
        # Rate limiting: Her sorgu arası en az 1.5 saniye bekle (ip-api.com: 45/dakika)
        time_since_last = time.time() - self.last_geoip_query
        if time_since_last < 1.5:
            time.sleep(1.5 - time_since_last)
        
        print(f"🌍 GeoIP sorgulanıyor: {ip}")  # DEBUG
        self.last_geoip_query = time.time()
        
        # Servis 1: ip-api.com (En güvenilir, ücretsiz, limit: 45/dakika)
        try:
            print(f"  🔍 ip-api.com deneniyor...")  # DEBUG
            response = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
            print(f"  📡 Status: {response.status_code}")  # DEBUG
            if response.status_code == 200:
                data = response.json()
                print(f"  📦 Response: {data.get('status', 'unknown')}")  # DEBUG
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
                        print(f"✅ Konum bulundu: {ip} → {location['city']}, {location['country']}")  # DEBUG
                        return location
                else:
                    print(f"  ⚠️ ip-api.com hatası: {data.get('message', 'Unknown')}")  # DEBUG
        except Exception as e:
            print(f"  ❌ ip-api.com exception: {str(e)[:80]}")  # DEBUG
        
        # Servis 2: ipapi.co (Fallback)
        try:
            print(f"  🔍 ipapi.co deneniyor...")  # DEBUG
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
                        print(f"✅ Konum bulundu: {ip} → {location['city']}, {location['country']}")  # DEBUG
                        return location
        except Exception as e:
            print(f"  ❌ ipapi.co exception: {str(e)[:80]}")  # DEBUG
        
        print(f"❌ {ip} için konum bulunamadı (tüm servisler başarısız)")  # DEBUG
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
            print(f"🧹 {len(ips_to_remove)} eski IP kaydı temizlendi.")
    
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
        
        print(f"📄 Güvenlik raporu '{filename}' dosyasına kaydedildi.")


# Test için ana fonksiyon
if __name__ == "__main__":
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
