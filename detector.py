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
from collections import defaultdict, deque
import ipaddress
import json
import queue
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
        self.blacklist = set()  # Uygulama içi kara liste; işletim sistemi trafiğini engellemez
        self.whitelist = set(['127.0.0.1', '::1'])  # Güvenli IP'ler (localhost)
        self.activity_lock = threading.RLock()
        
        # GeoIP cache - IP konum bilgileri
        self.ip_locations = {}
        self.ip_location_cache_times = {}
        self.location_lock = threading.Lock()
        self.geoip_query_lock = threading.Lock()
        self.last_geoip_query = 0  # Rate limiting için
        geoip_queue_size = max(100, self.config.get('geoip', 'max_batch_query', default=10) * 20)
        self.geoip_queue = queue.Queue(maxsize=geoip_queue_size)
        self.geoip_pending = set()
        
        # Zaman bazlı takip için
        self.ip_activity = defaultdict(lambda: {
            'syn_count': 0,
            'ack_count': 0,
            'syn_times': deque(),
            'ack_times': deque(),
            'packet_times': deque(),
            'udp_times': deque(),
            'dns_response_times': deque(),
            'ports_accessed': {},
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
            'syn_flood_time_window': self.config.get('thresholds', 'syn_flood_time_window', default=10),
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
        self._max_alerts = max(1, self.config.get('dashboard', 'max_alerts', default=100))
        self._alert_cooldown_seconds = max(
            0, self.config.get('dashboard', 'alert_cooldown_seconds', default=60)
        )
        self._last_alert_times = {}

        self.geoip_worker = None
        if self.config.get('geoip', 'enabled', default=True):
            self.geoip_worker = threading.Thread(target=self._geoip_worker, daemon=True)
            self.geoip_worker.start()
    
    def update_thresholds(self, sensitivity: int):
        with self.activity_lock:
            self._update_thresholds(sensitivity)

    def reset_session(self):
        """Clear session-specific alerts and activity before a new capture run."""
        with self.activity_lock:
            self.alerts.clear()
            self.ip_activity.clear()
            self._last_alert_times.clear()

    def _update_thresholds(self, sensitivity: int):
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
        """Analyze a packet while protecting shared detector state."""
        with self.activity_lock:
            return self._analyze_packet(packet_info)

    def _analyze_packet(self, packet_info):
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
                'type': 'BLACKLISTED',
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
                self.queue_ip_location(src_ip)
        
        activity['last_seen'] = current_time
        activity['packet_count'] += 1
        activity['packet_times'].append(current_time)
        
        # TCP bayraklarını analiz et
        if packet_info['protocol'] == 'TCP' and packet_info['flags']:
            flags = packet_info['flags']
            
            # SYN flag kontrolü
            if flags & 0x02 and not flags & 0x10:  # Initial SYN, not SYN-ACK
                activity['syn_count'] += 1
                activity['syn_times'].append(current_time)
            
            # ACK flag kontrolü
            if flags & 0x10:  # ACK
                activity['ack_count'] += 1
                activity['ack_times'].append(current_time)
            
            # Port bilgisini kaydet
            if packet_info['dst_port']:
                activity['ports_accessed'][packet_info['dst_port']] = current_time
        
        # UDP tracking
        if packet_info['protocol'] in ('UDP', 'DNS'):
            activity['udp_count'] += 1
            activity['udp_times'].append(current_time)
        
        # DNS response tracking
        if packet_info['protocol'] == 'DNS' and packet_info.get('dns_is_response', False):
            activity['dns_response_count'] += 1
            activity['dns_response_times'].append(current_time)
        
        # Tehdit analizi yap
        threats = []
        
        # ============================================
        # SENARYO 1: SYN FLOOD (DDoS) TESPİTİ
        # ============================================
        threat = self._detect_syn_flood(src_ip, activity, current_time)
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
    
    def _detect_syn_flood(self, ip, activity, current_time):
        """
        SYN Flood saldırısını tespit eder.
        
        Mantık: Eğer bir IP adresi çok fazla SYN paketi gönderiyorsa
        ama ACK almıyorsa, DDoS saldırısı olabilir.
        """
        window = self.thresholds['syn_flood_time_window']
        syn_count = len(self._prune_window(activity['syn_times'], window, current_time))
        ack_count = len(self._prune_window(activity['ack_times'], window, current_time))
        
        if syn_count >= self.thresholds['syn_flood_syn_count']:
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
                    'message': f'⚠️ Possible SYN flood pattern from {ip}: {syn_count} initial SYN packets and {ack_count} ACK packets in {window} seconds.'
                }
        
        return None
    
    def _detect_port_scan(self, ip, activity, current_time):
        """
        Port Scanning saldırısını tespit eder.
        
        Mantık: Bir IP adresi kısa sürede çok sayıda farklı porta
        bağlanmaya çalışıyorsa, açık port arıyor olabilir.
        """
        port_window = self.thresholds['port_scan_time_window']
        activity['ports_accessed'] = {
            port: seen_at for port, seen_at in activity['ports_accessed'].items()
            if (current_time - seen_at).total_seconds() <= port_window
        }
        port_count = len(activity['ports_accessed'])
        
        if port_count >= self.thresholds['port_scan_port_count']:
            seen_times = list(activity['ports_accessed'].values())
            time_window = (max(seen_times) - min(seen_times)).total_seconds()
            return {
                'type': 'PORT_SCAN',
                'ip': ip,
                'level': 'DANGER',
                'details': {
                    'port_count': port_count,
                    'time_window': round(time_window, 2),
                    'ports': list(activity['ports_accessed'])[:10]
                },
                'message': f'🔍 Possible port scan pattern: {ip} touched {port_count} different ports within {port_window} seconds.'
            }
        
        return None
    
    def _detect_packet_flood(self, ip, activity, current_time):
        """
        Paket bombardımanını tespit eder.
        
        Mantık: Çok kısa sürede aşırı fazla paket gönderimi.
        """
        packet_times = self._prune_window(
            activity['packet_times'], self.thresholds['packet_flood_time'], current_time
        )
        packet_count = len(packet_times)

        if packet_count >= self.thresholds['packet_flood_count']:
            return {
                'type': 'PACKET_FLOOD',
                'ip': ip,
                'level': 'SUSPICIOUS',
                'details': {
                    'packet_count': packet_count,
                    'time_window': self.thresholds['packet_flood_time']
                },
                'message': f'📊 High packet volume: {ip} sent {packet_count} packets in {self.thresholds["packet_flood_time"]} seconds.'
            }
        
        return None
    
    def _detect_dns_amplification(self, ip, activity, current_time):
        """
        DNS Amplification saldırısını tespit eder. (NEW)
        
        Mantık: Kısa sürede çok fazla DNS yanıt paketi alınması.
        Bu, saldırganın sahte kaynak IP ile büyük DNS sorguları
        yaparak hedefi DNS yanıtlarıyla boğması anlamına gelir.
        """
        dns_times = self._prune_window(
            activity['dns_response_times'], self.thresholds['dns_amplification_time'], current_time
        )
        dns_count = len(dns_times)

        if dns_count >= self.thresholds['dns_amplification_threshold']:
            return {
                'type': 'DNS_AMPLIFICATION',
                'ip': ip,
                'level': 'SUSPICIOUS',
                'details': {
                    'dns_count': dns_count,
                    'time_window': self.thresholds['dns_amplification_time']
                },
                'message': f'🌐 Unusual DNS response volume from {ip}: {dns_count} responses in {self.thresholds["dns_amplification_time"]} seconds; review traffic direction and sizes.'
            }
        
        return None
    
    def _detect_udp_flood(self, ip, activity, current_time):
        """
        UDP Flood saldırısını tespit eder. (NEW)
        
        Mantık: Kısa sürede aşırı miktarda UDP paketi gönderimi.
        """
        udp_times = self._prune_window(
            activity['udp_times'], self.thresholds['udp_flood_time'], current_time
        )
        udp_count = len(udp_times)

        if udp_count >= self.thresholds['udp_flood_count']:
            return {
                'type': 'UDP_FLOOD',
                'ip': ip,
                'level': 'SUSPICIOUS',
                'details': {
                    'udp_count': udp_count,
                    'time_window': self.thresholds['udp_flood_time']
                },
                'message': f'📡 Unusual UDP packet volume from {ip}: {udp_count} packets in {self.thresholds["udp_flood_time"]} seconds.'
            }

    @staticmethod
    def _prune_window(events, window_seconds, current_time):
        cutoff = current_time - timedelta(seconds=window_seconds)
        while events and events[0] < cutoff:
            events.popleft()
        return events
        
        return None
    
    def _add_alert(self, threat):
        """Alarm listesine yeni tehdit ekler."""
        now = datetime.now()
        key = (threat['ip'], threat['type'])
        previous_alert = self._last_alert_times.get(key)
        if previous_alert and (now - previous_alert).total_seconds() < self._alert_cooldown_seconds:
            for existing in reversed(self.alerts):
                if (existing['ip'], existing['type']) == key:
                    existing['timestamp'] = now.strftime("%Y-%m-%d %H:%M:%S")
                    break
            self._last_alert_times[key] = now
            return

        self._last_alert_times[key] = now
        cutoff = now - timedelta(hours=1)
        self._last_alert_times = {
            alert_key: alert_time for alert_key, alert_time in self._last_alert_times.items()
            if alert_time >= cutoff
        }
        alert = {
            **threat,
            'timestamp': now.strftime("%Y-%m-%d %H:%M:%S")
        }
        self.alerts.append(alert)
        logger.warning(f"Detection alert: {threat['type']} | {threat['ip']} | {threat['level']}")
        
        # Max alert sayısını config'den al
        if len(self.alerts) > self._max_alerts:
            self.alerts = self.alerts[-self._max_alerts:]
    
    def add_to_blacklist(self, ip, reason="Manual block"):
        """IP adresini blacklist'e ekler."""
        with self.activity_lock:
            self.blacklist.add(ip)
        logger.warning(f"Blacklist'e eklendi: {ip} | Sebep: {reason}")
    
    def remove_from_blacklist(self, ip):
        """IP adresini blacklist'ten çıkarır."""
        with self.activity_lock:
            if ip in self.blacklist:
                self.blacklist.remove(ip)
                logger.info(f"Blacklist'ten çıkarıldı: {ip}")
    
    def add_to_whitelist(self, ip):
        """IP adresini whitelist'e ekler."""
        with self.activity_lock:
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
        
        cache_ttl = max(0, self.config.get('geoip', 'cache_ttl_hours', default=24)) * 3600
        now = time.time()
        with self.location_lock:
            if ip in self.ip_locations:
                cached_at = self.ip_location_cache_times.get(ip, 0)
                if now - cached_at < cache_ttl:
                    return self.ip_locations[ip]
                self.ip_locations.pop(ip, None)
                self.ip_location_cache_times.pop(ip, None)
        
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
                            self.ip_location_cache_times[ip] = time.time()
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
                            self.ip_location_cache_times[ip] = time.time()
                        logger.info(f"GeoIP bulundu: {ip} → {location['city']}, {location['country']}")
                        return location
        except Exception as e:
            logger.debug(f"ipapi.co hatası ({ip}): {str(e)[:80]}")
        
        logger.debug(f"GeoIP bulunamadı: {ip}")
        return None

    def queue_ip_location(self, ip):
        """Queue one public IP for background geolocation without spawning a thread per IP."""
        if (not self.config.get('geoip', 'enabled', default=True)
                or self.geoip_worker is None
                or not is_public_ip(ip)):
            return False
        with self.location_lock:
            if ip in self.ip_locations or ip in self.geoip_pending:
                return False
            self.geoip_pending.add(ip)
        try:
            self.geoip_queue.put_nowait(ip)
            return True
        except queue.Full:
            with self.location_lock:
                self.geoip_pending.discard(ip)
            logger.warning("GeoIP queue full; skipped lookup for %s", ip)
            return False

    def _geoip_worker(self):
        while True:
            ip = self.geoip_queue.get()
            try:
                self.get_ip_location(ip)
            except Exception:
                logger.exception("GeoIP worker failed for %s", ip)
            finally:
                with self.location_lock:
                    self.geoip_pending.discard(ip)
                self.geoip_queue.task_done()
    
    def get_all_ip_locations(self):
        """Tüm IP konumlarını döndürür."""
        cache_ttl = max(0, self.config.get('geoip', 'cache_ttl_hours', default=24)) * 3600
        now = time.time()
        with self.location_lock:
            expired = [
                ip for ip, cached_at in self.ip_location_cache_times.items()
                if now - cached_at >= cache_ttl
            ]
            for ip in expired:
                self.ip_location_cache_times.pop(ip, None)
                self.ip_locations.pop(ip, None)
            return list(self.ip_locations.values())

    def get_ip_locations_for(self, ips):
        ip_set = set(ips)
        return [location for location in self.get_all_ip_locations() if location['ip'] in ip_set]
    
    def get_threat_level(self):
        """
        Genel tehdit seviyesini hesaplar.
        
        Returns:
            str: 'SAFE', 'SUSPICIOUS', 'DANGER', 'CRITICAL'
        """
        with self.activity_lock:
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
        if count <= 0:
            return []
        with self.activity_lock:
            return self.alerts[-count:][::-1]

    def get_alert_count(self):
        with self.activity_lock:
            return len(self.alerts)
    
    def get_blacklist(self):
        """Blacklist'teki IP listesini döndürür."""
        with self.activity_lock:
            return list(self.blacklist)

    def get_whitelist(self):
        with self.activity_lock:
            return list(self.whitelist)

    def get_ip_activity_ips(self):
        with self.activity_lock:
            return list(self.ip_activity.keys())

    def is_blacklisted(self, ip):
        with self.activity_lock:
            return ip in self.blacklist

    def clear_blacklist(self):
        with self.activity_lock:
            self.blacklist.clear()
    
    def clear_old_data(self, hours=1):
        """
        Eski verileri temizler (Bellek optimizasyonu).
        
        Args:
            hours: Kaç saat öncesinin verisi silinecek
        """
        cutoff_time = datetime.now() - timedelta(hours=hours)
        with self.activity_lock:
            ips_to_remove = [
                ip for ip, activity in self.ip_activity.items()
                if activity['last_seen'] and activity['last_seen'] < cutoff_time
            ]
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
    print(f"\n🚨 Toplam Alarm: {detector.get_alert_count()}")
    blacklist = detector.get_blacklist()
    print(f"🚫 App blacklist IP sayısı: {len(blacklist)}")
    
    if blacklist:
        print(f"\n📋 Engellenen IP'ler:")
        for ip in blacklist:
            print(f"   • {ip}")
    
    print("\n📄 Son 5 Alarm:")
    for alert in detector.get_alerts(5):
        emoji = detector.THREAT_LEVELS[alert['level']]['emoji']
        print(f"   {emoji} [{alert['timestamp']}] {alert['type']} - {alert['ip']}")
    
    # Rapor dışa aktarma
    detector.export_report()
    
    print("\n✅ Test tamamlandı.")
