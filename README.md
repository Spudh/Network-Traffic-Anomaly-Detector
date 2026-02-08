# 🔒 Dijital Güvenlik Kamerası

**Gerçek Zamanlı Ağ Trafiği İzleme ve Siber Saldırı Tespit Sistemi**

Bu proje, bilgisayarınıza giren/çıkan tüm ağ paketlerini izleyen ve siber saldırıları otomatik olarak tespit eden bir güvenlik sistemidir.

---

## 🎯 Özellikler

### ✅ Modül A: The Sniffer (Veri Toplayıcı)
- **Scapy** ile gerçek zamanlı paket yakalama
- Kaynak/Hedef IP analizi
- Protokol tespiti (TCP/UDP/ICMP)
- Port numarası izleme
- TCP Flag analizi (SYN, ACK, FIN, RST)

### ✅ Modül B: The Brain (Tehdit Tespit Motoru)
- **SYN Flood (DDoS)** saldırı tespiti
- **Port Scanning** saldırı tespiti
- **Packet Flooding** tespiti
- Otomatik IP blacklist/whitelist yönetimi
- Zaman bazlı tehdit analizi

### ✅ Modül C: The Dashboard (Yönetici Paneli)
- **Streamlit** ile modern web arayüzü
- Canlı paket sayacı
- Tehdit seviyesi göstergesi (Yeşil/Sarı/Turuncu/Kırmızı)
- Protokol dağılımı pasta grafiği
- Gerçek zamanlı alarm sistemi
- Blacklist IP yönetimi

---

## 📦 Kurulum

### 1. Gereksinimler
- **Python 3.8+**
- **Npcap veya WinPcap** (Windows için - [İndir](https://npcap.com))
- **Yönetici (Administrator) Yetkisi**

### 2. Kütüphaneleri Yükleyin

```powershell
pip install -r requirements.txt
```

### 3. Npcap Kurulumu (Windows)
1. [Npcap İndirme Sayfası](https://npcap.com/#download)'na gidin
2. WinPcap API uyumluluğu ile yükleyin
3. Bilgisayarı yeniden başlatın

---

## 🚀 Kullanım

### Dashboard ile Çalıştırma (Önerilen)

```powershell
# VS Code'u Yönetici olarak çalıştırın!
streamlit run dashboard.py
```

Tarayıcınızda otomatik olarak `http://localhost:8501` adresi açılacaktır.

### Terminal ile Test

#### Sniffer Modülünü Test Et
```powershell
python sniffer.py
```

#### Detector Modülünü Test Et
```powershell
python detector.py
```

---

## 🎮 Dashboard Kullanımı

### Başlangıç
1. **VS Code'u Yönetici Olarak Açın**
2. Terminal'de: `streamlit run dashboard.py`
3. Sol panelden **"🚀 Snifferi Başlat"** butonuna tıklayın
4. Ağ trafiğinizi gerçek zamanlı izleyin!

### Özellikler

#### 📊 Metrikler
- **Toplam Paket**: Yakalanan toplam paket sayısı
- **Paket/Saniye**: Anlık trafik hızı
- **Aktif Alarm**: Tespit edilen tehdit sayısı
- **Blacklist**: Engellenen IP sayısı

#### 🎨 Tehdit Seviyeleri
- 🟢 **SAFE (Güvenli)**: Normal trafik
- 🟡 **SUSPICIOUS (Şüpheli)**: Anormal aktivite
- 🟠 **DANGER (Tehlike)**: Port tarama tespiti
- 🔴 **CRITICAL (Kritik)**: DDoS saldırısı altında

#### 🚨 Alarm Sistemi
Gerçek zamanlı olarak tespit edilen tehditler:
- **SYN Flood**: Aşırı SYN paketi gönderimi (DDoS göstergesi)
- **Port Scanning**: Birden fazla porta ardışık bağlantı denemesi
- **Packet Flooding**: Anormal yüksek paket trafiği

---

## 🧪 Test Senaryoları

### Senaryo 1: Normal Trafik
```python
python detector.py
# Normal internet trafiği simülasyonu
```

### Senaryo 2: SYN Flood Saldırısı
```python
# detector.py içindeki test senaryosunu çalıştırın
# 150 SYN paketi gönderilir, alarm tetiklenir
```

### Senaryo 3: Port Scanning
```python
# 25 farklı porta ardışık bağlantı denemesi
# Port tarama alarmı tetiklenir
```

---

## 📁 Proje Yapısı

```
New project/
│
├── sniffer.py          # Modül A: Paket yakalama
├── detector.py         # Modül B: Tehdit analizi
├── dashboard.py        # Modül C: Web arayüzü
├── requirements.txt    # Gerekli kütüphaneler
└── README.md           # Bu dosya
```

---

## 🛡️ Güvenlik ve Yasal Uyarı

⚠️ **UYARI**: Bu araç yalnızca eğitim ve araştırma amaçlıdır.

- ✅ **Kendi ağınızda** test edebilirsiniz
- ❌ **Başkasının ağında** izinsiz kullanmayın
- ❌ **Yasadışı aktivitelerde** kullanmayın

Yetkisiz ağ dinleme birçok ülkede **suçtur**. Yasal sorumluluğu kabul ettiğinizi unutmayın.

---

## 🔧 Sorun Giderme

### "PermissionError" Hatası
**Çözüm**: VS Code'u **Yönetici olarak çalıştırın**

### "Npcap/WinPcap bulunamadı" Hatası
**Çözüm**: [Npcap'i yükleyin](https://npcap.com) ve bilgisayarı yeniden başlatın

### Paket Yakalanmıyor
**Çözüm**:
1. Güvenlik duvarını geçici olarak kapatın
2. Antivirüs yazılımını kontrol edin
3. Doğru ağ arayüzünü seçin

---

## 🚀 Gelecek Özellikler (Roadmap)

- [ ] **Makine Öğrenmesi** ile akıllı tehdit tespiti
- [ ] **GeoIP** ile IP konum haritası
- [ ] **Email/SMS** alarm bildirimleri
- [ ] **Otomatik Firewall** kuralı oluşturma
- [ ] **Ağ trafiği kaydı** (PCAP export)
- [ ] **Multi-network** desteği (Birden fazla ağ kartı)

---

## 📚 Teknik Detaylar

### Kullanılan Teknolojiler
- **Scapy**: Paket yakalama ve manipülasyonu
- **Streamlit**: Web dashboard framework
- **Plotly**: İnteraktif grafikler
- **Pandas**: Veri analizi
- **Threading**: Çoklu işlem yönetimi

### Tespit Algoritmaları

#### SYN Flood Tespiti
```python
IF (SYN_count > 100) AND (ACK_count < 5):
    ALARM = "DDoS Saldırısı!"
```

#### Port Scanning Tespiti
```python
IF (farklı_port_sayısı > 20) AND (süre < 60 saniye):
    ALARM = "Port Tarama!"
```

---

## 🤝 Katkıda Bulunma

Bu projeyi geliştirmek için:
1. Fork yapın
2. Yeni özellik ekleyin
3. Pull request gönderin

---

## 📝 Lisans

Bu proje MIT lisansı altında yayınlanmıştır. Eğitim amaçlı kullanım serbesttir.

---

## 👤 Geliştirici

**Dijital Güvenlik Kamerası Projesi**
- Siber Güvenlik Eğitim Aracı
- Ağ Protokolleri ve Paket Analizi
- Python ile Sistem Programlama

---

## 📞 Destek

Sorularınız için:
- 📖 README dosyasını okuyun
- 🐛 Issue açın (GitHub'da)
- 💬 Kod yorumlarını inceleyin

---

**🔒 Güvenli İnternet Kullanımı!**
