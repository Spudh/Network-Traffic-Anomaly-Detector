# 🔒 Digital Security Camera

**Real-Time Network Traffic Monitoring and Cyber Attack Detection System**

This project is a security system that monitors all network packets entering/leaving your computer and automatically detects cyber attacks.

---

## 🎯 Features

### ✅ Module A: The Sniffer (Data Collector)
- **Scapy** based real-time packet capture
- Source/Destination IP analysis
- Protocol detection (TCP/UDP/ICMP/DNS)
- Port number monitoring
- TCP Flag analysis (SYN, ACK, FIN, RST)
- **📶 Bandwidth monitoring** (bytes in/out tracking)
- **🏆 Top Talkers** tracking (most active IPs)
- **📈 Traffic rate history** (packets/sec over time)
- **💾 PCAP export** support (Wireshark compatible)

### ✅ Module B: The Brain (Threat Detection Engine)
- **SYN Flood (DDoS)** attack detection
- **Port Scanning** attack detection
- **Packet Flooding** detection
- **🌐 DNS Amplification** attack detection *(NEW)*
- **📡 UDP Flood** attack detection *(NEW)*
- Automatic IP blacklist/whitelist management
- Time-based threat analysis
- **⚙️ Configurable sensitivity** (slider-adjustable thresholds)

### ✅ Module C: The Dashboard (Admin Panel)
- **Streamlit** based modern web interface
- Live packet counter with bandwidth stats
- Threat level indicator (Green/Yellow/Orange/Red)
- Protocol distribution pie chart
- **📈 Traffic over time chart** *(NEW)*
- **🏆 Top Talkers table** *(NEW)*
- Real-time alarm system
- Blacklist IP management
- **🌍 GeoIP World Map** - Interactive global threat visualization
- **💾 PCAP export button** *(NEW)*

### ✅ Configuration & Logging
- **📄 config.yaml** - Centralized configuration file
- **📋 Rotating log files** - Professional logging with file rotation
- **🎛️ Sensitivity slider** - Adjustable detection thresholds from UI

---

## 📦 Installation

### 1. Requirements
- **Python 3.9+**
- **Npcap or WinPcap** (for Windows - [Download](https://npcap.com))
- **Administrator Privileges**

### 2. Install Libraries

```powershell
pip install -r requirements.txt
```

### 3. Npcap Installation (Windows)
1. Go to [Npcap Download Page](https://npcap.com/#download)
2. Install with WinPcap API compatibility
3. Restart your computer

---

## 🚀 Usage

### ⚠️ IMPORTANT: Administrator Privileges Required

Scapy needs **admin rights** to capture network packets!

#### Option 1: Run VS Code as Administrator (EASIEST)
1. **Right-click** on VS Code icon
2. Select **"Run as Administrator"**
3. Open the project folder in VS Code
4. Open Terminal inside VS Code
5. Run the command below:

```powershell
python -m streamlit run dashboard.py
```

Your browser will automatically open to `http://localhost:8501`.

#### Option 2: Command Prompt as Administrator
1. **Right-click** on Command Prompt/PowerShell
2. Select **"Run as Administrator"**
3. Navigate to project folder: `cd C:\Users\YourUsername\Desktop\Git\Network-Traffic-Anomaly-Detector`
4. Run: `python -m streamlit run dashboard.py`

#### Option 3: Direct PowerShell Command
```powershell
# Open PowerShell as Administrator first!
python -m streamlit run dashboard.py
```

### Terminal Testing (Also Needs Administrator)

#### Test Sniffer Module
```powershell
python sniffer.py
```

#### Test Detector Module
```powershell
python detector.py
```

---

## 🎮 Dashboard Usage

### Getting Started
1. **Open VS Code as Administrator**
2. In Terminal: `streamlit run dashboard.py`
3. Click the **"▶️ START MONITORING"** button on the left panel
4. Monitor your network traffic in real-time!

### Features

#### 📊 Metrics
- **Total Packets**: Total number of captured packets
- **Packets/Second**: Current traffic speed
- **Bandwidth**: Total data transferred (auto-formatted KB/MB/GB)
- **Active Alarms**: Number of detected threats
- **Blacklist**: Number of blocked IPs

#### 📈 Traffic Over Time (NEW!)
- **Real-time line chart** showing packets/second over time
- **Smooth spline curves** with filled area for better visualization
- **Hover details**: Exact packet rate at any point in time
- Helps identify **traffic spikes** visually

#### 🏆 Top Talkers (NEW!)
- **Ranked list** of most active IP addresses
- **Packet count and bandwidth** per IP
- **Visual indicators** for blocked IPs
- Gold/Silver/Bronze medals for top 3

#### 🌍 Global Threat Map
- **Interactive world map** showing real-time IP geolocation
- **Color-coded markers**: Blue for active IPs, Red for blocked threats
- **Hover details**: IP address, city, country information
- **Statistics**: Unique locations, country count, blocked IPs

#### 🎨 Threat Levels
- 🟢 **SAFE**: Normal traffic
- 🟡 **SUSPICIOUS**: Abnormal activity
- 🟠 **DANGER**: Port scanning or DNS amplification detected
- 🔴 **CRITICAL**: DDoS attack underway

#### 🚨 Alarm System
Real-time detected threats:
- **SYN Flood**: Excessive SYN packet transmission (DDoS indicator)
- **Port Scanning**: Sequential connection attempts to multiple ports
- **Packet Flooding**: Abnormally high packet traffic
- **DNS Amplification**: Reflected DNS traffic flooding *(NEW)*
- **UDP Flood**: Volumetric UDP-based attack *(NEW)*

#### ⚙️ Advanced Settings
- **Alert Sensitivity** (1-10): Controls detection thresholds
  - Higher = more sensitive (catches smaller anomalies)
  - Lower = less false positives
- **Max History Size**: Controls memory usage

---

## ⚙️ Configuration

All settings are managed through `config.yaml`:

```yaml
thresholds:
  syn_flood_syn_count: 100
  port_scan_port_count: 20
  udp_flood_count: 300
  dns_amplification_threshold: 50

dashboard:
  auto_refresh_seconds: 5
  max_packet_history: 500

logging:
  level: INFO
  file: logs/security.log

pcap:
  enabled: true
  output_dir: captures/
```

---

## 🧪 Test Scenarios

### Scenario 1: Normal Traffic
```python
python detector.py
# Normal internet traffic simulation
```

### Scenario 2: SYN Flood Attack
```python
# Run the test scenario in detector.py
# 150 SYN packets are sent, alarm is triggered
```

### Scenario 3: Port Scanning
```python
# Sequential connection attempts to 25 different ports
# Port scanning alarm is triggered
```

### Scenario 4: DNS Amplification (NEW)
```python
# 60 DNS response packets from single source
# DNS amplification alarm is triggered
```

### Scenario 5: UDP Flood (NEW)
```python
# 350 UDP packets in rapid succession
# UDP flood alarm is triggered
```

---

## 📁 Project Structure

```
Network-Traffic-Anomaly-Detector/
│
├── sniffer.py          # Module A: Packet capture & bandwidth tracking
├── detector.py         # Module B: Threat analysis (5 attack types)
├── dashboard.py        # Module C: Web interface & visualizations
├── config_manager.py   # Configuration loader & logging setup
├── config.yaml         # Centralized configuration file
├── requirements.txt    # Required libraries
├── README.md           # This file
├── logs/               # Log files (auto-created)
└── captures/           # PCAP export files (auto-created)
```

---

## 🛡️ Security and Legal Warning

⚠️ **WARNING**: This tool is for educational and research purposes only.

- ✅ You can **test on your own network**
- ❌ **Do not use without permission** on someone else's network
- ❌ **Do not use for illegal activities**

Unauthorized network monitoring is a **crime** in most countries. Accept legal responsibility for your actions.

---

## 🔧 Troubleshooting

### "PermissionError" Error
**Solution**: Run VS Code **as Administrator**

### "Npcap/WinPcap not found" Error
**Solution**: [Install Npcap](https://npcap.com) and restart your computer

### No Packets Being Captured
**Solution**:
1. Temporarily disable firewall
2. Check antivirus software
3. Select the correct network interface

---

## 🚀 Future Features (Roadmap)

- [ ] **Machine Learning** based intelligent threat detection
- [x] **GeoIP** based IP location mapping ✅ COMPLETED
- [x] **Traffic Over Time** chart ✅ COMPLETED
- [x] **Top Talkers** table ✅ COMPLETED
- [x] **Bandwidth Monitoring** ✅ COMPLETED
- [x] **PCAP Export** ✅ COMPLETED
- [x] **DNS Amplification** detection ✅ COMPLETED
- [x] **UDP Flood** detection ✅ COMPLETED
- [x] **Config file** (config.yaml) ✅ COMPLETED
- [x] **Logging system** ✅ COMPLETED
- [ ] **Email/SMS** alert notifications
- [ ] **Automatic Firewall** rule creation
- [ ] **ARP Spoofing** detection
- [ ] **Multi-network** support (Multiple network adapters)
- [ ] **Persistent storage** (SQLite database)
- [ ] **Unit tests** (pytest)
- [ ] **Docker** support

---

## 📚 Technical Details

### Technologies Used
- **Scapy**: Packet capture and manipulation
- **Streamlit**: Web dashboard framework
- **Plotly**: Interactive charts and geographic maps
- **Pandas**: Data analysis
- **PyYAML**: Configuration management
- **Threading**: Multi-threading management
- **Logging**: Rotating file logs
- **Requests**: IP geolocation services

### Detection Algorithms

#### SYN Flood Detection
```python
IF (SYN_count > threshold) AND (ACK_ratio < 5%):
    ALARM = "DDoS Attack!"
```

#### Port Scanning Detection
```python
IF (different_port_count > 20) AND (time < 60 seconds):
    ALARM = "Port Scanning!"
```

#### DNS Amplification Detection
```python
IF (DNS_response_count > 50) AND (time < 10 seconds):
    ALARM = "DNS Amplification!"
```

#### UDP Flood Detection
```python
IF (UDP_count > 300) AND (time < 5 seconds):
    ALARM = "UDP Flood!"
```

---

## 🤝 Contributing

To contribute to this project:
1. Fork it
2. Add new features
3. Send a pull request

---

## 📝 License

This project is released under the MIT License. Educational use is permitted.

---

## 👤 Developer

**Digital Security Camera Project**
- Cybersecurity Education Tool
- Network Protocols and Packet Analysis
- System Programming with Python

---

## 📞 Support

For your questions:
- 📖 Read the README file
- 🐛 Open an Issue (on GitHub)
- 💬 Review code comments

---

**🔒 Safe Internet Usage!**
