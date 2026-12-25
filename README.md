# 🔒 Digital Security Camera

**Real-Time Network Traffic Monitoring and Cyber Attack Detection System**

This educational prototype passively observes authorized network traffic and flags patterns that may deserve investigation. Its heuristic alerts are not proof of an attack and it does not block traffic in the operating system firewall.

---

## 🎯 Features

### ✅ Module A: The Sniffer (Data Collector)
- **Scapy** based real-time packet capture
- Source/Destination IP analysis
- Protocol detection (TCP/UDP/ICMP/DNS)
- Port number monitoring
- TCP Flag analysis (SYN, ACK, FIN, RST)
- **📶 Captured traffic volume** (captured IP packet sizes; not a full interface bandwidth measurement)
- **🏆 Top Talkers** tracking (most active IPs)
- **📈 Traffic rate history** (packets/sec over time)
- **💾 PCAP export** support (Wireshark compatible)

### ✅ Module B: The Brain (Threat Detection Engine)
- **SYN burst** heuristic
- **Port scan pattern** heuristic
- **High packet volume** heuristic
- **🌐 DNS response burst** heuristic *(not proof of amplification)*
- **📡 UDP packet burst** heuristic
- App-local IP allowlist/blacklist labels (no firewall changes)
- Time-based threat analysis
- **⚙️ Configurable sensitivity** (slider-adjustable thresholds)

### ✅ Module C: The Dashboard (Admin Panel)
- **Streamlit** based modern web interface
- Live packet counter with captured-byte stats
- Threat level indicator (Green/Yellow/Orange/Red)
- Protocol distribution pie chart
- **📈 Traffic over time chart** *(NEW)*
- **🏆 Top Talkers table** *(NEW)*
- Real-time alarm system
- Blacklist IP management
- **🌍 GeoIP World Map** - Interactive global threat visualization
- **💾 PCAP export button** *(NEW)*
- **🗂️ Saved monitoring sessions** - Review packet metadata and summary after Stop or restart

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
5. Click **"⏹️ STOP MONITORING"** to save the run; open it under **Saved Monitoring Sessions**

Session summaries and packet metadata are stored locally in `data/sessions.sqlite3`. Packet payloads are not stored. History is retained for 30 days by default, and at most 100,000 packet metadata rows are kept per session. These limits are configurable under `storage` in `config.yaml`.

### Features

#### 📊 Metrics
- **Total Packets**: Total number of captured packets
- **Packets/Second**: Average captured packets per second over the last 5 seconds
- **Captured Data**: Sum of packet lengths reported by Scapy, including headers; not sent/received interface bandwidth
- **Alert Events**: Stored rule matches, deduplicated during a configurable cooldown
- **App Blacklist**: IPs tagged inside this app only; no operating-system firewall rule is applied
- **Saved Monitoring Sessions**: Reopen a run to review its summary, alerts, protocol chart, Top Talkers, and latest packet metadata; packet metadata can be downloaded as CSV

#### 📈 Traffic Over Time (NEW!)
- **Real-time line chart** showing packets/second over time
- **Smooth spline curves** with filled area for better visualization
- **Hover details**: Exact packet rate at any point in time
- Helps identify **traffic spikes** visually

#### 🏆 Top Talkers (NEW!)
- **Ranked list** of source IPs observed during the current session
- **Packet count and captured IP packet bytes** per source IP
- **Visual indicators** for app-local blacklist entries
- Gold/Silver/Bronze medals for top 3

#### 🌍 Global Threat Map
- **Interactive map** of approximate GeoIP provider locations for observed public source IPs
- **Color-coded markers**: Blue for observed IPs, Red for app-local blacklist entries
- **Hover details**: IP address, city, country information
- **Statistics**: Located IP records, country count, app-local blacklist entries
- GeoIP results are estimates and may point to a provider, VPN, or CDN location rather than a device's physical location

#### 🎨 Threat Levels
- 🟢 **SAFE**: No configured rule has recently triggered; this is not a security guarantee
- 🟡 **SUSPICIOUS**: A traffic-volume heuristic triggered
- 🟠 **DANGER**: A port-scan heuristic triggered
- 🔴 **CRITICAL**: A SYN-pattern heuristic triggered; it is not confirmation of a DDoS

#### 🚨 Alarm System
Real-time heuristic alerts:
- **SYN pattern**: Initial SYN volume and ACK ratio within the configured event window
- **Port scan pattern**: Distinct destination ports within the configured event window
- **Packet volume**: Packets from one source within the configured event window
- **DNS response volume**: DNS replies from one source; amplification cannot be confirmed from count alone
- **UDP volume**: UDP packets from one source within the configured event window

#### ⚙️ Advanced Settings
- **Alert Sensitivity** (1-10): Controls detection thresholds
  - Higher = more sensitive (catches smaller anomalies)
  - Lower = less false positives
- **Max History Size**: Controls memory usage
  - Caps only the packet-detail display queue; aggregate counters and detection still process each captured packet

---

## ⚙️ Configuration

All settings are managed through `config.yaml`:

```yaml
thresholds:
  syn_flood_syn_count: 100
  syn_flood_time_window: 10
  port_scan_port_count: 20
  udp_flood_count: 300
  dns_amplification_threshold: 50

dashboard:
  auto_refresh_seconds: 5
  max_packet_history: 500
  alert_cooldown_seconds: 60

logging:
  level: INFO
  file: logs/security.log

pcap:
  enabled: true
  output_dir: captures/

storage:
  database_path: data/sessions.sqlite3
  retention_days: 30
  max_packet_events_per_session: 100000
  write_queue_size: 5000
```

---

## 🧪 Tests

Run the offline regression suite without capturing live traffic or calling GeoIP services:

```powershell
python -m unittest discover -s tests -v
```

---

## 📁 Project Structure

```
Network-Traffic-Anomaly-Detector/
│
├── sniffer.py          # Module A: Packet capture & bandwidth tracking
├── detector.py         # Module B: Threat analysis (5 attack types)
├── dashboard.py        # Module C: Web interface & visualizations
├── session_store.py    # Local SQLite session and packet-metadata archive
├── config_manager.py   # Configuration loader & logging setup
├── config.yaml         # Centralized configuration file
├── requirements.txt    # Required libraries
├── README.md           # This file
├── logs/               # Log files (auto-created)
├── captures/           # PCAP export files (auto-created)
└── data/               # Local SQLite session history (auto-created, git-ignored)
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
- [x] **Persistent session history** (SQLite database)
- [x] **Offline regression tests** (unittest)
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
IF (initial_SYN_count_in_window >= threshold) AND (ACK_ratio_in_window < configured_ratio):
  ALERT = "Possible SYN flood pattern"
```

#### Port Scanning Detection
```python
IF (distinct_destination_ports_in_window >= threshold):
  ALERT = "Possible port scan pattern"
```

#### DNS Amplification Detection
```python
IF (DNS_response_count_in_window >= threshold):
  ALERT = "Unusual DNS response volume"
```

#### UDP Flood Detection
```python
IF (UDP_packet_count_in_window >= threshold):
  ALERT = "Unusual UDP packet volume"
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
