# PacketVision – Live Packet Sniffer (Flask + Scapy)

PacketVision is a lightweight, browser-based packet capture & analysis tool built with **Flask** and **Scapy**.

## ✨ Features
- Start/Stop live capture (requires admin/root)
- Protocol filter (ALL/TCP/UDP/ICMP/ARP/IP)
- Source/Destination IP filter and free-text search
- Basic suspicious flags (e.g., Telnet port)
- Export current capture to `.pcap`

## 🚀 Quickstart
```bash
pip install -r requirements.txt
# Linux/macOS needs sudo for sniffing:
sudo python app.py
# Windows: run terminal as Administrator
```

Open: http://localhost:5000

## 📂 Structure
```
PacketVision/
├─ app.py
├─ templates/
│  └─ index.html
├─ static/
│  └─ style.css
├─ captures/
├─ requirements.txt
├─ README.md
├─ .gitignore
└─ LICENSE
```

## 🛡️ License
MIT
