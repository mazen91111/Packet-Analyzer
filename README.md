# 📡 Packet-Analyzer

> **Network packet capture and analysis tool using Scapy.**  
> Reads `.pcap` files or captures live traffic — classifies protocols and generates detailed statistics.

---

## ⚙️ Features

| Feature | Details |
|---|---|
| 📂 **PCAP File Reading** | Analyze existing Wireshark captures |
| 🎙️ **Live Capture** | Capture packets from any interface with BPF filters |
| 🔬 **Protocol Classification** | TCP, UDP, ICMP, ARP, DNS, HTTP, HTTPS/TLS |
| 📊 **Traffic Statistics** | Protocol breakdown, top talkers, port usage |
| 🌐 **DNS Extraction** | List all queried domain names |
| 🔗 **HTTP Host Detection** | Extract HTTP hostnames from unencrypted traffic |
| 💾 **Export Capture** | Save live-captured packets to `.pcap` |

---

## 🚀 Installation

```bash
git clone https://github.com/mazen91111/Packet-Analyzer.git
cd Packet-Analyzer
pip install -r requirements.txt
```

> ⚠️ Live capture requires **root/administrator** privileges.

---

## 🧪 Usage

```bash
# Analyze a .pcap file
python packet_analyzer.py -f capture.pcap

# Live capture on interface (100 packets)
sudo python packet_analyzer.py -i eth0 -c 100

# Live capture with BPF filter + save output
sudo python packet_analyzer.py -i eth0 --filter "tcp port 80" -o out.pcap

# Show top 20 entries per category
python packet_analyzer.py -f traffic.pcap --top 20
```

---

## 📸 Example Output

```
=================================================================
  PACKET ANALYZER REPORT  |  2025-01-01 12:00 UTC
=================================================================
  Total Packets : 1,247
  Total Bytes   : 1,842,530

[ PROTOCOL BREAKDOWN ]
-----------------------------------------------------------------
  HTTPS/TLS                                  892  ████████████████████████
  DNS                                        201  ██████
  HTTP                                        98  ███
  UDP                                         44  █
  ICMP                                        12  ▌

[ TOP SOURCE IPs (talkers) ]
-----------------------------------------------------------------
  192.168.1.100                              643  ████████████████████████
  192.168.1.1                                312  ████████████

[ DNS QUERIES ]
-----------------------------------------------------------------
  google.com                                  42  ████
  github.com                                  28  ███
  api.example.com                             17  ██
```

---

## 🛠️ Options

| Flag | Description |
|---|---|
| `-f / --file` | Read from `.pcap` file |
| `-i / --iface` | Live capture interface |
| `-c / --count` | Packet count for live capture (default: 500) |
| `--timeout` | Live capture timeout in seconds (default: 30) |
| `--filter` | BPF filter (e.g. `tcp port 443`) |
| `--top` | Top N entries per category (default: 10) |
| `-o / --output` | Save live capture to `.pcap` |

---

## 👤 Author

**Mazen Obed** — [@mazen91111](https://github.com/mazen91111)  
*Network Security | Packet Analysis | Red Team*

---

## ⚠️ Disclaimer

> For **educational and authorized use only**.  
> Do not capture traffic on networks without explicit permission.

---

## 📄 License

MIT License

