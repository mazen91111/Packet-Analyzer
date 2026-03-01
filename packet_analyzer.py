#!/usr/bin/env python3
"""
Packet-Analyzer
================
Network packet capture & analysis tool using Scapy.
Reads .pcap files or captures live traffic, classifies protocols,
and generates statistics (top talkers, port usage, protocol breakdown).

Author : mazen91111 (parasite911)
GitHub : https://github.com/mazen91111

⚠️  Live capture requires root/admin privileges.
"""

import argparse
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import (
        rdpcap, sniff, IP, IPv6, TCP, UDP, ICMP,
        DNS, ARP, Raw, conf, wrpcap
    )
    conf.verb = 0
except ImportError:
    print("[!] scapy not found. Run: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False

def green(t):  return (Fore.GREEN  + t + Style.RESET_ALL) if COLOR else t
def cyan(t):   return (Fore.CYAN   + t + Style.RESET_ALL) if COLOR else t
def yellow(t): return (Fore.YELLOW + t + Style.RESET_ALL) if COLOR else t
def red(t):    return (Fore.RED    + t + Style.RESET_ALL) if COLOR else t
def bold(t):   return (Style.BRIGHT + t + Style.RESET_ALL) if COLOR else t

# ─────────────────────────────────────────────
# Packet classifier
# ─────────────────────────────────────────────
KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 6379: "Redis", 27017: "MongoDB",
}


def classify_packet(pkt) -> dict:
    """Extract key fields from a packet into a dict."""
    info = {
        "proto":    "Other",
        "src_ip":   None,
        "dst_ip":   None,
        "src_port": None,
        "dst_port": None,
        "length":   len(pkt),
        "flags":    None,
        "dns_query": None,
        "http_host": None,
    }

    if pkt.haslayer(ARP):
        info["proto"] = "ARP"
        info["src_ip"] = pkt[ARP].psrc
        info["dst_ip"] = pkt[ARP].pdst
        return info

    if pkt.haslayer(IP):
        info["src_ip"] = pkt[IP].src
        info["dst_ip"] = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["src_ip"] = pkt[IPv6].src
        info["dst_ip"] = pkt[IPv6].dst

    if pkt.haslayer(ICMP):
        info["proto"] = "ICMP"
    elif pkt.haslayer(TCP):
        info["proto"] = "TCP"
        info["src_port"] = pkt[TCP].sport
        info["dst_port"] = pkt[TCP].dport
        info["flags"]    = str(pkt[TCP].flags)
        # HTTP detection
        if pkt.haslayer(Raw):
            raw = pkt[Raw].load
            if raw.startswith(b"GET") or raw.startswith(b"POST") or raw.startswith(b"HTTP"):
                info["proto"] = "HTTP"
                for line in raw.split(b"\r\n"):
                    if line.lower().startswith(b"host:"):
                        info["http_host"] = line[5:].strip().decode("utf-8", errors="ignore")
        # HTTPS hint
        if info["dst_port"] == 443 or info["src_port"] == 443:
            info["proto"] = "HTTPS/TLS"
    elif pkt.haslayer(UDP):
        info["proto"] = "UDP"
        info["src_port"] = pkt[UDP].sport
        info["dst_port"] = pkt[UDP].dport
        if pkt.haslayer(DNS):
            info["proto"] = "DNS"
            dns = pkt[DNS]
            if dns.qd:
                info["dns_query"] = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".")

    return info


# ─────────────────────────────────────────────
# Statistics engine
# ─────────────────────────────────────────────
def analyze_packets(packets) -> dict:
    stats = {
        "total":        0,
        "total_bytes":  0,
        "protocols":    Counter(),
        "src_ips":      Counter(),
        "dst_ips":      Counter(),
        "dst_ports":    Counter(),
        "flags":        Counter(),
        "dns_queries":  Counter(),
        "http_hosts":   Counter(),
        "conversations": defaultdict(int),
    }

    for pkt in packets:
        info = classify_packet(pkt)
        stats["total"]       += 1
        stats["total_bytes"] += info["length"]
        stats["protocols"][info["proto"]] += 1

        if info["src_ip"]:
            stats["src_ips"][info["src_ip"]] += 1
        if info["dst_ip"]:
            stats["dst_ips"][info["dst_ip"]] += 1
        if info["dst_port"]:
            svc = KNOWN_PORTS.get(info["dst_port"], str(info["dst_port"]))
            stats["dst_ports"][f"{info['dst_port']} ({svc})"] += 1
        if info["flags"]:
            stats["flags"][info["flags"]] += 1
        if info["dns_query"]:
            stats["dns_queries"][info["dns_query"]] += 1
        if info["http_host"]:
            stats["http_hosts"][info["http_host"]] += 1
        if info["src_ip"] and info["dst_ip"]:
            conv = tuple(sorted([info["src_ip"], info["dst_ip"]]))
            stats["conversations"][conv] += 1

    return stats


# ─────────────────────────────────────────────
# Report printer
# ─────────────────────────────────────────────
def print_report(stats: dict, top_n: int = 10):
    sep  = "=" * 65
    sep2 = "-" * 65

    print(f"\n{bold(sep)}")
    print(bold(f"  PACKET ANALYZER REPORT  |  {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}"))
    print(bold(sep))
    print(f"  Total Packets : {green(str(stats['total']))}")
    print(f"  Total Bytes   : {green(f'{stats[\"total_bytes\"]:,}')}")

    def section(title, counter, n=top_n):
        print(f"\n{bold('[ ' + title + ' ]')}")
        print(sep2)
        if not counter:
            print("  (none)")
            return
        for key, count in counter.most_common(n):
            bar = "█" * min(30, int(30 * count / max(counter.values())))
            print(f"  {str(key):<40} {count:>6}  {cyan(bar)}")

    section("PROTOCOL BREAKDOWN", stats["protocols"])
    section("TOP SOURCE IPs (talkers)", stats["src_ips"])
    section("TOP DESTINATION IPs", stats["dst_ips"])
    section("TOP DESTINATION PORTS", stats["dst_ports"])
    section("TCP FLAGS", stats["flags"])

    if stats["dns_queries"]:
        section("DNS QUERIES", stats["dns_queries"])
    if stats["http_hosts"]:
        section("HTTP HOSTS", stats["http_hosts"])

    print(f"\n{bold('[ TOP CONVERSATIONS ]')}")
    print(sep2)
    convs = sorted(stats["conversations"].items(), key=lambda x: x[1], reverse=True)[:top_n]
    for (a, b), count in convs:
        print(f"  {a:<20} ↔  {b:<20}  {count:>6} packets")

    print(f"\n{bold(sep)}\n")


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Packet-Analyzer — Protocol classification & traffic statistics"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-f", "--file",    help="Read packets from a .pcap file")
    group.add_argument("-i", "--iface",   help="Live capture from network interface")
    parser.add_argument("-c", "--count",  type=int, default=500,  help="Number of packets to capture (live mode, default: 500)")
    parser.add_argument("--timeout",      type=int, default=30,   help="Live capture timeout in seconds (default: 30)")
    parser.add_argument("--top",          type=int, default=10,   help="Top N entries per category (default: 10)")
    parser.add_argument("--filter",       default=None,           help="BPF filter string (e.g. 'tcp port 80')")
    parser.add_argument("-o", "--output", default=None,           help="Save captured packets to .pcap file (live mode)")
    args = parser.parse_args()

    packets = []

    if args.file:
        if not os.path.isfile(args.file):
            print(red(f"[!] File not found: {args.file}"))
            sys.exit(1)
        print(cyan(f"[*] Reading: {args.file}"))
        try:
            packets = rdpcap(args.file)
            print(green(f"[+] Loaded {len(packets)} packets"))
        except Exception as e:
            print(red(f"[!] Error reading pcap: {e}"))
            sys.exit(1)

    elif args.iface:
        print(cyan(f"[*] Capturing on: {args.iface}  (count={args.count}, timeout={args.timeout}s)"))
        print(yellow("[!] Press Ctrl+C to stop early"))
        try:
            packets = sniff(
                iface=args.iface,
                count=args.count,
                timeout=args.timeout,
                filter=args.filter,
            )
            print(green(f"[+] Captured {len(packets)} packets"))
            if args.output:
                wrpcap(args.output, packets)
                print(green(f"[+] Saved to {args.output}"))
        except PermissionError:
            print(red("[!] Permission denied — run as root/admin for live capture."))
            sys.exit(1)
        except KeyboardInterrupt:
            print(yellow("\n[!] Capture interrupted by user"))

    if not packets:
        print(yellow("[!] No packets to analyze."))
        sys.exit(0)

    stats = analyze_packets(packets)
    print_report(stats, top_n=args.top)


if __name__ == "__main__":
    main()

