---
name: port-scanning-techniques
description: >
  Nmap SYN/TCP/UDP/ACK scans, masscan for speed, unicornscan, RustScan, stealth scanning techniques,
  firewall evasion (-f, --mtu, decoys), timing templates, output formats.
  Use when performing port scanning, identifying open services, or mapping network attack surface.
---

# Port Scanning Techniques

## Purpose

Port scanning is the foundational step in network reconnaissance. It identifies open ports, running
services, and potential entry points on target systems. This skill covers scan types from stealthy
SYN scans to comprehensive UDP enumeration, speed-optimized scanning with masscan and RustScan,
and firewall evasion techniques. Proper port scanning reduces false negatives and ensures full
attack surface coverage while minimizing detection risk.

## Prerequisites

- **Nmap** (7.90+): `sudo apt install nmap`
- **Masscan** (1.3+): `sudo apt install masscan`
- **RustScan** (2.0+): `cargo install rustscan` or download from GitHub releases
- **Unicornscan** (0.4.7+): `sudo apt install unicornscan`
- **Root/sudo access**: Required for SYN scans and raw packet crafting
- **Written authorization**: Scope document defining target IP ranges and allowed scan types
- **Network connectivity**: Confirm you can reach target ranges before scanning

## Core Workflow

### Phase 1: Scope Validation and Preliminary Checks

Confirm targets are in scope and reachable before launching scans.

```bash
# Verify target is live with ICMP
ping -c 3 <target-ip>

# Verify target is live when ICMP is blocked
nmap -sn -PA80,443 <target-ip>

# Check your own external IP (for attribution awareness)
curl -s ifconfig.me

# Validate scope - list all IPs in CIDR
nmap -sL -n 10.0.0.0/24 | grep "Nmap scan report"

# Quick connectivity check on common ports
nmap -sn -PS22,80,443 <target-range>
```

### Phase 2: Fast Discovery Scanning

Rapidly identify live hosts and open ports across the attack surface.

```bash
# RustScan - fastest initial port discovery (all 65535 ports)
rustscan -a <target-ip> --ulimit 5000 -- -sV -oN rustscan-output.txt

# RustScan with custom port range
rustscan -a <target-ip> -r 1-10000 --ulimit 5000

# Masscan - high-speed scanning for large networks
sudo masscan -p1-65535 <target-range> --rate=10000 -oG masscan-output.gnmap

# Masscan - top ports with banners
sudo masscan -p0-1023 <target-range> --rate=5000 --banners -oX masscan-output.xml

# Masscan with source port spoofing
sudo masscan -p1-65535 <target-ip> --rate=10000 --source-port 53
```

### Phase 3: Nmap SYN Scanning (Default Stealth)

SYN scans are the standard for port discovery. They are fast and relatively stealthy
because the TCP handshake is never completed.

```bash
# SYN scan - top 1000 ports (default)
sudo nmap -sS <target-ip> -oA nmap-syn-default

# SYN scan - all 65535 ports
sudo nmap -sS -p- <target-ip> -oA nmap-syn-allports

# SYN scan with service detection on discovered ports
sudo nmap -sS -sV -p- <target-ip> -oA nmap-syn-versions

# SYN scan on specific ports
sudo nmap -sS -p 21,22,25,53,80,110,143,443,445,993,995,3306,3389,8080 <target-ip>

# SYN scan with OS detection
sudo nmap -sS -O --osscan-guess <target-ip> -oA nmap-syn-os
```

### Phase 4: TCP Connect and Additional Scan Types

Use when SYN scans are not possible (no root) or when you need full TCP handshakes.

```bash
# TCP connect scan (no root required)
nmap -sT -p- <target-ip> -oA nmap-tcp-connect

# ACK scan - identify filtered vs unfiltered ports (firewall mapping)
sudo nmap -sA -p- <target-ip> -oA nmap-ack-scan

# Window scan - similar to ACK but can differentiate open/closed on some systems
sudo nmap -sW -p 1-1024 <target-ip> -oA nmap-window-scan

# FIN scan - stealthy, bypasses some non-stateful firewalls
sudo nmap -sF -p- <target-ip> -oA nmap-fin-scan

# Xmas scan - sets FIN, PSH, URG flags
sudo nmap -sX -p- <target-ip> -oA nmap-xmas-scan

# NULL scan - no flags set
sudo nmap -sN -p- <target-ip> -oA nmap-null-scan

# Maimon scan - FIN/ACK probe
sudo nmap -sM -p 1-1024 <target-ip> -oA nmap-maimon-scan
```

### Phase 5: UDP Scanning

UDP scanning is slow but critical. Many services run exclusively on UDP.

```bash
# UDP scan - top 100 UDP ports (faster)
sudo nmap -sU --top-ports 100 <target-ip> -oA nmap-udp-top100

# UDP scan - all common UDP services
sudo nmap -sU -p 53,67,68,69,123,135,137,138,139,161,162,445,500,514,520,631,1434,1900,4500,5353,49152 <target-ip>

# Combined SYN + UDP scan
sudo nmap -sS -sU -p T:1-65535,U:1-1024 <target-ip> -oA nmap-combined

# Unicornscan for faster UDP
sudo unicornscan -mU -Iv <target-ip>:1-65535

# UDP scan with version detection
sudo nmap -sU -sV --version-intensity 0 --top-ports 200 <target-ip>
```

### Phase 6: Stealth and Firewall Evasion

Techniques to bypass firewalls, IDS/IPS, and reduce scan footprint.

```bash
# Fragment packets (8-byte fragments)
sudo nmap -sS -f <target-ip>

# Custom MTU fragmentation (must be multiple of 8)
sudo nmap -sS --mtu 16 <target-ip>

# Decoy scan - hide among decoy source IPs
sudo nmap -sS -D RND:10 <target-ip>

# Decoy scan with specific decoys
sudo nmap -sS -D 10.0.0.1,10.0.0.2,ME,10.0.0.3 <target-ip>

# Spoof source port (DNS)
sudo nmap -sS --source-port 53 <target-ip>

# Idle/zombie scan (truly anonymous)
sudo nmap -sI <zombie-ip> <target-ip>

# Randomize target order and add delay
sudo nmap -sS --randomize-hosts --scan-delay 500ms <target-range>

# Use specific data length to avoid signature detection
sudo nmap -sS --data-length 25 <target-ip>

# Spoof MAC address
sudo nmap -sS --spoof-mac Dell <target-ip>

# Combine multiple evasion techniques
sudo nmap -sS -f --mtu 24 -D RND:5 --source-port 53 --data-length 40 --randomize-hosts --scan-delay 200ms -T2 <target-ip> -oA nmap-stealth-combined
```

### Phase 7: Timing and Performance Optimization

```bash
# T0 - Paranoid (IDS evasion, extremely slow)
sudo nmap -sS -T0 <target-ip>

# T1 - Sneaky (IDS evasion, slow)
sudo nmap -sS -T1 <target-ip>

# T2 - Polite (reduced bandwidth usage)
sudo nmap -sS -T2 <target-ip>

# T3 - Normal (default)
sudo nmap -sS -T3 <target-ip>

# T4 - Aggressive (fast, reliable networks)
sudo nmap -sS -T4 <target-ip>

# T5 - Insane (fastest, may miss ports)
sudo nmap -sS -T5 <target-ip>

# Custom timing parameters
sudo nmap -sS --min-rate 1000 --max-retries 2 --host-timeout 30m <target-range>

# Parallel host scanning
sudo nmap -sS --min-hostgroup 64 --max-hostgroup 256 <target-range>
```

### Phase 8: Output Formats and Results Processing

```bash
# All output formats simultaneously
sudo nmap -sS -sV -p- <target-ip> -oA full-scan

# Grepable output for parsing
sudo nmap -sS -p- <target-ip> -oG scan-results.gnmap

# XML for importing into tools
sudo nmap -sS -sV -p- <target-ip> -oX scan-results.xml

# Parse grepable output for open ports
grep "open" scan-results.gnmap | cut -d' ' -f2 | sort -u

# Extract open ports from gnmap for further scanning
grep -oP '\d+/open' scan-results.gnmap | cut -d'/' -f1 | sort -un | tr '\n' ',' | sed 's/,$//'

# Convert Nmap XML to HTML report
xsltproc scan-results.xml -o scan-report.html

# Import masscan results into Nmap for service detection
sudo masscan -p1-65535 <target-ip> --rate=10000 -oG masscan.gnmap
grep -oP '\d+/open' masscan.gnmap | cut -d'/' -f1 | sort -un | tr '\n' ',' | sed 's/,$//' > ports.txt
sudo nmap -sV -p $(cat ports.txt) <target-ip> -oA nmap-service-detail
```

## Quick Reference

| Task | Command |
|------|---------|
| Fast all-port scan | `rustscan -a <target> --ulimit 5000` |
| SYN scan all ports | `sudo nmap -sS -p- <target>` |
| UDP top ports | `sudo nmap -sU --top-ports 100 <target>` |
| Stealth with decoys | `sudo nmap -sS -f -D RND:10 <target>` |
| Large network fast | `sudo masscan -p1-65535 <range> --rate=10000` |
| ACK firewall map | `sudo nmap -sA -p- <target>` |
| Combined SYN+UDP | `sudo nmap -sS -sU -T4 <target>` |
| Idle zombie scan | `sudo nmap -sI <zombie> <target>` |
| All output formats | `sudo nmap -sS -oA <basename> <target>` |
| Custom evasion | `sudo nmap -sS -f --mtu 24 -D RND:5 -T2 <target>` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **naabu** | Fast port scanner from ProjectDiscovery | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` |
| **rustscan** | Fast port scanner | `apt install rustscan` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- **Authorization required**: Never scan targets outside the defined scope document
- **Rate limiting**: Adjust `--rate` (masscan) and `-T` (nmap) to avoid network disruption
- **UDP scanning is slow**: Budget significant time for comprehensive UDP scans; consider targeted port lists
- **Root required**: SYN, FIN, Xmas, NULL, ACK, Window, and Maimon scans all require root privileges
- **False positives**: Filtered ports may appear open with certain scan types; always verify findings
- **IDS/IPS detection**: Even stealth scans generate traffic; coordinate with the client on acceptable detection levels
- **Zombie scan prerequisites**: Idle scan requires a suitable zombie host with predictable IP ID sequence
- **Legal compliance**: Port scanning without authorization may violate computer fraud laws in many jurisdictions
- **Network impact**: High-rate scans can cause DoS on fragile systems; use T2/T3 on production networks
- **Document everything**: Record scan parameters, timing, and results for the final report
